"""5G NR 日志工作台无头入口。"""
import argparse
import json
import sys
from datetime import datetime
from itertools import islice
from pathlib import Path
from time import perf_counter

from ai.hallucination_guard import verify_diagnosis
from ai.prompt_builder import export_prompt_text
from ai.qwen_client import diagnose, load_config
from analyzers.cu_health_analyzer import analyze_cu_debug_logs, analyze_cu_stats_log
from analyzers.du_drop_analyzer import analyze_du_logs
from analyzers.phy_freqoffset_adapter import analyze_phy_freqoffset
from analyzers.ping_cdf_adapter import analyze_ping_log
from analyzers.signaling_adapter import analyze_signaling_pcap
from core.correlator import build_evidence_pack
from report.html_exporter import export_html_report

TYPES = ("pcap", "du", "cu_debug", "cu_stats", "phy", "ping")


def _is_phy(path):
    with path.open("rb") as stream:
        for line in islice(stream, 5):
            data = line.replace(b"\0", b"").lower()
            if b"[phy1]" in data or b"[phy2]" in data:
                return True
    return False


def classify_files(directory):
    """只扫描目录第一层，轮转顺序由 DU/CU 分析器根据日志时间确定。"""
    paths = {kind: [] for kind in TYPES}
    if directory is None:
        return paths
    for path in sorted(Path(directory).iterdir()):
        if not path.is_file():
            continue
        name = path.name.lower()
        if name.endswith((".pcap", ".pcapng")):
            kind = "pcap"
        elif not name.endswith(".log"):
            continue
        elif "gnb_du" in name:
            kind = "du"
        elif "gnb_cu" in name:
            kind = "cu_debug" if "yzb" in name else "cu_stats"
        elif "phy" in name or _is_phy(path):
            kind = "phy"
        else:
            continue
        paths[kind].append(path)
    return paths


def _emit_step(callback, tracker, pct, idx, key, label, verb, status, elapsed=None, item=None):
    if callback is None:
        return
    pct = max(tracker["pct"], min(100, int(pct)))
    tracker["pct"] = pct
    callback({
        "pct": pct,
        "step_index": idx,
        "step_key": key,
        "step_label": label,
        "step_verb": verb,
        "step_status": status,
        "step_elapsed": round(float(elapsed), 2) if elapsed is not None else None,
        "item": item,
    })


def _parse_modules(paths, charts, callback, tracker):
    t1 = perf_counter()
    verb = "正在解析多源日志"
    tasks = [kind for kind, key_list in (
        ("pcap", paths["pcap"]), ("du", paths["du"]),
        ("cu", paths["cu_debug"] or paths["cu_stats"]),
        ("phy", paths["phy"]), ("ping", paths["ping"]),
    ) if key_list]
    total = max(1, len(tasks))
    modules = []
    meta = {
        "pcap": ("radio", "解析控制面信令抓包"),
        "du": ("cpu", "解析 DU 调测与空口采样"),
        "cu": ("layers", "解析 CU 调测与统计日志"),
        "phy": ("waves", "解析 PHY 频偏日志"),
        "ping": ("gauge", "解析 Ping 时延日志"),
    }
    for i, kind in enumerate(tasks):
        icon, text = meta[kind]
        p_start = 5 + int(48 * i / total)
        p_end = max(p_start + 1, 5 + int(48 * (i + 1) / total))
        _emit_step(callback, tracker, p_start, 1, "parse", "解析", verb, "running",
                   item={"id": f"parse_{kind}", "icon": icon, "text": text, "value": "解析中...", "status": "running"})
        batch = []
        if kind == "pcap":
            batch = [analyze_signaling_pcap(p) for p in paths["pcap"]]
            frames = sum(int((m.summary_metrics or {}).get("total_frames", 0) or 0) for m in batch if m.status == "ok")
            val = f"{frames} 帧" if frames > 0 else ("ok" if any(m.status == "ok" for m in batch) else "失败")
        elif kind == "du":
            m_du = analyze_du_logs(paths["du"], charts)
            batch = [m_du]
            sm = m_du.summary_metrics or {}
            rels = int(sm.get("release_count", 0) or 0)
            cands = len(sm.get("plot_candidates") or [])
            val = f"{rels} 次释放" if rels > 0 else (f"{cands} 终端" if cands > 0 else ("ok" if m_du.status == "ok" else "失败"))
        elif kind == "cu":
            if paths["cu_debug"]:
                batch.append(analyze_cu_debug_logs(paths["cu_debug"]))
            batch.extend(analyze_cu_stats_log(p) for p in paths["cu_stats"])
            val = f"{len(paths['cu_debug']) + len(paths['cu_stats'])} 份"
        elif kind == "phy":
            batch = [analyze_phy_freqoffset(p, charts) for p in paths["phy"]]
            val = f"{len(paths['phy'])} 份"
        else:
            batch = [analyze_ping_log(p, charts) for p in paths["ping"]]
            val = f"{len(paths['ping'])} 份"
        modules.extend(batch)
        ok = all(m.status == "ok" for m in batch)
        _emit_step(callback, tracker, p_end, 1, "parse", "解析", verb, "running",
                   item={"id": f"parse_{kind}", "icon": icon, "text": text, "value": val, "status": "done" if ok else "warn"})
    _emit_step(callback, tracker, 55, 1, "parse", "解析", verb, "done", elapsed=perf_counter() - t1)
    return modules


def run_pipeline(directory=None, *, pcap=None, du=None, cu_debug=None, cu_stats=None, phy=None,
                 ping=None, mode="mock", out=None, mask_ip=False, model=None, base_url=None,
                 progress_callback=None):
    """同类型显式路径覆盖扫描结果，返回证据包、诊断、门禁和产物目录。"""
    paths = classify_files(directory)
    for kind, value in zip(TYPES, (pcap, du, cu_debug, cu_stats, phy, ping)):
        if value is not None:
            paths[kind] = [Path(value)] if isinstance(value, (str, Path)) else list(map(Path, value))
    if not any(paths.values()):
        raise ValueError("未匹配到有效日志，请检查输入目录或显式指定日志路径。")
    output = Path(out or datetime.now().strftime("outputs/run_%Y%m%d_%H%M%S")).resolve()
    charts = output / "charts"
    tracker = {"pct": 0}
    modules = _parse_modules(paths, charts, progress_callback, tracker)
    if not any(m.status == "ok" for m in modules):
        raise ValueError("没有可解析的有效日志，请检查文件内容、格式和 TShark 环境。")

    config = dict(model=model, base_url=base_url)
    loaded = load_config(config)
    key = loaded["api_key"]
    mode_norm = mode.replace("-", "_")

    t2 = perf_counter()
    c_verb = "正在对齐跨网元证据"
    _emit_step(progress_callback, tracker, 58, 2, "correlate", "归因", c_verb, "running",
               item={"id": "corr_align", "icon": "clock", "text": "跨网元时间对齐与分组", "value": "对齐中...", "status": "running"})
    pack = build_evidence_pack(modules)
    evidence = pack.to_json()
    if key and (key in evidence or key in str(output)):
        raise ValueError("输入内容或输出路径含敏感凭据，已停止处理。")
    _emit_step(progress_callback, tracker, 62, 2, "correlate", "归因", c_verb, "running",
               item={"id": "corr_align", "icon": "clock", "text": "跨网元时间对齐与分组", "value": f"{len(pack.groups)} 组", "status": "done"})
    _emit_step(progress_callback, tracker, 66, 2, "correlate", "归因", c_verb, "running",
               item={"id": "corr_ev", "icon": "list", "text": "编号证据提取与噪音过滤", "value": f"{len(pack.evidences)} 条", "status": "done"})
    digest_val = f"{len(pack.prompt_digest)} 字" + (" · 已脱敏" if mode_norm == "api" and mask_ip else "")
    _emit_step(progress_callback, tracker, 69, 2, "correlate", "归因", c_verb, "running",
               item={"id": "corr_digest", "icon": "shield", "text": "证据摘要压缩与脱敏", "value": digest_val, "status": "done"})
    _emit_step(progress_callback, tracker, 70, 2, "correlate", "归因", c_verb, "done", elapsed=perf_counter() - t2)

    t3 = perf_counter()
    r_verb = "AI 模型推理分析" if mode_norm == "api" else "本地规则引擎推理"
    if mode_norm == "api":
        safe_model = str(loaded.get("model") or "AI")
        if key and key in safe_model:
            safe_model = "[REDACTED]"
        _emit_step(progress_callback, tracker, 74, 3, "reason", "推理", r_verb, "running",
                   item={"id": "reason_submit", "icon": "sparkles", "text": "提交压缩证据摘要", "value": safe_model, "status": "done"})
        _emit_step(progress_callback, tracker, 78, 3, "reason", "推理", r_verb, "running",
                   item={"id": "reason_infer", "icon": "cpu", "text": "等待结构化根因推理", "value": "推理中...", "status": "running"})
        diagnosis = diagnose(pack, mode_norm, config, mask_ip)
        tok = (diagnosis.api_meta or {}).get("usage", {}).get("total_tokens")
        tok_val = f"{tok} tok" if isinstance(tok, int) and tok > 0 else "ok"
        _emit_step(progress_callback, tracker, 89, 3, "reason", "推理", r_verb, "running",
                   item={"id": "reason_infer", "icon": "cpu", "text": "等待结构化根因推理", "value": tok_val, "status": "done"})
    else:
        _emit_step(progress_callback, tracker, 74, 3, "reason", "推理", r_verb, "running",
                   item={"id": "reason_rule", "icon": "cpu", "text": "执行确定性跨源规则引擎", "value": mode_norm, "status": "running"})
        diagnosis = diagnose(pack, mode_norm, config, mask_ip)
        _emit_step(progress_callback, tracker, 82, 3, "reason", "推理", r_verb, "running",
                   item={"id": "reason_rule", "icon": "cpu", "text": "执行确定性跨源规则引擎", "value": mode_norm, "status": "done"})
        _emit_step(progress_callback, tracker, 88, 3, "reason", "推理", r_verb, "running",
                   item={"id": "reason_summary", "icon": "list", "text": "汇总根因域与群体结论", "value": "ok", "status": "done"})
    _emit_step(progress_callback, tracker, 90, 3, "reason", "推理", r_verb, "done", elapsed=perf_counter() - t3)

    t4 = perf_counter()
    v_verb = "正在核验门禁并生成报告"
    _emit_step(progress_callback, tracker, 92, 4, "verify", "核验", v_verb, "running",
               item={"id": "verify_guard", "icon": "shield", "text": "防幻觉引用与幽灵参考点校验", "value": "校验中...", "status": "running"})
    guard = verify_diagnosis(pack, diagnosis)
    result = json.dumps({"diagnosis": diagnosis.to_dict(), "guard": guard.to_dict()},
                        ensure_ascii=False, indent=2)
    # 磁盘上的可复制文本默认脱敏，完整证据包留在本地供追溯。
    prompt = export_prompt_text(pack, mask_ip=True)
    if key and (key in result or key in prompt):
        raise ValueError("诊断内容含敏感凭据，已停止导出。")
    _emit_step(progress_callback, tracker, 95, 4, "verify", "核验", v_verb, "running",
               item={"id": "verify_guard", "icon": "shield", "text": "防幻觉引用与幽灵参考点校验",
                     "value": "PASS" if guard.passed else "ALERT", "status": "done" if guard.passed else "warn"})
    _emit_step(progress_callback, tracker, 97, 4, "verify", "核验", v_verb, "running",
               item={"id": "verify_report", "icon": "file", "text": "离线 HTML 报告与底账落盘", "value": "写入中...", "status": "running"})
    output.mkdir(parents=True, exist_ok=True)
    for name, content in (("evidence_pack.json", evidence), ("diagnosis.json", result),
                          ("prompt_export.txt", prompt)):
        (output / name).write_text(content, encoding="utf-8")
    export_html_report(pack, diagnosis, guard, output / "report.html")
    _emit_step(progress_callback, tracker, 99, 4, "verify", "核验", v_verb, "running",
               item={"id": "verify_report", "icon": "file", "text": "离线 HTML 报告与底账落盘", "value": "report.html", "status": "done"})
    _emit_step(progress_callback, tracker, 100, 4, "verify", "核验", v_verb, "done", elapsed=perf_counter() - t4)
    return pack, diagnosis, guard, output


def main(argv=None):
    parser = argparse.ArgumentParser(description="5G NR 日志诊断与单文件报告")
    parser.add_argument("--dir", dest="directory", help="仅扫描指定目录第一层")
    for kind in TYPES:
        parser.add_argument("--" + kind.replace("_", "-"), nargs="+", action="extend",
                            metavar="FILE", help="仅显式指定时分析 Ping" if kind == "ping" else "指定文件，覆盖目录内同类输入")
    parser.add_argument("--mode", choices=("api", "mock", "prompt-only"), default="mock")
    parser.add_argument("--out", help="输出目录，默认 outputs/run_年月日_时分秒")
    parser.add_argument("--mask-ip", action="store_true", help="对 API 输入脱敏，导出的提示词始终脱敏")
    parser.add_argument("--model", help="临时覆盖模型名称")
    parser.add_argument("--base-url", help="临时覆盖兼容 API 地址")
    args = parser.parse_args(argv)
    start = perf_counter()
    try:
        pack, diagnosis, guard, output = run_pipeline(**vars(args))
    except (FileNotFoundError, NotADirectoryError):
        print("输入目录或配置文件不存在，请检查路径。", file=sys.stderr)
        return 2
    except (ValueError, OSError, RuntimeError, KeyError) as exc:
        # 不回显来自系统、模型或配置文件的异常详情。
        if isinstance(exc, ValueError) and str(exc).startswith(("未匹配到", "没有可解析", "输入内容", "诊断内容")):
            print(str(exc), file=sys.stderr)
        else:
            print("运行失败，请检查日志读取权限、模型配置、网络和输出目录。", file=sys.stderr)
        return 1
    print(f"分析完成 · {diagnosis.mode} · {len(pack.modules)} 个模块 · {len(pack.evidences)} 条证据")
    for m in pack.modules:
        if m.status != "ok":
            print(f"解析失败 · {m.source.value}（详见证据包）")
    for group in pack.groups:
        label = "联合诊断" if group.is_joint else "独立专项"
        print(f"{group.group_id} · {label} · {', '.join(group.sources)} · {len(group.evidence_ids)} 条证据")
    print(f"根因域 {diagnosis.root_cause_domain} · 防幻觉校验 GUARD {'PASS' if guard.passed else 'ALERT'}")
    print(f"输出目录 {output}\n总耗时 {perf_counter() - start:.2f} 秒")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
