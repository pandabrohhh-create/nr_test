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


def run_pipeline(directory=None, *, pcap=None, du=None, cu_debug=None, cu_stats=None, phy=None,
                 ping=None, mode="mock", out=None, mask_ip=False, model=None, base_url=None):
    """同类型显式路径覆盖扫描结果，返回证据包、诊断、门禁和产物目录。"""
    paths = classify_files(directory)
    for kind, value in zip(TYPES, (pcap, du, cu_debug, cu_stats, phy, ping)):
        if value is not None:
            paths[kind] = [Path(value)] if isinstance(value, (str, Path)) else list(map(Path, value))
    if not any(paths.values()):
        raise ValueError("未匹配到有效日志，请检查输入目录或显式指定日志路径。")
    output = Path(out or datetime.now().strftime("outputs/run_%Y%m%d_%H%M%S")).resolve()
    charts = output / "charts"
    modules = [analyze_signaling_pcap(p) for p in paths["pcap"]]
    if paths["du"]:
        modules.append(analyze_du_logs(paths["du"], charts))
    if paths["cu_debug"]:
        modules.append(analyze_cu_debug_logs(paths["cu_debug"]))
    modules.extend(analyze_cu_stats_log(p) for p in paths["cu_stats"])
    modules.extend(analyze_phy_freqoffset(p, charts) for p in paths["phy"])
    modules.extend(analyze_ping_log(p, charts) for p in paths["ping"])
    if not any(m.status == "ok" for m in modules):
        raise ValueError("没有可解析的有效日志，请检查文件内容、格式和 TShark 环境。")

    config = dict(model=model, base_url=base_url)
    key = load_config(config)["api_key"]
    pack = build_evidence_pack(modules)
    evidence = pack.to_json()
    if key and (key in evidence or key in str(output)):
        raise ValueError("输入内容或输出路径含敏感凭据，已停止处理。")
    diagnosis = diagnose(pack, mode.replace("-", "_"), config, mask_ip)
    guard = verify_diagnosis(pack, diagnosis)
    result = json.dumps({"diagnosis": diagnosis.to_dict(), "guard": guard.to_dict()},
                        ensure_ascii=False, indent=2)
    # 磁盘上的可复制文本默认脱敏，完整证据包留在本地供追溯。
    prompt = export_prompt_text(pack, mask_ip=True)
    if key and (key in result or key in prompt):
        raise ValueError("诊断内容含敏感凭据，已停止导出。")
    output.mkdir(parents=True, exist_ok=True)
    for name, content in (("evidence_pack.json", evidence), ("diagnosis.json", result),
                          ("prompt_export.txt", prompt)):
        (output / name).write_text(content, encoding="utf-8")
    export_html_report(pack, diagnosis, guard, output / "report.html")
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
