"""Web 信令解码器后台工作线程：TShark 批量解码与接入流程深度分析。"""
from __future__ import annotations

from collections import deque
import csv
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any
import xml.etree.ElementTree as ET

from .decoder_helpers import assign_tree_ids, serialize_access_report

_DECODE_FIELDS = (
    "frame.number", "frame.time",
    "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
    "_ws.col.Protocol", "_ws.col.Info",
    "sctp.srcport", "sctp.dstport",
)
_DETAIL_5G_LAYERS = {"ngap", "f1ap", "xnap", "nas-5gs", "nas-eps", "nr-rrc", "rrc", "lte-rrc"}
_KEY_FIELD_BLACKLIST = {
    "procedure code",
    "security key",
    "ue 安全能力",
    "ue 聚合最大比特率",
    "移动性限制列表",
    "rrc 容器",
    "allowed nssai",
    "requested nssai",
    "s-nssai list",
    "ssb 信息",
}
_BIT_LEN_RE = re.compile(r"\s*\[bit length[^\]]*\]", re.I)
_ITEMS_ONLY_RE = re.compile(r"^\d+\s+items?$", re.I)
_LONG_HEX_RE = re.compile(r"[0-9a-fA-F]{32,}")
_TSHARK_DECODE_TIMEOUT = 300
_popen = subprocess.Popen


def _normalize_port(raw_val: str | None) -> str:
    if not raw_val:
        return ""
    out: list[str] = []
    seen: set[str] = set()
    for part in str(raw_val).split(","):
        val = part.strip()
        if val and val not in seen:
            seen.add(val)
            out.append(val)
    return ", ".join(out)


def kill_proc(proc: subprocess.Popen | None) -> bool:
    """可靠终止子进程并等待退出；返回 True 表示已确认退出，二次超时不外抛。"""
    if not proc or proc.poll() is not None:
        return True
    try:
        proc.terminate()
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=2)
        except (subprocess.TimeoutExpired, OSError):
            pass
    except OSError:
        pass
    try:
        return proc.poll() is not None
    except OSError:
        return True


def _parse_tshark_rows(lines: list[str], kernel: Any) -> tuple[list[dict[str, str]], dict[int, list[int]], list[str]]:
    rows: list[dict[str, str]] = []
    frame_map: dict[int, list[int]] = {}
    protos_seen: list[str] = []
    proto_set: set[str] = set()
    for raw in csv.DictReader(lines, delimiter="\t"):
        fn_s = (raw.get("frame.number") or "").strip()
        if not fn_s.isdigit():
            continue
        protocol = raw.get("_ws.col.Protocol") or raw.get("_ws.col.protocol") or ""
        info = raw.get("_ws.col.Info") or raw.get("_ws.col.info") or ""
        src = raw.get("ip.src") or raw.get("ipv6.src") or "—"
        dst = raw.get("ip.dst") or raw.get("ipv6.dst") or "—"
        src_port = _normalize_port(raw.get("sctp.srcport"))
        dst_port = _normalize_port(raw.get("sctp.dstport"))
        msg = kernel.message_name(protocol, info)
        _, _, arrow = kernel.direction(protocol, msg, src, dst)
        idx = len(rows)
        rows.append({
            "row_id": f"frame:{fn_s}",
            "frame": fn_s,
            "time": raw.get("frame.time", ""),
            "protocol": protocol,
            "message": msg,
            "direction": arrow,
            "src": src,
            "dst": dst,
            "src_port": src_port,
            "dst_port": dst_port,
            "info": kernel.clean(info),
            "attempt_id": "",
            "c_rnti": "",
            "imsi": "",
            "analysis_marker": "",
            "analysis_text": "",
        })
        frame_map.setdefault(int(fn_s), []).append(idx)
        if protocol and protocol not in proto_set:
            proto_set.add(protocol)
            protos_seen.append(protocol)
    return rows, frame_map, protos_seen


def run_tshark_decode_worker(
    service: Any,
    cap_str: str,
    tshark: str,
    gen: int,
    auto_access: bool,
) -> None:
    """后台运行 TShark 批量提取信令表，推送 SSE 进度并加载共享回填缓存。"""
    k = service._ensure_kernel()
    t_start = time.perf_counter()
    tmp_cap: Path | None = None
    proc: subprocess.Popen | None = None
    try:
        run_cap = cap_str
        if any(ord(ch) > 127 for ch in cap_str):
            fd, tmp_name = tempfile.mkstemp(prefix="nr_dec_", suffix=Path(cap_str).suffix or ".pcap")
            os.close(fd)
            tmp_cap = Path(tmp_name)
            shutil.copy2(cap_str, tmp_cap)
            service._track_temp_cap(tmp_cap)
            run_cap = str(tmp_cap)

        ctx = k.DecodeContext.create(tshark, cap_str)
        cmd = [
            tshark, "-n", "-r", run_cap,
            *ctx.decode_args(),
            "-Y", "ngap or f1ap or xnap",
            "-t", "ad", "-T", "fields",
            "-E", "header=y", "-E", "separator=\t",
        ]
        for fld in _DECODE_FIELDS:
            cmd.extend(["-e", fld])

        proc = _popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if not service._register_proc(proc, gen, kind="decode"):
            return

        lines: list[str] = []
        stderr_tail: deque[str] = deque(maxlen=32)
        out_done = threading.Event()
        err_done = threading.Event()
        read_err: list[Exception | None] = [None]

        def _drain_err() -> None:
            try:
                if proc and proc.stderr:
                    for ln in proc.stderr:
                        s = ln.rstrip("\r\n")
                        if s:
                            stderr_tail.append(s)
            except OSError:
                pass
            finally:
                err_done.set()

        def _drain_out() -> None:
            parsed = 0
            last_emit = 0.0
            try:
                if proc and proc.stdout:
                    for ln in proc.stdout:
                        s = ln.rstrip("\r\n")
                        lines.append(s)
                        tab = s.find("\t")
                        fn = s[:tab].strip() if tab > 0 else s.strip()
                        if fn.isdigit():
                            parsed += 1
                            now = time.monotonic()
                            if now - last_emit >= 0.2:
                                last_emit = now
                                if service._is_decode_gen_active(gen):
                                    service._state.sse.publish(
                                        "decoder_progress",
                                        {"decode_gen": gen, "parsed": parsed, "frame": int(fn)},
                                    )
            except Exception as exc:
                read_err[0] = exc
            finally:
                out_done.set()

        threading.Thread(target=_drain_err, daemon=True).start()
        threading.Thread(target=_drain_out, daemon=True).start()

        if not out_done.wait(timeout=_TSHARK_DECODE_TIMEOUT):
            killed = kill_proc(proc)
            out_done.wait(timeout=3.0 if killed else 0.5)
            err_done.wait(timeout=1.0 if killed else 0.2)
            msg = (
                "TShark 解码超时（300s），已终止进程"
                if killed
                else "TShark 解码超时（300s），进程仍在退出中（已保留待回收）"
            )
            raise RuntimeError(msg)
        if read_err[0] is not None:
            raise RuntimeError(f"TShark 输出读取异常：{read_err[0]}")
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            kill_proc(proc)
        err_done.wait(timeout=2.0)

        if not service._is_decode_gen_active(gen):
            return

        rows, frame_map, protos_seen = _parse_tshark_rows(lines, k)
        rc = proc.returncode or 0
        trunc_warn = ""
        if rc == 14 and rows:
            trunc_warn = "抓包文件尾包截断（退出码 14），已部分加载完整信令帧"
        elif rc != 0:
            tail = "\n".join(stderr_tail) if stderr_tail else f"TShark 退出码 {rc}"
            raise RuntimeError(k.clean(tail[-360:]) or f"TShark 解码失败（退出码 {rc}）")

        detail_cache = k.FrameDetailCache(
            runtime_root=str(k.runtime_root()),
            tshark_path=tshark,
            editcap_path=ctx.editcap_path,
            decode_rules=list(ctx.decode_rules),
        )
        cache_key = service._make_backfill_key(cap_str, tshark, ctx) if rows else ""
        cached_backfill = k.load_backfill_cache(cache_key) if cache_key else None
        elapsed = time.perf_counter() - t_start

        service._commit_decode_result(
            gen=gen,
            rows=rows,
            frame_map=frame_map,
            protos_seen=protos_seen,
            elapsed=elapsed,
            trunc_warn=trunc_warn,
            ctx=ctx,
            detail_cache=detail_cache,
            cached_backfill=cached_backfill,
            auto_access=auto_access,
        )
    except Exception as exc:
        service._commit_decode_error(gen, str(exc) or type(exc).__name__)
    finally:
        if proc is not None and proc.poll() is not None:
            service._unregister_proc(proc)
        service._remove_temp_cap(tmp_cap)


def run_access_analysis_worker(
    service: Any,
    cap_path: str,
    tshark: str,
    ctx: Any,
    agen: int,
    dgen: int,
) -> None:
    """后台运行统一事件提取与接入流程深度分析，回填主表并写回共享缓存。"""
    k = service._ensure_kernel()
    tracked: list[subprocess.Popen | None] = [None]

    def on_sub(p: subprocess.Popen | None) -> None:
        if tracked[0] is not None and tracked[0] is not p and tracked[0].poll() is not None:
            service._unregister_proc(tracked[0])
        tracked[0] = p
        if p is not None:
            service._register_proc(p, agen, kind="access")

    try:
        caps = k.TSharkCapabilities(tshark)
        if not caps.is_ready:
            raise RuntimeError(f"TShark 缺少必需字段：{caps.missing_required_fields}")
        ext = k.extract_signaling_events_unified(
            tshark, cap_path,
            decode_rules=list(ctx.decode_rules),
            capabilities=caps,
            on_subprocess=on_sub,
            direction_fn=k.direction,
        )
        events = ext.events
        first = min((e.epoch_time for e in events), default=None)
        last = max((e.epoch_time for e in events), default=None)
        dur = (last - first) if (first is not None and last is not None) else None
        phys_total = len({e.frame for e in events})
        capture = k.CaptureMetadata(cap_path, phys_total, first, last, dur, ctx.pcap_fingerprint)
        report = k.analyze_access(events, capture, k.AnalysisConfig())
        report.extraction_diagnostics = ext.diagnostics

        bf_payload = k.build_backfill_payload(report)
        diag = ext.diagnostics
        if diag is not None and not getattr(diag, "unpack_degraded", False) and report.total_attempts > 0:
            ck = k.make_backfill_cache_key(
                cap_path,
                getattr(diag, "tshark_version", "") or "",
                getattr(diag, "tshark_profile_fingerprint", "") or "",
                getattr(diag, "unpacker_version", "") or k.UNPACKER_VERSION,
                ctx.decode_rules,
            )
            if ck:
                k.save_backfill_cache(ck, bf_payload)

        serialized = serialize_access_report(report, k)
        service._commit_access_result(agen=agen, dgen=dgen, bf_payload=bf_payload, serialized=serialized)
    except Exception as exc:
        service._commit_access_error(agen, str(exc) or type(exc).__name__)
    finally:
        if tracked[0] is not None and tracked[0].poll() is not None:
            service._unregister_proc(tracked[0])


def get_tshark_version_line(tshark: str) -> str:
    """提取 TShark 版本首行，与 event_extractor 保持一致的缓存键口径。"""
    try:
        res = subprocess.run(
            [tshark, "--version"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=10, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        lines = (res.stdout or "").splitlines()
        return lines[0].strip() if lines else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _extract_transport_from_pdml(pdml_str: str) -> dict[str, str]:
    info: dict[str, str] = {}
    if not pdml_str or not pdml_str.strip():
        return info
    try:
        root = ET.fromstring(pdml_str)
    except ET.ParseError:
        return info
    packet = root if root.tag == "packet" else root.find("packet")
    if packet is None:
        return info
    field_map = {
        "ip.src": "src", "ipv6.src": "src",
        "ip.dst": "dst", "ipv6.dst": "dst",
        "sctp.srcport": "src_port", "udp.srcport": "src_port", "tcp.srcport": "src_port",
        "sctp.dstport": "dst_port", "udp.dstport": "dst_port", "tcp.dstport": "dst_port",
    }
    for proto in packet.findall("proto"):
        if (proto.attrib.get("name") or "").strip().lower() not in ("ip", "ipv6", "sctp", "udp", "tcp"):
            continue
        for fld in proto.iter("field"):
            target = field_map.get((fld.attrib.get("name") or "").strip().lower())
            if target and target not in info:
                val = (fld.attrib.get("show") or "").strip()
                if val:
                    info[target] = val
    return info


def _extract_transport_from_layers(layers: dict[str, Any]) -> dict[str, str]:
    info: dict[str, str] = {}
    if not isinstance(layers, dict):
        return info
    specs = (
        ("src", (("ip", "ip.src"), ("ipv6", "ipv6.src"))),
        ("dst", (("ip", "ip.dst"), ("ipv6", "ipv6.dst"))),
        ("src_port", (("sctp", "sctp.srcport"), ("udp", "udp.srcport"), ("tcp", "tcp.srcport"))),
        ("dst_port", (("sctp", "sctp.dstport"), ("udp", "udp.dstport"), ("tcp", "tcp.dstport"))),
    )
    for out_key, candidates in specs:
        for lname, fname in candidates:
            layer = layers.get(lname)
            if isinstance(layer, dict) and layer.get(fname):
                val = layer[fname]
                info[out_key] = str(val[0] if isinstance(val, list) else val).strip()
                break
    return info


def _clean_key_fields(
    raw_fields: dict[str, Any],
    row_meta: dict[str, str] | None,
    fallback_transport: dict[str, str],
) -> dict[str, str]:
    meta = row_meta or {}
    cleaned: dict[str, str] = {}

    def _put_top(label: str, val: str | None) -> None:
        v = str(val or "").strip()
        if v and v != "—":
            cleaned[label] = v

    meta_src = meta.get("src") if meta.get("src") not in ("", "—") else ""
    meta_dst = meta.get("dst") if meta.get("dst") not in ("", "—") else ""
    _put_top("源 IP", meta_src or fallback_transport.get("src"))
    _put_top("目的 IP", meta_dst or fallback_transport.get("dst"))
    _put_top("源端口", meta.get("src_port") or fallback_transport.get("src_port"))
    _put_top("目的端口", meta.get("dst_port") or fallback_transport.get("dst_port"))
    _put_top("C-RNTI", meta.get("c_rnti"))
    _put_top("IMSI", meta.get("imsi"))

    for k, raw_v in (raw_fields or {}).items():
        key = str(k).strip()
        if not key or key in cleaned or key.lower() in _KEY_FIELD_BLACKLIST:
            continue
        val = _BIT_LEN_RE.sub("", str(raw_v or "")).strip()
        if not val or val == "—" or _ITEMS_ONLY_RE.match(val):
            continue
        compact_hex = val.replace(":", "").replace(" ", "")
        if _LONG_HEX_RE.search(val) or (len(compact_hex) >= 32 and re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", compact_hex)):
            continue
        cleaned[key] = val
    return cleaned


def extract_frame_detail_payload(
    kernel: Any,
    cache: Any,
    cap_path: str,
    frame: int,
    row_meta: dict[str, str] | None,
    *,
    include_raw: bool = False,
) -> dict[str, Any]:
    """优先使用 PDML 提取 5G 协议树并清洗关键字段，不可用时回退 JSON 解析。"""
    pdml_str = cache.get_frame_pdml(cap_path, frame)
    raw_json_str = ""
    fallback_transport: dict[str, str] = {}
    if pdml_str:
        nodes, raw_key_fields, msg_types = kernel.parse_tshark_pdml_to_tree(pdml_str, _DETAIL_5G_LAYERS)
        fallback_transport = _extract_transport_from_pdml(pdml_str)
        fmt = "pdml"
        if include_raw:
            raw_json_str = cache.get_frame_detail(cap_path, frame) or ""
    else:
        raw_json_str = cache.get_frame_detail(cap_path, frame) or ""
        if not raw_json_str:
            raise LookupError(f"未能提取第 {frame} 帧协议详情")
        parsed = json.loads(raw_json_str)
        layers = parsed[0].get("_source", {}).get("layers", {}) if isinstance(parsed, list) and parsed else parsed
        layer_dict = layers if isinstance(layers, dict) else {}
        nodes = kernel.parse_tshark_json_to_tree(layer_dict, _DETAIL_5G_LAYERS)
        raw_key_fields = kernel.extract_key_fields(layer_dict) if callable(kernel.extract_key_fields) else {}
        fallback_transport = _extract_transport_from_layers(layer_dict)
        msg_types = row_meta.get("message", "") if row_meta else ""
        fmt = "json"

    key_fields = _clean_key_fields(raw_key_fields, row_meta, fallback_transport)
    payload: dict[str, Any] = {
        "frame": frame,
        "format": fmt,
        "tree": assign_tree_ids(nodes),
        "key_fields": key_fields,
        "msg_types": msg_types,
        "row_meta": row_meta,
    }
    if include_raw:
        try:
            payload["raw_json"] = json.dumps(json.loads(raw_json_str), ensure_ascii=False, indent=2) if raw_json_str else ""
        except ValueError:
            payload["raw_json"] = raw_json_str
        if not payload["raw_json"] and pdml_str:
            payload["raw_pdml"] = pdml_str
    return payload


def refresh_detail_row_meta(payload: dict[str, Any], row_meta: dict[str, str]) -> None:
    """并发回填完成后原地刷新帧详情中的 row_meta 与置顶身份字段（C-RNTI / IMSI）。"""
    payload["row_meta"] = dict(row_meta)
    prev = dict(payload.get("key_fields") or {})
    fallback = {
        "src": prev.get("源 IP", ""), "dst": prev.get("目的 IP", ""),
        "src_port": prev.get("源端口", ""), "dst_port": prev.get("目的端口", ""),
    }
    rest = {k: v for k, v in prev.items() if k not in ("源 IP", "目的 IP", "源端口", "目的端口", "C-RNTI", "IMSI")}
    payload["key_fields"] = _clean_key_fields(rest, row_meta, fallback)

