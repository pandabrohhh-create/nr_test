"""轻量共享回填缓存：工作台与信令解码器共用物理帧级 AXX/C-RNTI/IMSI 投屏结果。"""
from __future__ import annotations

import hashlib, json, os
from pathlib import Path
from typing import Any
from project_runtime import cache_dir, pcap_fingerprint


def make_backfill_cache_key(
    pcap_path: str | Path, tshark_version: str, tshark_profile_fingerprint: str,
    unpacker_version: str, decode_rules: list | tuple = (),
) -> str:
    """按 PCAP 指纹、TShark 版本、配置指纹、拆包版本与 decode-as 规则生成 24 位缓存键。"""
    pcap_fp = pcap_fingerprint(pcap_path)
    if not pcap_fp:
        return ""
    flat = [str(x) for r in (decode_rules or ()) for x in (r if isinstance(r, (list, tuple)) else (r,))]
    raw = "|".join((pcap_fp, tshark_version or "", tshark_profile_fingerprint or "", unpacker_version or "", " ".join(flat)))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def build_backfill_payload(report) -> dict[str, Any]:
    """从 AnalysisReport 提取物理帧级轻量回填载荷（不含原始 NAS 字节/raw_rows/完整事件）。"""
    att_map = {a.attempt_id: a for a in report.access_attempts}
    rec_map = {r.event_id: r for r in getattr(report, "radio_recovery_events", ())}
    all_rntis = {a.c_rnti for a in report.access_attempts if getattr(a, "c_rnti", "")}
    all_imsis = {a.imsi for a in report.access_attempts if getattr(a, "imsi", "")}
    per_frame: dict[int, list] = {}
    ev_own = getattr(report, "event_ownership", None) or {}
    if ev_own:
        for (fn, _sub), fos in ev_own.items(): per_frame.setdefault(fn, []).extend(fos)
    else:
        for fn, fo in (getattr(report, "frame_ownership", None) or {}).items(): per_frame.setdefault(fn, []).append(fo)
    frames: dict[str, dict[str, Any]] = {}
    for fn, fos in per_frame.items():
        ids, rntis, imsis, seen_ids, seen_rntis, seen_imsis = [], [], [], set(), set(), set()
        has_ok = has_fail = has_to = has_unc = has_rel = has_pdu = has_key = has_fterm = False
        all_nas_prot, rec_label = True, ""
        for fo in fos:
            kind, oid = fo.owner_kind, fo.owner_id or ""
            if kind not in ("access", "access_pdu", "release_cleanup", "radio_recovery") or not oid: continue
            if oid not in seen_ids: seen_ids.add(oid); ids.append(oid)
            has_rel = has_rel or kind == "release_cleanup"
            has_pdu = has_pdu or kind == "access_pdu"
            if kind == "radio_recovery":
                if (rev := rec_map.get(oid)) is not None:
                    ro = rev.outcome.value if hasattr(rev.outcome, "value") else str(rev.outcome)
                    if ro == "explicit_failure": has_fail, rec_label = True, "重建失败"
                    elif ro == "success": has_ok, rec_label = True, (rec_label or "重建成功")
                    else: has_unc, rec_label = True, (rec_label or "重建未完成")
                    if fn in (rev.start_frame, rev.end_frame) or fo.role in ("start", "success_terminal", "failure_terminal"): has_key = True
                continue
            if (att := att_map.get(oid)) is None: continue
            if att.c_rnti and att.c_rnti not in seen_rntis: seen_rntis.add(att.c_rnti); rntis.append(att.c_rnti)
            if att.imsi and att.imsi not in seen_imsis: seen_imsis.add(att.imsi); imsis.append(att.imsi)
            ov = att.outcome.value if hasattr(att.outcome, "value") else str(att.outcome)
            if fn in (att.start_frame, att.failure_frame) or fo.role in ("start", "success_terminal", "failure_terminal"): has_key = True
            if fo.role == "failure_terminal" or (att.failure_frame is not None and fn == att.failure_frame): has_fterm = True
            if ov == "success":
                has_ok = True
                all_nas_prot = all_nas_prot and att.success_evidence_level == "CONTEXT_CONFIRMED_NAS_PROTECTED"
            elif ov in ("explicit_failure", "ue_terminated"): has_fail = True
            elif ov == "timeout_failure": has_to = True
            else: has_unc = True
        if not ids: continue
        marker, text = "", ""
        if has_ok and (has_fail or has_to): marker, text = "mixed_conflict", "复合（成功/失败）"
        elif has_fterm or (has_fail and has_key): marker, text = "failure_point", (rec_label or ("失败点" if has_fterm else "失败"))
        elif has_to and has_key: marker, text = "timeout_point", "超时"
        elif has_ok and has_key:
            marker = "success_terminal"
            text = rec_label if (rec_label and not any(o in att_map for o in ids)) else ("成功（NAS 不可观测）" if all_nas_prot else "成功")
        elif has_unc and has_key: marker, text = "incomplete", (rec_label or "不完整")
        elif has_rel: text = "释放清理"
        elif has_pdu: text = "PDU"
        all_rntis.update(seen_rntis); all_imsis.update(seen_imsis)
        frames[str(fn)] = dict(attempt_id=", ".join(ids), attempt_ids=ids, c_rnti=", ".join(rntis), c_rntis=rntis,
                               imsi=", ".join(imsis), imsis=imsis, marker=marker, text=text)
    avail_rntis = sorted(all_rntis, key=lambda x: (0, int(x)) if x.isdigit() else (1, x))
    avail_imsis = sorted(all_imsis)
    diag = getattr(report, "extraction_diagnostics", None)
    return dict(version=1, frames=frames, available_c_rntis=avail_rntis, available_imsis=avail_imsis,
                total_attempts=int(getattr(report, "total_attempts", 0) or 0),
                success_count=int(getattr(report, "success_count", 0) or 0),
                explicit_failure_count=int(getattr(report, "explicit_failure_count", 0) or 0),
                unique_imsi_count=len(avail_imsis),
                unpack_degraded=bool(getattr(diag, "unpack_degraded", False)) if diag is not None else False)


def save_backfill_cache(key: str, payload: dict[str, Any], *, cache_root: Path | None = None, max_entries: int = 30) -> Path | None:
    """原子写入轻量回填缓存并按 mtime 清理最旧文件；降级或空报告不入缓存，异常静默降级。"""
    if not key or not payload or payload.get("unpack_degraded") or int(payload.get("total_attempts", 0) or 0) <= 0:
        return None
    root = cache_root or (cache_dir() / "access_backfill")
    target, tmp = root / f"{key}.json", root / f"{key}.{os.getpid()}.tmp"
    try:
        root.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, target)
        for old in sorted(root.glob("*.json"), key=lambda p: p.stat().st_mtime_ns, reverse=True)[max_entries:]:
            old.unlink(missing_ok=True)
        return target
    except (OSError, TypeError, ValueError):
        try: tmp.unlink(missing_ok=True)
        except OSError: pass
        return None


def load_backfill_cache(key: str, *, cache_root: Path | None = None) -> dict[str, Any] | None:
    """按缓存键读取物理帧回填载荷，缺失或损坏返回 None。"""
    if not key: return None
    path = (cache_root or (cache_dir() / "access_backfill")) / f"{key}.json"
    try:
        if not path.is_file(): return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and isinstance(data.get("frames"), dict) else None
    except (OSError, ValueError, json.JSONDecodeError):
        return None
