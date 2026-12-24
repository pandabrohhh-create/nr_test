"""access_analysis/pdu_unpacker.py —— 有序重复键多 PDU 拆包器（Pass 2，严格 ≤300 行）。"""
from __future__ import annotations

import json, subprocess
from datetime import datetime, timezone
from typing import Any, Callable, Sequence
from .models import ProtocolCause, SignalEvent

UNPACKER_VERSION = "v2.2"
MULTI_PDU_FILTER = "count(ngap.NGAP_PDU) > 1 or count(f1ap.F1AP_PDU) > 1 or (ngap.NGAP_PDU and f1ap.F1AP_PDU)"
_NAS_MM_NAMES = {
    0x41: "Registration request", 0x42: "Registration accept", 0x43: "Registration complete",
    0x44: "Registration reject", 0x45: "Deregistration request", 0x46: "Deregistration accept",
    0x47: "Deregistration request", 0x48: "Deregistration accept", 0x4C: "Service request",
    0x4D: "Service reject", 0x4E: "Service accept", 0x54: "Configuration update command",
    0x55: "Configuration update complete", 0x56: "Authentication request", 0x57: "Authentication response",
    0x58: "Authentication reject", 0x59: "Authentication failure", 0x5A: "Authentication result",
    0x5B: "Identity request", 0x5C: "Identity response", 0x5D: "Security mode command",
    0x5E: "Security mode complete", 0x5F: "Security mode reject", 0x64: "5GMM status",
    0x67: "UL NAS transport", 0x68: "DL NAS transport",
}
_NAS_SM_NAMES = {0xC1: "PDU session establishment request", 0xC2: "PDU session establishment accept", 0xC3: "PDU session establishment reject"}
_RRC_ELEM_NAMES = {
    "nr-rrc.rrcSetupRequest_element": "RRC Setup Request", "nr-rrc.rrcSetup_element": "RRC Setup",
    "nr-rrc.rrcSetupComplete_element": "RRC Setup Complete", "nr-rrc.rrcReject_element": "RRC Reject",
    "nr-rrc.rrcRelease_element": "RRC Release", "nr-rrc.rrcReconfiguration_element": "RRC Reconfiguration",
    "nr-rrc.rrcReconfigurationComplete_element": "RRC Reconfiguration Complete",
    "nr-rrc.rrcReestablishmentRequest_element": "RRC Reestablishment Request",
    "nr-rrc.rrcReestablishment_element": "RRC Reestablishment",
    "nr-rrc.rrcReestablishmentComplete_element": "RRC Reestablishment Complete",
    "nr-rrc.securityModeCommand_element": "RRC Security Mode Command",
    "nr-rrc.securityModeComplete_element": "RRC Security Mode Complete",
    "nr-rrc.measurementReport_element": "Measurement Report",
    "nr-rrc.ulInformationTransfer_element": "UL Information Transfer",
    "nr-rrc.dlInformationTransfer_element": "DL Information Transfer",
    "nr-rrc.ueCapabilityEnquiry_element": "UE Capability Enquiry",
    "nr-rrc.ueCapabilityInformation_element": "UE Capability Information",
}
_NGAP_PROC_MAP = {
    (0, 4): "DownlinkNASTransport", (0, 14): "InitialContextSetupRequest", (1, 14): "InitialContextSetupResponse",
    (2, 14): "InitialContextSetupFailure", (0, 15): "InitialUEMessage", (0, 24): "Paging",
    (0, 29): "PDUSessionResourceSetupRequest", (1, 29): "PDUSessionResourceSetupResponse",
    (0, 41): "UEContextReleaseCommand", (1, 41): "UEContextReleaseComplete",
    (0, 42): "UEContextReleaseRequest", (0, 46): "UplinkNASTransport",
}
_F1AP_PROC_MAP = {
    (0, 5): "UEContextSetupRequest", (1, 5): "UEContextSetupResponse", (2, 5): "UEContextSetupFailure",
    (0, 6): "UEContextReleaseRequest", (0, 7): "UEContextReleaseCommand", (1, 7): "UEContextReleaseComplete",
    (0, 8): "UEContextModificationRequest", (1, 8): "UEContextModificationResponse",
    (0, 9): "UEContextModificationRequired", (1, 9): "UEContextModificationConfirm",
    (2, 9): "UEContextModificationRefuse", (0, 11): "InitialULRRCMessageTransfer",
    (0, 12): "DLRRCMessageTransfer", (0, 13): "ULRRCMessageTransfer",
}
_KNOWN_PROCS = frozenset(_NGAP_PROC_MAP.values()) | frozenset(_F1AP_PROC_MAP.values())
_NGAP_CAUSE_LABELS = {
    ("nas", 0): "Nas=normal-release", ("nas", 1): "Nas=authentication-failure",
    ("nas", 2): "Nas=deregister", ("nas", 3): "Nas=unspecified",
    ("radioNetwork", 11): "RadioNetwork=radio-connection-with-ue-lost",
    ("radioNetwork", 20): "RadioNetwork=user-inactivity",
}

def _pairs_first(pairs: Any, key: str) -> Any:
    if isinstance(pairs, list):
        for item in pairs:
            if isinstance(item, tuple) and len(item) == 2 and item[0] == key:
                return item[1]
    return None

def _to_int(val: str | None) -> int | None:
    if val is None or "," in val or not (s := val.strip()):
        return None
    try:
        return int(s, 16) if s.startswith(("0x", "0X", "-0x", "-0X", "+0x", "+0X")) else int(s, 10)
    except ValueError:
        return None

def _parse_epoch(val: Any) -> float | None:
    if val is None or not (s := str(val).strip()):
        return None
    try:
        return float(s)
    except ValueError:
        pass
    s = s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s
    if "." in s:
        head, tail = s.split(".", 1)
        tz_pos = next((i for i, ch in enumerate(tail) if ch in "+-"), len(tail))
        frac, tz = tail[:tz_pos], tail[tz_pos:]
        s = f"{head}.{frac[:6]}{tz}"
    try:
        dt = datetime.fromisoformat(s)
        return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
    except ValueError:
        return None

def _walk_subtree(node: Any, leaves: dict[str, list[str]], elements: list[str]) -> None:
    if not isinstance(node, list):
        return
    for item in node:
        if isinstance(item, tuple) and len(item) == 2:
            k, v = item
            if isinstance(v, list):
                elements.append(k); _walk_subtree(v, leaves, elements)
            elif (s := str(v).strip()):
                leaves.setdefault(k, []).append(s)
        else:
            _walk_subtree(item, leaves, elements)

def _first(leaves: dict[str, list[str]], keys: Sequence[str]) -> str | None:
    for k in keys:
        if vals := leaves.get(k): return vals[0]
    return None

def _unique(leaves: dict[str, list[str]], keys: Sequence[str]) -> str | None:
    seen = list(dict.fromkeys(v for k in keys for v in leaves.get(k, ())))
    return seen[0] if len(seen) == 1 else None

def _extract_proc(proto: str, leaves: dict[str, list[str]], elements: list[str]) -> str | None:
    prefix = f"{proto}."
    for el in elements:
        if el.startswith(prefix) and el.endswith("_element") and (name := el[len(prefix):-8]) in _KNOWN_PROCS:
            return name
    choice = _to_int(_first(leaves, (f"{proto}.{proto.upper()}_PDU",)))
    code = _to_int(_first(leaves, (f"{proto}.procedureCode",)))
    return (_NGAP_PROC_MAP if proto == "ngap" else _F1AP_PROC_MAP).get((choice, code)) if choice is not None and code is not None else None

def _extract_causes(proto: str, leaves: dict[str, list[str]]) -> tuple[tuple[ProtocolCause, ...], list[str]]:
    causes, tags = [], []
    groups = ("radioNetwork", "transport", "nas", "protocol", "misc") if proto == "ngap" else ("radioNetwork", "transport", "protocol", "misc")
    for grp in groups:
        if (val := _to_int(_first(leaves, (f"{proto}.{grp}",)))) is not None:
            label = _NGAP_CAUSE_LABELS.get((grp, val)) if proto == "ngap" else None
            causes.append(ProtocolCause(proto, grp, val, label or f"{proto.upper()} {grp} #{val}"))
            tags.append(f"[Cause: {label or f'{grp[0].upper()}{grp[1:]}={val}'}]")
    if not causes and (g := _first(leaves, (f"{proto}.cause.causegroup", f"{proto}.Cause.causegroup"))) is not None:
        v = _to_int(_first(leaves, (f"{proto}.cause.causevalue", f"{proto}.Cause.causevalue")))
        causes.append(ProtocolCause(proto, g, v, f"{proto.upper()} {g} #{v}" if v is not None else f"{proto.upper()} {g}"))
    return tuple(causes), tags

def _build_sub_event(proto: str, pdu_node: Any, sub_index: int, meta: dict[str, Any], sctp_sid: int | None, direction_fn=None) -> SignalEvent | None:
    from .event_extractor import compute_nas_payload_digest, normalize_c_rnti, normalize_establishment_cause, normalize_nr_cgi, normalize_plaintext_imsi
    leaves, elements = {}, []
    _walk_subtree(pdu_node, leaves, elements)
    protocols = [proto]
    if any(k.startswith("nr-rrc.") for k in leaves) or any(e.startswith("nr-rrc.") for e in elements):
        protocols.append("nr-rrc")
    if any(k.startswith(("nas-5gs.", "nas_5gs.")) for k in leaves):
        protocols.append("nas-5gs")
    msg_types, info_extras = [], []
    if proc := _extract_proc(proto, leaves, elements): msg_types.append(proc)
    for el in elements:
        if (rrc := _RRC_ELEM_NAMES.get(el)) and rrc not in msg_types: msg_types.append(rrc)
    mm_codes = list(dict.fromkeys(c for raw in leaves.get("nas-5gs.mm.message_type", []) + leaves.get("nas_5gs.mm.message_type", []) if (c := _to_int(raw)) is not None))
    for code in mm_codes:
        if (name := _NAS_MM_NAMES.get(code)) and name not in msg_types: msg_types.append(name)
        if code == 0x45: info_extras.append("UE originating Deregistration request")
        elif code == 0x47: info_extras.append("UE terminated Deregistration request")
    sm_codes = list(dict.fromkeys(c for raw in leaves.get("nas-5gs.sm.message_type", []) + leaves.get("nas_5gs.sm.message_type", []) if (c := _to_int(raw)) is not None))
    for code in sm_codes:
        if (name := _NAS_SM_NAMES.get(code)) and name not in msg_types: msg_types.append(name)
    if not msg_types:
        return None
    norm_types = [m.lower().replace(" ", "") for m in msg_types]
    filtered = tuple(m for m, mn in zip(msg_types, norm_types) if not any(on != mn and mn in on for on in norm_types))
    causes, cause_tags = _extract_causes(proto, leaves)
    nas_raw = (_first(leaves, ("nr-rrc.dedicatedNAS_Message", "nr_rrc.dedicatedNAS_Message"))
               if proto == "f1ap" else _first(leaves, ("ngap.NAS_PDU", "ngap.nas_pdu")))
    nr_cgi = (normalize_nr_cgi(_first(leaves, ("f1ap.pLMN_Identity", "f1ap.PLMN_Identity")), _first(leaves, ("f1ap.nRCellIdentity", "f1ap.NRCellIdentity")))
              if proto == "f1ap" else
              normalize_nr_cgi(_first(leaves, ("ngap.pLMNIdentity", "ngap.pLMN_Identity")), _first(leaves, ("ngap.NRCellIdentity", "ngap.nRCellIdentity"))))
    pdu_sid = (_unique(leaves, ("nas-5gs.sm.pdu_session_id", "nas_5gs.sm.pdu_session_id", "nas-5gs.pdu_session_id", "nas_5gs.pdu_session_id"))
               or _unique(leaves, ("ngap.pDUSessionID", "f1ap.PDUSessionID")))
    c_rnti = normalize_c_rnti(_unique(leaves, ("f1ap.C_RNTI", "f1ap.c_rnti")))
    imsi = normalize_plaintext_imsi(
        _unique(leaves, ("e212.imsi",)), _unique(leaves, ("nas-5gs.mm.suci.scheme_id", "nas_5gs.mm.suci.scheme_id")),
        _unique(leaves, ("e212.mcc",)), _unique(leaves, ("e212.mnc",)),
        _unique(leaves, ("nas-5gs.mm.suci.msin", "nas_5gs.mm.suci.msin")),
    )
    ev = SignalEvent(
        frame=meta["frame"], epoch_time=meta["epoch"], display_time=meta["display_time"],
        protocols=tuple(protocols), message_types=filtered, direction="",
        src_ip=meta["src_ip"], dst_ip=meta["dst_ip"],
        sctp_src_port=meta["sctp_src_port"], sctp_dst_port=meta["sctp_dst_port"],
        sctp_assoc_index=meta["sctp_assoc_index"], sctp_data_stream_id=sctp_sid,
        f1_cu_ue_id=_first(leaves, ("f1ap.GNB_CU_UE_F1AP_ID", "f1ap.gNB_CU_UE_F1AP_ID")),
        f1_du_ue_id=_first(leaves, ("f1ap.GNB_DU_UE_F1AP_ID", "f1ap.gNB_DU_UE_F1AP_ID")),
        ran_ue_ngap_id=_first(leaves, ("ngap.RAN_UE_NGAP_ID", "ngap.ran_ue_ngap_id")),
        amf_ue_ngap_id=_first(leaves, ("ngap.AMF_UE_NGAP_ID", "ngap.amf_ue_ngap_id")),
        rrc_initial_ue_id=_first(leaves, ("nr-rrc.randomValue", "nr_rrc.randomValue")),
        rrc_transaction_id=_first(leaves, ("nr-rrc.rrc_TransactionIdentifier",)),
        nas_5g_tmsi=_first(leaves, ("nas-5gs.5g_tmsi", "nas_5gs.5g_tmsi")),
        nas_mm_type=mm_codes[0] if len(mm_codes) == 1 else None,
        nas_sm_type=sm_codes[0] if len(sm_codes) == 1 else None,
        nas_5gmm_cause=_to_int(_first(leaves, ("nas-5gs.mm.5gmm_cause", "nas_5gs.mm.5gmm_cause"))),
        nas_5gsm_cause=_to_int(_first(leaves, ("nas-5gs.sm.5gsm_cause", "nas_5gs.sm.5gsm_cause"))),
        pdu_session_id=pdu_sid, dnn=_first(leaves, ("nas-5gs.sm.dnn", "nas-5gs.dnn")),
        s_nssai_sst=_first(leaves, ("nas-5gs.sm.s_nssai_sst", "nas-5gs.s_nssai.sst")),
        s_nssai_sd=_first(leaves, ("nas-5gs.sm.s_nssai_sd", "nas-5gs.s_nssai.sd")),
        ssc_mode=_first(leaves, ("nas-5gs.sm.ssc_mode", "nas-5gs.ssc_mode")),
        nas_sm_decoded_name=_first(leaves, ("nas-5gs.sm.message",)) or "",
        protocol_causes=causes,
        info=", ".join(list(filtered) + [x for x in info_extras if x not in filtered] + cause_tags),
        sub_index=sub_index, nas_payload_digest=compute_nas_payload_digest(nas_raw),
        rrc_5g_s_tmsi_part1=_first(leaves, ("nr-rrc.ng_5G_S_TMSI_Part1", "nr_rrc.ng_5G_S_TMSI_Part1")),
        rrc_establishment_cause=normalize_establishment_cause(_first(leaves, ("nr-rrc.establishmentCause", "ngap.RRCEstablishmentCause"))),
        nr_cgi=nr_cgi, unpack_state="unpacked_ok", c_rnti=c_rnti, imsi=imsi,
    )
    if direction_fn:
        _, _, arrow = direction_fn(", ".join(ev.protocols), ", ".join(ev.message_types), ev.src_ip, ev.dst_ip)
        ev = ev.with_direction(arrow)
    return ev

def unpack_json_packets(
    packets: list[Any], expected_counts: dict[int, int | None],
    pass1_by_frame: dict[int, dict[str, str]], direction_fn=None,
) -> tuple[dict[int, list[SignalEvent]], set[int], list[str]]:
    """纯函数：校验并将 object_pairs_hook 解析后的 JSON 包拆包为子事件映射。"""
    unpacked, warnings = {}, []
    for pkt in packets:
        layers = _pairs_first(_pairs_first(pkt, "_source"), "layers")
        if not isinstance(layers, list): continue
        frame_l, ip_l, sctp_l = {}, {}, {}
        _walk_subtree(_pairs_first(layers, "frame"), frame_l, [])
        fn = _to_int(_first(frame_l, ("frame.number",)))
        if fn is None or fn not in expected_counts: continue
        p1 = pass1_by_frame.get(fn, {})
        _walk_subtree(_pairs_first(layers, "ip") or _pairs_first(layers, "ipv6"), ip_l, [])
        _walk_subtree(_pairs_first(layers, "sctp"), sctp_l, [])
        epoch = _parse_epoch(p1.get("frame.time_epoch"))
        if epoch is None:
            epoch = _parse_epoch(_first(frame_l, ("frame.time_epoch", "frame.time_utc")))
        if epoch is None:
            epoch = 0.0
        meta = {
            "frame": fn, "epoch": epoch, "display_time": _first(frame_l, ("frame.time",)) or p1.get("frame.time", ""),
            "src_ip": _first(ip_l, ("ip.src", "ipv6.src")) or p1.get("ip.src") or p1.get("ipv6.src") or "—",
            "dst_ip": _first(ip_l, ("ip.dst", "ipv6.dst")) or p1.get("ip.dst") or p1.get("ipv6.dst") or "—",
            "sctp_src_port": _to_int(_first(sctp_l, ("sctp.srcport",)) or p1.get("sctp.srcport")),
            "sctp_dst_port": _to_int(_first(sctp_l, ("sctp.dstport",)) or p1.get("sctp.dstport")),
            "sctp_assoc_index": _to_int(_first(sctp_l, ("sctp.assoc_index",)) or p1.get("sctp.assoc_index")),
        }
        cur_sid, sub_events, valid = _to_int(_first(sctp_l, ("sctp.data_sid",))), [], True
        for lk, lv in layers:
            if lk == "sctp":
                sl = {}; _walk_subtree(lv, sl, [])
                if (sid := _to_int(_first(sl, ("sctp.data_sid",)))) is not None: cur_sid = sid
            elif lk in ("ngap", "f1ap"):
                ev = _build_sub_event(lk, lv, len(sub_events), meta, cur_sid, direction_fn)
                if ev is None: valid = False; break
                sub_events.append(ev)
        exp = expected_counts[fn]
        if valid and ((exp is not None and len(sub_events) == exp) or (exp is None and len(sub_events) >= 2)):
            unpacked[fn] = sub_events
        else:
            warnings.append(f"帧 {fn} 多 PDU 拆包校验未通过（期望 {exp or '>=2'}，实际 {len(sub_events)}）")
    return unpacked, set(expected_counts) - set(unpacked), warnings

def unpack_multi_pdu_frames(
    tshark_path: str, pcap_path: str, expected_counts: dict[int, int | None],
    pass1_by_frame: dict[int, dict[str, str]], decode_rules: list[Any] | None = None,
    on_subprocess: Callable[[subprocess.Popen | None], None] | None = None,
    direction_fn=None, timeout: int = 300,
) -> tuple[dict[int, list[SignalEvent]], set[int], int | None, list[str]]:
    """Pass 2：仅对多 PDU 候选帧执行 TShark JSON 有序重复键拆包。"""
    if not expected_counts: return {}, set(), None, []
    cmd = [tshark_path, "-n", "-r", pcap_path, "-Y", MULTI_PDU_FILTER, "-T", "json"]
    for rule in decode_rules or ():
        cmd.extend(rule) if isinstance(rule, (list, tuple)) else cmd.append(rule)
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
        errors="replace", creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if on_subprocess is not None: on_subprocess(proc)
    try:
        stdout_text, stderr_text = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill(); proc.communicate()
        return {}, set(expected_counts), -1, ["Pass 2 多 PDU 拆包超时，全部候选帧降级为混合行"]
    finally:
        if on_subprocess is not None: on_subprocess(None)
    rc, warnings = proc.returncode, []
    if rc != 0:
        tail = " | ".join((stderr_text or "").strip().splitlines()[-2:])[:180]
        warnings.append(f"Pass 2 TShark 退出码 {rc}" + (f"（{tail}）" if tail else ""))
    if not stdout_text or not stdout_text.strip():
        return {}, set(expected_counts), rc, warnings + ["Pass 2 未返回有效 JSON，候选帧降级保留原行"]
    try: packets = json.loads(stdout_text, object_pairs_hook=lambda pairs: pairs)
    except (ValueError, TypeError) as exc:
        return {}, set(expected_counts), rc, warnings + [f"Pass 2 JSON 解析失败（{type(exc).__name__}），候选帧降级"]
    if not isinstance(packets, list):
        return {}, set(expected_counts), rc, warnings + ["Pass 2 JSON 顶层非列表，候选帧降级"]
    unpacked, failed, val_warnings = unpack_json_packets(packets, expected_counts, pass1_by_frame, direction_fn)
    return unpacked, failed, rc, warnings + val_warnings
