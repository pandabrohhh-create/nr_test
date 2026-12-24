"""Phase A 回归测试：多用户（128UE）拆包、证据桥接、强键隔离、五代复用与真机交叉校验。"""
from __future__ import annotations

import gc
import json
import os
import shutil
import sys
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _flush_tk_vars_between_tests(monkeypatch):
    """避免前序 Tk 根窗口残留及 Windows Python 3.11 连续建窗时 Tcl 标准库偶发读取失败。"""
    import time as _t
    import tkinter as _tk

    _orig_init = _tk.Tk.__init__

    def _retry_tk_init(self, *args, **kwargs):
        for attempt in range(3):
            try:
                return _orig_init(self, *args, **kwargs)
            except _tk.TclError as exc:
                msg = str(exc)
                if attempt < 2 and ("tcl_findLibrary" in msg or "Can't find a usable " in msg):
                    gc.collect()
                    _t.sleep(0.15)
                    continue
                raise

    monkeypatch.setattr(_tk.Tk, "__init__", _retry_tk_init)
    yield
    gc.collect()

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.analyzer import analyze_access
from access_analysis.correlator import AccessCorrelator
from access_analysis.event_extractor import (
    _pick_int,
    compute_nas_payload_digest,
    detect_multi_pdu_candidates,
    extract_signaling_events_unified,
    get_tshark_profile_fingerprint,
    normalize_nr_cgi,
    row_to_signal_event,
    strip_sensitive_nas_columns,
)
from access_analysis.models import (
    AnalysisConfig,
    AttemptOutcome,
    CaptureMetadata,
    PduSessionStatus,
    SignalEvent,
)
from access_analysis.pdu_unpacker import unpack_json_packets


def _find_tshark() -> str | None:
    for cand in (
        r"D:\Program Files\Wireshark\tshark.EXE",
        r"C:\Program Files\Wireshark\tshark.exe",
        shutil.which("tshark"),
    ):
        if cand and Path(cand).is_file():
            return str(cand)
    return None


TSHARK_PATH = _find_tshark()
SAMPLE_ROOT = Path(r"D:\3.0CHANPIN_CESHI\3.2.2\log\AI")
PCAP_128UE = SAMPLE_ROOT / "128ue" / "test.pcap"
PCAP_1UE_A = SAMPLE_ROOT / "testgnb.pcap"
PCAP_1UE_B = SAMPLE_ROOT / "1ue" / "testgnb.pcap"


def _ev(
    frame: int,
    t: float,
    msgs: list[str],
    *,
    protocols: tuple[str, ...] = ("f1ap", "nr-rrc"),
    direction: str = "UE → gNB",
    f1_cu: str | None = None,
    f1_du: str | None = None,
    ran: str | None = None,
    amf: str | None = None,
    rrc_init: str | None = None,
    nas_tmsi: str | None = None,
    rrc_tmsi_part1: str | None = None,
    nas_mm: int | None = None,
    nas_sm: int | None = None,
    pdu_sid: str | None = None,
    assoc: int | None = 65535,
    sid: int | None = 0,
    sub_index: int = 0,
    nas_digest: str | None = None,
    est_cause: str | None = None,
    nr_cgi: str | None = None,
    unpack_state: str = "single_pdu",
    info: str | None = None,
) -> SignalEvent:
    return SignalEvent(
        frame=frame,
        epoch_time=t,
        display_time=f"2026-01-01 00:00:{t:06.3f}",
        protocols=protocols,
        message_types=tuple(msgs),
        direction=direction,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        sctp_src_port=38412,
        sctp_dst_port=38412,
        sctp_assoc_index=assoc,
        sctp_data_stream_id=sid,
        f1_cu_ue_id=f1_cu,
        f1_du_ue_id=f1_du,
        ran_ue_ngap_id=ran,
        amf_ue_ngap_id=amf,
        rrc_initial_ue_id=rrc_init,
        nas_5g_tmsi=nas_tmsi,
        nas_mm_type=nas_mm,
        nas_sm_type=nas_sm,
        pdu_session_id=pdu_sid,
        info=info if info is not None else ", ".join(msgs),
        sub_index=sub_index,
        nas_payload_digest=nas_digest,
        rrc_5g_s_tmsi_part1=rrc_tmsi_part1,
        rrc_establishment_cause=est_cause,
        nr_cgi=nr_cgi,
        unpack_state=unpack_state,
    )


def _meta(events: list[SignalEvent]) -> CaptureMetadata:
    return CaptureMetadata(
        pcap_path="synthetic.pcap",
        total_frames=len({e.frame for e in events}),
        first_frame_time=events[0].epoch_time if events else 0.0,
        last_frame_time=events[-1].epoch_time if events else 0.0,
        capture_duration_s=(events[-1].epoch_time - events[0].epoch_time) if events else 0.0,
    )


def _make_gen_access(base_f: int, t0: float, ue_id: str, gen_tag: str, *, include_pdu: bool = True, pdu_delay: float = 0.5):
    dig = compute_nas_payload_digest(f"7e0041{gen_tag.encode().hex()}")
    evs = [
        _ev(base_f, t0, ["InitialULRRCMessageTransfer", "RRC Setup Request"],
            f1_du=ue_id, rrc_init=f"0x{gen_tag}", est_cause="3", nr_cgi="00f110:000000001"),
        _ev(base_f + 1, t0 + 0.05, ["DLRRCMessageTransfer", "RRC Setup"],
            direction="gNB → UE", f1_cu=ue_id, f1_du=ue_id),
        _ev(base_f + 2, t0 + 0.10, ["ULRRCMessageTransfer", "RRC Setup Complete", "Registration request"],
            protocols=("f1ap", "nr-rrc", "nas-5gs"), f1_cu=ue_id, f1_du=ue_id, nas_mm=0x41, nas_digest=dig),
        _ev(base_f + 3, t0 + 0.12, ["InitialUEMessage", "Registration request"],
            protocols=("ngap", "nas-5gs"), direction="gNB → 5GC", ran=ue_id, nas_mm=0x41,
            nas_digest=dig, est_cause="3", nr_cgi="00f110:000000001"),
        _ev(base_f + 4, t0 + 0.20, ["InitialContextSetupRequest", "Registration accept"],
            protocols=("ngap", "nas-5gs"), direction="5GC → gNB", ran=ue_id, amf=ue_id, nas_mm=0x42),
        _ev(base_f + 5, t0 + 0.25, ["DLRRCMessageTransfer", "RRC Reconfiguration"],
            direction="gNB → UE", f1_cu=ue_id, f1_du=ue_id),
        _ev(base_f + 6, t0 + 0.30, ["ULRRCMessageTransfer", "RRC Reconfiguration Complete"],
            f1_cu=ue_id, f1_du=ue_id),
        _ev(base_f + 7, t0 + 0.35, ["InitialContextSetupResponse"],
            protocols=("ngap",), direction="gNB → 5GC", ran=ue_id, amf=ue_id),
    ]
    if include_pdu:
        evs.extend([
            _ev(base_f + 8, t0 + 0.35 + pdu_delay, ["UplinkNASTransport", "PDU session establishment request"],
                protocols=("ngap", "nas-5gs"), direction="UE → 5GC", ran=ue_id, amf=ue_id,
                nas_sm=0xC1, pdu_sid="1"),
            _ev(base_f + 9, t0 + 0.45 + pdu_delay,
                ["PDUSessionResourceSetupRequest", "PDU session establishment accept"],
                protocols=("ngap", "nas-5gs"), direction="5GC → UE", ran=ue_id, amf=ue_id,
                nas_sm=0xC2, pdu_sid="1"),
            _ev(base_f + 10, t0 + 0.55 + pdu_delay, ["PDUSessionResourceSetupResponse"],
                protocols=("ngap",), direction="gNB → 5GC", ran=ue_id, amf=ue_id, pdu_sid="1"),
        ])
    return evs


# ═══════════════════════════════════════════════════════════════════
# 1. 同协议 ID（含 "0"）五代连续复用：缺 Complete、迟到 Complete、10s 软窗口内复用
# ═══════════════════════════════════════════════════════════════════

def test_five_generation_same_id_zero_reuse_missing_and_late_complete_and_within_10s():
    """同协议 ID='0' 连续五代复用：覆盖正常释放、缺 Complete、跨软窗口 PDU + 迟到 Complete、10s 内复用。"""
    events: list[SignalEvent] = []

    # Gen 1 (t=10.0s, frames 100..113): 正常成功 + PDU + 完整正常释放
    events.extend(_make_gen_access(100, 10.0, "0", "g1"))
    events.extend([
        _ev(111, 12.0, ["UplinkNASTransport", "Deregistration request"],
            protocols=("ngap", "nas-5gs"), direction="UE → 5GC", ran="0", amf="0",
            nas_mm=0x45, info="UplinkNASTransport, UE originating Deregistration request"),
        _ev(112, 12.1, ["UEContextReleaseCommand"],
            protocols=("ngap",), direction="5GC → gNB", ran="0", amf="0"),
        _ev(113, 12.2, ["UEContextReleaseComplete"],
            protocols=("ngap",), direction="gNB → 5GC", ran="0", amf="0"),
    ])

    # Gen 2 (t=30.0s, frames 200..211): 成功 + PDU + 仅下发 ReleaseCommand（缺失 ReleaseComplete）
    events.extend(_make_gen_access(200, 30.0, "0", "g2"))
    events.append(
        _ev(211, 32.0, ["UEContextReleaseCommand"],
            protocols=("ngap",), direction="5GC → gNB", ran="0", amf="0"),
    )

    # Gen 3 (t=50.0s, frames 300..312): 无视 Gen 2 缺失 Complete 立即封存；自身成功 → +12s 迟到强匹配 PDU → 下发释放命令
    events.extend(_make_gen_access(300, 50.0, "0", "g3", pdu_delay=12.0))
    events.append(
        _ev(311, 63.0, ["UEContextReleaseCommand"],
            protocols=("ngap",), direction="5GC → gNB", ran="0", amf="0"),
    )

    # Gen 4 (t=64.0s, frames 400..410): 新代先到；中途插入 Gen 3 迟到 ReleaseComplete (frame 402)
    gen4_evs = _make_gen_access(400, 64.0, "0", "g4", pdu_delay=0.4)
    # 将 Gen 4 的帧号与 Gen 3 迟到 ReleaseComplete 交错排布
    events.extend(gen4_evs[:3])  # 400, 401, 402 (t=64.0..64.10)
    late_complete_frame = 450
    # 推迟后续帧号，让 frame 403 是 Gen 3 的迟到 UEContextReleaseComplete
    gen4_shifted = []
    for e in gen4_evs[3:]:
        gen4_shifted.append(SignalEvent(**{**e.__dict__, "frame": e.frame + 1, "epoch_time": e.epoch_time + 0.05}))
    events.append(
        _ev(403, 64.11, ["UEContextReleaseComplete"],
            protocols=("ngap",), direction="gNB → 5GC", ran="0", amf="0"),
    )
    events.extend(gen4_shifted)  # 404..411 (t=64.17..65.00)

    # Gen 5 (t=68.0s, frames 500..510): 距 Gen 4 成功仅 3.6s（<10s PDU 软窗口），无释放消息直接复用 ID='0'
    events.extend(_make_gen_access(500, 68.0, "0", "g5", pdu_delay=0.3))

    report = analyze_access(events, _meta(events), AnalysisConfig())

    assert report.total_attempts == 5
    assert report.success_count == 5
    assert report.failure_total == 0
    assert report.unclassified_count == 0
    assert report.pdu_established_count == 5
    assert report.orphan_pdu_event_count == 0

    ids = [a.attempt_id for a in report.access_attempts]
    assert len(ids) == len(set(ids)) == 5, f"存在重复或丢失的成功尝试: {ids}"

    expected_ranges = [(100, 110, 107), (200, 210, 207), (300, 310, 307), (400, 411, 408), (500, 510, 507)]
    for att, (lo, hi, term_f) in zip(report.access_attempts, expected_ranges):
        assert att.outcome == AttemptOutcome.SUCCESS
        assert att.access_terminal_frame == term_f
        assert att.pdu_session is not None
        assert att.pdu_session.status == PduSessionStatus.ESTABLISHED
        assert lo <= (att.pdu_session.completion_frame or 0) <= hi, (
            f"{att.attempt_id} PDU 跨代错挂: {att.pdu_session.completion_frame} 不在 [{lo}, {hi}]"
        )
        # 确认无跨代帧污染
        for ef in att.post_access_observation_frames:
            assert lo <= ef <= hi, f"{att.attempt_id} post_access 跨代污染: {ef}"

    # 核验 Gen 3 迟到 ReleaseComplete (frame 403)：必须归入 Gen 3 release_cleanup 且 role='evidence'（绝不误投 failure_terminal）
    gen3_id = report.access_attempts[2].attempt_id
    late_owners = report.event_ownership.get((403, 0), [])
    assert late_owners, "迟到 UEContextReleaseComplete 缺少事件归属记录"
    assert any(fo.owner_kind == "release_cleanup" and fo.owner_id == gen3_id and fo.role == "evidence"
               for fo in late_owners), f"迟到释放收尾归属异常: {late_owners}"
    assert all(fo.role != "failure_terminal" for fo in late_owners)
    assert report.frame_ownership[403].role == "evidence"


# ═══════════════════════════════════════════════════════════════════
# 2. NAS 载荷桥接抗丢包、防 TMSI 绕过、MSG3 继承与乱序成功
# ═══════════════════════════════════════════════════════════════════

def test_nas_bridge_drop_packet_rejects_time_proximity_guess():
    """反例 #59/#60/#71/#73：删除 #60 与 #71 后，#73（仅晚 82.6ms 但摘要不同）绝不得错绑到 #59。"""
    dig_a = compute_nas_payload_digest("7e0041aaaa01")
    dig_b = compute_nas_payload_digest("7e0041bbbb02")
    events = [
        _ev(57, 1.000, ["InitialULRRCMessageTransfer", "RRC Setup Request"], f1_du="1", rrc_init="0x11"),
        _ev(58, 1.010, ["DLRRCMessageTransfer", "RRC Setup"], direction="gNB → UE", f1_cu="1", f1_du="1"),
        _ev(59, 1.020, ["ULRRCMessageTransfer", "RRC Setup Complete", "Registration request"],
            protocols=("f1ap", "nr-rrc", "nas-5gs"), f1_cu="1", f1_du="1", nas_mm=0x41, nas_digest=dig_a),
        # #60 (UE-A InitialUEMessage) 与 #71 (UE-B MSG5) 丢失，仅剩 #73 (UE-B InitialUEMessage)
        _ev(73, 1.102589, ["InitialUEMessage", "Registration request"],
            protocols=("ngap", "nas-5gs"), direction="gNB → 5GC", ran="2", nas_mm=0x41, nas_digest=dig_b),
    ]
    report = analyze_access(events, _meta(events), AnalysisConfig())
    assert report.bridge_unresolved_count == 1
    assert report.total_attempts == 1
    att = report.access_attempts[0]
    assert all(e.frame != 73 for e in att.associated_events)
    assert "RAN=2" not in att.ue_key


def test_nas_bridge_same_tmsi_different_digest_cannot_bypass_on_shared_sctp():
    """同 TMSI + 不同 NAS 摘要 + 共享 SCTP(65535, 0)：硬摘要否决必须阻止 TMSI 绕过与弱回退。"""
    dig_a = compute_nas_payload_digest("7e0041111111")
    dig_b = compute_nas_payload_digest("7e0041222222")
    events = [
        _ev(10, 1.00, ["InitialULRRCMessageTransfer", "RRC Setup Request"],
            f1_du="10", rrc_init="0xaa", assoc=65535, sid=0),
        _ev(11, 1.01, ["DLRRCMessageTransfer", "RRC Setup"],
            direction="gNB → UE", f1_cu="10", f1_du="10", assoc=65535, sid=0),
        _ev(12, 1.02, ["ULRRCMessageTransfer", "RRC Setup Complete", "Registration request"],
            protocols=("f1ap", "nr-rrc", "nas-5gs"), f1_cu="10", f1_du="10",
            nas_mm=0x41, nas_tmsi="0x12345678", nas_digest=dig_a, assoc=65535, sid=0),
        _ev(13, 1.03, ["InitialUEMessage", "Registration request"],
            protocols=("ngap", "nas-5gs"), direction="gNB → 5GC", ran="99",
            nas_mm=0x41, nas_tmsi="0x12345678", nas_digest=dig_b, assoc=65535, sid=0),
    ]
    report = analyze_access(events, _meta(events), AnalysisConfig())
    assert report.bridge_unresolved_count == 1
    att = report.access_attempts[0]
    assert all(e.frame != 13 for e in att.associated_events)
    assert (13, 0) not in report.event_ownership


def test_msg3_inheritance_nr_cgi_and_tmsi_source_separation():
    """验证 MSG3→MSG5 继承 establishmentCause/NR-CGI 校验，以及 RRC Part1 与完整 NAS TMSI 分离。"""
    # 1. row_to_signal_event 绝不将 nr-rrc.ng_5G_S_TMSI_Part1 混写入 nas_5g_tmsi
    row = {
        "frame.number": "1",
        "frame.time_epoch": "10.0",
        "_ws.col.Protocol": "F1AP\nNR-RRC",
        "_ws.col.Info": "InitialULRRCMessageTransfer, RRCSetupRequest",
        "nr-rrc.ng_5G_S_TMSI_Part1": "0xabcdef",
        "f1ap.pLMN_Identity": "00:f1:10",
        "f1ap.nRCellIdentity": "0000000010",
        "nr-rrc.establishmentCause": "3",
    }
    ev = row_to_signal_event(row)
    assert ev.nas_5g_tmsi is None
    assert ev.rrc_5g_s_tmsi_part1 == "0xabcdef"
    assert ev.nr_cgi == "00f110:000000001"
    assert ev.nr_cgi == normalize_nr_cgi("00f110", "0x0000000010000000")
    assert ev.rrc_establishment_cause == "3"

    # 2. MSG3 携带 nr_cgi/est_cause，MSG5 缺省并继承；NGAP 小区或原因冲突时拒绝桥接
    dig = compute_nas_payload_digest("7e0041999999")
    events_mismatch = [
        _ev(1, 1.00, ["InitialULRRCMessageTransfer", "RRC Setup Request"],
            f1_du="5", rrc_init="0x55", est_cause="3", nr_cgi="00f110:000000001"),
        _ev(2, 1.01, ["DLRRCMessageTransfer", "RRC Setup"], direction="gNB → UE", f1_cu="5", f1_du="5"),
        _ev(3, 1.02, ["ULRRCMessageTransfer", "RRC Setup Complete", "Registration request"],
            protocols=("f1ap", "nr-rrc", "nas-5gs"), f1_cu="5", f1_du="5", nas_mm=0x41, nas_digest=dig),
        # NR-CGI 冲突（不同小区），即使摘要一致也必须拒绝跨小区错绑
        _ev(4, 1.03, ["InitialUEMessage", "Registration request"],
            protocols=("ngap", "nas-5gs"), direction="gNB → 5GC", ran="5",
            nas_mm=0x41, nas_digest=dig, est_cause="3", nr_cgi="00f110:000000002"),
    ]
    rep_bad = analyze_access(events_mismatch, _meta(events_mismatch), AnalysisConfig())
    assert rep_bad.bridge_unresolved_count == 1
    assert all(e.frame != 4 for e in rep_bad.access_attempts[0].associated_events)

    # 3. 小区与原因一致 → 正常桥接
    events_ok = list(events_mismatch[:3]) + [
        _ev(4, 1.03, ["InitialUEMessage", "Registration request"],
            protocols=("ngap", "nas-5gs"), direction="gNB → 5GC", ran="5",
            nas_mm=0x41, nas_digest=dig, est_cause="3", nr_cgi="00f110:000000001"),
    ]
    rep_ok = analyze_access(events_ok, _meta(events_ok), AnalysisConfig())
    assert rep_ok.bridge_unresolved_count == 0
    assert any(e.frame == 4 for e in rep_ok.access_attempts[0].associated_events)
    assert rep_ok.access_attempts[0].bridge_evidence == "nas_digest"


def test_bidirectional_out_of_order_success_freezes_later_event_key():
    """InitialContextSetupResponse 先于 RRC Reconfiguration Complete 到达时，应在后者事件键冻结成功终点。"""
    dig = compute_nas_payload_digest("7e0041deadbeef")
    events = [
        _ev(10, 1.00, ["InitialULRRCMessageTransfer", "RRC Setup Request"], f1_du="7", rrc_init="0x77"),
        _ev(11, 1.05, ["DLRRCMessageTransfer", "RRC Setup"], direction="gNB → UE", f1_cu="7", f1_du="7"),
        _ev(12, 1.10, ["ULRRCMessageTransfer", "RRC Setup Complete", "Registration request"],
            protocols=("f1ap", "nr-rrc", "nas-5gs"), f1_cu="7", f1_du="7", nas_mm=0x41, nas_digest=dig),
        _ev(13, 1.12, ["InitialUEMessage", "Registration request"],
            protocols=("ngap", "nas-5gs"), direction="gNB → 5GC", ran="7", nas_mm=0x41, nas_digest=dig),
        _ev(14, 1.20, ["InitialContextSetupRequest", "Registration accept"],
            protocols=("ngap", "nas-5gs"), direction="5GC → gNB", ran="7", amf="70", nas_mm=0x42),
        _ev(15, 1.25, ["DLRRCMessageTransfer", "RRC Reconfiguration"], direction="gNB → UE", f1_cu="7", f1_du="7"),
        # 反序：上下文响应先到 (20, 0)，重配完成后到 (21, 1)
        _ev(20, 1.30, ["InitialContextSetupResponse"],
            protocols=("ngap",), direction="gNB → 5GC", ran="7", amf="70", sub_index=0),
        _ev(21, 1.35, ["ULRRCMessageTransfer", "RRC Reconfiguration Complete"],
            f1_cu="7", f1_du="7", sub_index=1),
    ]
    report = analyze_access(events, _meta(events), AnalysisConfig())
    assert report.success_count == 1
    att = report.access_attempts[0]
    assert att.access_terminal_frame == 21
    assert att.access_terminal_event_key == (21, 1)


# ═══════════════════════════════════════════════════════════════════
# 3. 多 PDU / 混合协议 / 同帧终点前后 PDU / 单 PDU 保护 / 降级与安全契约
# ═══════════════════════════════════════════════════════════════════

def test_pick_int_and_candidate_detection_mixed_and_single_pdu_protections():
    """验证 _pick_int、混合 F1AP+NGAP 双根检测、单 PDU 嵌套双 NAS 与单根多 SID 保护。"""
    assert _pick_int({"k": "0x0000"}, ["k"]) == 0
    assert _pick_int({"k": "0xc2"}, ["k"]) == 194
    assert _pick_int({"k": "08"}, ["k"]) == 8
    assert _pick_int({"k": "-1"}, ["k"]) == -1
    assert _pick_int({"k": ""}, ["k"]) is None
    assert _pick_int({"k": "0,0"}, ["k"]) is None

    rows = [
        # 单 PDU 嵌套双 NAS (#69/70 模式)：绝不判为多 PDU 候选
        {"frame.number": "69", "ngap.NGAP_PDU": "0", "f1ap.F1AP_PDU": "",
         "nas-5gs.mm.message_type": "0x5e,0x41", "sctp.data_sid": "0"},
        # 仅 sctp.data_sid 多值但总 PDU 根数为 1：绝不误判候选或失败混合行
        {"frame.number": "70", "ngap.NGAP_PDU": "0", "f1ap.F1AP_PDU": "",
         "sctp.data_sid": "0,0"},
        # 同帧 1 个 F1AP + 1 个 NGAP 混合协议帧：总根数=2 → 必须检出！
        {"frame.number": "71", "ngap.NGAP_PDU": "0", "f1ap.F1AP_PDU": "0",
         "sctp.data_sid": "0,1"},
        # 同协议 3 个 NGAP PDU
        {"frame.number": "595", "ngap.NGAP_PDU": "0,0,1", "f1ap.F1AP_PDU": ""},
    ]
    cands = detect_multi_pdu_candidates(rows)
    assert cands == {71: 2, 595: 3}
    assert row_to_signal_event(rows[0]).unpack_state == "single_pdu"
    assert row_to_signal_event(rows[1]).unpack_state == "single_pdu"


def test_unpack_json_packets_mixed_f1ap_ngap_and_incomplete_fallback():
    """纯函数测试：同帧 1 F1AP MSG5 + 1 NGAP InitialUEMessage 正确拆包与残缺包降级。"""
    raw_json = json.dumps([
        {
            "_source": {
                "layers": {
                    "frame": {"frame.number": "71", "frame.time_epoch": "100.5", "frame.time": "t71"},
                    "ip": {"ip.src": "10.0.0.1", "ip.dst": "10.0.0.2"},
                    "sctp": {"sctp.srcport": "38472", "sctp.dstport": "38472",
                             "sctp.assoc_index": "1", "sctp.data_sid": "0"},
                    "f1ap": {
                        "f1ap.F1AP_PDU": "0",
                        "f1ap.procedureCode": "13",
                        "f1ap.ULRRCMessageTransfer_element": {
                            "f1ap.gNB_CU_UE_F1AP_ID": "42",
                            "f1ap.gNB_DU_UE_F1AP_ID": "42",
                            "nr-rrc.rrcSetupComplete_element": {
                                "nr-rrc.dedicatedNAS_Message": "7e:00:41:aa:bb:cc",
                            },
                        },
                    },
                    "ngap": {
                        "ngap.NGAP_PDU": "0",
                        "ngap.procedureCode": "15",
                        "ngap.InitialUEMessage_element": {
                            "ngap.RAN_UE_NGAP_ID": "42",
                            "ngap.RRCEstablishmentCause": "3",
                            "ngap.pLMNIdentity": "00:f1:10",
                            "ngap.NRCellIdentity": "0x0000000010000000",
                            "ngap.NAS_PDU": "7e0041aabbcc",
                            "nas-5gs.mm.message_type": "0x41",
                            "nas-5gs.5g_tmsi": "0x11223344",
                        },
                    },
                }
            }
        },
        # 残缺帧 72：期望 3 个 PDU 但 JSON 仅含 1 个 → 必须判失败降级
        {
            "_source": {
                "layers": {
                    "frame": {"frame.number": "72", "frame.time_epoch": "100.6"},
                    "ngap": {"ngap.NGAP_PDU": "0", "ngap.procedureCode": "15",
                             "ngap.RAN_UE_NGAP_ID": "88"},
                }
            }
        },
    ])
    packets = json.loads(raw_json, object_pairs_hook=lambda pairs: pairs)
    unpacked, failed, warns = unpack_json_packets(packets, {71: 2, 72: 3, 73: 2}, {})

    assert 71 in unpacked and failed == {72, 73}
    assert len(unpacked[71]) == 2
    ev_f1, ev_ng = unpacked[71]
    assert (ev_f1.sub_index, ev_ng.sub_index) == (0, 1)
    assert ev_f1.unpack_state == ev_ng.unpack_state == "unpacked_ok"
    assert "f1ap" in ev_f1.protocols and "ngap" not in ev_f1.protocols
    assert "ngap" in ev_ng.protocols and "f1ap" not in ev_ng.protocols
    assert ev_f1.nas_payload_digest is not None
    assert ev_f1.nas_payload_digest == ev_ng.nas_payload_digest
    assert "7e0041aabbcc" not in ev_f1.info.lower() and "7e0041aabbcc" not in ev_ng.info.lower()
    assert ev_ng.nas_5g_tmsi == "0x11223344" and ev_ng.nr_cgi == "00f110:000000001"
    assert len(warns) >= 1


def test_same_frame_mixed_success_and_failure_ownership_and_safe_to_dict():
    """同物理帧两 UE 一成一败：event_ownership 分别保留，frame_ownership 确定性选 failure_terminal，to_dict 无 tuple 键。"""
    dig1 = compute_nas_payload_digest("7e0041010101")
    dig2 = compute_nas_payload_digest("7e0041020202")
    events = [
        # UE-1 (ID 1) 即将成功
        _ev(1, 1.00, ["InitialULRRCMessageTransfer", "RRC Setup Request"], f1_du="1", rrc_init="0x01"),
        _ev(2, 1.05, ["DLRRCMessageTransfer", "RRC Setup"], direction="gNB → UE", f1_cu="1", f1_du="1"),
        _ev(3, 1.10, ["ULRRCMessageTransfer", "RRC Setup Complete", "Registration request"],
            protocols=("f1ap", "nr-rrc", "nas-5gs"), f1_cu="1", f1_du="1", nas_mm=0x41, nas_digest=dig1),
        _ev(4, 1.12, ["InitialUEMessage", "Registration request"],
            protocols=("ngap", "nas-5gs"), direction="gNB → 5GC", ran="1", nas_mm=0x41, nas_digest=dig1),
        _ev(5, 1.20, ["InitialContextSetupRequest", "Registration accept"],
            protocols=("ngap", "nas-5gs"), direction="5GC → gNB", ran="1", amf="101", nas_mm=0x42),
        _ev(6, 1.25, ["DLRRCMessageTransfer", "RRC Reconfiguration"], direction="gNB → UE", f1_cu="1", f1_du="1"),
        _ev(7, 1.30, ["ULRRCMessageTransfer", "RRC Reconfiguration Complete"], f1_cu="1", f1_du="1"),
        # UE-2 (ID 2) 即将被拒
        _ev(10, 1.15, ["InitialULRRCMessageTransfer", "RRC Setup Request"], f1_du="2", rrc_init="0x02"),
        _ev(11, 1.20, ["DLRRCMessageTransfer", "RRC Setup"], direction="gNB → UE", f1_cu="2", f1_du="2"),
        _ev(12, 1.25, ["ULRRCMessageTransfer", "RRC Setup Complete", "Registration request"],
            protocols=("f1ap", "nr-rrc", "nas-5gs"), f1_cu="2", f1_du="2", nas_mm=0x41, nas_digest=dig2),
        _ev(13, 1.27, ["InitialUEMessage", "Registration request"],
            protocols=("ngap", "nas-5gs"), direction="gNB → 5GC", ran="2", nas_mm=0x41, nas_digest=dig2),
        # 同物理帧 50：(50, 0) UE-1 成功终点，(50, 1) UE-2 显式拒绝终点
        _ev(50, 1.50, ["InitialContextSetupResponse"],
            protocols=("ngap",), direction="gNB → 5GC", ran="1", amf="101", sub_index=0, unpack_state="unpacked_ok"),
        _ev(50, 1.50, ["DownlinkNASTransport", "Registration reject"],
            protocols=("ngap", "nas-5gs"), direction="5GC → gNB", ran="2", amf="202",
            nas_mm=0x44, sub_index=1, unpack_state="unpacked_ok"),
    ]
    report = analyze_access(events, _meta(events), AnalysisConfig())
    assert report.total_attempts == 2
    assert report.success_count == 1
    assert report.explicit_failure_count == 1

    o0 = report.event_ownership[(50, 0)]
    o1 = report.event_ownership[(50, 1)]
    assert any(fo.role == "success_terminal" for fo in o0)
    assert any(fo.role == "failure_terminal" for fo in o1)
    assert report.frame_ownership[50].role == "failure_terminal"

    d = report.to_dict()
    serialized = json.dumps(d, ensure_ascii=False)
    assert '"50:0"' in serialized and '"50:1"' in serialized
    assert all(isinstance(k, str) for k in d["event_ownership"].keys())


def test_same_frame_pre_and_post_terminal_pdu_dedup_and_reverse_order_rejection():
    """同帧终点前 PDU 排除、终点后 PDU 仅回放一次；同帧反序 Accept→Request 必须拒配。"""
    dig = compute_nas_payload_digest("7e0041333333")
    base = [
        _ev(1, 1.00, ["InitialULRRCMessageTransfer", "RRC Setup Request"], f1_du="3", rrc_init="0x03"),
        _ev(2, 1.05, ["DLRRCMessageTransfer", "RRC Setup"], direction="gNB → UE", f1_cu="3", f1_du="3"),
        _ev(3, 1.10, ["ULRRCMessageTransfer", "RRC Setup Complete", "Registration request"],
            protocols=("f1ap", "nr-rrc", "nas-5gs"), f1_cu="3", f1_du="3", nas_mm=0x41, nas_digest=dig),
        _ev(4, 1.12, ["InitialUEMessage", "Registration request"],
            protocols=("ngap", "nas-5gs"), direction="gNB → 5GC", ran="3", nas_mm=0x41, nas_digest=dig),
        _ev(5, 1.20, ["InitialContextSetupRequest", "Registration accept"],
            protocols=("ngap", "nas-5gs"), direction="5GC → gNB", ran="3", amf="303", nas_mm=0x42),
        _ev(6, 1.25, ["DLRRCMessageTransfer", "RRC Reconfiguration"], direction="gNB → UE", f1_cu="3", f1_du="3"),
        _ev(7, 1.30, ["ULRRCMessageTransfer", "RRC Reconfiguration Complete"], f1_cu="3", f1_du="3"),
    ]
    # 场景 A：帧 30 内 sub=0 为终点前 PDU(sid=9) 必须排除，sub=1 为成功终点，sub=2/3 为终点后 PDU(sid=1) Req→Acc
    evs_ok = base + [
        _ev(30, 1.40, ["UplinkNASTransport", "PDU session establishment request"],
            protocols=("ngap", "nas-5gs"), direction="UE → 5GC", ran="3", amf="303",
            nas_sm=0xC1, pdu_sid="9", sub_index=0, unpack_state="unpacked_ok"),
        _ev(30, 1.40, ["InitialContextSetupResponse"],
            protocols=("ngap",), direction="gNB → 5GC", ran="3", amf="303",
            sub_index=1, unpack_state="unpacked_ok"),
        _ev(30, 1.40, ["UplinkNASTransport", "PDU session establishment request"],
            protocols=("ngap", "nas-5gs"), direction="UE → 5GC", ran="3", amf="303",
            nas_sm=0xC1, pdu_sid="1", sub_index=2, unpack_state="unpacked_ok"),
        _ev(30, 1.40, ["DownlinkNASTransport", "PDU session establishment accept"],
            protocols=("ngap", "nas-5gs"), direction="5GC → UE", ran="3", amf="303",
            nas_sm=0xC2, pdu_sid="1", sub_index=3, unpack_state="unpacked_ok"),
    ]
    rep_ok = analyze_access(evs_ok, _meta(evs_ok), AnalysisConfig())
    att_ok = rep_ok.access_attempts[0]
    assert att_ok.access_terminal_event_key == (30, 1)
    assert att_ok.pdu_session is not None
    assert att_ok.pdu_session.status == PduSessionStatus.ESTABLISHED
    assert att_ok.pdu_session.session_id == "1"
    # 终点前 sid=9 绝不进入 pdu_sessions，且 sid=1 仅回放一次
    assert [s.session_id for s in att_ok.pdu_sessions] == ["1"]
    assert att_ok.pdu_sessions[0].duplicate_request_frames == []

    # 场景 B：帧 30 内反序 sub=2 Accept 先于 sub=3 Request → 必须拒绝配对
    evs_rev = base + [
        _ev(30, 1.40, ["InitialContextSetupResponse"],
            protocols=("ngap",), direction="gNB → 5GC", ran="3", amf="303",
            sub_index=1, unpack_state="unpacked_ok"),
        _ev(30, 1.40, ["DownlinkNASTransport", "PDU session establishment accept"],
            protocols=("ngap", "nas-5gs"), direction="5GC → UE", ran="3", amf="303",
            nas_sm=0xC2, pdu_sid="1", sub_index=2, unpack_state="unpacked_ok"),
        _ev(30, 1.40, ["UplinkNASTransport", "PDU session establishment request"],
            protocols=("ngap", "nas-5gs"), direction="UE → 5GC", ran="3", amf="303",
            nas_sm=0xC1, pdu_sid="1", sub_index=3, unpack_state="unpacked_ok"),
    ]
    rep_rev = analyze_access(evs_rev, _meta(evs_rev), AnalysisConfig())
    att_rev = rep_rev.access_attempts[0]
    assert att_rev.pdu_sessions and att_rev.pdu_sessions[0].status == PduSessionStatus.AMBIGUOUS
    assert "帧序错误" in att_rev.pdu_sessions[0].diagnosis
    assert "30:3" in att_rev.pdu_sessions[0].diagnosis and "30:2" in att_rev.pdu_sessions[0].diagnosis


def test_unpack_failed_mixed_isolation_strip_nas_and_profile_fingerprint(tmp_path, monkeypatch):
    """验证 unpack_failed_mixed 彻底隔离、NAS 原列剥离与配置指纹变更失效。"""
    # 1. unpack_failed_mixed 混合行（即使带强 ID 与 Registration reject）严禁推进或关闭任何 UE
    dig = compute_nas_payload_digest("7e0041444444")
    events = [
        _ev(1, 1.00, ["InitialULRRCMessageTransfer", "RRC Setup Request"], f1_du="4", rrc_init="0x04"),
        _ev(2, 1.05, ["DLRRCMessageTransfer", "RRC Setup"], direction="gNB → UE", f1_cu="4", f1_du="4"),
        _ev(3, 1.10, ["ULRRCMessageTransfer", "RRC Setup Complete", "Registration request"],
            protocols=("f1ap", "nr-rrc", "nas-5gs"), f1_cu="4", f1_du="4", nas_mm=0x41, nas_digest=dig),
        _ev(4, 1.12, ["InitialUEMessage", "Registration request"],
            protocols=("ngap", "nas-5gs"), direction="gNB → 5GC", ran="4", nas_mm=0x41, nas_digest=dig),
        # 拆包失败混合帧携带强 ID=4 + Registration reject，必须被彻底隔离
        _ev(5, 1.15, ["DownlinkNASTransport", "Registration reject"],
            protocols=("ngap", "nas-5gs"), direction="5GC → gNB", ran="4", amf="404",
            nas_mm=0x44, unpack_state="unpack_failed_mixed"),
        _ev(6, 1.20, ["InitialContextSetupRequest", "Registration accept"],
            protocols=("ngap", "nas-5gs"), direction="5GC → gNB", ran="4", amf="404", nas_mm=0x42),
        _ev(7, 1.25, ["DLRRCMessageTransfer", "RRC Reconfiguration"], direction="gNB → UE", f1_cu="4", f1_du="4"),
        _ev(8, 1.30, ["ULRRCMessageTransfer", "RRC Reconfiguration Complete"], f1_cu="4", f1_du="4"),
        _ev(9, 1.35, ["InitialContextSetupResponse"], protocols=("ngap",), direction="gNB → 5GC", ran="4", amf="404"),
    ]
    report = analyze_access(events, _meta(events), AnalysisConfig())
    assert report.success_count == 1
    assert report.explicit_failure_count == 0
    assert 5 in report.bridge_stats["unpack_failed_frames"]
    assert (5, 0) not in report.event_ownership

    # 2. strip_sensitive_nas_columns 剥离两列原始 NAS 字节（大小写不敏感）
    stripped = strip_sensitive_nas_columns([
        {"frame.number": "1", "nr-rrc.dedicatedNAS_Message": "7e0041", "ngap.NAS_PDU": "7e0041", "ngap.RAN_UE_NGAP_ID": "1"},
    ])
    assert stripped == [{"frame.number": "1", "ngap.RAN_UE_NGAP_ID": "1"}]

    # 3. Wireshark 偏好文件变更 → get_tshark_profile_fingerprint 必须变化（使旧快照失效）
    ws_dir = tmp_path / "Wireshark"
    ws_dir.mkdir()
    pref = ws_dir / "preferences"
    pref.write_text("nas-5gs.null_decipher: TRUE\n", encoding="utf-8")
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    fp1 = get_tshark_profile_fingerprint()
    pref.write_text("nas-5gs.null_decipher: FALSE\n# toggled\n", encoding="utf-8")
    os.utime(pref, (pref.stat().st_atime + 2, pref.stat().st_mtime + 2))
    fp2 = get_tshark_profile_fingerprint()
    assert fp1 != "default" and fp2 != "default" and fp1 != fp2


# ═══════════════════════════════════════════════════════════════════
# 4. 重传严格语义与共享 SCTP (65535, 0) 隔离
# ═══════════════════════════════════════════════════════════════════

def test_retransmission_and_shared_sctp_65535_isolation():
    """同 DU 不同 Initial ID、同 Initial ID 不同 DU 不得误并重传；共享 (65535, 0) 绝不串扰。"""
    # A: 同 F1 DU ID="10"，不同 RRC Initial ID → 2 次独立尝试
    evs_a = [
        _ev(1, 1.00, ["InitialULRRCMessageTransfer", "RRC Setup Request"], f1_du="10", rrc_init="0x1111"),
        _ev(2, 1.10, ["InitialULRRCMessageTransfer", "RRC Setup Request"], f1_du="10", rrc_init="0x2222"),
    ]
    rep_a = analyze_access(evs_a, _meta(evs_a), AnalysisConfig())
    assert rep_a.total_attempts == 2

    # B: 同 RRC Initial ID="0x3333"，不同 F1 DU ID → 2 次独立尝试
    evs_b = [
        _ev(1, 1.00, ["InitialULRRCMessageTransfer", "RRC Setup Request"], f1_du="20", rrc_init="0x3333"),
        _ev(2, 1.10, ["InitialULRRCMessageTransfer", "RRC Setup Request"], f1_du="21", rrc_init="0x3333"),
    ]
    rep_b = analyze_access(evs_b, _meta(evs_b), AnalysisConfig())
    assert rep_b.total_attempts == 2

    # C: 共享 SCTP (65535, 0) 新接入及拒绝绝不污染现有 UE
    dig1 = compute_nas_payload_digest("7e0041aa01")
    evs_c = [
        _ev(1, 1.00, ["InitialULRRCMessageTransfer", "RRC Setup Request"],
            f1_du="30", rrc_init="0x3001", assoc=65535, sid=0),
        _ev(2, 1.05, ["DLRRCMessageTransfer", "RRC Setup"],
            direction="gNB → UE", f1_cu="30", f1_du="30", assoc=65535, sid=0),
        _ev(3, 1.10, ["ULRRCMessageTransfer", "RRC Setup Complete", "Registration request"],
            protocols=("f1ap", "nr-rrc", "nas-5gs"), f1_cu="30", f1_du="30",
            nas_mm=0x41, nas_digest=dig1, assoc=65535, sid=0),
        _ev(4, 1.12, ["InitialUEMessage", "Registration request"],
            protocols=("ngap", "nas-5gs"), direction="gNB → 5GC", ran="30",
            nas_mm=0x41, nas_digest=dig1, assoc=65535, sid=0),
        # 另一 UE 在同一共享 SCTP (65535, 0) 发起接入且无强键匹配 UE-30 的拒接
        _ev(5, 1.15, ["InitialULRRCMessageTransfer", "RRC Setup Request"],
            f1_du="31", rrc_init="0x3101", assoc=65535, sid=0),
        _ev(6, 1.18, ["DownlinkNASTransport", "Registration reject"],
            protocols=("ngap", "nas-5gs"), direction="5GC → gNB", ran="999", amf="999",
            nas_mm=0x44, assoc=65535, sid=0),
        _ev(7, 1.20, ["InitialContextSetupRequest", "Registration accept"],
            protocols=("ngap", "nas-5gs"), direction="5GC → gNB", ran="30", amf="300",
            nas_mm=0x42, assoc=65535, sid=0),
        _ev(8, 1.25, ["DLRRCMessageTransfer", "RRC Reconfiguration"],
            direction="gNB → UE", f1_cu="30", f1_du="30", assoc=65535, sid=0),
        _ev(9, 1.30, ["ULRRCMessageTransfer", "RRC Reconfiguration Complete"],
            f1_cu="30", f1_du="30", assoc=65535, sid=0),
        _ev(10, 1.35, ["InitialContextSetupResponse"],
            protocols=("ngap",), direction="gNB → 5GC", ran="30", amf="300", assoc=65535, sid=0),
    ]
    rep_c = analyze_access(evs_c, _meta(evs_c), AnalysisConfig())
    assert rep_c.total_attempts == 2
    assert rep_c.success_count == 1
    assert rep_c.explicit_failure_count == 0


def test_succeeded_ue_deregistration_and_release_do_not_kill_in_progress_ue():
    """复现修复 1：已成功 UE A 的注销请求与释放命令在 UE B 尚缺 NGAP ID 时必须归 A 的 release_cleanup，绝不误杀 B。"""
    from dataclasses import replace

    for variant in ("deregistration", "release_command"):
        a_evs = _make_gen_access(1, 1.0, "1", "a", include_pdu=False)
        b_evs = _make_gen_access(21, 1.4, "2", "b", include_pdu=False)
        # B 的 MSG3/4/5 为 21/22/23 (1.40/1.45/1.50s)，帧 24 插入 A 的注销或释放命令 (1.51s)，B 后续顺延至 25..29
        b_shifted = [replace(e, frame=e.frame + 1) for e in b_evs[3:]]
        if variant == "deregistration":
            mid = _ev(
                24, 1.51, ["UplinkNASTransport", "Deregistration request"],
                protocols=("ngap", "nas-5gs"), direction="UE → 5GC", ran="1", amf="1",
                nas_mm=0x45, info="UplinkNASTransport, UE originating Deregistration request",
            )
        else:
            mid = _ev(
                24, 1.51, ["UEContextReleaseCommand"],
                protocols=("ngap",), direction="5GC → gNB", ran="1", amf="1",
            )
        events = a_evs + b_evs[:3] + [mid] + b_shifted
        report = analyze_access(events, _meta(events), AnalysisConfig())

        assert report.total_attempts == 2, variant
        assert report.success_count == 2, variant
        assert report.failure_total == 0, variant
        assert report.ue_terminated_count == 0, variant
        assert report.bridge_unresolved_count == 0, variant

        a_id = report.access_attempts[0].attempt_id
        f24_owners = report.event_ownership.get((24, 0), [])
        assert f24_owners, f"{variant}: 帧 24 缺失归属"
        assert any(fo.owner_kind == "release_cleanup" and fo.owner_id == a_id and fo.role == "evidence"
                   for fo in f24_owners), f"{variant}: 帧 24 归属错误 {f24_owners}"
        assert all(fo.role != "failure_terminal" for fo in f24_owners), variant


def test_missing_digest_and_tmsi_on_shared_sctp_never_time_guesses_bridge():
    """复现修复 2：共享流 (65535, 0) 上两端均缺 NAS 摘要与完整 TMSI 时禁止时间盲绑，B 的拒绝绝不误杀 A。"""
    events = [
        _ev(1, 1.00, ["InitialULRRCMessageTransfer", "RRC Setup Request"],
            f1_du="1", rrc_init="0x11", assoc=65535, sid=0),
        _ev(2, 1.05, ["DLRRCMessageTransfer", "RRC Setup"],
            direction="gNB → UE", f1_cu="1", f1_du="1", assoc=65535, sid=0),
        _ev(3, 1.10, ["ULRRCMessageTransfer", "RRC Setup Complete", "Registration request"],
            protocols=("f1ap", "nr-rrc", "nas-5gs"), f1_cu="1", f1_du="1",
            nas_mm=0x41, nas_digest=None, nas_tmsi=None, assoc=65535, sid=0),
        # 缺失 A 的 InitialUEMessage 与 B 的 MSG5；1.18s 收到 B 的同类 InitialUEMessage（双缺摘要与 TMSI）
        _ev(4, 1.18, ["InitialUEMessage", "Registration request"],
            protocols=("ngap", "nas-5gs"), direction="gNB → 5GC", ran="2",
            nas_mm=0x41, nas_digest=None, nas_tmsi=None, assoc=65535, sid=0),
        _ev(5, 1.21, ["DownlinkNASTransport", "Registration reject"],
            protocols=("ngap", "nas-5gs"), direction="5GC → gNB", ran="2",
            nas_mm=0x44, assoc=65535, sid=0),
    ]
    report = analyze_access(events, _meta(events), AnalysisConfig())

    assert report.bridge_stats["compat_matched"] == 0
    assert report.bridge_unresolved_count == 1
    assert report.total_attempts == 1
    assert report.explicit_failure_count == 0
    att_a = report.access_attempts[0]
    assert [e.frame for e in att_a.associated_events] == [1, 2, 3]
    assert "RAN=2" not in att_a.ue_key
    assert (4, 0) not in report.event_ownership
    assert (5, 0) not in report.event_ownership


def test_multi_du_same_local_f1_du_ue_id_isolation_and_ambiguous_missing_context():
    """复现修复 3：不同 DU 同号 f1_du_ue_id 按 DU 上下文彻底隔离，上下文缺失多义时留未决而非盲选最新代。"""
    from dataclasses import replace

    # 3A: 不同 SCTP 关联 assoc=1 vs assoc=2，共享同本地 f1_du_ue_id="7"
    evs_assoc = [
        _ev(1, 1.00, ["InitialULRRCMessageTransfer", "RRC Setup Request"],
            f1_du="7", rrc_init="0xA1", assoc=1, sid=0),
        _ev(2, 1.01, ["InitialULRRCMessageTransfer", "RRC Setup Request"],
            f1_du="7", rrc_init="0xB2", assoc=2, sid=0),
        _ev(3, 1.02, ["DLRRCMessageTransfer", "RRC Setup"],
            direction="gNB → UE", f1_cu="101", f1_du="7", assoc=1, sid=0),
        _ev(4, 1.03, ["DLRRCMessageTransfer", "RRC Setup"],
            direction="gNB → UE", f1_cu="202", f1_du="7", assoc=2, sid=0),
        _ev(5, 1.04, ["ULRRCMessageTransfer", "RRC Setup Complete", "Registration request"],
            protocols=("f1ap", "nr-rrc", "nas-5gs"), f1_cu="101", f1_du="7", nas_mm=0x41, assoc=1, sid=0),
        _ev(6, 1.05, ["ULRRCMessageTransfer", "RRC Setup Complete", "Registration request"],
            protocols=("f1ap", "nr-rrc", "nas-5gs"), f1_cu="202", f1_du="7", nas_mm=0x41, assoc=2, sid=0),
    ]
    rep_assoc = analyze_access(evs_assoc, _meta(evs_assoc), AnalysisConfig())
    assert rep_assoc.total_attempts == 2
    a_att, b_att = rep_assoc.access_attempts
    assert [e.frame for e in a_att.associated_events] == [1, 3, 5]
    assert [e.frame for e in b_att.associated_events] == [2, 4, 6]
    assert {e.sctp_assoc_index for e in a_att.associated_events} == {1}
    assert {e.sctp_assoc_index for e in b_att.associated_events} == {2}

    # 3B: assoc=65535 占位时回退无序端点对（不同 DU IP，上下行方向互换）
    evs_ip = [
        replace(evs_assoc[0], sctp_assoc_index=65535, src_ip="10.0.0.11", dst_ip="10.0.0.2"),
        replace(evs_assoc[1], sctp_assoc_index=65535, src_ip="10.0.0.12", dst_ip="10.0.0.2"),
        replace(evs_assoc[2], sctp_assoc_index=65535, src_ip="10.0.0.2", dst_ip="10.0.0.11"),
        replace(evs_assoc[3], sctp_assoc_index=65535, src_ip="10.0.0.2", dst_ip="10.0.0.12"),
        replace(evs_assoc[4], sctp_assoc_index=65535, src_ip="10.0.0.11", dst_ip="10.0.0.2"),
        replace(evs_assoc[5], sctp_assoc_index=65535, src_ip="10.0.0.12", dst_ip="10.0.0.2"),
    ]
    rep_ip = analyze_access(evs_ip, _meta(evs_ip), AnalysisConfig())
    assert rep_ip.total_attempts == 2
    assert [e.frame for e in rep_ip.access_attempts[0].associated_events] == [1, 3, 5]
    assert [e.frame for e in rep_ip.access_attempts[1].associated_events] == [2, 4, 6]

    # 3C: 上下文完全缺失导致同本地 ID 存在两个无法区分的活跃候选 → 保留未决，绝不盲选最新代
    evs_amb = [
        replace(_ev(1, 1.00, ["InitialULRRCMessageTransfer", "RRC Setup Request"],
                    f1_du="7", rrc_init="0xA1", assoc=None, sid=None),
                src_ip="—", dst_ip="—", sctp_src_port=None, sctp_dst_port=None),
        replace(_ev(2, 1.01, ["InitialULRRCMessageTransfer", "RRC Setup Request"],
                    f1_du="7", rrc_init="0xB2", assoc=None, sid=None),
                src_ip="—", dst_ip="—", sctp_src_port=None, sctp_dst_port=None),
        replace(_ev(3, 1.02, ["DLRRCMessageTransfer", "RRC Setup"],
                    direction="gNB → UE", f1_cu="101", f1_du="7", assoc=None, sid=None),
                src_ip="—", dst_ip="—", sctp_src_port=None, sctp_dst_port=None),
    ]
    rep_amb = analyze_access(evs_amb, _meta(evs_amb), AnalysisConfig())
    assert rep_amb.total_attempts == 2
    assert [e.frame for e in rep_amb.access_attempts[0].associated_events] == [1]
    assert [e.frame for e in rep_amb.access_attempts[1].associated_events] == [2]
    assert (3, 0) not in rep_amb.event_ownership


# ═══════════════════════════════════════════════════════════════════
# 5. 真机 PCAP 交叉校验（128UE NAS 可见/不可见 + 单 UE 零回归）
# ═══════════════════════════════════════════════════════════════════

@pytest.mark.skipif(not (TSHARK_PATH and PCAP_128UE.is_file()), reason="缺少 TShark 或 128ue/test.pcap")
def test_real_128ue_nas_visible_and_invisible_independent_cross_check():
    """真机 128ue/test.pcap：分别验证 NAS 可见与 NAS 不可观测双模式，并独立核对全部 640 条桥接身份链。"""
    # ── 模式 A：默认 NAS 可见 ──
    res = extract_signaling_events_unified(TSHARK_PATH, str(PCAP_128UE))
    assert len(res.raw_rows) == 36785
    assert len(res.events) == 38019
    assert res.pass1_returncode == 14
    assert res.pass2_returncode == 14
    assert res.diagnostics.candidate_multi_pdu_frames == 648
    assert res.diagnostics.unpacked_ok_frames == 648
    assert res.diagnostics.unpacked_failed_frames == 0
    assert res.diagnostics.unpack_degraded is False
    # P0 时间戳防 1970-01-01 回归：全部 38,019 事件均为合法 Unix 时间戳，且 Frame #8036 子事件与 Pass 1 一致
    assert all(e.epoch_time > 1_700_000_000 for e in res.events)
    p1_8036 = next(r for r in res.raw_rows if (r.get("frame.number") or "").strip() == "8036")
    ev_8036 = [e for e in res.events if e.frame == 8036]
    assert len(ev_8036) >= 2
    assert all(abs(e.epoch_time - float(p1_8036["frame.time_epoch"])) < 1e-6 for e in ev_8036)

    meta = CaptureMetadata(
        pcap_path=str(PCAP_128UE),
        total_frames=len(res.raw_rows),
        first_frame_time=res.events[0].epoch_time,
        last_frame_time=res.events[-1].epoch_time,
    )
    rep = analyze_access(res.events, meta, AnalysisConfig())

    assert rep.total_attempts == 640
    assert rep.success_count == 640
    assert rep.failure_total == 0
    assert rep.unclassified_count == 0
    assert rep.pdu_established_count == 640
    assert rep.orphan_pdu_event_count == 0
    assert rep.bridge_unresolved_count == 0
    assert rep.bridge_ambiguous_count == 0
    assert rep.bridge_stats["nas_digest_matched"] == 640
    # v1.1 批次 2：128UE 640/640 C-RNTI（150 唯一）与 640/640 IMSI（128 唯一 × 5 轮）
    assert sum(1 for a in rep.access_attempts if a.c_rnti) == 640
    assert len({a.c_rnti for a in rep.access_attempts}) == 150
    assert sum(1 for a in rep.access_attempts if a.imsi) == 640
    assert len({a.imsi for a in rep.access_attempts}) == 128

    # 独立于 correlator 的 NAS 载荷摘要配对真值核验
    def _verify_independent_nas_bridges(attempts, check_nas_sm_accept: bool) -> tuple[int, int, int, int]:
        wrong_b = unbridged_b = res_resp_u = nas_sm_u = 0
        seen_ids: set[str] = set()
        for att in attempts:
            assert att.attempt_id not in seen_ids
            seen_ids.add(att.attempt_id)
            f1_digs = {
                e.nas_payload_digest for e in att.associated_events
                if e.nas_payload_digest and (e.f1_cu_ue_id is not None or "RRC Setup Complete" in e.message_types)
            }
            ng_digs = {
                e.nas_payload_digest for e in att.associated_events
                if e.nas_payload_digest and "InitialUEMessage" in e.message_types
            }
            if not ng_digs:
                unbridged_b += 1
            elif not (f1_digs & ng_digs):
                wrong_b += 1
            if any("PDUSessionResourceSetupResponse" in e.message_types for e in att.post_access_events):
                res_resp_u += 1
            if check_nas_sm_accept and any(e.nas_sm_type == 0xC2 for e in att.post_access_events):
                nas_sm_u += 1
        return wrong_b, unbridged_b, res_resp_u, nas_sm_u

    wrong_bindings, unbridged, res_resp_ues, nas_sm_accept_ues = _verify_independent_nas_bridges(
        rep.access_attempts, check_nas_sm_accept=True
    )
    assert wrong_bindings == 0
    assert unbridged == 0
    assert res_resp_ues == 640
    assert nas_sm_accept_ues == 640

    # to_dict() 严格 JSON 可序列化且无 tuple 键，包含 c_rnti 与 imsi
    payload = rep.to_dict()
    assert all(isinstance(k, str) for k in payload["event_ownership"].keys())
    assert payload["access_attempts"][0]["c_rnti"] and payload["access_attempts"][0]["imsi"]
    json.dumps(payload)

    # ── 模式 B：NAS 不可观测（--disable-protocol nas-5gs）──
    res_hid = extract_signaling_events_unified(
        TSHARK_PATH, str(PCAP_128UE), decode_rules=[["--disable-protocol", "nas-5gs"]],
    )
    assert len(res_hid.raw_rows) == 36785
    assert len(res_hid.events) == 38019
    assert sum(1 for e in res_hid.events if e.nas_mm_type is not None) == 0
    assert sum(1 for e in res_hid.events if e.nas_sm_type is not None) == 0

    meta_hid = CaptureMetadata(
        pcap_path=str(PCAP_128UE),
        total_frames=len(res_hid.raw_rows),
        first_frame_time=res_hid.events[0].epoch_time,
        last_frame_time=res_hid.events[-1].epoch_time,
    )
    rep_hid = analyze_access(res_hid.events, meta_hid, AnalysisConfig())
    assert rep_hid.total_attempts == 640
    assert rep_hid.success_count == 640
    assert rep_hid.pdu_established_count == 640
    assert rep_hid.orphan_pdu_event_count == 0
    assert rep_hid.bridge_stats["nas_digest_matched"] == 640
    assert all(a.success_evidence_level == "CONTEXT_CONFIRMED_NAS_PROTECTED" for a in rep_hid.access_attempts)
    hid_wrong, hid_unb, hid_res, _ = _verify_independent_nas_bridges(
        rep_hid.access_attempts, check_nas_sm_accept=False
    )
    assert hid_wrong == 0 and hid_unb == 0 and hid_res == 640


@pytest.mark.skipif(
    not (TSHARK_PATH and PCAP_1UE_A.is_file() and PCAP_1UE_B.is_file()),
    reason="缺少 TShark 或单 UE 样本",
)
@pytest.mark.parametrize("pcap_path", [PCAP_1UE_A, PCAP_1UE_B])
def test_real_single_ue_samples_skip_pass2_and_zero_regression(pcap_path: Path):
    """单 UE 真机样本：必须命中 0 个多 PDU 候选帧、跳过 Pass 2 且零回归。"""
    res = extract_signaling_events_unified(TSHARK_PATH, str(pcap_path))
    assert res.diagnostics.candidate_multi_pdu_frames == 0
    assert res.pass2_returncode is None
    assert res.diagnostics.unpacked_ok_frames == 0
    assert res.diagnostics.unpacked_failed_frames == 0
    assert len(res.events) == len(res.raw_rows)

    meta = CaptureMetadata(
        pcap_path=str(pcap_path),
        total_frames=len(res.raw_rows),
        first_frame_time=res.events[0].epoch_time,
        last_frame_time=res.events[-1].epoch_time,
    )
    rep = analyze_access(res.events, meta, AnalysisConfig())
    assert rep.total_attempts == 2
    assert rep.success_count == 2
    assert rep.failure_total == 0
    assert rep.pdu_established_count == 1
    assert rep.orphan_pdu_event_count == 0
    # v1.1 批次 2：Identity response 还原 001010000000074，并通过 5G-TMSI 跨轮传递至 A002
    assert all(a.c_rnti.isdigit() for a in rep.access_attempts)
    assert [a.imsi for a in rep.access_attempts] == ["001010000000074", "001010000000074"]


# ═══════════════════════════════════════════════════════════════════
# 6. Phase B GUI 高并发回归（分批取消/搜索跳帧/精确回填/过滤/CSV/截断与快照）
# ═══════════════════════════════════════════════════════════════════

_GUI_MOD_CACHE = None


def _load_gui_module():
    global _GUI_MOD_CACHE
    if _GUI_MOD_CACHE is not None:
        return _GUI_MOD_CACHE
    import importlib.util
    gui_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    spec = importlib.util.spec_from_file_location("cpcs_cdl_gui_phase_b", gui_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _GUI_MOD_CACHE = mod
    return mod


def _pump_gui_refresh(app, timeout_s: float = 15.0):
    import time
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        app.update()
        if app._table_refresh_after_id is None:
            break
        time.sleep(0.005)
    app.update()


def _make_gui_row(fn: int, msg: str = "InitialUEMessage", proto: str = "NGAP", info: str | None = None) -> dict[str, str]:
    return {
        "row_id": f"frame:{fn}",
        "frame": str(fn),
        "time": f"2026-01-01 00:00:{fn % 60:02d}.000",
        "protocol": proto,
        "message": msg,
        "direction": "UE → gNB",
        "src": "10.0.0.1",
        "dst": "10.0.0.2",
        "info": info if info is not None else msg,
        "attempt_id": "",
        "analysis_marker": "",
        "analysis_text": "",
    }


def test_phase_b_gui_mid_batch_search_jump_clear_filter_no_row_loss():
    """Phase B GUI：首载分批尚未插完时触发搜索 → 跳尾帧 → 切/清过滤 → 全部物理行无重无漏且 iid=orig_idx。"""
    gui = _load_gui_module()
    app = gui.Decoder()
    app.withdraw()
    try:
        rows = [
            _make_gui_row(i + 1, "TailNeedleMsg" if i == 2345 else ("MeasurementReport" if i % 7 == 0 else "RRCSetup"))
            for i in range(2500)
        ]
        app._show_rows(rows, elapsed=0.2)
        # 必须走分批插入（首批 500 行，剩余排入 _table_refresh_after_id）
        assert len(app.tree.get_children()) == 500
        assert app._table_refresh_after_id is not None

        # 首批未完即搜索尾部行 → 不崩且登记延迟选中
        app.search_var.set("TailNeedleMsg")
        app._do_search()
        assert app._search_match_indices == [2345]
        assert app._pending_select_idx == 2345

        # 首批未完触发跳尾帧（帧 2500）+ 切换并清除过滤（触发 _table_refresh_gen 替换批次）
        gen_before = app._table_refresh_gen
        app._hide_mr_paging_var.set(True)
        app._on_filter_changed()
        assert app._table_refresh_gen > gen_before
        app._jump_to_frame(2500)
        app._clear_table_filters()
        app._jump_to_frame(2500)

        _pump_gui_refresh(app)
        children = app.tree.get_children()
        assert len(children) == 2500
        assert children == tuple(str(i) for i in range(2500))
        assert app.tree.selection() == ("2499",)
    finally:
        app._on_close()


def test_phase_b_gui_mixed_ownership_exact_filter_iid_double_click_and_csv(tmp_path, monkeypatch):
    """Phase B GUI：同帧一成一败复合标记、A001 精确过滤不误中 A0010、过滤后 iid 不错行、双击与 CSV 纯标量。"""
    import csv
    from access_analysis.models import (
        AccessAttempt, AnalysisReport, Confidence, FlowType, FrameOwnership,
    )
    from ui.access_analysis_window import AccessAnalysisWindow

    gui = _load_gui_module()
    app = gui.Decoder()
    app.withdraw()
    try:
        rows = [
            _make_gui_row(10, "RRCSetupRequest"),
            _make_gui_row(20, "RRCSetupRequest"),
            _make_gui_row(30, "MeasurementReport", proto="NR-RRC"),
            _make_gui_row(50, "InitialContextSetupResponse, Registration reject", proto="NGAP"),
            _make_gui_row(60, "UEContextReleaseComplete", proto="NGAP"),
        ]
        app._show_rows(rows, elapsed=0.1)
        _pump_gui_refresh(app)

        a1 = AccessAttempt(
            attempt_id="A001", flow_type=FlowType.INITIAL_REGISTRATION, ue_key="RAN=1",
            correlation_confidence=Confidence.HIGH, start_frame=10, end_frame=50,
            start_time=1.0, end_time=1.5, outcome=AttemptOutcome.SUCCESS, result="success",
        )
        a2 = AccessAttempt(
            attempt_id="A002", flow_type=FlowType.INITIAL_REGISTRATION, ue_key="RAN=2",
            correlation_confidence=Confidence.HIGH, start_frame=50, end_frame=50,
            start_time=1.4, end_time=1.5, outcome=AttemptOutcome.EXPLICIT_FAILURE,
            result="failure", failure_frame=50,
        )
        a10 = AccessAttempt(
            attempt_id="A0010", flow_type=FlowType.INITIAL_REGISTRATION, ue_key="RAN=10",
            correlation_confidence=Confidence.HIGH, start_frame=20, end_frame=20,
            start_time=1.2, end_time=1.2, outcome=AttemptOutcome.SUCCESS, result="success",
        )
        report = AnalysisReport(
            access_attempts=[a1, a2, a10],
            total_attempts=3, success_count=2, explicit_failure_count=1, failure_total=1,
            event_ownership={
                (10, 0): [FrameOwnership("access", "A001", "start", Confidence.HIGH)],
                (20, 0): [FrameOwnership("access", "A0010", "start", Confidence.HIGH)],
                (50, 0): [FrameOwnership("access", "A001", "success_terminal", Confidence.HIGH)],
                (50, 1): [FrameOwnership("access", "A002", "failure_terminal", Confidence.HIGH)],
                (60, 0): [FrameOwnership("release_cleanup", "A001", "evidence", Confidence.HIGH)],
            },
        )
        app._analysis_report = report
        app._apply_report_to_rows(report)
        app._refresh_table_display()
        _pump_gui_refresh(app)

        # 同帧 50 一成一败：合并去重 ID + 复合冲突标记与 mixed tag
        assert app.rows[3]["attempt_id"] == "A001, A002"
        assert app.rows[3]["analysis_marker"] == "mixed_conflict"
        assert "复合" in app.rows[3]["analysis_text"]
        assert "mixed" in app.tree.item("3", "tags")
        # 帧 60 release_cleanup 回填
        assert app.rows[4]["attempt_id"] == "A001"
        assert app.rows[4]["analysis_text"] == "释放清理"

        # 通过 AccessAnalysisWindow 新增入口回调主表精确过滤 A001（严禁误中 A0010）
        win = AccessAnalysisWindow(
            app, report, on_jump_to_frame=app._jump_to_frame, on_filter_attempt=app._filter_by_attempt,
        )
        win.withdraw()
        try:
            a1_item = next(
                it for it in win._access_tree.get_children()
                if win._access_tree.item(it, "values")[0] == "A001"
            )
            win._access_tree.selection_set(a1_item)
            win._on_filter_selected_attempt()
            _pump_gui_refresh(app)
            # 必须仅剩原下标 0 (帧10), 3 (帧50), 4 (帧60)，绝不含 1 (A0010)
            assert app.tree.get_children() == ("0", "3", "4")
            assert app._iid_to_row(3)["frame"] == "50"

            # 过滤后双击 iid="3" 必须打开帧 50（验证 iid=str(orig_idx) 不错行）
            opened_frames: list[str] = []
            monkeypatch.setattr(gui, "DetailWindow", lambda parent, row, *a, **kw: opened_frames.append(row["frame"]))
            app.tree.selection_set("3")
            app._on_double_click(None)
            assert opened_frames == ["50"]

            # 跳向被过滤隐藏的帧 20（A0010）→ 自动解除过滤并选中原下标 1
            app._jump_to_frame(20)
            _pump_gui_refresh(app)
            assert app._filter_attempt_id is None
            assert app.tree.get_children() == ("0", "1", "2", "3", "4")
            assert app.tree.selection() == ("1",)

            # 双击 AccessAnalysisWindow 既有跳帧保持可用
            win._on_access_double_click(None)
            assert app.tree.selection() == ("0",)
        finally:
            win.destroy()

        # CSV 导出：默认导出全部行且零 set/list 泄漏
        app._filter_by_attempt("A001")
        _pump_gui_refresh(app)
        csv_path = tmp_path / "export_test.csv"
        app.capture.set(str(tmp_path / "sample.pcap"))
        monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **kw: str(csv_path))
        app.export_csv()
        with open(csv_path, encoding="utf-8-sig", newline="") as f:
            csv_rows = list(csv.DictReader(f))
        assert len(csv_rows) == 5
        assert all(not any(ch in v for ch in ("{", "}", "[", "]")) for r in csv_rows for v in r.values())
    finally:
        app._on_close()


def test_phase_b_gui_decode_rc14_snapshot_privacy_and_finally_idempotent(tmp_path, monkeypatch):
    """Phase B GUI：_decode 退出码 14 截断保留、失败禁用按钮、快照剥离原始 NAS 列、finally/_analysis_done 幂等。"""
    import io
    import access_analysis.event_extractor as ext_mod
    from access_analysis.models import ExtractionDiagnostics, ExtractionResult

    gui = _load_gui_module()
    app = gui.Decoder()
    app.withdraw()
    try:
        # 1. _decode 退出码 14 + 独立 stderr → 部分加载且 _on_select/_search_clear 不覆盖截断告警
        class _FakeProc:
            def __init__(self, rc, stdout_txt, stderr_txt):
                self.returncode = rc
                self.stdout = io.StringIO(stdout_txt)
                self.stderr = io.StringIO(stderr_txt)
            def wait(self, timeout=None): return self.returncode
            def terminate(self): pass
            def kill(self): pass

        header = "frame.number\tframe.time\tip.src\tipv6.src\tip.dst\tipv6.dst\t_ws.col.Protocol\t_ws.col.Info\tsctp.srcport\tsctp.dstport\n"
        body = "1\t2026-01-01 00:00:01\t10.0.0.1\t\t10.0.0.2\t\tNGAP\tInitialUEMessage\t38412\t38412\n"
        monkeypatch.setattr(gui.subprocess, "run", lambda *a, **kw: type("_R", (), {"returncode": 0, "stdout": b"TShark 4.6.6\n", "stderr": b""})())
        monkeypatch.setattr(gui.subprocess, "Popen", lambda *a, **kw: _FakeProc(14, header + body, "cut short in the middle\n"))
        monkeypatch.setattr(gui.messagebox, "showerror", lambda *a, **kw: None)

        app._decode("fake_tshark.exe", str(tmp_path / "cut.pcap"), app._decode_generation)
        import time as _t
        _t.sleep(0.03)
        app.update()
        _pump_gui_refresh(app)
        assert len(app.rows) == 1, f"status={app.status.get()}"
        assert "截断" in app._truncation_warning
        assert "截断" in app.status.get()
        assert str(app.access_button.cget("state")) == "normal"
        # 选中行与清除搜索不得覆盖截断告警
        app.tree.selection_set("0")
        app._on_select(None)
        assert "截断" in app.status.get()
        app._search_clear()
        assert "截断" in app.status.get()

        # 2. _decode 非 14 失败退出 → finally 保持 access_button 禁用
        monkeypatch.setattr(gui.subprocess, "Popen", lambda *a, **kw: _FakeProc(2, header, "fatal error\n"))
        app._decode_generation += 1
        app._decode("fake_tshark.exe", str(tmp_path / "bad.pcap"), app._decode_generation)
        _t.sleep(0.03)
        app.update()
        assert str(app.access_button.cget("state")) == "disabled"

        # 3. _do_access_analysis：缺失规则回退默认配置 + 剥离原始 NAS 列 + 降级/指纹变更不复用快照
        fake_pcap = tmp_path / "demo.pcap"
        fake_pcap.write_bytes(b"pcap-bytes-demo-12345")
        fake_tshark = tmp_path / "tshark.exe"
        fake_tshark.write_bytes(b"exe")
        monkeypatch.setattr(gui, "config_dir", lambda: tmp_path / "no_such_config_dir")

        raw_with_nas = [{
            "frame.number": "1",
            "nr-rrc.dedicatedNAS_Message": "7e0041deadbeef",
            "ngap.NAS_PDU": "7e0041deadbeef",
            "ngap.RAN_UE_NGAP_ID": "1",
        }]
        sample_ev = _ev(1, 1.0, ["InitialULRRCMessageTransfer", "RRC Setup Request"], f1_du="1", rrc_init="0x11")
        call_count = [0]

        from access_analysis.pdu_unpacker import UNPACKER_VERSION
        assert UNPACKER_VERSION == "v2.2"

        def _fake_unified(*a, **kw):
            call_count[0] += 1
            diag = ExtractionDiagnostics(
                tshark_path=str(fake_tshark.resolve()), tshark_version="TShark 4.6.6",
                raw_row_count=1, event_count=1, unpacker_version=UNPACKER_VERSION,
                unpack_degraded=False, tshark_profile_fingerprint="fp_v1",
            )
            return ExtractionResult([sample_ev], raw_with_nas, diag, 0, None, [])

        monkeypatch.setattr(ext_mod, "TSharkCapabilities", lambda p: object())
        monkeypatch.setattr(ext_mod, "extract_signaling_events_unified", _fake_unified)
        monkeypatch.setattr(ext_mod, "get_tshark_profile_fingerprint", lambda: "fp_v1")
        # 拦截弹窗，观察 _access_analysis_result
        monkeypatch.setattr("ui.access_analysis_window.AccessAnalysisWindow", lambda *a, **kw: None)

        app._analysis_running = True
        app._analysis_generation += 1
        gen1 = app._analysis_generation
        app._do_access_analysis(str(fake_tshark), str(fake_pcap), gen1)
        _t.sleep(0.03)
        app.update()
        assert call_count[0] == 1
        assert app._parsed_snapshot is not None
        assert "nr-rrc.dedicatedNAS_Message" not in app._parsed_snapshot.raw_signaling_rows[0]
        assert "ngap.NAS_PDU" not in app._parsed_snapshot.raw_signaling_rows[0]
        assert any("使用默认分析规则" in w for w in app._analysis_report.warnings)

        # 相同指纹 → 复用快照，不再调 extract
        app._analysis_running = True
        app._analysis_generation += 1
        app._do_access_analysis(str(fake_tshark), str(fake_pcap), app._analysis_generation)
        _t.sleep(0.03)
        app.update()
        assert call_count[0] == 1

        # 切换配置指纹 / 降级快照 → 必须失效重提取
        monkeypatch.setattr(ext_mod, "get_tshark_profile_fingerprint", lambda: "fp_v2")
        app._analysis_running = True
        app._analysis_generation += 1
        app._do_access_analysis(str(fake_tshark), str(fake_pcap), app._analysis_generation)
        _t.sleep(0.03)
        app.update()
        assert call_count[0] == 2

        # 旧版本快照 v2.1 必须失效重提取
        assert not app._is_snapshot_reusable(
            app._parsed_snapshot, app._decode_context,
            str(fake_tshark.resolve()), "TShark 4.6.6", "fp_v2", "v2.1",
        )
        app._parsed_snapshot.unpack_degraded = True
        assert not app._is_snapshot_reusable(
            app._parsed_snapshot, app._decode_context,
            str(fake_tshark.resolve()), "TShark 4.6.6", "fp_v2", UNPACKER_VERSION,
        )

        # 4. _access_analysis_result 窗口异常时 finally 必调 _analysis_done，且重复调用幂等
        def _boom(*a, **kw):
            raise RuntimeError("boom_window")

        monkeypatch.setattr("ui.access_analysis_window.AccessAnalysisWindow", _boom)
        notified = [0]
        orig_notify = app._task_coordinator.notify_analysis_finished
        monkeypatch.setattr(app._task_coordinator, "notify_analysis_finished",
                            lambda: (notified.__setitem__(0, notified[0] + 1), orig_notify()))
        app._analysis_running = True
        app._analysis_generation += 1
        gen_err = app._analysis_generation
        app._access_analysis_result(app._analysis_report, gen_err, "")
        assert app._analysis_running is False
        assert "接入结果窗口打开失败" in app.status.get()
        assert str(app.access_button.cget("state")) == "normal"
        assert notified[0] == 1
        # 幂等重复调用
        app._analysis_done(gen_err)
        assert notified[0] == 1
    finally:
        app._on_close()


@pytest.mark.skipif(not (TSHARK_PATH and PCAP_128UE.is_file()), reason="缺少 TShark 或 128ue/test.pcap")
def test_phase_b_real_128ue_gui_backfill_36785_rows_and_csv(tmp_path, monkeypatch):
    """Phase B 真机 128ue/test.pcap：36,785 物理行分批渲染无重无漏 + 精确回填 + 过滤跳帧 + CSV 无泄漏。"""
    import csv
    gui = _load_gui_module()
    res = extract_signaling_events_unified(TSHARK_PATH, str(PCAP_128UE), direction_fn=gui.direction)
    meta = CaptureMetadata(
        pcap_path=str(PCAP_128UE), total_frames=len(res.raw_rows),
        first_frame_time=res.events[0].epoch_time, last_frame_time=res.events[-1].epoch_time,
    )
    report = analyze_access(res.events, meta, AnalysisConfig())

    gui_rows = []
    for raw in res.raw_rows:
        fn = (raw.get("frame.number") or "").strip()
        if not fn.isdigit():
            continue
        proto = raw.get("_ws.col.Protocol", raw.get("_ws.col.protocol", ""))
        info = raw.get("_ws.col.Info", raw.get("_ws.col.info", ""))
        src = raw.get("ip.src") or raw.get("ipv6.src") or "—"
        dst = raw.get("ip.dst") or raw.get("ipv6.dst") or "—"
        msg = gui.message_name(proto, info)
        _, _, arrow = gui.direction(proto, msg, src, dst)
        gui_rows.append({
            "row_id": f"frame:{fn}", "frame": fn, "time": raw.get("frame.time", ""),
            "protocol": proto, "message": msg, "direction": arrow, "src": src, "dst": dst,
            "info": gui.clean(info), "attempt_id": "", "analysis_marker": "", "analysis_text": "",
        })
    assert len(gui_rows) == 36785

    app = gui.Decoder()
    app.withdraw()
    try:
        app._show_rows(gui_rows, elapsed=1.0, truncation_warning="⚠ 尾包截断")
        assert len(app.tree.get_children()) == 500
        # 首批未完时触发搜索 + 跳尾帧 + 清过滤
        app.search_var.set("InitialUEMessage")
        app._do_search()
        app._jump_to_frame(int(gui_rows[-1]["frame"]))
        app._clear_table_filters()
        _pump_gui_refresh(app, timeout_s=30.0)
        assert len(app.tree.get_children()) == 36785

        app._analysis_report = report
        backfill_ms = app._apply_report_to_rows(report)
        assert backfill_ms < 2000.0
        app._refresh_table_display()
        _pump_gui_refresh(app, timeout_s=30.0)
        assert len(app.tree.get_children()) == 36785

        # 验证多尝试释放清理帧 #8136 正确聚合多个 attempt_id
        idx_8136 = app._frame_to_row_indices[8136][0]
        assert len(app._row_attempt_ids[idx_8136]) >= 3
        assert app.rows[idx_8136]["analysis_text"] == "释放清理"

        # 精确过滤 A001 不误中 A0010
        app._filter_by_attempt("A001")
        _pump_gui_refresh(app)
        vis_aids = [app._row_attempt_ids[i] for i in app._visible_indices]
        assert vis_aids and all("A001" in s for s in vis_aids)

        # 导出完整 36,785 行 CSV 且无 set/list 泄漏
        csv_path = tmp_path / "128ue_export.csv"
        app.capture.set(str(PCAP_128UE))
        monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **kw: str(csv_path))
        app.export_csv()
        with open(csv_path, encoding="utf-8-sig", newline="") as f:
            header = next(csv.reader(f))
            row_cnt = sum(1 for _ in f)
        assert row_cnt == 36785
        assert "attempt_id" in header
    finally:
        app._on_close()


def test_phase_b_gui_choose_capture_recovers_in_flight_decode_and_analysis(monkeypatch, tmp_path):
    """回归 #1：解码中与分析中调用 choose_capture 换包后按钮、运行态与协调器全部恢复，双击保留截断告警。"""
    gui = _load_gui_module()
    app = gui.Decoder()
    app.withdraw()
    try:
        # 1) 解码进行中切换抓包
        app.run_button.configure(state="disabled")
        app.progress.start(10)
        dec_gen = app._decode_generation
        monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: str(tmp_path / "next_decode.pcap"))
        app.choose_capture()
        assert app._decode_generation == dec_gen + 1
        assert str(app.run_button.cget("state")) == "normal"

        # 2) 接入分析进行中切换抓包
        app._analysis_running = True
        app._task_coordinator.notify_analysis_started()
        app.run_button.configure(state="disabled")
        app.progress.start(10)
        ana_gen = app._analysis_generation
        monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: str(tmp_path / "next_analysis.pcap"))
        app.choose_capture()
        assert app._analysis_generation == ana_gen + 1
        assert app._analysis_running is False
        assert str(app.run_button.cget("state")) == "normal"
        assert app._task_coordinator._analysis_running is False

        # 3) 双击详情走 _set_status，不冲掉状态栏上的截断告警
        app._show_rows([_make_gui_row(10, "InitialUEMessage")], elapsed=0.1, truncation_warning="⚠ 尾包截断")
        _pump_gui_refresh(app)
        app._detail_cache = {"10": {"frame": {}}}
        monkeypatch.setattr(gui, "DetailWindow", lambda *a, **kw: None)
        app.tree.selection_set("0")
        app._on_double_click(None)
        assert "⚠ 尾包截断" in app.status.get()
    finally:
        app._on_close()


def test_phase_a_rrc_reject_different_du_or_du_id_does_not_kill_pending_rrc():
    """回归 #2：跨 DU（assoc=1 vs assoc=2）及不同 f1_du_ue_id 的 RRC Reject 不得通过时间回退误杀 PENDING_RRC。"""
    for rej_assoc, rej_du in ((2, "7"), (1, "99")):
        events = [
            _ev(
                1, 1.00, ["InitialULRRCMessageTransfer", "RRC Setup Request"],
                protocols=("f1ap", "nr-rrc"), direction="UE → gNB",
                f1_du="7", rrc_init="0x1111", assoc=1, sid=0,
            ),
            _ev(
                2, 1.05, ["DLRRCMessageTransfer", "RRC Reject"],
                protocols=("f1ap", "nr-rrc"), direction="gNB → UE",
                f1_du=rej_du, assoc=rej_assoc, sid=0,
            ),
        ]
        meta = CaptureMetadata("cross_du_rrc_reject.pcap", 2, 1.00, 1.05, 0.05)
        rep = analyze_access(events, meta, AnalysisConfig())
        assert rep.total_attempts == 1
        assert rep.explicit_failure_count == 0
        assert rep.access_attempts[0].outcome != AttemptOutcome.EXPLICIT_FAILURE
        assert (2, 0) not in rep.event_ownership


def test_pdu_unpacker_parses_iso_8601_nanosecond_epoch_without_pass1_fallback():
    """P0 回归：当 Pass 1 缺 epoch 时，兼容 TShark 4.6.6 JSON 的 ISO-8601 9 位纳秒时间字符串，绝不落成 0.0。"""
    raw_json = json.dumps([{
        "_source": {
            "layers": {
                "frame": {"frame.number": "8036", "frame.time_epoch": "2026-12-21T02:19:32.833460000Z"},
                "ip": {"ip.src": "10.0.0.1", "ip.dst": "10.0.0.2"},
                "sctp": {"sctp.srcport": "38412", "sctp.dstport": "38412", "sctp.assoc_index": "1", "sctp.data_sid": "0"},
                "ngap": {"ngap.UEContextReleaseCommand_element": {}, "ngap.RAN_UE_NGAP_ID": "1", "ngap.nas": "2"},
            }
        }
    }])
    pairs = json.loads(raw_json, object_pairs_hook=lambda p: p)
    unpacked, failed, _ = unpack_json_packets(pairs, {8036: 1}, {})
    assert not failed and 8036 in unpacked
    assert unpacked[8036][0].epoch_time > 1_797_800_000.0
    assert abs(unpacked[8036][0].epoch_time - 1797819572.83346) < 1e-4


def test_phase_b_gui_choose_capture_clears_old_rows_blocks_stale_csv_and_preserves_on_cancel(monkeypatch, tmp_path):
    """P1 B 回归：取消切包保留原数据；确认切包清空旧行/表格/索引且禁止导出旧数据；新包解码后仅导出新行。"""
    import csv
    gui = _load_gui_module()
    app = gui.Decoder()
    app.withdraw()
    try:
        old_pcap = str(tmp_path / "old.pcap")
        new_pcap = str(tmp_path / "new.pcap")
        app.capture.set(old_pcap)
        app._show_rows([_make_gui_row(731, "OLD_ONLY")], elapsed=0.1)
        _pump_gui_refresh(app)
        assert len(app.rows) == 1
        assert app.tree.get_children() == ("0",)
        assert app._frame_to_row_indices == {731: [0]}

        # 1) 取消选择文件：原路径、行数据、表格与索引必须保持不变
        monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: "")
        app.choose_capture()
        assert app.capture.get() == old_pcap
        assert len(app.rows) == 1
        assert app.tree.get_children() == ("0",)
        assert app._frame_to_row_indices == {731: [0]}

        # 2) 确认切换至新包（含分析进行中态）：清空旧行、表格、索引与状态，恢复按钮并退出分析态
        app._analysis_running = True
        app._task_coordinator.notify_analysis_started()
        app.run_button.configure(state="disabled")
        monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: new_pcap)
        app.choose_capture()
        assert app.capture.get() == new_pcap
        assert app.rows == []
        assert app.tree.get_children() == ()
        assert app._frame_to_row_indices == {}
        assert app._visible_indices == []
        assert app._inserted_iids == set()
        assert str(app.access_button.cget("state")) == "disabled"
        assert str(app.run_button.cget("state")) == "normal"
        assert app._analysis_running is False
        assert app._task_coordinator._analysis_running is False

        # 3) 新包尚未解码时调用 export_csv 必须命中空数据分支，不弹出保存框也不创建文件
        info_calls = []
        monkeypatch.setattr(gui.messagebox, "showinfo", lambda *a, **kw: info_calls.append(a))
        stale_csv = tmp_path / "new_5g_signaling.csv"
        monkeypatch.setattr(
            gui.filedialog, "asksaveasfilename",
            lambda **kw: (_ for _ in ()).throw(AssertionError("空表不应弹出导出文件框")),
        )
        app.export_csv()
        assert len(info_calls) == 1
        assert not stale_csv.exists()

        # 4) 新包解码加载新行后导出 CSV：仅包含新行，不含旧包帧 731 / OLD_ONLY
        app._show_rows([_make_gui_row(888, "NEW_ONLY")], elapsed=0.1)
        _pump_gui_refresh(app)
        monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **kw: str(stale_csv))
        app.export_csv()
        assert stale_csv.is_file()
        with open(stale_csv, encoding="utf-8-sig", newline="") as f:
            exported = list(csv.DictReader(f))
        assert len(exported) == 1
        assert exported[0]["frame"] == "888" and exported[0]["message"] == "NEW_ONLY"
        assert all(r["frame"] != "731" and r["message"] != "OLD_ONLY" for r in exported)
    finally:
        app._on_close()


def test_v11_c_rnti_hex_and_encrypted_suci_imsi_rules():
    """v1.1 批次 2：C-RNTI 十六进制转十进制、明文 SUCI/IMSI 提取、加密 SUCI (scheme_id!=0) 返回 None 及多 PDU 独立提取。"""
    base_row = {
        "frame.number": "10", "frame.time_epoch": "1797819572.1", "frame.time": "t",
        "_ws.col.protocol": "F1AP", "_ws.col.info": "InitialULRRCMessageTransfer, RRC Setup Request",
        "ip.src": "10.0.0.1", "ip.dst": "10.0.0.2",
    }
    ev_hex = row_to_signal_event({**base_row, "f1ap.C_RNTI": "0x4279"})
    assert ev_hex.c_rnti == "17017"
    ev_dec = row_to_signal_event({**base_row, "f1ap.C_RNTI": "17018"})
    assert ev_dec.c_rnti == "17018"
    assert row_to_signal_event({**base_row, "f1ap.C_RNTI": "17017,17018"}).c_rnti is None

    # 明文 e212.imsi 优先
    ev_imsi = row_to_signal_event({**base_row, "e212.imsi": "001010000000074"})
    assert ev_imsi.imsi == "001010000000074"
    # 明文 SUCI (scheme_id == 0，兼容同值重复 mcc/mnc)
    ev_suci = row_to_signal_event({
        **base_row, "nas-5gs.mm.suci.scheme_id": "0",
        "e212.mcc": "001,001", "e212.mnc": "01,01", "nas-5gs.mm.suci.msin": "0000000074",
    })
    assert ev_suci.imsi == "001010000000074"
    # 加密 SUCI (scheme_id == 1) 或缺失 scheme_id 必须返回 None
    ev_enc = row_to_signal_event({
        **base_row, "nas-5gs.mm.suci.scheme_id": "1",
        "e212.mcc": "001", "e212.mnc": "01", "nas-5gs.mm.suci.msin": "0000000074",
    })
    assert ev_enc.imsi is None
    assert row_to_signal_event({**base_row, "e212.mcc": "001", "e212.mnc": "01", "nas-5gs.mm.suci.msin": "0000000074"}).imsi is None

    # 多 PDU 帧内各子 PDU 独立提取明文 vs 加密 SUCI
    raw_json = json.dumps([{
        "_source": {
            "layers": [
                ["frame", [["frame.number", "500"], ["frame.time_epoch", "1797819572.5"]]],
                ["ip", [["ip.src", "10.0.0.1"], ["ip.dst", "10.0.0.2"]]],
                ["sctp", [["sctp.srcport", "38412"], ["sctp.dstport", "38412"], ["sctp.assoc_index", "1"], ["sctp.data_sid", "0"]]],
                ["ngap", [
                    ["ngap.InitialUEMessage_element", []],
                    ["ngap.RAN_UE_NGAP_ID", "1"],
                    ["nas-5gs.mm.message_type", "0x41"],
                    ["nas-5gs.mm.suci.scheme_id", "0"],
                    ["e212.mcc", "001"], ["e212.mnc", "01"], ["nas-5gs.mm.suci.msin", "0000000201"],
                ]],
                ["ngap", [
                    ["ngap.InitialUEMessage_element", []],
                    ["ngap.RAN_UE_NGAP_ID", "2"],
                    ["nas-5gs.mm.message_type", "0x41"],
                    ["nas-5gs.mm.suci.scheme_id", "1"],
                    ["e212.mcc", "001"], ["e212.mnc", "01"], ["nas-5gs.mm.suci.msin", "0000000202"],
                ]],
            ]
        }
    }])
    # 构造 object_pairs_hook 风格的嵌套 list[(k, v)]
    pairs = [[("_source", [("layers", [
        ("frame", [("frame.number", "500"), ("frame.time_epoch", "1797819572.5")]),
        ("ip", [("ip.src", "10.0.0.1"), ("ip.dst", "10.0.0.2")]),
        ("sctp", [("sctp.srcport", "38412"), ("sctp.dstport", "38412"), ("sctp.assoc_index", "1"), ("sctp.data_sid", "0")]),
        ("ngap", [
            ("ngap.InitialUEMessage_element", []), ("ngap.RAN_UE_NGAP_ID", "1"),
            ("nas-5gs.mm.message_type", "0x41"), ("nas-5gs.mm.suci.scheme_id", "0"),
            ("e212.mcc", "001"), ("e212.mnc", "01"), ("nas-5gs.mm.suci.msin", "0000000201"),
        ]),
        ("ngap", [
            ("ngap.InitialUEMessage_element", []), ("ngap.RAN_UE_NGAP_ID", "2"),
            ("nas-5gs.mm.message_type", "0x41"), ("nas-5gs.mm.suci.scheme_id", "1"),
            ("e212.mcc", "001"), ("e212.mnc", "01"), ("nas-5gs.mm.suci.msin", "0000000202"),
        ]),
    ])])]]
    assert raw_json
    unpacked, failed, _ = unpack_json_packets(pairs, {500: 2}, {})
    assert not failed and len(unpacked[500]) == 2
    assert unpacked[500][0].imsi == "001010000000201"
    assert unpacked[500][1].imsi is None


def test_v11_gui_c_rnti_imsi_projection_clear_csv_and_access_window(tmp_path, monkeypatch):
    """v1.1 批次 2：双界面 C-RNTI/IMSI 投屏、空值 '—'、详情展示、清除与带分析列 CSV 导出。"""
    import csv
    from access_analysis.models import (
        AccessAttempt, AnalysisReport, Confidence, FlowType, FrameOwnership,
    )
    from ui.access_analysis_window import AccessAnalysisWindow

    gui = _load_gui_module()
    app = gui.Decoder()
    app.withdraw()
    try:
        cols = tuple(app.tree["columns"])
        assert cols[-4:] == ("attempt_id", "c_rnti", "imsi", "analysis_text")
        assert [app.tree.heading(c)["text"] for c in cols[-4:]] == ["接入尝试", "C-RNTI", "IMSI", "分析结果"]

        rows = [_make_gui_row(10, "RRCSetupRequest"), _make_gui_row(50, "InitialContextSetupResponse")]
        app._show_rows(rows, elapsed=0.1)
        _pump_gui_refresh(app)

        a1 = AccessAttempt(
            attempt_id="A001", flow_type=FlowType.INITIAL_REGISTRATION, ue_key="RAN=1",
            correlation_confidence=Confidence.HIGH, start_frame=10, end_frame=50,
            start_time=1.0, end_time=1.5, outcome=AttemptOutcome.SUCCESS, result="success",
            c_rnti="17017", imsi="001010000000201",
        )
        a2 = AccessAttempt(
            attempt_id="A002", flow_type=FlowType.SERVICE_REQUEST, ue_key="RAN=2",
            correlation_confidence=Confidence.HIGH, start_frame=50, end_frame=50,
            start_time=1.4, end_time=1.5, outcome=AttemptOutcome.SUCCESS, result="success",
            c_rnti="17018", imsi="",
        )
        rep = AnalysisReport(
            capture=CaptureMetadata("v11.pcap", 2, 1.0, 1.5, 0.5),
            access_attempts=[a1, a2],
            total_attempts=2, success_count=2,
            event_ownership={
                (10, 0): [FrameOwnership("access", "A001", "start", Confidence.HIGH)],
                (50, 0): [
                    FrameOwnership("access", "A001", "success_terminal", Confidence.HIGH),
                    FrameOwnership("access", "A002", "success_terminal", Confidence.HIGH),
                ],
            },
        )
        app._analysis_report = rep
        app._apply_report_to_rows(rep)
        app._refresh_table_display()
        _pump_gui_refresh(app)

        assert app.rows[0]["c_rnti"] == "17017" and app.rows[0]["imsi"] == "001010000000201"
        assert app.rows[1]["c_rnti"] == "17017, 17018" and app.rows[1]["imsi"] == "001010000000201"
        assert app.tree.item("1", "values")[-4:] == ("A001, A002", "17017, 17018", "001010000000201", "成功")

        # CSV 导出（has_analysis=True）必须包含 c_rnti 与 imsi
        csv_path = tmp_path / "v11_identities.csv"
        app.capture.set(str(tmp_path / "v11.pcap"))
        monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **kw: str(csv_path))
        app.export_csv()
        with open(csv_path, encoding="utf-8-sig", newline="") as f:
            exported = list(csv.DictReader(f))
        assert exported[0]["c_rnti"] == "17017" and exported[0]["imsi"] == "001010000000201"
        assert exported[1]["c_rnti"] == "17017, 17018"

        # AccessAnalysisWindow 渲染 C-RNTI / IMSI 列（空值 '—'）与详情展示
        win = AccessAnalysisWindow(app, rep, on_jump_to_frame=app._jump_to_frame,
                                   on_filter_attempt=app._filter_by_attempt)
        win.withdraw()
        try:
            win.update()
            a_cols = tuple(win._access_tree["columns"])
            assert "c_rnti" in a_cols and "imsi" in a_cols
            items = win._access_tree.get_children()
            v1 = win._access_tree.item(items[0], "values")
            v2 = win._access_tree.item(items[1], "values")
            assert v1[0] == "A001" and v1[1] == "17017" and v1[2] == "001010000000201"
            assert v2[0] == "A002" and v2[1] == "17018" and v2[2] == "—"
            win._access_tree.selection_set(items[0])
            win._on_access_select(None)
            detail_txt = win._diag_text.get("1.0", "end")
            assert "C-RNTI: 17017" in detail_txt and "IMSI: 001010000000201" in detail_txt
        finally:
            win.destroy()

        # _clear_analysis 同步清空 c_rnti / imsi；切包清空全部行
        app._clear_analysis()
        assert all(r["c_rnti"] == "" and r["imsi"] == "" for r in app.rows)
        monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: str(tmp_path / "next.pcap"))
        app.choose_capture()
        assert app.rows == []
    finally:
        app._on_close()


def _flatten_tree_labels(nodes: list[dict]) -> list[str]:
    out: list[str] = []
    for n in nodes:
        out.append(str(n.get("label", "")))
        out.extend(_flatten_tree_labels(n.get("children") or []))
    return out


@pytest.mark.skipif(not PCAP_128UE.is_file(), reason="缺少 128ue 真机样本")
def test_v11_pdml_real_frame_57_and_packed_frame_694(tmp_path):
    """v1.1 批次 3B：真机帧 57 原生 Wireshark 枚举且无 PER/前缀/_element 噪音；帧 694 双 NGAP PDU 完整呈现。"""
    from frame_detail_cache import FrameDetailCache

    tshark = _find_tshark()
    if not tshark:
        pytest.skip("未找到 TShark")
    editcap = str(Path(tshark).parent / "editcap.exe")
    gui = _load_gui_module()
    cache = FrameDetailCache(
        runtime_root=str(Path(__file__).resolve().parent.parent),
        tshark_path=tshark,
        editcap_path=editcap if Path(editcap).is_file() else None,
        decode_rules=[
            ["-d", "sctp.port==38412,ngap"],
            ["-d", "sctp.port==38472,f1ap"],
            ["-d", "sctp.port==38473,f1ap"],
            ["-d", "sctp.port==38482,xnap"],
        ],
        cache_dir=str(tmp_path / "pdml_cache"),
    )

    pdml_57 = cache.get_frame_pdml(str(PCAP_128UE), 57)
    assert pdml_57 and "<proto " in pdml_57
    # 验证 .pdml 磁盘缓存落地且内存缓存二次命中，不与 JSON 缓存冲突
    pdml_files = list((tmp_path / "pdml_cache").rglob("*.pdml"))
    assert len(pdml_files) == 1
    assert cache.has_frame_pdml_in_memory(str(PCAP_128UE), 57) is True
    assert cache.get_frame_pdml(str(PCAP_128UE), 57) == pdml_57
    assert cache.get_frame_detail_structured(str(PCAP_128UE), 57) is None

    tree_57, kf_57, msg_57 = gui.parse_tshark_pdml_to_tree(pdml_57, gui._DETAIL_5G_LAYERS)
    labels_57 = _flatten_tree_labels(tree_57)
    assert "establishmentCause: mo-Signalling (3)" in labels_57
    assert "rrcSetupRequest" in labels_57
    assert "id: id-RRCContainer (50)" in labels_57
    assert "UL-CCCH-Message" in labels_57
    for bad in ("per.enum_index", "per.choice_index", "per.open_type_length", "nr-rrc.", "f1ap.", "_element"):
        assert not any(bad in lb for lb in labels_57), f"帧 57 PDML 协议树不应出现 {bad}"
    assert isinstance(kf_57, dict) and kf_57
    assert "rrcSetupRequest" in msg_57

    # 打包帧 694：两个 NGAP PDU 必须完整呈现，无重名键覆盖
    pdml_694 = cache.get_frame_pdml(str(PCAP_128UE), 694)
    tree_694, kf_694, msg_694 = gui.parse_tshark_pdml_to_tree(pdml_694, gui._DETAIL_5G_LAYERS)
    assert len(tree_694) == 2
    top_labels = [n["label"] for n in tree_694]
    assert any("DownlinkNASTransport" in lb for lb in top_labels)
    assert any("PDUSessionResourceSetupRequest" in lb for lb in top_labels)
    labels_694 = _flatten_tree_labels(tree_694)
    for bad in ("per.enum_index", "per.choice_index", "ngap.", "nas-5gs.", "_element"):
        assert not any(bad in lb for lb in labels_694), f"帧 694 PDML 协议树不应出现 {bad}"
    assert isinstance(kf_694, dict) and kf_694 and msg_694

    # DetailWindow 真实加载帧 57 PDML + 枚举搜索 + 原始数据 Tab 延迟填充
    app = gui.Decoder()
    app.withdraw()
    try:
        app._frame_detail_cache = cache
        row57 = _make_gui_row(57, "InitialULRRCMessageTransfer, RRCSetupRequest", proto="F1AP")
        win = gui.DetailWindow(app, row57, tshark, str(PCAP_128UE), cached_layers=None)
        win.withdraw()
        try:
            res = win._do_load_detail()
            assert res[4] in ("pdml_cache", "pdml")
            win._on_load_done(res)
            win.update()
            win.detail_search_var.set("mo-Signalling")
            win._search_tree()
            assert len(win._tree_match_items) >= 1
            assert win._raw_json_populated is False
            win._nb.select(1)
            win._on_tab_change(None)
            assert win._raw_json_populated is True
            assert "<pdml" in win.raw_text.get("1.0", "end")
        finally:
            win.destroy()
    finally:
        app._on_close()


def test_v11_json_fallback_filters_per_and_strips_prefixes_and_element_suffix():
    """v1.1 批次 3B：JSON 降级路径保留既有签名，同时过滤 per.* 并去除协议前缀与 _element 后缀。"""
    gui = _load_gui_module()
    layers = {
        "f1ap": {
            "per.choice_index": "0",
            "f1ap.F1AP_PDU": "0",
            "f1ap.F1AP_PDU_tree": {
                "f1ap.initiatingMessage_element": {
                    "per.enum_index": "1",
                    "f1ap.procedureCode": "11",
                    "per.open_type_length": "298",
                    "f1ap.ProtocolIE_Field_element": {
                        "f1ap.id": "50",
                        "nr-rrc.rrcSetupRequest_element": {
                            "per.choice_index": "1",
                            "nr-rrc.establishmentCause": "3",
                        },
                    },
                },
            },
        },
        "nas-5gs": {
            "nas-5gs.mm.message_type": "Registration request",
        },
    }
    tree = gui.parse_tshark_json_to_tree(layers, gui._DETAIL_5G_LAYERS)
    labels = _flatten_tree_labels(tree)
    for bad in ("per.", "nr-rrc.", "f1ap.", "nas-5gs.", "_element"):
        assert not any(bad in lb for lb in labels), f"JSON 兜底协议树不应残留 {bad}: {labels}"
    assert "rrcSetupRequest" in labels
    assert "ProtocolIE_Field" in labels
    assert "initiatingMessage" in labels
    assert any("establishmentCause: 3" == lb for lb in labels)

    # 旧接口直接传入 cached_layers 仍平滑渲染
    app = gui.Decoder()
    app.withdraw()
    try:
        win = gui.DetailWindow(app, _make_gui_row(57, "RRCSetupRequest"), "", "", cached_layers=layers)
        win.withdraw()
        try:
            win._load_from_cache()
            win.update()
            win.detail_search_var.set("rrcSetupRequest")
            win._search_tree()
            assert len(win._tree_match_items) >= 1
        finally:
            win.destroy()
    finally:
        app._on_close()


def test_v11_gui_crnti_imsi_filter_exact_match_jump_and_reset(tmp_path, monkeypatch):
    """v1.1 批次 3B：主表 C-RNTI/IMSI 精确集合筛选（防前缀误中）、组合筛选、跳隐藏帧自动解除、接入窗回调与切包重置。"""
    from access_analysis.models import (
        AccessAttempt, AnalysisReport, Confidence, FlowType, FrameOwnership,
    )
    from ui.access_analysis_window import AccessAnalysisWindow

    gui = _load_gui_module()
    app = gui.Decoder()
    app.withdraw()
    try:
        rows = [
            _make_gui_row(10, "RRCSetupRequest"),
            _make_gui_row(20, "InitialUEMessage"),
            _make_gui_row(30, "DownlinkNASTransport"),
            _make_gui_row(40, "InitialContextSetupResponse"),
        ]
        app._show_rows(rows, elapsed=0.1)
        _pump_gui_refresh(app)

        a1 = AccessAttempt(
            attempt_id="A001", flow_type=FlowType.INITIAL_REGISTRATION, ue_key="RAN=1",
            correlation_confidence=Confidence.HIGH, start_frame=10, end_frame=10,
            start_time=1.0, end_time=1.1, outcome=AttemptOutcome.SUCCESS, result="success",
            c_rnti="1701", imsi="001010000000201",
        )
        a2 = AccessAttempt(
            attempt_id="A002", flow_type=FlowType.INITIAL_REGISTRATION, ue_key="RAN=2",
            correlation_confidence=Confidence.HIGH, start_frame=20, end_frame=30,
            start_time=1.2, end_time=1.4, outcome=AttemptOutcome.SUCCESS, result="success",
            c_rnti="17017", imsi="0010100000002010",
        )
        a3 = AccessAttempt(
            attempt_id="A003", flow_type=FlowType.SERVICE_REQUEST, ue_key="RAN=3",
            correlation_confidence=Confidence.HIGH, start_frame=30, end_frame=40,
            start_time=1.3, end_time=1.5, outcome=AttemptOutcome.SUCCESS, result="success",
            c_rnti="17018", imsi="001010000000202",
        )
        rep = AnalysisReport(
            capture=CaptureMetadata("filter_3b.pcap", 4, 1.0, 1.5, 0.5),
            access_attempts=[a1, a2, a3],
            total_attempts=3, success_count=3,
            event_ownership={
                (10, 0): [FrameOwnership("access", "A001", "start", Confidence.HIGH)],
                (20, 0): [FrameOwnership("access", "A002", "start", Confidence.HIGH)],
                (30, 0): [
                    FrameOwnership("access", "A002", "success_terminal", Confidence.HIGH),
                    FrameOwnership("access", "A003", "start", Confidence.HIGH),
                ],
                (40, 0): [FrameOwnership("access", "A003", "success_terminal", Confidence.HIGH)],
            },
        )
        app._analysis_report = rep
        app._apply_report_to_rows(rep)
        app._refresh_table_display()
        _pump_gui_refresh(app)

        assert tuple(app._crnti_combo["values"]) == ("全部", "1701", "17017", "17018")
        assert tuple(app._imsi_combo["values"]) == (
            "全部", "001010000000201", "0010100000002010", "001010000000202"
        )

        # 精确过滤 C-RNTI="1701"：绝不可子串误中 "17017"
        app._filter_crnti_var.set("1701")
        app._on_filter_changed()
        _pump_gui_refresh(app)
        assert app.tree.get_children() == ("0",)
        assert "C-RNTI: 1701" in app._filter_status_var.get()

        # 精确过滤 IMSI="001010000000201"：绝不可子串误中 "0010100000002010"
        app._filter_crnti_var.set("全部")
        app._filter_imsi_var.set("001010000000201")
        app._on_filter_changed()
        _pump_gui_refresh(app)
        assert app.tree.get_children() == ("0",)

        # 组合过滤：C-RNTI="17017" 且 IMSI="001010000000202" → 仅交集共享帧 30 (idx 2)
        app._filter_crnti_var.set("17017")
        app._filter_imsi_var.set("001010000000202")
        app._on_filter_changed()
        _pump_gui_refresh(app)
        assert app.tree.get_children() == ("2",)

        # 跳转到被 C-RNTI/IMSI 过滤隐藏的帧 40 (idx 3) → 自动解除冲突过滤并定位
        app._jump_to_frame(40)
        _pump_gui_refresh(app)
        assert app._filter_crnti_var.get() == "全部"
        assert app._filter_imsi_var.get() == "001010000000202"  # IMSI 仍匹配帧 40，仅解除冲突的 C-RNTI
        assert app.tree.selection() == ("3",)

        # 再跳到同时冲突 C-RNTI/IMSI 的帧 10 → 自动解除 IMSI 过滤并定位
        app._jump_to_frame(10)
        _pump_gui_refresh(app)
        assert app._filter_imsi_var.get() == "全部"
        assert app.tree.get_children() == ("0", "1", "2", "3")
        assert app.tree.selection() == ("0",)

        # AccessAnalysisWindow 快捷过滤回调主表
        win = AccessAnalysisWindow(
            app, rep,
            on_jump_to_frame=app._jump_to_frame,
            on_filter_attempt=app._filter_by_attempt,
            on_filter_crnti=app._filter_by_crnti,
            on_filter_imsi=app._filter_by_imsi,
        )
        win.withdraw()
        try:
            a2_item = next(
                it for it in win._access_tree.get_children()
                if win._access_tree.item(it, "values")[0] == "A002"
            )
            win._access_tree.selection_set(a2_item)
            win._on_filter_selected_crnti()
            _pump_gui_refresh(app)
            assert app.tree.get_children() == ("1", "2")
            win._on_filter_selected_imsi()
            _pump_gui_refresh(app)
            assert app.tree.get_children() == ("1", "2")
            assert app._filter_crnti_var.get() == "17017"
            assert app._filter_imsi_var.get() == "0010100000002010"
        finally:
            win.destroy()

        # 清除过滤恢复全部；切包重置下拉列表与过滤态
        app._clear_table_filters()
        _pump_gui_refresh(app)
        assert app.tree.get_children() == ("0", "1", "2", "3")
        assert app._filter_crnti_var.get() == "全部" and app._filter_imsi_var.get() == "全部"

        monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: str(tmp_path / "next_3b.pcap"))
        app.choose_capture()
        assert app.rows == []
        assert tuple(app._crnti_combo["values"]) == ("全部",)
        assert tuple(app._imsi_combo["values"]) == ("全部",)
        assert app._filter_crnti_var.get() == "全部" and app._filter_imsi_var.get() == "全部"
    finally:
        app._on_close()


PCAP_32UE_15OFF = Path(r"D:\3.0CHANPIN_CESHI\3.2.2\log\AI\32ue_15off\test.pcap")


@pytest.mark.skipif(not (TSHARK_PATH and PCAP_32UE_15OFF.is_file()), reason="缺少 TShark 或 32ue_15off/test.pcap")
def test_v11_32ue_15off_part1_imsi_resolution():
    """v1.1 批次 4：32ue_15off 149 次尝试中 32 成功全含 C-RNTI/IMSI，117 失败经 part1 反查全命中 14 个已知 IMSI。"""
    from access_analysis.correlator import _tmsi_from_rrc_part1
    from project_runtime import DecodeContext

    # 纯函数格式解析与异常输入守卫
    assert _tmsi_from_rrc_part1("000006ffec") == "229366"
    assert _tmsi_from_rrc_part1("00:00:06:ff:ec") == "229366"
    for bad in (None, "", "1234", "000006ffzz", "+00006ffec", "0x000006ffec"):
        assert _tmsi_from_rrc_part1(bad) is None

    ctx = DecodeContext.create(TSHARK_PATH, str(PCAP_32UE_15OFF))
    ext = extract_signaling_events_unified(TSHARK_PATH, str(PCAP_32UE_15OFF), decode_rules=list(ctx.decode_rules))
    meta = CaptureMetadata(
        str(PCAP_32UE_15OFF), len({e.frame for e in ext.events}),
        ext.events[0].epoch_time, ext.events[-1].epoch_time,
        ext.events[-1].epoch_time - ext.events[0].epoch_time,
    )
    rep = analyze_access(ext.events, meta, AnalysisConfig())
    assert rep.total_attempts == 149
    assert rep.success_count == 32
    assert rep.failure_total == 117

    succ = [a for a in rep.access_attempts if a.result == "success"]
    fail = [a for a in rep.access_attempts if a.result == "failure"]
    assert all(a.c_rnti and a.imsi for a in succ)
    succ_imsis = {a.imsi for a in succ}
    assert len(succ_imsis) == 32

    assert all(a.imsi for a in fail)
    fail_imsis = {a.imsi for a in fail}
    assert len(fail_imsis) == 14
    assert fail_imsis <= succ_imsis


def test_v11_backfill_cache_and_decoder_auto_populate(tmp_path, monkeypatch):
    """v1.1 批次 4：共享回填缓存无敏感 NAS 字节/键失效/降级拒存/容量淘汰，及 Decoder 命中缓存秒投屏不弹窗。"""
    import time as _t
    import access_analysis.backfill_cache as bc
    from access_analysis.models import (
        AccessAttempt, AnalysisReport, Confidence, ExtractionDiagnostics, FlowType, FrameOwnership,
    )
    from access_analysis.pdu_unpacker import UNPACKER_VERSION
    from project_runtime import DecodeContext

    fake_pcap = tmp_path / "cached_demo.pcap"
    fake_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x01\x02\x03\x04" * 64)
    cache_root = tmp_path / "access_backfill"

    a1 = AccessAttempt(
        attempt_id="A001", flow_type=FlowType.INITIAL_REGISTRATION, ue_key="RAN=1",
        correlation_confidence=Confidence.HIGH, start_frame=10, end_frame=20,
        start_time=1.0, end_time=1.2, outcome=AttemptOutcome.SUCCESS, result="success",
        c_rnti="17017", imsi="001010000000201",
    )
    rep = AnalysisReport(
        capture=CaptureMetadata(str(fake_pcap), 2, 1.0, 1.2, 0.2),
        access_attempts=[a1], total_attempts=1, success_count=1,
        event_ownership={
            (10, 0): [FrameOwnership("access", "A001", "start", Confidence.HIGH)],
            (20, 0): [FrameOwnership("access", "A001", "success_terminal", Confidence.HIGH)],
        },
        extraction_diagnostics=ExtractionDiagnostics(unpacker_version=UNPACKER_VERSION, unpack_degraded=False),
    )

    ctx = DecodeContext.create("", str(fake_pcap))
    k1 = bc.make_backfill_cache_key(fake_pcap, "TShark 4.6.6", "fp_1", UNPACKER_VERSION, ctx.decode_rules)
    k_ver = bc.make_backfill_cache_key(fake_pcap, "TShark 4.4.0", "fp_1", UNPACKER_VERSION, ctx.decode_rules)
    k_fp = bc.make_backfill_cache_key(fake_pcap, "TShark 4.6.6", "fp_2", UNPACKER_VERSION, ctx.decode_rules)
    k_unp = bc.make_backfill_cache_key(fake_pcap, "TShark 4.6.6", "fp_1", "v2.1", ctx.decode_rules)
    k_rules = bc.make_backfill_cache_key(fake_pcap, "TShark 4.6.6", "fp_1", UNPACKER_VERSION, ("-d", "sctp.port==9999,ngap"))
    assert len({k1, k_ver, k_fp, k_unp, k_rules}) == 5

    payload = bc.build_backfill_payload(rep)
    saved = bc.save_backfill_cache(k1, payload, cache_root=cache_root)
    assert saved is not None and saved.is_file()
    raw_text = saved.read_text(encoding="utf-8")
    for forbidden in ("raw_rows", "dedicatedNAS_Message", "NAS_PDU", "nas_payload"):
        assert forbidden not in raw_text

    loaded = bc.load_backfill_cache(k1, cache_root=cache_root)
    assert loaded is not None and loaded["frames"]["10"]["attempt_id"] == "A001"
    assert bc.load_backfill_cache(k_ver, cache_root=cache_root) is None

    # 降级报告与空报告严禁落盘缓存
    rep_deg = AnalysisReport(
        capture=rep.capture, access_attempts=[a1], total_attempts=1, success_count=1,
        extraction_diagnostics=ExtractionDiagnostics(unpacker_version=UNPACKER_VERSION, unpack_degraded=True),
    )
    assert bc.save_backfill_cache("deg_key", bc.build_backfill_payload(rep_deg), cache_root=cache_root) is None
    assert bc.save_backfill_cache("empty_key", bc.build_backfill_payload(AnalysisReport()), cache_root=cache_root) is None

    # 有界容量淘汰
    for i in range(4):
        _t.sleep(0.01)
        bc.save_backfill_cache(f"evict_{i}", payload, cache_root=cache_root, max_entries=3)
    assert len(list(cache_root.glob("*.json"))) == 3

    # Decoder._show_rows 命中共享缓存：毫秒投屏且不弹出 AccessAnalysisWindow
    gui = _load_gui_module()
    monkeypatch.setattr(bc, "cache_dir", lambda: tmp_path)
    app = gui.Decoder()
    app.withdraw()
    try:
        assert app._auto_correlate_var.get() is True
        popped = []
        monkeypatch.setattr("ui.access_analysis_window.AccessAnalysisWindow", lambda *a, **kw: popped.append(1))
        app.capture.set(str(fake_pcap))
        app.tshark.set("")
        key_gui = app._compute_backfill_key(str(fake_pcap), "")
        assert bc.save_backfill_cache(key_gui, payload) is not None

        app._show_rows([_make_gui_row(10, "RRCSetupRequest"), _make_gui_row(20, "InitialContextSetupResponse")], elapsed=0.1)
        _pump_gui_refresh(app)
        assert popped == []
        assert app.rows[0]["attempt_id"] == "A001" and app.rows[0]["c_rnti"] == "17017" and app.rows[0]["imsi"] == "001010000000201"
        assert "已复用工作台分析缓存" in app.status.get()
        assert tuple(app._crnti_combo["values"]) == ("全部", "17017")
        assert tuple(app._imsi_combo["values"]) == ("全部", "001010000000201")

        monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: str(tmp_path / "other.pcap"))
        app.choose_capture()
        assert app.rows == [] and app._backfill_applied is False
    finally:
        app._on_close()


def test_v11_audit_1_part1_never_overrides_plaintext_or_pollutes_tmsi_map():
    """终审 #1：活动尝试禁止 Part1 赋 IMSI，明文优先覆盖并更新强绑定表；仅在 finalize 对唯一无歧义候选只读补全。"""
    corr = AccessCorrelator(AnalysisConfig())
    corr._tmsi_to_imsi["229366"] = "001010000000201"  # A (229366 == part1 '000006ffec')
    corr._tmsi_to_imsi["229367"] = "001010000000203"  # C (229367 == part1 '000006ffee')

    # 尝试 1：先收 Part1(->A)，再收明文 B，最后 Registration accept 分配新 TMSI 456 → 必须归 B 且 456->B
    e1 = _ev(1, 1.0, ["InitialULRRCMessageTransfer", "RRC Setup Request"],
             protocols=("f1ap", "nr-rrc"), f1_du="1", rrc_init="0x11", rrc_tmsi_part1="000006ffec")
    e2 = _ev(2, 1.1, ["DLRRCMessageTransfer", "RRC Setup"],
             protocols=("f1ap", "nr-rrc"), direction="gNB → UE", f1_cu="10", f1_du="1")
    e3 = _ev(3, 1.2, ["ULRRCMessageTransfer", "RRC Setup Complete", "Registration request"],
             protocols=("f1ap", "nr-rrc", "nas-5gs"), f1_cu="10", f1_du="1", nas_mm=0x41, nas_digest="b" * 32)
    e3 = SignalEvent(**{**e3.__dict__, "imsi": "001010000000202"})
    e4 = _ev(4, 1.25, ["InitialUEMessage", "Registration request"],
             protocols=("ngap", "nas-5gs"), direction="gNB → AMF", ran="10", nas_mm=0x41, nas_digest="b" * 32)
    e5 = _ev(5, 1.3, ["InitialContextSetupRequest", "Registration accept"],
             protocols=("ngap", "nas-5gs"), direction="AMF → gNB", ran="10", amf="20", nas_mm=0x42, nas_tmsi="456")
    e6 = _ev(6, 1.35, ["InitialContextSetupResponse"],
             protocols=("ngap",), direction="gNB → AMF", ran="10", amf="20")

    corr.ingest(e1)
    assert corr._open_attempts and corr._open_attempts[0]._imsi == ""
    for ev in (e2, e3, e4, e5, e6):
        corr.ingest(ev)

    # 尝试 2：无明文 IMSI、仅唯一 Part1('000006ffec'->A) 的失败重试 → finalize 补全为 A，且不写回 _tmsi_to_imsi
    f1 = _ev(10, 5.0, ["InitialULRRCMessageTransfer", "RRC Setup Request"],
             protocols=("f1ap", "nr-rrc"), f1_du="2", rrc_init="0x22", rrc_tmsi_part1="000006ffec")
    f2 = _ev(11, 5.1, ["DLRRCMessageTransfer", "RRC Setup"],
             protocols=("f1ap", "nr-rrc"), direction="gNB → UE", f1_cu="11", f1_du="2")
    corr.ingest(f1)
    corr.ingest(f2)

    # 尝试 3：携带两个冲突 Part1(->A 与 ->C) 的无明文尝试 → finalize 留空不盲猜
    g1 = _ev(20, 12.0, ["InitialULRRCMessageTransfer", "RRC Setup Request"],
             protocols=("f1ap", "nr-rrc"), f1_du="3", rrc_init="0x33", rrc_tmsi_part1="000006ffec")
    g2 = _ev(21, 12.1, ["DLRRCMessageTransfer", "RRC Setup"],
             protocols=("f1ap", "nr-rrc"), direction="gNB → UE", f1_cu="12", f1_du="3", rrc_tmsi_part1="000006ffee")
    corr.ingest(g1)
    corr.ingest(g2)

    before_keys = set(corr._tmsi_to_imsi.keys())
    corr.finalize(CaptureMetadata("synthetic.pcap", 21, 1.0, 25.0, 24.0))
    atts = corr.completed_access_attempts
    assert len(atts) == 3
    assert atts[0].imsi == "001010000000202"
    assert corr._tmsi_to_imsi["456"] == "001010000000202"
    assert atts[1].imsi == "001010000000201"
    assert atts[2].imsi == ""
    assert set(corr._tmsi_to_imsi.keys()) == before_keys


def test_v11_audit_5_readonly_cap_entry_and_source_path_mismatch_guard(tmp_path, monkeypatch):
    """终审 #5：抓包路径框只读；解码 A 返回时若当前路径已切为 B，严禁查询 B 缓存或将 B 身份回填到 A 行。"""
    import access_analysis.backfill_cache as bc
    from access_analysis.models import (
        AccessAttempt, AnalysisReport, Confidence, ExtractionDiagnostics, FlowType, FrameOwnership,
    )
    from access_analysis.pdu_unpacker import UNPACKER_VERSION

    cap_a = tmp_path / "cap_a.pcap"
    cap_b = tmp_path / "cap_b.pcap"
    cap_a.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\xaa" * 64)
    cap_b.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\xbb" * 64)

    gui = _load_gui_module()
    monkeypatch.setattr(bc, "cache_dir", lambda: tmp_path)
    app = gui.Decoder()
    app.withdraw()
    try:
        assert str(app._cap_entry.cget("state")) == "readonly"
        app.tshark.set("")

        # 为 cap_b 预写共享缓存
        b_att = AccessAttempt(
            attempt_id="A999", flow_type=FlowType.INITIAL_REGISTRATION, ue_key="RAN=9",
            correlation_confidence=Confidence.HIGH, start_frame=10, end_frame=10,
            start_time=1.0, end_time=1.1, outcome=AttemptOutcome.SUCCESS, result="success",
            c_rnti="17999", imsi="001010000000999",
        )
        rep_b = AnalysisReport(
            capture=CaptureMetadata(str(cap_b), 1, 1.0, 1.1, 0.1),
            access_attempts=[b_att], total_attempts=1, success_count=1,
            event_ownership={(10, 0): [FrameOwnership("access", "A999", "start", Confidence.HIGH)]},
            extraction_diagnostics=ExtractionDiagnostics(unpacker_version=UNPACKER_VERSION, unpack_degraded=False),
        )
        key_b = app._compute_backfill_key(str(cap_b), "")
        assert bc.save_backfill_cache(key_b, bc.build_backfill_payload(rep_b)) is not None

        # 模拟解码 A 进行中 self.capture 被直接替换为 B，A 返回的 _show_rows 必须丢弃
        started = []
        monkeypatch.setattr(app, "_start_access_analysis", lambda *a, **kw: started.append((a, kw)))
        app.capture.set(str(cap_b))
        app._show_rows([_make_gui_row(10, "RRCSetupRequest")], source_cap=str(cap_a), decode_gen=app._decode_generation)
        assert app.rows == []
        assert started == []

        # 已加载 A 行时，若旧分析回调携带 B 路径，绝不回填到 A 行
        app.capture.set(str(cap_a))
        app._show_rows([_make_gui_row(10, "RRCSetupRequest")], source_cap=str(cap_a), decode_gen=app._decode_generation)
        _pump_gui_refresh(app)
        app._analysis_running = True
        app._analysis_generation += 1
        app._access_analysis_result(
            rep_b, app._analysis_generation, "", open_window=False,
            expected_cap=str(cap_b), expected_decode_gen=app._decode_generation,
        )
        assert app.rows[0]["attempt_id"] == "" and app.rows[0]["imsi"] == ""
    finally:
        app._on_close()


def test_v11_audit_6_redecode_during_silent_auto_correlate_resets_running_flag(tmp_path, monkeypatch):
    """终审 #6：静默后台关联运行期间再次点击解码，必须释放 _analysis_running 与协调器，后续可正常发起新分析。"""
    cap_a = tmp_path / "redec_a.pcap"
    fake_ts = tmp_path / "tshark.exe"
    cap_a.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x11" * 64)
    fake_ts.write_bytes(b"exe")

    gui = _load_gui_module()
    app = gui.Decoder()
    app.withdraw()
    try:
        spawned: list[tuple] = []

        class _FrozenThread:
            def __init__(self, target=None, args=(), kwargs=None, daemon=None):
                self._entry = (target, args, kwargs or {})
            def start(self):
                spawned.append(self._entry)

        monkeypatch.setattr(gui.threading, "Thread", _FrozenThread)
        app.capture.set(str(cap_a))
        app.tshark.set(str(fake_ts))
        app._show_rows([_make_gui_row(10, "RRCSetupRequest")], source_cap=str(cap_a), decode_gen=app._decode_generation)
        _pump_gui_refresh(app)

        # 启动静默后台关联（线程被冻结以固定顺序）
        app._start_access_analysis(open_window=False)
        old_gen = app._analysis_generation
        assert app._analysis_running is True
        assert app._task_coordinator.analysis_running is True
        assert str(app.run_button.cget("state")) == "normal"

        # 静默关联尚未结束时再次触发解码
        app.run_analysis()
        assert app._analysis_generation > old_gen
        assert app._analysis_running is False
        assert app._task_coordinator.analysis_running is False

        # 旧静默回调延迟抵达被安全丢弃
        app._access_analysis_result(None, old_gen, "stale", open_window=False)
        assert app._analysis_running is False

        # 新包加载完成后：1) 后台静默自动关联能正常启动（未被旧 _analysis_running 卡死）
        before_show = len(spawned)
        app._show_rows([_make_gui_row(20, "InitialUEMessage")], source_cap=str(cap_a), decode_gen=app._decode_generation)
        _pump_gui_refresh(app)
        assert len(spawned) == before_show + 1
        assert app._analysis_running is True
        assert app._analysis_open_window is False
        # 2) 在静默自动关联进行中手动点击「接入流程分析」会升级为完成后弹窗
        app._run_access_analysis()
        assert app._analysis_open_window is True
        # 3) 静默关联收尾后，手动点击「接入流程分析」能正常启动新分析任务
        app._analysis_done(app._analysis_generation)
        assert app._analysis_running is False
        before_manual = len(spawned)
        app._run_access_analysis()
        assert len(spawned) == before_manual + 1
        assert app._analysis_running is True
        assert app._analysis_open_window is True
    finally:
        app._on_close()





