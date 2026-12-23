"""Phase C 集成测试：工作台 signaling_adapter 与 cpcs_cdl 多用户拆包链路联调。"""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from analyzers import signaling_adapter
from core.correlator import build_evidence_pack
from core.schemas import Severity

LOAD = Path(r"D:\3.0CHANPIN_CESHI\3.2.2\log\AI\128ue")
UPSTREAM = Path(__file__).resolve().parents[2] / "cpcs_cdl"


def _import_upstream_models():
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(UPSTREAM))
    try:
        from access_analysis import event_extractor
        from access_analysis.analyzer import analyze_access
        from access_analysis.event_extractor import ExtractionResult
        from access_analysis.models import (
            AnalysisConfig, CaptureMetadata, ExtractionDiagnostics, SignalEvent,
        )
        from project_runtime import find_tshark
        return (event_extractor, analyze_access, AnalysisConfig, CaptureMetadata,
                ExtractionDiagnostics, SignalEvent, ExtractionResult, find_tshark)
    finally:
        sys.path.pop(0)
        sys.dont_write_bytecode = previous


def _mk_signal_event(SignalEvent, frame, sub_index, epoch, info, *,
                     protocols=("ngap",), message_types=(), ran=None, amf=None,
                     unpack_state="single_pdu", nas_5gmm_cause=None):
    return SignalEvent(
        frame=frame, epoch_time=epoch, display_time="",
        protocols=protocols, message_types=message_types, direction="AMF → gNB",
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        sctp_src_port=38412, sctp_dst_port=38412,
        sctp_assoc_index=1, sctp_data_stream_id=0,
        f1_cu_ue_id=None, f1_du_ue_id=None,
        ran_ue_ngap_id=ran, amf_ue_ngap_id=amf,
        rrc_initial_ue_id=None, rrc_transaction_id=None,
        nas_5g_tmsi=None, nas_mm_type=None, nas_sm_type=None,
        nas_5gmm_cause=nas_5gmm_cause, nas_5gsm_cause=None,
        pdu_session_id=None, dnn=None, s_nssai_sst=None, s_nssai_sd=None,
        ssc_mode=None, info=info, sub_index=sub_index, unpack_state=unpack_state,
    )


def test_unpacked_same_frame_multi_release_and_noise_coexistence(monkeypatch):
    """场景 1：同帧已拆多释放（去重物理帧、递增 release_index、保留 sub_index）与 MR/Paging 共存防误杀。"""
    (event_extractor, _, _, _, ExtractionDiagnostics, SignalEvent,
     ExtractionResult, _) = _import_upstream_models()

    base = 1774600000.0
    events = [
        _mk_signal_event(
            SignalEvent, 8135, 0, base + 0.1, "Measurement Report",
            protocols=("f1ap", "nr-rrc"), message_types=("Measurement Report",),
        ),
        _mk_signal_event(
            SignalEvent, 8136, 0, base + 1.0, "UEContextReleaseCommand, [Cause: Nas=deregister]",
            message_types=("UEContextReleaseCommand",), ran="5", amf="105",
            unpack_state="unpacked_ok",
        ),
        _mk_signal_event(
            SignalEvent, 8136, 1, base + 1.0, "UEContextReleaseCommand, [Cause: Nas=deregister]",
            message_types=("UEContextReleaseCommand",), ran="6", amf="106",
            unpack_state="unpacked_ok",
        ),
        _mk_signal_event(
            SignalEvent, 8136, 2, base + 1.0, "UEContextReleaseCommand, [Cause: Nas=deregister]",
            message_types=("UEContextReleaseCommand",), ran="7", amf="107",
            unpack_state="unpacked_ok",
        ),
        _mk_signal_event(
            SignalEvent, 8137, 0, base + 2.0, "Paging, Registration reject",
            message_types=("Paging", "Registration reject"), ran="8",
            nas_5gmm_cause=7,
        ),
        _mk_signal_event(
            SignalEvent, 8138, 0, base + 3.0,
            "Measurement Report, UEContextReleaseCommand [Cause: RadioNetwork=user-inactivity]",
            message_types=("Measurement Report", "UEContextReleaseCommand"), ran="9",
        ),
    ]
    diag = ExtractionDiagnostics(
        raw_row_count=4, event_count=6,
        candidate_multi_pdu_frames=1, unpacked_ok_frames=1, unpacked_failed_frames=0,
    )
    fake_ext = ExtractionResult(
        events=events, raw_rows=[], diagnostics=diag,
        pass1_returncode=0, pass2_returncode=0, warnings=[],
    )

    monkeypatch.syspath_prepend(str(UPSTREAM))
    import project_runtime
    monkeypatch.setattr(project_runtime, "find_tshark", lambda: "tshark.exe")

    class FakeCaps:
        is_ready = True
        missing_required_fields = ()

        def __init__(self, _path):
            pass

    monkeypatch.setattr(event_extractor, "TSharkCapabilities", FakeCaps)
    monkeypatch.setattr(event_extractor, "extract_signaling_events_unified", lambda *a, **kw: fake_ext)

    r = signaling_adapter.analyze_signaling_pcap("unpacked_multi_release.pcap")
    s = r.summary_metrics
    assert r.status == "ok"
    assert s["total_frames"] == 4
    assert s["key_frames"] == 3
    assert s["sub_event_count"] == 6
    assert s["unpacked_ok_frames"] == 1 and s["unpacked_failed_frames"] == 0
    assert s["reliability_status"] == "exact"
    assert s["concurrent_packing_detected"] is False
    assert s["release_count"] == 4
    assert s["release_causes"] == {"Nas=deregister": 3, "RadioNetwork=user-inactivity": 1}
    assert s["explicit_reject_count"] == 1

    f8136 = [a for a in s["releases"] if a["frames"] == [8136]]
    assert [a["ran_ue_ngap_id"] for a in f8136] == [5, 6, 7]
    assert [a["release_index"] for a in f8136] == [1, 2, 3]
    assert [a["sub_index"] for a in f8136] == [0, 1, 2]
    assert any(a["frames"] == [8138] and a["cause"] == "RadioNetwork=user-inactivity" for a in s["releases"])


def test_partial_degraded_mixed_capture_isolates_audit_and_keeps_reliable_failures(monkeypatch):
    """场景 2：同包混合降级 —— 受污染失败仅存 access_failure_audit，可靠超时/拒绝保留 WARN 并进摘要。"""
    (_, _, _, _, ExtractionDiagnostics, SignalEvent, _, _) = _import_upstream_models()
    base = 1774600000.0
    flow = SimpleNamespace(value="注册")

    failed_mixed = _mk_signal_event(
        SignalEvent, 15, 0, base + 10.5,
        "DownlinkNASTransport, DownlinkNASTransport",
        message_types=("DownlinkNASTransport",), ran="1,99",
        unpack_state="unpack_failed_mixed",
    )
    e_ue1_start = _mk_signal_event(
        SignalEvent, 10, 0, base + 10.0, "InitialUEMessage, Registration request",
        message_types=("InitialUEMessage",), ran="1",
    )
    e_ue2_rej = _mk_signal_event(
        SignalEvent, 20, 0, base + 12.0, "DownlinkNASTransport, Registration reject",
        message_types=("DownlinkNASTransport", "Registration reject"), ran="2",
        nas_5gmm_cause=7,
    )
    e_ue3_start = _mk_signal_event(
        SignalEvent, 12, 0, base + 10.2, "InitialUEMessage, Registration request",
        message_types=("InitialUEMessage",), ran="3",
    )

    a1_contaminated = SimpleNamespace(
        attempt_id="A001", result="failure", flow_type=flow,
        failure_category="timeout", failure_subtype="nas_timeout",
        start_frame=10, end_frame=30, failure_frame=30,
        start_time=base + 10.0, end_time=base + 25.0, failure_time=base + 25.0,
        ue_key="RAN=1", evidence_frames=[10, 30], associated_events=[e_ue1_start],
    )
    a2_reject = SimpleNamespace(
        attempt_id="A002", result="failure", flow_type=flow,
        failure_category="reject", failure_subtype="registration_reject",
        start_frame=18, end_frame=20, failure_frame=20,
        start_time=base + 11.0, end_time=base + 12.0, failure_time=base + 12.0,
        ue_key="RAN=2", evidence_frames=[18, 20], associated_events=[e_ue2_rej],
    )
    a3_clean_timeout = SimpleNamespace(
        attempt_id="A003", result="failure", flow_type=flow,
        failure_category="timeout", failure_subtype="nas_timeout",
        start_frame=12, end_frame=35, failure_frame=35,
        start_time=base + 10.2, end_time=base + 26.0, failure_time=base + 26.0,
        ue_key="RAN=3", evidence_frames=[12, 35], associated_events=[e_ue3_start],
    )
    diag = ExtractionDiagnostics(
        raw_row_count=50, event_count=55,
        candidate_multi_pdu_frames=3, unpacked_ok_frames=2, unpacked_failed_frames=1,
        unpacked_failed_frame_numbers=[15],
    )
    report = SimpleNamespace(
        total_attempts=10, success_count=7, failure_total=3, unclassified_count=0,
        pdu_established_count=7, pdu_rejected_count=0,
        access_attempts=[a1_contaminated, a2_reject, a3_clean_timeout],
        extraction_diagnostics=diag,
        bridge_unresolved_count=0, bridge_ambiguous_count=0, event_ownership={},
    )
    events = [e_ue1_start, e_ue3_start, failed_mixed, e_ue2_rej]

    monkeypatch.setattr(signaling_adapter, "_query", lambda _res: (report, events, 50))
    r = signaling_adapter.analyze_signaling_pcap("mixed_partial.pcap")
    s = r.summary_metrics

    assert r.status == "ok"
    assert s["reliability_status"] == "partial_degraded"
    assert s["concurrent_packing_detected"] is False
    assert s["unpacked_failed_frames"] == 1 and s["unpacked_ok_frames"] == 2

    # 受污染的 A001 仅存 summary_metrics["access_failure_audit"]，严禁进入 evidences
    assert [a["attempt_id"] for a in s["access_failure_audit"]] == ["A001"]
    assert s["access_failure_audit"][0]["frame"] == 30
    fail_evs = [e for e in r.evidences if e.category == "access_failure"]
    assert [e.metrics["attempt_id"] for e in fail_evs] == ["A002", "A003"]
    assert all(e.severity == Severity.WARN for e in fail_evs)
    assert r.evidences[0].category == "access_summary"
    assert r.evidences[0].severity == Severity.WARN
    assert "可信失败 2 次" in r.evidences[0].summary and "1 次受局部拆包降级影响已转入审计" in r.evidences[0].summary

    # 经 core.correlator 打包后：可靠失败进 prompt_digest，受污染失败不进 evidences 也不进摘要
    pack = build_evidence_pack([r])
    assert all(e.metrics.get("attempt_id") != "A001" for e in pack.evidences)
    assert "帧 20" in pack.prompt_digest and "5GMM=7" in pack.prompt_digest
    assert "帧 35" in pack.prompt_digest
    assert "帧 30" not in pack.prompt_digest

    # 子场景：若仅有受污染失败而无任何可靠失败或显式拒绝，access_summary 保持 INFO 且 evidences 无 access_failure
    report_only_contaminated = SimpleNamespace(
        total_attempts=8, success_count=7, failure_total=1, unclassified_count=0,
        pdu_established_count=7, pdu_rejected_count=0,
        access_attempts=[a1_contaminated],
        extraction_diagnostics=diag,
        bridge_unresolved_count=0, bridge_ambiguous_count=0, event_ownership={},
    )
    monkeypatch.setattr(signaling_adapter, "_query", lambda _res: (report_only_contaminated, [e_ue1_start, failed_mixed], 50))
    r2 = signaling_adapter.analyze_signaling_pcap("only_contaminated.pcap")
    assert r2.summary_metrics["reliability_status"] == "partial_degraded"
    assert [a["attempt_id"] for a in r2.summary_metrics["access_failure_audit"]] == ["A001"]
    assert not [e for e in r2.evidences if e.category == "access_failure"]
    assert r2.evidences[0].severity == Severity.INFO
    assert "帧 30" not in build_evidence_pack([r2]).prompt_digest


@pytest.mark.skipif(not (LOAD / "test.pcap").is_file(), reason="缺少 128ue/test.pcap 真机样本")
def test_real_128ue_end_to_end_workbench_and_upstream_parity():
    """场景 3：128ue/test.pcap 工作台端到端核验 + 与上游 cpcs_cdl 输出完全一致。"""
    pcap = LOAD / "test.pcap"
    r = signaling_adapter.analyze_signaling_pcap(pcap)
    s = r.summary_metrics

    assert r.status == "ok"
    assert any("截断" in w and "14" in w for w in r.warnings)
    assert s["total_frames"] == 36785
    assert s["sub_event_count"] == 38019
    assert s["unpacked_ok_frames"] == 648
    assert s["unpacked_failed_frames"] == 0
    assert s["reliability_status"] == "exact"
    assert s["concurrent_packing_detected"] is False
    assert s["total_attempts"] == 640
    assert s["success_count"] == 640
    assert s["failure_total"] == 0
    assert s["pdu_established"] == 640
    assert s["access_failure_audit"] == []
    assert s["release_causes"]["Nas=deregister"] == 512

    f8136 = [a for a in s["releases"] if a["frames"] == [8136]]
    assert [a["ran_ue_ngap_id"] for a in f8136] == [5, 6, 7]
    assert [a["release_index"] for a in f8136] == [1, 2, 3]
    assert r.evidences[0].severity == Severity.INFO

    # 与上游 cpcs_cdl 直调口径完全一致
    (event_extractor, analyze_access, AnalysisConfig, CaptureMetadata,
     _, _, _, find_tshark) = _import_upstream_models()
    tshark = find_tshark()
    caps = event_extractor.TSharkCapabilities(tshark)
    ext = event_extractor.extract_signaling_events_unified(tshark, str(pcap), capabilities=caps)
    first = min(e.epoch_time for e in ext.events)
    last = max(e.epoch_time for e in ext.events)
    up_report = analyze_access(
        ext.events, CaptureMetadata(str(pcap), len({e.frame for e in ext.events}), first, last, last - first),
        AnalysisConfig(),
    )
    assert s["total_attempts"] == up_report.total_attempts
    assert s["success_count"] == up_report.success_count
    assert s["failure_total"] == up_report.failure_total
    assert s["pdu_established"] == up_report.pdu_established_count
    assert s["pdu_rejected"] == up_report.pdu_rejected_count
    assert s["unclassified_count"] == up_report.unclassified_count

    pack = build_evidence_pack([r])
    assert not [e for e in pack.evidences if e.category == "access_failure"]


def test_legacy_three_tuple_unpacked_fixture_fallback(monkeypatch):
    """场景 4：旧 3 元组未拆夹具回退兼容 —— 保留 untrusted 与并发失真安全阀。"""
    event = SimpleNamespace(
        frame=10, epoch_time=1774600000.0,
        f1_cu_ue_id=None, f1_du_ue_id=None, ran_ue_ngap_id="1,2", amf_ue_ngap_id=None,
        info="UEContextReleaseCommand [Cause: Nas=deregister], UEContextReleaseCommand [Cause: Nas=deregister]",
    )
    flow = SimpleNamespace(value="注册")
    failed = [
        SimpleNamespace(
            attempt_id=f"A00{i}", result="failure", failure_frame=i, start_frame=i,
            failure_time=1774600000.0 + i, flow_type=flow, failure_category="timeout",
            ue_key=f"UE{i}", associated_events=[],
        )
        for i in (1, 2)
    ]
    report = SimpleNamespace(
        total_attempts=10, success_count=8, failure_total=2, unclassified_count=0,
        pdu_established_count=8, pdu_rejected_count=0, access_attempts=failed,
    )
    monkeypatch.setattr(signaling_adapter, "_query", lambda _res: (report, [event], 1))

    r = signaling_adapter.analyze_signaling_pcap("legacy_packed.pcap")
    s = r.summary_metrics
    assert r.status == "ok"
    assert s["reliability_status"] == "untrusted"
    assert s["concurrent_packing_detected"] is True
    assert s["access_failure_audit"] == []
    assert "请勿作为真实失败率" in r.evidences[0].summary
    assert r.evidences[0].severity == Severity.INFO
    assert len([e for e in r.evidences if e.category == "access_failure"]) == 2
    assert all(e.severity == Severity.INFO for e in r.evidences)
    assert "接入失败" not in build_evidence_pack([r]).prompt_digest


def test_real_analyze_access_explicit_reject_preserves_protocol_cause_in_digest(monkeypatch):
    """回归 #3：真实 analyze_access 产出的显式拒绝（终结帧不在 associated_events 内）在工作台与摘要中完整保留 5GMM=7。"""
    (_, analyze_access, AnalysisConfig, CaptureMetadata,
     ExtractionDiagnostics, SignalEvent, _, _) = _import_upstream_models()

    base = 1774600000.0
    nas_dig = "a" * 32

    def _ev(frame, sub_idx, dt, protocols, msgs, direction, info, **kw):
        return SignalEvent(
            frame=frame, epoch_time=base + dt, display_time="",
            protocols=protocols, message_types=msgs, direction=direction,
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            sctp_src_port=38412, sctp_dst_port=38412,
            sctp_assoc_index=1, sctp_data_stream_id=0,
            f1_cu_ue_id=kw.get("cu"), f1_du_ue_id=kw.get("du"),
            ran_ue_ngap_id=kw.get("ran"), amf_ue_ngap_id=kw.get("amf"),
            rrc_initial_ue_id=kw.get("rrc_init"), rrc_transaction_id=None,
            nas_5g_tmsi=None, nas_mm_type=kw.get("nas_mm"), nas_sm_type=None,
            nas_5gmm_cause=kw.get("gmm_cause"), nas_5gsm_cause=None,
            pdu_session_id=None, dnn=None, s_nssai_sst=None, s_nssai_sd=None,
            ssc_mode=None, info=info, sub_index=sub_idx,
            nas_payload_digest=kw.get("nas_digest"),
            unpack_state=kw.get("unpack_state", "single_pdu"),
        )

    events = [
        _ev(1, 0, 0.0, ("f1ap", "nr-rrc"), ("InitialULRRCMessageTransfer", "RRC Setup Request"),
            "UE → gNB", "InitialULRRCMessageTransfer, RRC Setup Request", du="10", rrc_init="0xabcd"),
        _ev(2, 0, 0.02, ("f1ap", "nr-rrc"), ("DLRRCMessageTransfer", "RRC Setup"),
            "gNB → UE", "DLRRCMessageTransfer, RRC Setup", cu="20", du="10"),
        _ev(3, 0, 0.05, ("f1ap", "nr-rrc", "nas-5gs"),
            ("ULRRCMessageTransfer", "RRC Setup Complete", "Registration request"),
            "UE → gNB", "ULRRCMessageTransfer, RRC Setup Complete, Registration request",
            cu="20", du="10", nas_mm=0x41, nas_digest=nas_dig),
        _ev(4, 0, 0.06, ("ngap", "nas-5gs"), ("InitialUEMessage", "Registration request"),
            "gNB → AMF", "InitialUEMessage, Registration request",
            ran="11", nas_mm=0x41, nas_digest=nas_dig),
        # 同物理帧 5 的无关前置子事件 (5, 0) + 真正显式拒绝子事件 (5, 1)
        _ev(5, 0, 0.10, ("ngap",), ("DownlinkNASTransport",),
            "AMF → gNB", "DownlinkNASTransport", ran="99", amf="199", unpack_state="unpacked_ok"),
        _ev(5, 1, 0.10, ("ngap", "nas-5gs"), ("DownlinkNASTransport", "Registration reject"),
            "AMF → gNB", "DownlinkNASTransport, Registration reject",
            ran="11", amf="22", nas_mm=0x44, gmm_cause=7, unpack_state="unpacked_ok"),
    ]
    report = analyze_access(
        events, CaptureMetadata("real_reject.pcap", 5, base, base + 0.10, 0.10), AnalysisConfig(),
    )
    report.extraction_diagnostics = ExtractionDiagnostics(
        raw_row_count=5, event_count=6,
        candidate_multi_pdu_frames=1, unpacked_ok_frames=1, unpacked_failed_frames=0,
    )
    # 确认复现真实状态机结构：终结帧 5 不在 associated_events 中，由 access_terminal_event_key=(5, 1) 精确定位
    assert report.failure_total == 1
    att = report.access_attempts[0]
    assert att.failure_frame == 5
    assert att.access_terminal_event_key == (5, 1)
    assert all(e.frame != 5 for e in att.associated_events)

    monkeypatch.setattr(signaling_adapter, "_query", lambda _res: (report, events, 5))
    r = signaling_adapter.analyze_signaling_pcap("real_reject.pcap")
    fail_evs = [e for e in r.evidences if e.category == "access_failure"]
    assert len(fail_evs) == 1
    assert fail_evs[0].severity == Severity.WARN
    assert fail_evs[0].metrics["cause"] == "5GMM=7"
    assert "5GMM=7" in fail_evs[0].summary

    pack = build_evidence_pack([r])
    assert "5GMM=7" in pack.prompt_digest


@pytest.mark.skipif(not (LOAD / "test.pcap").is_file(), reason="缺少 128ue 真机样本")
def test_128ue_time_span_phy_isolation_and_du_alignment():
    """P0 + P1-1 真机回归：128ue 信令起始时间为 2026-12-21，与 2026-04 PHY 严格隔离，且与 DU 对齐 UE 1 为预期正常注销。"""
    from analyzers.du_drop_analyzer import analyze_du_logs
    from core.schemas import EvidenceItem, ModuleResult, SourceType

    sig = signaling_adapter.analyze_signaling_pcap(LOAD / "test.pcap")
    assert sig.status == "ok"
    assert sig.time_start_utc and sig.time_start_utc.startswith("2026-12-21")
    assert sig.time_end_utc and sig.time_end_utc.startswith("2026-12-21")

    du_files = sorted(LOAD.glob("gnb_du_*.yzb.log"))
    du = analyze_du_logs(du_files)
    assert du.status == "ok"

    phy_stamp = "2026-04-22T07:35:47Z"
    phy = ModuleResult(
        SourceType.PHY_FREQOFFSET, "phy_202604.ptr.log",
        time_start_utc=phy_stamp, time_end_utc="2026-04-22T07:45:47Z",
        evidences=[EvidenceItem("", SourceType.PHY_FREQOFFSET, Severity.CRITICAL,
                                "phy_freqoffset", phy_stamp, None, "1D1S3U 频偏超标", {})],
    )
    pack = build_evidence_pack([sig, du, phy])
    joint, = [g for g in pack.groups if g.is_joint]
    assert len(pack.groups) == 2
    assert sorted(joint.sources) == ["DU_DEBUG", "SIGNALING"]
    assert "PHY_FREQOFFSET" not in joint.sources
    assert any(
        "UE 1（RNTI 17018）" in f and "注销" in f and "预期正常释放" in f
        for f in joint.rule_preliminary_findings
    )


def test_correlator_align_full_releases_lookup_beyond_top5_and_namespace_guard():
    """P1-1 回归：Top-5 折叠后反查全量 releases 可对齐第 9 号 UE，且不凭单独 ran_ue_ngap_id 跨命名空间误关联。"""
    import re
    from core.schemas import EvidenceItem, ModuleResult, SourceType, compact_evidences_by_category

    t = "2026-12-21T02:20:00Z"
    sig_details, sig_releases = [], []
    for uid in range(10):
        aid = f"A{uid + 1:03d}"
        f1_refs = dict(file="test.pcap", frames=[100 + uid], cu_ue_id=uid, release_index=1)
        sig_releases.append(dict(f1_refs, message="UEContextReleaseCommand", cause=None, attempt_id=aid, timestamp_utc=t))
        sig_details.append(EvidenceItem(
            "", SourceType.SIGNALING, Severity.INFO, "ue_release", t, None,
            f"帧 {100 + uid} UEContextReleaseCommand，原因 未携带", f1_refs,
            dict(cause=None, attempt_id=aid), scope="single_ue",
        ))
        ng_refs = dict(file="test.pcap", frames=[200 + uid], ran_ue_ngap_id=uid, release_index=1)
        sig_releases.append(dict(ng_refs, message="UEContextReleaseCommand", cause="Nas=deregister", attempt_id=aid, timestamp_utc=t))
    # 仅有 NGAP ran_ue_ngap_id=99，无同 UE 的 F1AP cu_ue_id / CU ue_id
    sig_releases.append(dict(
        file="test.pcap", frames=[399], ran_ue_ngap_id=99, release_index=1,
        message="UEContextReleaseCommand", cause="Nas=deregister", attempt_id="A099", timestamp_utc=t,
    ))
    sig = ModuleResult(
        SourceType.SIGNALING, "many.pcap", time_start_utc=t, time_end_utc=t,
        evidences=compact_evidences_by_category(sig_details, 5),
        summary_metrics=dict(releases=sig_releases),
    )
    du = ModuleResult(
        SourceType.DU_DEBUG, "du.log", time_start_utc=t, time_end_utc=t,
        evidences=[
            EvidenceItem("", SourceType.DU_DEBUG, Severity.NORMAL, "ue_release", t, None,
                         "RNTI 17099 正常释放", dict(rnti=17099, cu_ue_id=9, lines=[500]), {}, scope="single_ue"),
            EvidenceItem("", SourceType.DU_DEBUG, Severity.NORMAL, "ue_release", t, None,
                         "RNTI 17199 正常释放", dict(rnti=17199, cu_ue_id=99, lines=[600]), {}, scope="single_ue"),
        ],
    )
    pack = build_evidence_pack([sig, du])
    joint, = [g for g in pack.groups if g.is_joint]
    ue9_rules = [f for f in joint.rule_preliminary_findings if "UE 9（RNTI 17099）" in f]
    assert len(ue9_rules) == 1
    assert "预期正常释放" in ue9_rules[0] and "注销" in ue9_rules[0]
    known_ids = {e.evidence_id for e in pack.evidences}
    assert set(re.findall(r"\[(E\d+)\]", ue9_rules[0])) <= known_ids
    assert any(e.refs.get("rnti") == 17099 and e.metrics.get("expected_release") for e in pack.evidences)
    assert not any("UE 99（RNTI 17199）" in f for f in joint.rule_preliminary_findings)


@pytest.mark.parametrize("folded", [False, True])
@pytest.mark.parametrize("f1_aid,ng_aid", [("A001", "A002"), (None, None)])
def test_correlator_rejects_same_number_different_ue_cross_namespace(folded, f1_aid, ng_aid):
    """P1 A 反例：可见明细与 Top-5 折叠两条路径下，同号异 UE（不同 attempt_id 或无 attempt_id）绝不串注销原因。"""
    from core.schemas import EvidenceItem, ModuleResult, SourceType, compact_evidences_by_category

    t0 = "2026-12-21T02:20:00Z"
    t1 = "2026-12-21T02:20:01Z"
    details, releases = [], []
    if folded:
        for i in range(5):
            r = dict(file="x.pcap", frames=[10 + i], cu_ue_id=50 + i, release_index=1)
            m = dict(message="UEContextReleaseCommand", cause=None, attempt_id=f"A05{i}")
            releases.append(dict(r, **m, timestamp_utc=t0))
            details.append(EvidenceItem("", SourceType.SIGNALING, Severity.INFO, "ue_release",
                                        t0, None, f"帧 {10 + i} UEContextReleaseCommand，原因 未携带", r, m, scope="single_ue"))
    f1_refs = dict(file="x.pcap", frames=[101], cu_ue_id=1, release_index=1)
    f1_m = dict(message="UEContextReleaseCommand", cause=None, attempt_id=f1_aid)
    ng_refs = dict(file="x.pcap", frames=[202], ran_ue_ngap_id=1, release_index=1)
    ng_m = dict(message="UEContextReleaseCommand", cause="Nas=deregister", attempt_id=ng_aid)
    releases.extend([dict(f1_refs, **f1_m, timestamp_utc=t0), dict(ng_refs, **ng_m, timestamp_utc=t1)])
    details.extend([
        EvidenceItem("", SourceType.SIGNALING, Severity.INFO, "ue_release", t0, None,
                     "帧 101 UEContextReleaseCommand，原因 未携带", f1_refs, f1_m, scope="single_ue"),
        EvidenceItem("", SourceType.SIGNALING, Severity.INFO, "ue_release", t1, None,
                     "帧 202 UEContextReleaseCommand，原因 Nas=deregister", ng_refs, ng_m, scope="single_ue"),
    ])
    sig = ModuleResult(
        SourceType.SIGNALING, "x.pcap", time_start_utc=t0, time_end_utc=t1,
        evidences=compact_evidences_by_category(details, 5),
        summary_metrics=dict(releases=releases),
    )
    du = ModuleResult(
        SourceType.DU_DEBUG, "du.log", time_start_utc=t0, time_end_utc=t1,
        evidences=[EvidenceItem("", SourceType.DU_DEBUG, Severity.NORMAL, "ue_release", t0, None,
                                "RNTI 17001 正常释放", dict(rnti=17001, cu_ue_id=1, lines=[100]), {}, scope="single_ue")],
    )
    pack = build_evidence_pack([sig, du])
    joint, = [g for g in pack.groups if g.is_joint]
    ue1_rules = [f for f in joint.rule_preliminary_findings if "UE 1（RNTI 17001）" in f]
    assert len(ue1_rules) == 1
    assert "主动发起注销" not in ue1_rules[0]
    assert "现有数据不足以确定是否异常掉线" in ue1_rules[0]
    assert not any(e.refs.get("rnti") == 17001 and e.metrics.get("expected_release") for e in pack.evidences)
    assert "主动发起注销" not in pack.prompt_digest


@pytest.mark.parametrize("folded", [False, True])
def test_correlator_accepts_same_attempt_cross_id_bridged_release(folded):
    """P1 A 正例：同 attempt_id 桥接证实同 UE 时，即使 cu_ue_id(1) != ran_ue_ngap_id(77) 也能准确采纳注销原因。"""
    from core.schemas import EvidenceItem, ModuleResult, SourceType, compact_evidences_by_category

    t0 = "2026-12-21T02:20:00Z"
    t1 = "2026-12-21T02:20:01Z"
    details, releases = [], []
    if folded:
        for i in range(5):
            r = dict(file="x.pcap", frames=[10 + i], cu_ue_id=50 + i, release_index=1)
            m = dict(message="UEContextReleaseCommand", cause=None, attempt_id=f"A05{i}")
            releases.append(dict(r, **m, timestamp_utc=t0))
            details.append(EvidenceItem("", SourceType.SIGNALING, Severity.INFO, "ue_release",
                                        t0, None, f"帧 {10 + i} UEContextReleaseCommand，原因 未携带", r, m, scope="single_ue"))
    f1_refs = dict(file="x.pcap", frames=[101], cu_ue_id=1, release_index=1)
    f1_m = dict(message="UEContextReleaseCommand", cause=None, attempt_id="A007")
    ng_refs = dict(file="x.pcap", frames=[202], ran_ue_ngap_id=77, release_index=1)
    ng_m = dict(message="UEContextReleaseCommand", cause="Nas=deregister", attempt_id="A007")
    releases.extend([dict(f1_refs, **f1_m, timestamp_utc=t0), dict(ng_refs, **ng_m, timestamp_utc=t1)])
    details.extend([
        EvidenceItem("", SourceType.SIGNALING, Severity.INFO, "ue_release", t0, None,
                     "帧 101 UEContextReleaseCommand，原因 未携带", f1_refs, f1_m, scope="single_ue"),
        EvidenceItem("", SourceType.SIGNALING, Severity.INFO, "ue_release", t1, None,
                     "帧 202 UEContextReleaseCommand，原因 Nas=deregister", ng_refs, ng_m, scope="single_ue"),
    ])
    sig = ModuleResult(
        SourceType.SIGNALING, "x.pcap", time_start_utc=t0, time_end_utc=t1,
        evidences=compact_evidences_by_category(details, 5),
        summary_metrics=dict(releases=releases),
    )
    du = ModuleResult(
        SourceType.DU_DEBUG, "du.log", time_start_utc=t0, time_end_utc=t1,
        evidences=[EvidenceItem("", SourceType.DU_DEBUG, Severity.NORMAL, "ue_release", t0, None,
                                "RNTI 17001 正常释放", dict(rnti=17001, cu_ue_id=1, lines=[100]), {}, scope="single_ue")],
    )
    pack = build_evidence_pack([sig, du])
    joint, = [g for g in pack.groups if g.is_joint]
    ue1_rules = [f for f in joint.rule_preliminary_findings if "UE 1（RNTI 17001）" in f]
    assert len(ue1_rules) == 1
    assert "主动发起注销" in ue1_rules[0] and "预期正常释放" in ue1_rules[0]
    assert any(e.refs.get("rnti") == 17001 and e.metrics.get("expected_release") for e in pack.evidences)


@pytest.mark.parametrize("folded", [False, True])
def test_correlator_rejects_cross_capture_same_attempt_id_collision(folded):
    """P1 A 二次复核反例：同时间组内两个独立抓包（含同名不同目录）复用 attempt_id='A001' 时绝不跨包串注销原因。"""
    from core.schemas import EvidenceItem, ModuleResult, SourceType, compact_evidences_by_category

    t0 = "2026-12-21T02:20:00Z"
    t1 = "2026-12-21T02:20:01Z"

    def _prefix(tag, base_uid):
        d, r = [], []
        if folded:
            for i in range(5):
                refs = dict(file="same.pcap", frames=[10 + i], cu_ue_id=base_uid + i, release_index=1)
                m = dict(message="UEContextReleaseCommand", cause=None, attempt_id=f"A9{tag}{i}")
                r.append(dict(refs, **m, timestamp_utc=t0))
                d.append(EvidenceItem("", SourceType.SIGNALING, Severity.INFO, "ue_release",
                                      t0, None, f"帧 {10 + i} UEContextReleaseCommand，原因 未携带", refs, m, scope="single_ue"))
        return d, r

    d1, r1 = _prefix("1", 50)
    f1_refs = dict(file="same.pcap", frames=[101], cu_ue_id=1, release_index=1)
    f1_m = dict(message="UEContextReleaseCommand", cause=None, attempt_id="A001")
    r1.append(dict(f1_refs, **f1_m, timestamp_utc=t0))
    d1.append(EvidenceItem("", SourceType.SIGNALING, Severity.INFO, "ue_release", t0, None,
                           "帧 101 UEContextReleaseCommand，原因 未携带", f1_refs, f1_m, scope="single_ue"))

    d2, r2 = _prefix("2", 80)
    ng_refs = dict(file="same.pcap", frames=[202], ran_ue_ngap_id=77, release_index=1)
    ng_m = dict(message="UEContextReleaseCommand", cause="Nas=deregister", attempt_id="A001")
    r2.append(dict(ng_refs, **ng_m, timestamp_utc=t1))
    d2.append(EvidenceItem("", SourceType.SIGNALING, Severity.INFO, "ue_release", t1, None,
                           "帧 202 UEContextReleaseCommand，原因 Nas=deregister", ng_refs, ng_m, scope="single_ue"))

    sig1 = ModuleResult(
        SourceType.SIGNALING, "dir_a/same.pcap", time_start_utc=t0, time_end_utc=t1,
        evidences=compact_evidences_by_category(d1, 5), summary_metrics=dict(releases=r1),
    )
    sig2 = ModuleResult(
        SourceType.SIGNALING, "dir_b/same.pcap", time_start_utc=t0, time_end_utc=t1,
        evidences=compact_evidences_by_category(d2, 5), summary_metrics=dict(releases=r2),
    )
    du = ModuleResult(
        SourceType.DU_DEBUG, "du.log", time_start_utc=t0, time_end_utc=t1,
        evidences=[EvidenceItem("", SourceType.DU_DEBUG, Severity.NORMAL, "ue_release", t0, None,
                                "RNTI 17001 正常释放", dict(rnti=17001, cu_ue_id=1, lines=[100]), {}, scope="single_ue")],
    )
    pack = build_evidence_pack([sig1, sig2, du])
    joint, = [g for g in pack.groups if g.is_joint]
    ue1_rules = [f for f in joint.rule_preliminary_findings if "UE 1（RNTI 17001）" in f]
    assert len(ue1_rules) == 1
    assert "主动发起注销" not in ue1_rules[0]
    assert "现有数据不足以确定是否异常掉线" in ue1_rules[0]
    assert not any(e.refs.get("rnti") == 17001 and e.metrics.get("expected_release") for e in pack.evidences)
    assert "主动发起注销" not in pack.prompt_digest


def test_p1_2_optional_bug_draft_prompt_cleanup_and_overall_verdict_cross_group_guard():
    """P1-2 回归：SYSTEM 去旧黑话与 bug_draft、无 bug_draft 解析通过、overall_verdict 跨组引用拦截。"""
    import json
    from dataclasses import replace
    from ai import prompt_builder, qwen_client
    from ai.hallucination_guard import verify_diagnosis
    from core.schemas import EvidenceItem, ModuleResult, SourceType

    assert "保护窗" not in prompt_builder.SYSTEM
    assert "释放收尾阶段的正常报错" in prompt_builder.SYSTEM
    assert "bug_draft" not in prompt_builder.SYSTEM

    t1, t2 = "2026-12-21T02:24:03Z", "2026-04-22T07:35:47Z"
    sig = ModuleResult(
        SourceType.SIGNALING, "s.pcap", time_start_utc=t1, time_end_utc=t1,
        evidences=[EvidenceItem("", SourceType.SIGNALING, Severity.INFO, "ue_release", t1, None,
                                "Nas=deregister", dict(frames=[29], cu_ue_id=1))],
    )
    du = ModuleResult(
        SourceType.DU_DEBUG, "d.log", time_start_utc=t1, time_end_utc=t1,
        evidences=[EvidenceItem("", SourceType.DU_DEBUG, Severity.NORMAL, "ue_release", t1, None,
                                "释放前空口正常", dict(rnti=17018, cu_ue_id=1, lines=[79894]))],
    )
    cu = ModuleResult(
        SourceType.CU_DEBUG, "c.log", time_start_utc=t1, time_end_utc=t1,
        evidences=[EvidenceItem("", SourceType.CU_DEBUG, Severity.INFO, "ue_close", t1, None,
                                "DEREGISTER", dict(ue_id=1))],
    )
    phy = ModuleResult(
        SourceType.PHY_FREQOFFSET, "p.log", time_start_utc=t2, time_end_utc=t2,
        evidences=[EvidenceItem("", SourceType.PHY_FREQOFFSET, Severity.CRITICAL, "phy_freqoffset", t2, None,
                                "频偏超标", {})],
    )
    pack = build_evidence_pack([sig, du, cu, phy])
    raw_no_draft = json.dumps({
        "overall_verdict": "本次未发现异常空口掉线，终端为主动注销正常释放。",
        "root_cause_domain": "Normal/Expected",
        "confidence": 0.92,
        "findings": [{"title": "终端正常注销", "detail": "Frame #29，RNTI[17018]", "cited_ids": ["E1", "E2"]}],
        "next_actions": ["无需处理，可按业务需要复查独立时段 PHY 记录。"],
    }, ensure_ascii=False)
    parsed = qwen_client._parse_response(raw_no_draft, "qwen-35b")
    assert parsed.bug_draft == {}
    assert verify_diagnosis(pack, parsed).passed is True

    # 非法 bug_draft 类型仍拒绝
    with pytest.raises(ValueError):
        qwen_client._parse_response(json.dumps({
            "overall_verdict": "正常", "root_cause_domain": "Normal/Expected", "confidence": 0.8,
            "findings": [], "next_actions": [], "bug_draft": {"title": 123},
        }), "qwen-35b")

    # overall_verdict 同时引用不同时间组的 [E1] 与 [E4] 必须拦截
    cross = replace(parsed, overall_verdict="综合 [E1] 与 [E4] 判定由频偏导致掉线。")
    guard = verify_diagnosis(pack, cross)
    assert guard.passed is False
    assert "总体结论存在跨组污染，引用了不同时间组的证据" in guard.warnings


