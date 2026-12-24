"""Phase C 集成测试：工作台 signaling_adapter 与 cpcs_cdl 多用户拆包链路联调。"""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from analyzers import signaling_adapter
from core.correlator import build_evidence_pack
from core.schemas import Severity

LOAD = Path(r"D:\3.0CHANPIN_CESHI\3.2.2\log\AI\128ue")
UPSTREAM = Path(__file__).resolve().parents[1] / "tools" / "cpcs_cdl"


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
    # 128UE 群体释放全量汇总：置于初判首位并进入 2400 字 prompt_digest，注明仅展示代表样本
    cohort = joint.rule_preliminary_findings[0]
    for token in ("群体汇总", "640 次接入", "512 次主动注销", "420 次释放", "0 次空口异常", "非仅 5 个终端"):
        assert token in cohort, (token, cohort)
        assert token in pack.prompt_digest, (token, pack.prompt_digest)
    assert len(pack.prompt_digest) <= 2400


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


@pytest.mark.skipif(not LOAD.is_dir(), reason="缺少 128ue 真机样本")
def test_du_128ue_plot_candidates_and_on_demand_render(tmp_path):
    """v1.1 批次 3A：128ue DU 首诊仅出 1 张默认图，同时持久化全部可绘图候选并支持按需渲染合法 PNG。"""
    from analyzers.du_drop_analyzer import analyze_du_logs, render_du_release_chart

    files = sorted(LOAD.glob("gnb_du_*.yzb.log"))
    r = analyze_du_logs(files, output_dir=tmp_path)
    assert r.status == "ok"
    assert len(r.chart_paths) == 1 and len(list(tmp_path.glob("*.png"))) == 1

    cands = r.summary_metrics.get("plot_candidates") or []
    assert len(cands) > 100
    assert {17017, 17018, 17019} <= {c["rnti"] for c in cands}
    series_file = Path(r.summary_metrics["series_file"])
    assert series_file.is_file() and r.summary_metrics["default_key"] == cands[0]["key"]

    out2 = tmp_path / "du_charts" / f"du_rnti_{cands[1]['rnti']}_seq{cands[1]['release_seq']}.png"
    out3 = tmp_path / "du_charts" / f"du_rnti_{cands[2]['rnti']}_seq{cands[2]['release_seq']}.png"
    p2 = render_du_release_chart(series_file, cands[1]["key"], out2)
    p3 = render_du_release_chart(series_file, cands[2]["key"], out3)
    for p in (p2, p3):
        assert p.is_file() and p.stat().st_size > 0
        assert p.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
    # 同一 key 二次调用直接缓存命中，不重绘文件
    mtime_before = p2.stat().st_mtime_ns
    assert render_du_release_chart(series_file, cands[1]["key"], out2) == p2
    assert p2.stat().st_mtime_ns == mtime_before


def test_chart_panel_multi_ue_rnti_switch_open_target_and_clear(tmp_path):
    """v1.1 批次 3A：真实 Tk Workbench/ChartPanel 切换多终端 RNTI、更新外部大图目标、切回 PHY 与清空隐藏工具条。"""
    import base64
    import time
    import tkinter as tk
    from analyzers.du_drop_analyzer import analyze_du_logs
    from core.schemas import ModuleResult, SourceType
    from ui.workbench_app import Workbench

    lines = []
    for idx, (rnti, cu_id) in enumerate(((17017, 0), (17018, 1), (17019, 2))):
        sec = 10 + idx * 5
        lines.append(f"[2026-12-21T02:20:{sec - 2:02d}.100] rgSCHLvl1TomCrcInd rnti[{rnti}] sinr[{25 - idx}] iMcs[{12 + idx}] ucAckNack[1]\n")
        lines.append(f"[2026-12-21T02:20:{sec - 1:02d}.500] rgSCHLvl1TomCrcInd rnti[{rnti}] sinr[{24 - idx}] iMcs[{13 + idx}] ucAckNack[1]\n")
        lines.append(f"[2026-12-21T02:20:{sec:02d}.000] handle_ue_ctx_rel_cmd ueid[{rnti}]\n")
        lines.append(f"[2026-12-21T02:20:{sec:02d}.010] send_f1ap_ue_rel_req({rnti}:{cu_id})\n")
    du_log = tmp_path / "gnb_du_synth_1.yzb.log"
    du_log.write_text("".join(lines), encoding="utf-8")
    du_mod = analyze_du_logs([du_log], output_dir=tmp_path / "charts")
    assert len(du_mod.summary_metrics["plot_candidates"]) == 3

    phy_png = tmp_path / "charts" / "phy.png"
    phy_png.write_bytes(base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
    ))
    phy_mod = ModuleResult(SourceType.PHY_FREQOFFSET, "phy.log", chart_paths=[str(phy_png)],
                           summary_metrics={"tdd_pattern": "1D1S3U"})

    root = tk.Tk()
    root.withdraw()
    opened = []
    try:
        app = Workbench(root)
        app.chart_panel._on_open = lambda p: opened.append(p)
        app.chart_panel.load([du_mod, phy_mod], output_dir=tmp_path)
        root.update()
        panel = app.chart_panel
        assert bool(panel.du_bar.winfo_manager()) is True
        assert len(panel.combo["values"]) == 3
        assert panel.count_label.cget("text") == "1 / 3"
        assert panel.current_path == du_mod.chart_paths[0]

        # 下拉切换至第 2 个终端并等待按需渲染完成
        panel.combo.current(1)
        panel.on_select_label()
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            root.update()
            if panel.current_path != du_mod.chart_paths[0] and panel.count_label.cget("text") == "2 / 3":
                break
            time.sleep(0.02)
        assert panel.count_label.cget("text") == "2 / 3"
        assert "du_rnti_17018_seq1.png" in panel.current_path
        assert Path(panel.current_path).is_file()
        assert panel.canvas.path == panel.current_path
        panel.open_chart()
        assert opened[-1] == panel.current_path

        # 输入 RNTI 过滤并回车切换至第 3 个终端
        panel.rnti_var.set("17019")
        panel.on_filter_text()
        assert len(panel.combo["values"]) == 1 and "17019" in panel.combo["values"][0]
        panel.on_enter_filter()
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            root.update()
            if "du_rnti_17019_seq1.png" in (panel.current_path or ""):
                break
            time.sleep(0.02)
        assert "du_rnti_17019_seq1.png" in panel.current_path

        # 切回 PHY 图表：隐藏 DU 终端选择条，预览与外部大图切回 PHY
        panel.listing.selection_clear(0, "end")
        panel.listing.selection_set(1)
        panel.on_list_select()
        root.update()
        assert not panel.du_bar.winfo_manager()
        assert panel.current_path == str(phy_png)

        # 清空槽位：重置图表快览并隐藏选择条
        app.reset()
        root.update()
        assert not panel.du_bar.winfo_manager()
        assert panel.current_path is None and panel.entries == []
        assert panel.large.instate(["disabled"])
    finally:
        root.destroy()


SAMPLE_32UE_15OFF = Path(r"D:\3.0CHANPIN_CESHI\3.2.2\log\AI\32ue_15off")


@pytest.mark.skipif(not (SAMPLE_32UE_15OFF / "test.pcap").is_file(), reason="缺少 32ue_15off 真机样本")
def test_32ue_15off_cohort_imsi_dedup_privacy_and_shared_backfill_cache():
    """v1.1 批次 4：32ue_15off 端到端 IMSI 维度群体归因、脱敏校验与工作台→解码器共享缓存复用。"""
    import re
    import sys
    from analyzers.du_drop_analyzer import analyze_du_logs

    pcap = SAMPLE_32UE_15OFF / "test.pcap"
    du_files = sorted(SAMPLE_32UE_15OFF.glob("gnb_du_*.yzb.log"))
    assert len(du_files) == 9

    sig = signaling_adapter.analyze_signaling_pcap(pcap)
    du = analyze_du_logs(du_files)
    assert sig.status == "ok" and du.status == "ok"

    imsi_stats = sig.summary_metrics["imsi_stats"]
    assert imsi_stats["success_unique"] == 32
    assert imsi_stats["failed_retry_with_imsi"] == 117
    assert imsi_stats["failed_retry_unique_imsi"] == 14
    assert sig.summary_metrics["failure_subtypes"]["MSG4 后未收到 MSG5"] == 107

    pack = build_evidence_pack([sig, du])
    joint, = [g for g in pack.groups if g.is_joint]
    cohort = joint.rule_preliminary_findings[0]
    for token in (
        "群体汇总", "32 个成功建链唯一终端", "15 个唯一终端异常释放", "22 次释放",
        "22 次空口异常", "release-due-to-ngran-generated-reason", "MSG4 后未收到 MSG5", "107",
    ):
        assert token in cohort, (token, cohort)
        assert token in pack.prompt_digest, (token, pack.prompt_digest)
    assert len(pack.prompt_digest) <= 2400

    # 隐私红线：prompt_digest 与群体汇总严禁泄露任何 15 位完整明文 IMSI
    assert not re.search(r"\b\d{15}\b", pack.prompt_digest), pack.prompt_digest
    all_raw_imsis = {im for ims in (sig.summary_metrics.get("attempt_identity_by_crnti") or {}).values() for im in ims}
    assert len(all_raw_imsis) == 32
    for im in all_raw_imsis:
        assert im not in pack.prompt_digest
        assert im not in cohort

    # 共享缓存验证：工作台分析落盘后，解码器侧按相同键可直接读取
    sys.path.insert(0, str(signaling_adapter.UPSTREAM))
    try:
        from project_runtime import DecodeContext, find_tshark
        from access_analysis import backfill_cache, event_extractor
        from access_analysis.pdu_unpacker import UNPACKER_VERSION
        ts = find_tshark()
        ctx = DecodeContext.create(ts, str(pcap))
        tver = event_extractor.build_extraction_diagnostics(ts, event_extractor.TSharkCapabilities(ts), [], 0, 0, {}, {}).tshark_version
        key = backfill_cache.make_backfill_cache_key(
            pcap, tver, event_extractor.get_tshark_profile_fingerprint(), UNPACKER_VERSION, ctx.decode_rules,
        )
        cached = backfill_cache.load_backfill_cache(key)
        assert cached is not None
        assert cached["total_attempts"] == 149
        assert cached["success_count"] == 32
        assert cached["unique_imsi_count"] == 32
    finally:
        sys.path.pop(0)


@pytest.mark.skipif(not SAMPLE_32UE_15OFF.is_dir(), reason="缺少 32ue_15off 真机样本")
def test_du_32ue_15off_all_terminals_dropped_and_online_charts(tmp_path):
    """v1.1 批次 5：32ue_15off DU 覆盖全部 39 终端（22 掉线 + 17 在线未释放），首诊 1 图、按需双类出图。"""
    from analyzers.du_drop_analyzer import analyze_du_logs, render_du_release_chart

    files = sorted(SAMPLE_32UE_15OFF.glob("gnb_du_*.yzb.log"))
    r = analyze_du_logs(files, output_dir=tmp_path)
    assert r.status == "ok"
    assert len(r.chart_paths) == 1 and len(list(tmp_path.glob("*.png"))) == 1

    cands = r.summary_metrics.get("plot_candidates") or []
    dropped = [c for c in cands if c.get("group") == "dropped"]
    normal = [c for c in cands if c.get("group") == "normal"]
    assert len(cands) == 39
    assert len(dropped) == 22
    assert len(normal) == 17 and all(c.get("kind") == "online" for c in normal)
    assert any(c["key"] == "17017#online" for c in normal)

    sfile = Path(r.summary_metrics["series_file"])
    p_drop = render_du_release_chart(sfile, dropped[1]["key"], tmp_path / "du_charts" / f"du_rnti_{dropped[1]['rnti']}_seq{dropped[1]['release_seq']}.png")
    p_online = render_du_release_chart(sfile, "17017#online", tmp_path / "du_charts" / "du_rnti_17017_online.png")
    for p in (p_drop, p_online):
        assert p.is_file() and p.stat().st_size > 0
        assert p.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")


@pytest.mark.skipif(not (SAMPLE_32UE_15OFF / "test.pcap").is_file(), reason="缺少 32ue_15off 真机样本")
def test_32ue_15off_cohort_top_in_digest_prompt_policy_and_offline_verdict():
    """v1.1 批次 5：群体汇总置于 prompt_digest 组首、SYSTEM 禁“5个代表样本”口径、离线 verdict 呈现群体规模。"""
    from ai import prompt_builder
    from ai.hallucination_guard import verify_diagnosis
    from ai.qwen_client import diagnose
    from analyzers.du_drop_analyzer import analyze_du_logs

    assert "群体汇总" in prompt_builder.SYSTEM and "5个代表样本终端" in prompt_builder.SYSTEM

    sig = signaling_adapter.analyze_signaling_pcap(SAMPLE_32UE_15OFF / "test.pcap")
    du = analyze_du_logs(sorted(SAMPLE_32UE_15OFF.glob("gnb_du_*.yzb.log")))
    pack = build_evidence_pack([sig, du])
    joint, = [g for g in pack.groups if g.is_joint]
    digest_lines = [ln for ln in pack.prompt_digest.splitlines() if ln.strip()]
    g_idx = next(i for i, ln in enumerate(digest_lines) if ln.startswith(f"{joint.group_id} "))
    assert digest_lines[g_idx + 1].startswith("初判 [E1][E19] 群体汇总："), digest_lines[:5]
    first_detail = next(i for i, ln in enumerate(digest_lines) if "[DU/" in ln and "RNTI " in ln)
    assert g_idx + 1 < first_detail

    diag = diagnose(pack, "mock")
    guard = verify_diagnosis(pack, diag)
    assert guard.passed is True
    assert diag.root_cause_domain == "MAC/DU"
    for tok in ("32", "15", "22"):
        assert tok in diag.overall_verdict, (tok, diag.overall_verdict)
    assert "非仅 5 个终端" not in diag.overall_verdict


def test_chart_panel_category_filter_dropped_vs_online(tmp_path):
    """v1.1 批次 5：真实 Tk ChartPanel 分类下拉（全部/掉线终端/非掉线终端）与在线未释放终端按需出图。"""
    import time
    import tkinter as tk
    from analyzers.du_drop_analyzer import analyze_du_logs
    from ui.workbench_app import Workbench

    lines = []
    # 2 个掉线释放终端（低 SINR + 连续 NACK → CRITICAL）
    for idx, (rnti, cu_id) in enumerate(((17030, 10), (17031, 11))):
        sec = 10 + idx * 5
        lines.append(f"[2026-12-22T04:10:{sec - 2:02d}.100] rgSCHLvl1TomCrcInd rnti[{rnti}] sinr[-5] iMcs[2] ucAckNack[0]\n")
        lines.append(f"[2026-12-22T04:10:{sec - 1:02d}.200] rgSCHLvl1TomCrcInd rnti[{rnti}] sinr[-6] iMcs[2] ucAckNack[0]\n")
        lines.append(f"[2026-12-22T04:10:{sec - 1:02d}.500] rgSCHLvl1TomCrcInd rnti[{rnti}] sinr[-7] iMcs[1] ucAckNack[0]\n")
        lines.append(f"[2026-12-22T04:10:{sec:02d}.000] handle_ue_ctx_rel_cmd ueid[{rnti}]\n")
        lines.append(f"[2026-12-22T04:10:{sec:02d}.010] send_f1ap_ue_rel_req({rnti}:{cu_id})\n")
    # 2 个在线未释放终端（正常空口，无释放命令）
    for idx, rnti in enumerate((17017, 17018)):
        lines.append(f"[2026-12-22T04:10:25.{100 + idx * 50:03d}] rgSCHLvl1TomCrcInd rnti[{rnti}] sinr[26] iMcs[15] ucAckNack[1]\n")
        lines.append(f"[2026-12-22T04:10:26.{100 + idx * 50:03d}] rgSCHLvl1TomCrcInd rnti[{rnti}] sinr[27] iMcs[16] ucAckNack[1]\n")
    du_log = tmp_path / "gnb_du_mixed_1.yzb.log"
    du_log.write_text("".join(lines), encoding="utf-8")
    du_mod = analyze_du_logs([du_log], output_dir=tmp_path / "charts")
    cands = du_mod.summary_metrics["plot_candidates"]
    assert len(cands) == 4
    assert sum(1 for c in cands if c["group"] == "dropped") == 2
    assert sum(1 for c in cands if c["group"] == "normal" and c["kind"] == "online") == 2

    root = tk.Tk()
    root.withdraw()
    opened = []
    try:
        app = Workbench(root)
        app.chart_panel._on_open = lambda p: opened.append(p)
        app.chart_panel.load([du_mod], output_dir=tmp_path)
        root.update()
        panel = app.chart_panel
        assert tuple(panel.group_combo["values"]) == ("全部 (4)", "掉线终端 (2)", "非掉线终端 (2)")
        assert panel.group_var.get() == "全部 (4)"
        assert panel.count_label.cget("text") == "1 / 4"

        # 切到「掉线终端 (2)」
        panel.group_var.set("掉线终端 (2)")
        panel.on_select_group()
        root.update()
        assert len(panel.combo["values"]) == 2
        assert panel.count_label.cget("text") == "1 / 2"

        # 切到「非掉线终端 (2)」并等待按需渲染在线未释放终端 PNG
        panel.group_var.set("非掉线终端 (2)")
        panel.on_select_group()
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            root.update()
            if panel.current_path and "du_rnti_17017_online.png" in panel.current_path:
                break
            time.sleep(0.02)
        assert len(panel.combo["values"]) == 2
        assert panel.count_label.cget("text") == "1 / 2"
        assert "du_rnti_17017_online.png" in (panel.current_path or "")
        assert Path(panel.current_path).is_file()
        assert Path(panel.current_path).read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
        panel.open_chart()
        assert opened[-1] == panel.current_path
    finally:
        root.destroy()


def test_v11_audit_2_future_access_or_cu_mismatch_never_maps_or_fabricates_unaffected():
    """终审 #2：唯一 RNTI 若接入晚于释放 600s 或 CU UE ID 冲突，归入未映射，严禁虚报已确认未掉线人数。"""
    from core.schemas import EvidenceItem, ModuleResult, SourceType, compact_evidences_by_category
    from core.time_align import parse_timestamp

    t0 = "2026-12-22T04:10:00Z"
    t0_ep = parse_timestamp(t0).timestamp()
    du_rels, du_evs = [], []
    for i in range(6):
        sev = Severity.CRITICAL if i == 0 else Severity.NORMAL
        rnti = 17050 + i
        rec = dict(rnti=rnti, release_seq=1, cu_ue_id=5 + i, timestamp_utc=t0, severity=sev,
                   air=dict(sustained=(i == 0), recovered=False))
        du_rels.append(rec)
        du_evs.append(EvidenceItem("", SourceType.DU_DEBUG, sev, "ue_release", t0, None,
                                   f"RNTI {rnti} 释放", dict(rnti=rnti, cu_ue_id=5 + i, lines=[10 + i]),
                                   dict(sustained=(i == 0)), scope="single_ue"))
    du = ModuleResult(SourceType.DU_DEBUG, "du.log", time_start_utc=t0, time_end_utc=t0,
                      evidences=compact_evidences_by_category(du_evs, 5),
                      summary_metrics=dict(releases=du_rels))
    sig = ModuleResult(
        SourceType.SIGNALING, "s.pcap", time_start_utc=t0, time_end_utc=t0,
        evidences=[EvidenceItem("", SourceType.SIGNALING, Severity.INFO, "access_summary", t0, None, "信令汇总", {})],
        summary_metrics=dict(
            total_attempts=6, success_count=6, failure_total=0, pdu_established=6,
            imsi_stats=dict(total_unique=6, success_unique=6, failed_only_unique=0,
                            failed_retry_with_imsi=0, failed_retry_unique_imsi=0),
            attempt_identity_by_crnti={"17050": ["001010000000201"]},
            attempt_identity_spans=[("17050", "99", t0_ep + 600.0, "001010000000201")],
        ),
    )
    pack = build_evidence_pack([sig, du])
    joint, = [g for g in pack.groups if g.is_joint]
    cohort = joint.rule_preliminary_findings[0]
    assert "1 个异常释放 RNTI 未映射到明文 IMSI" in cohort
    assert "1 个唯一终端异常释放" not in cohort
    assert "其余 5 个未发生异常释放" not in cohort

    # 部分未映射：2 条异常释放中 1 条合法命中、1 条冲突未映射 → 绝不输出“其余 N 个未发生异常释放”
    du_rels[1]["severity"] = Severity.CRITICAL
    du_rels[1]["air"]["sustained"] = True
    sig.summary_metrics["attempt_identity_by_crnti"]["17051"] = ["001010000000202"]
    sig.summary_metrics["attempt_identity_spans"].append(("17051", "6", t0_ep - 10.0, "001010000000202"))
    pack2 = build_evidence_pack([sig, du])
    cohort2 = [g for g in pack2.groups if g.is_joint][0].rule_preliminary_findings[0]
    assert "按 IMSI 去重对应 1 个唯一终端异常释放，另有 1 个未映射 RNTI" in cohort2
    assert "其余" not in cohort2


def test_v11_audit_3_cohort_respects_untrusted_and_partial_degraded_failure_counts():
    """终审 #3：失真(untrusted)与局部降级(partial_degraded)场景下，置顶群体汇总严格遵循可信失败口径。"""
    from core.schemas import EvidenceItem, ModuleResult, SourceType

    t0 = "2026-12-22T04:10:00Z"
    du = ModuleResult(
        SourceType.DU_DEBUG, "du.log", time_start_utc=t0, time_end_utc=t0,
        evidences=[EvidenceItem("", SourceType.DU_DEBUG, Severity.INFO, "scheduling_traffic", t0, None, "调度正常", {})],
        summary_metrics=dict(releases=[]),
    )
    # 1) untrusted / concurrent_packing_detected=True：严禁输出失真的“失败 1”与失败阶段
    sig_untrusted = ModuleResult(
        SourceType.SIGNALING, "packed.pcap", time_start_utc=t0, time_end_utc=t0,
        evidences=[EvidenceItem("", SourceType.SIGNALING, Severity.INFO, "access_summary", t0, None, "并发失真", {})],
        summary_metrics=dict(
            total_attempts=7, success_count=6, failure_total=1, pdu_established=6,
            reliability_status="untrusted", concurrent_packing_detected=True,
            rrc_setup_req=7, reg_accept=6, pdu_accept=6, deregister_req=0, explicit_reject_count=0,
            failure_subtypes={"MSG4 后未收到 MSG5": 1},
            reliable_failure_total=0, reliable_failure_subtypes={},
        ),
    )
    pack_u = build_evidence_pack([sig_untrusted, du])
    cohort_u = [g for g in pack_u.groups if g.is_joint][0].rule_preliminary_findings[0]
    assert "并发打包导致帧级失败数失真，已忽略" in cohort_u
    assert "显式拒绝 0" in cohort_u
    assert "失败 1" not in cohort_u and "MSG4 后未收到 MSG5" not in cohort_u

    # 2) partial_degraded：仅输出可信失败（1 次显式拒绝），不计入受污染失败（MSG4 后未收到 MSG5）
    sig_partial = ModuleResult(
        SourceType.SIGNALING, "partial.pcap", time_start_utc=t0, time_end_utc=t0,
        evidences=[EvidenceItem("", SourceType.SIGNALING, Severity.WARN, "access_summary", t0, None, "局部降级", {})],
        summary_metrics=dict(
            total_attempts=7, success_count=5, failure_total=2, pdu_established=5,
            reliability_status="partial_degraded", concurrent_packing_detected=False,
            failure_subtypes={"显式拒绝": 1, "MSG4 后未收到 MSG5": 1},
            reliable_failure_total=1, reliable_failure_subtypes={"显式拒绝": 1},
            access_failure_audit=[dict(attempt_id="A007", reason="受局部拆包降级污染")],
            imsi_stats=dict(total_unique=5, success_unique=5, failed_only_unique=0,
                            failed_retry_with_imsi=2, failed_retry_unique_imsi=2,
                            reliable_failed_retry_with_imsi=1, reliable_failed_retry_unique_imsi=1),
        ),
    )
    pack_p = build_evidence_pack([sig_partial, du])
    cohort_p = [g for g in pack_p.groups if g.is_joint][0].rule_preliminary_findings[0]
    assert "失败 1" in cohort_p and "显式拒绝 1 次" in cohort_p
    assert "另有 1 次受局部降级影响已转入审计" in cohort_p
    assert "失败 2" not in cohort_p and "MSG4 后未收到 MSG5" not in cohort_p


def test_v11_audit_4_offline_verdict_no_false_drop_for_access_fail_or_zero_air_anomaly():
    """终审 #4：无已确认异常掉线证据（0 DU 释放接入超时，或 6 次空口正常释放+无关告警）时，离线总判禁报“存在异常掉线”。"""
    from ai.qwen_client import diagnose
    from core.schemas import EvidenceItem, ModuleResult, SourceType, compact_evidences_by_category

    t0 = "2026-12-22T04:10:00Z"
    # 场景 A：7 次接入（6 成 1 超时）+ DU 调度证据（0 次释放）
    sig_a = ModuleResult(
        SourceType.SIGNALING, "s.pcap", time_start_utc=t0, time_end_utc=t0,
        evidences=[
            EvidenceItem("", SourceType.SIGNALING, Severity.WARN, "access_summary", t0, None, "信令 7 次接入，1 次超时", {}),
            EvidenceItem("", SourceType.SIGNALING, Severity.WARN, "access_failure", t0, None, "帧 20 超时失败", {},
                         dict(failure_category="timeout"), scope="single_ue"),
        ],
        summary_metrics=dict(total_attempts=7, success_count=6, failure_total=1, pdu_established=6,
                             failure_subtypes={"MSG4 后未收到 MSG5": 1}),
    )
    du_a = ModuleResult(
        SourceType.DU_DEBUG, "du.log", time_start_utc=t0, time_end_utc=t0,
        evidences=[EvidenceItem("", SourceType.DU_DEBUG, Severity.INFO, "scheduling_traffic", t0, None, "BSR 正常", {})],
        summary_metrics=dict(releases=[]),
    )
    diag_a = diagnose(build_evidence_pack([sig_a, du_a]), "mock")
    assert "存在异常掉线" not in diag_a.overall_verdict
    assert "7 次接入" in diag_a.overall_verdict

    # 场景 B：6 次空口正常释放 + 1 条无关 WARN 告警 → 绝不同时出现“存在异常掉线”与“0 次空口异常”
    du_rels = [dict(rnti=17000 + i, release_seq=1, cu_ue_id=i, timestamp_utc=t0,
                    severity=Severity.NORMAL, air=dict(sustained=False, recovered=False)) for i in range(6)]
    du_evs = compact_evidences_by_category([
        EvidenceItem("", SourceType.DU_DEBUG, Severity.NORMAL, "ue_release", t0, None,
                     f"RNTI {17000 + i} 正常释放", dict(rnti=17000 + i, cu_ue_id=i, lines=[10 + i]), {}, scope="single_ue")
        for i in range(6)
    ], 5)
    du_evs.append(EvidenceItem("", SourceType.DU_DEBUG, Severity.WARN, "log_error_group", t0, None,
                               "du.c:10 WARN_TAG 出现 5 次", {}, dict(event_tag="WARN_TAG", count=5)))
    du_b = ModuleResult(SourceType.DU_DEBUG, "du.log", time_start_utc=t0, time_end_utc=t0,
                        evidences=du_evs, summary_metrics=dict(releases=du_rels))
    sig_b = ModuleResult(
        SourceType.SIGNALING, "s.pcap", time_start_utc=t0, time_end_utc=t0,
        evidences=[EvidenceItem("", SourceType.SIGNALING, Severity.INFO, "access_summary", t0, None, "6 次接入全部成功", {})],
        summary_metrics=dict(total_attempts=6, success_count=6, failure_total=0, pdu_established=6,
                             release_causes={"Nas=deregister": 6}),
    )
    diag_b = diagnose(build_evidence_pack([sig_b, du_b]), "mock")
    assert "存在异常掉线" not in diag_b.overall_verdict
    assert "0 次空口异常" in diag_b.overall_verdict


def test_v11_audit_7_chart_panel_clears_stale_image_during_render_and_on_failure(tmp_path, monkeypatch):
    """终审 #7：切到未缓存 DU 终端后，渲染期间与渲染失败后均清空 current_path、禁用外部大图并阻断打开旧图。"""
    import threading
    import time
    import tkinter as tk
    from analyzers import du_drop_analyzer as dda
    from ui.workbench_app import Workbench

    lines = [
        "[2026-12-22T04:10:08.100] rgSCHLvl1TomCrcInd rnti[17030] sinr[-5] iMcs[2] ucAckNack[0]\n",
        "[2026-12-22T04:10:09.100] rgSCHLvl1TomCrcInd rnti[17030] sinr[-6] iMcs[2] ucAckNack[0]\n",
        "[2026-12-22T04:10:10.000] handle_ue_ctx_rel_cmd ueid[17030]\n",
        "[2026-12-22T04:10:25.100] rgSCHLvl1TomCrcInd rnti[17017] sinr[26] iMcs[15] ucAckNack[1]\n",
    ]
    du_log = tmp_path / "gnb_du_stale_1.yzb.log"
    du_log.write_text("".join(lines), encoding="utf-8")
    du_mod = dda.analyze_du_logs([du_log], output_dir=tmp_path / "charts")

    gate = threading.Event()
    def _blocked_fail(*a, **kw):
        gate.wait(timeout=5.0)
        raise RuntimeError("simulated render failure")
    monkeypatch.setattr(dda, "render_du_release_chart", _blocked_fail)

    root = tk.Tk()
    root.withdraw()
    opened = []
    try:
        app = Workbench(root)
        app.chart_panel._on_open = lambda p: opened.append(p)
        app.chart_panel.load([du_mod], output_dir=tmp_path)
        root.update()
        panel = app.chart_panel
        assert panel.current_path == du_mod.chart_paths[0]
        assert not panel.large.instate(["disabled"])

        # 切换到未缓存的非掉线终端 B → 渲染期间必须立即清空旧图与禁用按钮
        panel.group_var.set("非掉线终端 (1)")
        panel.on_select_group()
        root.update()
        assert panel.current_path is None
        assert panel.canvas.path is None
        assert panel.large.instate(["disabled"])
        assert "绘图中" in panel.count_label.cget("text")
        panel.open_chart()
        assert opened == []

        # 放行并触发渲染失败 → 保持 current_path=None、按钮禁用且绝不打开旧图 A
        gate.set()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            root.update()
            if "绘图失败" in panel.count_label.cget("text"):
                break
            time.sleep(0.02)
        assert "绘图失败" in panel.count_label.cget("text")
        assert panel.current_path is None
        assert panel.large.instate(["disabled"])
        panel.open_chart()
        assert opened == []
    finally:
        gate.set()
        root.destroy()


def test_v11_audit_8_chart_panel_1020x690_no_clipping_across_all_states(tmp_path):
    """终审 #8：1020x690 最小窗口下图表快览 DU 导航条零裁切，计数/绘图中/绘图失败三态均完整映射可见。"""
    import tkinter as tk
    from analyzers.du_drop_analyzer import analyze_du_logs
    from ui.workbench_app import Workbench

    lines = [
        "[2026-12-22T04:10:08.100] rgSCHLvl1TomCrcInd rnti[17030] sinr[-5] iMcs[2] ucAckNack[0]\n",
        "[2026-12-22T04:10:09.100] rgSCHLvl1TomCrcInd rnti[17030] sinr[-6] iMcs[2] ucAckNack[0]\n",
        "[2026-12-22T04:10:10.000] handle_ue_ctx_rel_cmd ueid[17030]\n",
        "[2026-12-22T04:10:25.100] rgSCHLvl1TomCrcInd rnti[17017] sinr[26] iMcs[15] ucAckNack[1]\n",
    ]
    du_log = tmp_path / "gnb_du_geom_1.yzb.log"
    du_log.write_text("".join(lines), encoding="utf-8")
    du_mod = analyze_du_logs([du_log], output_dir=tmp_path / "charts")

    root = tk.Tk()
    root.geometry("1020x690+40+40")
    try:
        app = Workbench(root)
        app.chart_panel.load([du_mod], output_dir=tmp_path)
        app.tabs.select(2)
        root.update_idletasks()
        root.update()
        panel = app.chart_panel
        for txt in ("1 / 2", "2 / 2 · 绘图中…", "2 / 2 · 绘图失败"):
            panel.count_label.config(text=txt)
            root.update_idletasks()
            root.update()
            for name, w in (("group_combo", panel.group_combo), ("combo", panel.combo),
                            ("prev_btn", panel.prev_btn), ("next_btn", panel.next_btn),
                            ("count_label", panel.count_label)):
                assert w.winfo_ismapped() == 1, (txt, name)
                assert w.winfo_width() >= w.winfo_reqwidth(), (txt, name, w.winfo_width(), w.winfo_reqwidth())
    finally:
        root.destroy()


@pytest.mark.parametrize("abn_cnt", [0, 9, 10, 11, 20])
def test_v11_audit_4_round_ten_air_anomaly_counts_offline_verdict(abn_cnt):
    """二次复核：0/9/10/11/20 次 DU 持续空口异常释放下，离线总判不得因 '10/20 次空口异常' 命中 '0 次空口异常' 子串误判。"""
    from ai.qwen_client import diagnose
    from core.schemas import EvidenceItem, ModuleResult, SourceType, compact_evidences_by_category

    t0 = "2026-12-22T04:20:00Z"
    total_rels = max(6, abn_cnt)
    du_rels = [
        dict(
            rnti=17000 + i,
            release_seq=1,
            cu_ue_id=i,
            timestamp_utc=t0,
            severity=Severity.CRITICAL if i < abn_cnt else Severity.NORMAL,
            air=dict(sustained=(i < abn_cnt), recovered=False),
        )
        for i in range(total_rels)
    ]
    raw_evs = [
        EvidenceItem(
            "", SourceType.DU_DEBUG,
            Severity.CRITICAL if i < abn_cnt else Severity.NORMAL,
            "ue_release", t0, None,
            f"RNTI {17000 + i} {'持续空口异常掉线' if i < abn_cnt else '正常释放'}",
            dict(rnti=17000 + i, cu_ue_id=i, lines=[10 + i]),
            dict(sustained=(i < abn_cnt)),
            scope="single_ue",
        )
        for i in range(total_rels)
    ]
    du_evs = compact_evidences_by_category(raw_evs, 5)
    if abn_cnt == 0:
        du_evs.append(
            EvidenceItem("", SourceType.DU_DEBUG, Severity.WARN, "log_error_group", t0, None,
                         "du.c:10 WARN_TAG 出现 5 次", {}, dict(event_tag="WARN_TAG", count=5))
        )
    du = ModuleResult(SourceType.DU_DEBUG, "du.log", time_start_utc=t0, time_end_utc=t0,
                      evidences=du_evs, summary_metrics=dict(releases=du_rels))
    diag = diagnose(build_evidence_pack([du]), "mock")
    if abn_cnt == 0:
        assert "存在异常掉线" not in diag.overall_verdict
        assert "0 次空口异常" in diag.overall_verdict
    else:
        assert diag.root_cause_domain == "MAC/DU"
        assert diag.overall_verdict.startswith("存在异常掉线")
        assert f"{abn_cnt} 次空口异常" in diag.overall_verdict


