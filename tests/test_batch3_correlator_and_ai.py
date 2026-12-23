import io
import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from ai import qwen_client
from ai.hallucination_guard import verify_diagnosis
from ai.prompt_builder import build_messages, export_prompt_text
from ai.qwen_client import diagnose
from analyzers import signaling_adapter
from analyzers.cu_health_analyzer import analyze_cu_debug_logs, analyze_cu_stats_log
from analyzers.du_drop_analyzer import analyze_du_logs
from analyzers.phy_freqoffset_adapter import analyze_phy_freqoffset
from analyzers.ping_cdf_adapter import analyze_ping_log
from core.correlator import build_evidence_pack
from core.schemas import EvidenceItem, ModuleResult, Severity, SourceType

ROOT = Path(r"D:\3.0CHANPIN_CESHI\3.2.2\log\AI")
T = "2026-12-21T02:24:03Z"


def module(source, category, summary, refs, stamp=T, severity=Severity.INFO):
    e = EvidenceItem("", source, severity, category, stamp, None, summary, refs)
    return ModuleResult(source, "sample", time_start_utc=stamp, time_end_utc=stamp, evidences=[e])


def samples():
    du = module(SourceType.DU_DEBUG, "ue_release", "释放前空口正常",
                dict(rnti=17018, cu_ue_id=1, lines=[79894]), severity=Severity.NORMAL)
    du.evidences[0].metrics["guard_noise_count"] = 14
    return [module(SourceType.SIGNALING, "ue_release", "Nas=deregister", dict(frames=[29], cu_ue_id=1)),
            du, module(SourceType.CU_DEBUG, "ue_close", "DEREGISTER", dict(ue_id=1)),
            module(SourceType.PHY_FREQOFFSET, "phy_freqoffset", "频偏超标", {},
                   "2026-04-22T07:35:47Z", Severity.CRITICAL),
            module(SourceType.PHY_FREQOFFSET, "phy_freqoffset", "频偏正常", {}, "2026-04-22T08:29:17Z")]


def test_alignment_isolation_and_budget():
    modules = samples()
    du = modules[1]
    du.evidences.extend([
        replace(modules[2].evidences[0], refs={"ue_id": 2}),
        replace(modules[2].evidences[0], timestamp_utc="2026-12-21T02:24:05.001Z"),
    ])
    du.evidences.extend([replace(du.evidences[0], category="other", summary="冗余" * 500)] * 60)
    pack = build_evidence_pack(modules)
    joint, = [g for g in pack.groups if g.is_joint]
    assert joint.sources == ["CU_DEBUG", "DU_DEBUG", "SIGNALING"]
    assert len(pack.groups) == 3 and all(g.sources == ["PHY_FREQOFFSET"] for g in pack.groups if not g.is_joint)
    rule, = joint.rule_preliminary_findings
    assert "非空口掉线" in rule and "[E1]" in rule and "[E2]" in rule and "[E65]" in rule
    assert "[E3]" not in rule and "[E4]" not in rule
    assert all(not e.evidence_id for m in modules for e in m.evidences)
    assert sorted(i for g in pack.groups for i in g.evidence_ids) == sorted(e.evidence_id for e in pack.evidences)
    assert [e.evidence_id for e in pack.evidences] == [f"E{i}" for i in range(1, 68)]
    assert "【独立时段专项分析，严禁与联合组建立因果关联】" in pack.prompt_digest
    assert len(pack.prompt_digest) <= 2400 and "频偏超标" in pack.prompt_digest


def test_guard_three_failures():
    pack = build_evidence_pack(samples())
    base = diagnose(pack)
    valid = dict(title="释放", detail="Frame #29，RNTI[17018]，第79894行", cited_ids=["E1", "E2"])
    good = replace(base, findings=[valid])
    assert verify_diagnosis(pack, good).passed
    fake = replace(good, findings=[dict(valid, cited_ids=["E99"])], overall_verdict="[E98]")
    check = verify_diagnosis(pack, fake)
    assert not check.passed and check.invalid_evidence_ids == ["E98", "E99"]
    fake = replace(good, overall_verdict="Frame #99999 RNTI 55555",
                   bug_draft=dict(good.bug_draft, phenomenon="第29行，帧 79894"))
    check = verify_diagnosis(pack, fake)
    assert not check.passed and set(check.ghost_refs) == {"Frame #99999", "RNTI 55555", "第29行", "帧 79894"}
    check = verify_diagnosis(pack, replace(good, findings=[dict(valid, cited_ids=["E1", "E4"])]))
    assert not check.passed and "跨组" in check.warnings[0]


def test_masked_api_and_json(monkeypatch, tmp_path):
    pack = build_evidence_pack(samples())
    pack.prompt_digest += "\n地址 192.168.28.219 127.0.0.1 0.0.0.0"
    prompt = export_prompt_text(pack)
    assert "192.168.28.219" not in prompt and "192.x.x.219 127.0.0.1 0.0.0.0" in prompt
    assert build_messages(pack)[1]["content"] == pack.prompt_digest
    monkeypatch.setattr(qwen_client, "CONFIG_DIR", tmp_path)
    for name, values in [("example", dict(base_url="https://example.invalid/v1", temperature=0.1)),
                         ("local", dict(model="local", temperature=0.2))]:
        (tmp_path / f"settings.{name}.json").write_text(json.dumps({"llm": values}))
    calls = []
    monkeypatch.setenv("QWEN_API_KEY", tmp_path.name)

    def respond(req, timeout):
        calls.append(req)
        if len(calls) == 1:
            raise TimeoutError
        assert timeout == 60 and req.get_header("Authorization") == "Bearer " + tmp_path.parent.name
        assert req.full_url == "https://example.invalid/v1/chat/completions"
        body = json.loads(req.data)
        assert body["model"] == "override" and body["temperature"] == 0.2 and body["max_tokens"] == 2000
        assert body["enable_thinking"] is False
        assert "192.x.x.219" in body["messages"][1]["content"]
        data = diagnose(pack).to_dict()
        data["root_cause_domain"] = "invalid"
        content = "说明\n```json\n" + json.dumps(data) + "\n```\n结束"
        return io.BytesIO(json.dumps({"choices": [{"message": {"content": content}}]}).encode())

    monkeypatch.setattr(qwen_client.request, "urlopen", respond)
    diagnose(pack, "prompt_only")
    assert not calls
    result = diagnose(pack, "api", {"llm": {"model": "override", "api_key": tmp_path.parent.name}}, True)
    assert len(calls) == 2 and result.root_cause_domain == "Insufficient_Evidence"
    assert "回退" in result.next_actions[-1] and verify_diagnosis(pack, result).passed


@pytest.mark.skipif(not ROOT.is_dir(), reason="未挂载真机样本")
def test_real_seven_files():
    modules = [signaling_adapter.analyze_signaling_pcap(ROOT / "testgnb.pcap"),
               analyze_du_logs(next(ROOT.glob("gnb_du_*_251.yzb.log"))),
               analyze_cu_debug_logs(next(ROOT.glob("gnb_cu_*_105.yzb.log"))),
               analyze_cu_stats_log(next(ROOT.glob("gnb_cu_*_54.log"))),
               analyze_phy_freqoffset(next(ROOT.glob("phy1_*243.ptr.log"))),
               analyze_phy_freqoffset(next(ROOT.glob("phy2_*901.ptr.log"))),
               analyze_ping_log(next(ROOT.glob("ping_*10_39_38.log")))]
    assert all(m.status == "ok" for m in modules), [m.warnings for m in modules]
    pack = build_evidence_pack(modules)
    result = diagnose(pack, "mock")
    guard = verify_diagnosis(pack, result)
    print(len(pack.prompt_digest), pack.prompt_digest, result.to_json(), guard.to_json(), sep="\n")
    joint, = [g for g in pack.groups if g.is_joint]
    assert len(pack.groups) == 3 and "PHY_FREQOFFSET" not in joint.sources
    assert all("2026-04-22" in g.time_range_local for g in pack.groups if not g.is_joint)
    assert any("17020" in f and "预期正常释放" in f for f in joint.rule_preliminary_findings)
    assert all(term in pack.prompt_digest for term in ("1D1S3U", "7D1S2U", "P95", "17018", "17020", "预期正常释放"))
    assert guard.passed and result.findings and len(pack.prompt_digest) <= 2400


def test_concurrent_packing(monkeypatch):
    e = SimpleNamespace(info=("RRC Setup Request, RRC Setup Request, Registration accept, "
                             "PDU session establishment accept, Deregistration request, "
                             "UEContextReleaseCommand [Cause: Nas=deregister], "
                             "UEContextReleaseCommand [Cause: Nas=deregister]"),
                        frame=10, epoch_time=1, f1_cu_ue_id="1,2", f1_du_ue_id=None,
                        ran_ue_ngap_id=None, amf_ue_ngap_id=None)
    failure = SimpleNamespace(result="failure", failure_frame=10, associated_events=[e], failure_time=1,
                              flow_type=SimpleNamespace(value="registration"), failure_category="timeout",
                              attempt_id="A1", start_frame=1, ue_key="1")
    report = SimpleNamespace(total_attempts=2, success_count=0, failure_total=2, unclassified_count=0,
                             pdu_established_count=0, pdu_rejected_count=0, access_attempts=[failure] * 2)
    monkeypatch.setattr(signaling_adapter, "_query", lambda result: (report, [e], 1))
    r = signaling_adapter.analyze_signaling_pcap("packed.pcap")
    s = r.summary_metrics
    assert s["concurrent_packing_detected"] and s["failure_total"] == 2
    assert [s[k] for k in ("rrc_setup_req", "reg_accept", "pdu_accept", "deregister_req",
                           "explicit_reject_count")] == [2, 1, 1, 1, 0]
    assert "请勿作为真实失败率" in r.evidences[0].summary
    assert len([x for x in r.evidences if x.category == "access_failure"]) == 2
    assert all(x.severity == Severity.INFO for x in r.evidences)
    assert "接入失败" not in build_evidence_pack([r]).prompt_digest
    e.info += ", Authentication failure"
    rejected = signaling_adapter.analyze_signaling_pcap("packed.pcap")
    assert rejected.evidences[0].severity == Severity.WARN
    assert rejected.summary_metrics["explicit_reject_count"] == 1


def test_offline_fault_priority_is_not_domain_sort_order():
    phy = module(SourceType.PHY_FREQOFFSET, "phy_freqoffset", "频偏超标", {}, severity=Severity.CRITICAL)
    cu = module(SourceType.CU_STATS, "cu_stats_health", "丢包", {}, severity=Severity.WARN)
    sig = module(SourceType.SIGNALING, "access_summary", "接入拒绝", {}, severity=Severity.WARN)
    sig.evidences[0].metrics["explicit_reject_count"] = 1
    du = module(SourceType.DU_DEBUG, "ue_release", "持续失步", {"rnti": 101}, severity=Severity.CRITICAL)
    cases = [phy, cu, sig, du]
    for n, expected in enumerate(("RF/PHY", "CU/RRC", "5GC/NAS", "MAC/DU"), 1):
        assert diagnose(build_evidence_pack(cases[:n])).root_cause_domain == expected


def test_thinking_fallback_and_safe_errors(monkeypatch):
    from urllib.error import HTTPError
    import secrets

    pack = build_evidence_pack(samples())
    key = secrets.token_hex(16)
    config = dict(api_key=key, base_url="https://example.invalid")
    calls = []

    def respond(req, timeout):
        calls.append(json.loads(req.data))
        if len(calls) == 1:
            raise HTTPError(req.full_url, 400, "", {}, io.BytesIO(b"unknown parameter: enable_thinking"))
        content = diagnose(pack).to_json()
        return io.BytesIO(json.dumps({"choices": [{"message": {"content": content}}]}).encode())

    monkeypatch.setattr(qwen_client.request, "urlopen", respond)
    assert diagnose(pack, "api", config).mode == "api"
    assert len(calls) == 2 and calls[0].pop("enable_thinking") is False and calls[0] == calls[1]
    for error, reason in [(401, "鉴权失败"), (404, "模型名称"), (408, "超时"), (200, "有效 JSON")]:
        def fail(req, timeout):
            if error == 200:
                return io.BytesIO(b'{"choices":[{"message":{"content":"","reasoning_content":"..."}}]}')
            if error == 408:
                raise TimeoutError(key)
            raise HTTPError(req.full_url, error, key, {}, io.BytesIO(key.encode()))
        monkeypatch.setattr(qwen_client.request, "urlopen", fail)
        with pytest.raises(qwen_client.AIError, match=reason) as caught:
            diagnose(pack, "api", config)
        assert key not in str(caught.value)


@pytest.mark.skipif(not (ROOT / "1ue").is_dir(), reason="未挂载 1ue")
def test_real_1ue_recovery_and_phy_priority(tmp_path):
    from cli import run_pipeline
    from report.html_exporter import finding_rows

    pack, result, guard, out = run_pipeline(directory=ROOT/"1ue", out=tmp_path)
    assert guard.passed and result.root_cause_domain == "Normal/Expected"
    assert "本次未发现异常空口掉线" in result.overall_verdict
    du = next(m for m in pack.modules if m.source == SourceType.DU_DEBUG)
    first, second = du.summary_metrics["releases"]
    assert [first["guard_noise_count"], second["guard_noise_count"]] == [13, 8]
    assert [first["post_dtx_dl"], second["post_dtx_dl"]] == [25, 8]
    assert second["severity"] == Severity.INFO and second["air"]["recovered"]
    assert second["air"]["recent_ul_bler_pct"] == 0 and second["air"]["recent_min_sinr_db"] == 28
    assert any(e.source == SourceType.PHY_FREQOFFSET and e.severity == Severity.CRITICAL for e in pack.evidences)
    assert not any(e.category == "air_interface_drop" for e in pack.evidences)
    assert all(e.severity == Severity.INFO for e in pack.evidences if e.metrics.get("event_tag") in ("EST", "EIF"))
    rows = list(finding_rows(result, {e.evidence_id: e for e in pack.evidences}))
    assert sum("CU 调测出现 2 类告警日志（共 66 次）" in row[2] for row in rows) == 1
    assert all(not any(word in text for word in ("保护窗", "噪音", "独立专项", "[E")) for _, _, text, _ in rows)
    page = (out/"report.html").read_text(encoding="utf8")
    assert "日志判断充足" in page and "依据：" in page


def test_api_returns_original_content_and_usage(monkeypatch):
    import secrets
    pack = build_evidence_pack(samples())
    offline = diagnose(pack)
    assert offline.raw_response == "" and offline.api_meta == {}
    body = "  ```json\n" + offline.to_json() + "\n```\n"
    usage = dict(prompt_tokens=1120, completion_tokens=460, total_tokens=1580)
    key = secrets.token_hex(24)
    reply = dict(id="chatcmpl-test", model="actual-model", usage=dict(usage, extra=key),
                 choices=[dict(finish_reason="stop", message=dict(content=body, reasoning_content=key))])
    monkeypatch.setattr(qwen_client.request, "urlopen", lambda *a, **kw: io.BytesIO(json.dumps(reply).encode()))
    result = diagnose(pack, "api", {"api_key": key, "base_url": "https://example.invalid"})
    assert result.raw_response == body and result.overall_verdict == offline.overall_verdict
    assert result.api_meta == dict(request_id="chatcmpl-test", response_model="actual-model",
                                   finish_reason="stop", usage=usage)
    assert key not in result.to_json()
