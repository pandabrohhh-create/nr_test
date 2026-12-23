"""按时段和实测特征选择补证目标。"""
from pathlib import Path

import pytest

from analyzers.du_drop_analyzer import analyze_du_logs
from cli import run_pipeline
from core.correlator import build_evidence_pack
from core.schemas import EvidenceItem, ModuleResult, Severity, SourceType

ROOT = Path(r"D:\3.0CHANPIN_CESHI\3.2.2\log\AI")


def test_du_drop_only(tmp_path):
    path = tmp_path / "du.log"
    path.write_text("[2026-12-21T02:24:01.800]rgSCHLvl1TomCrcInd: rnti[17019] rbNum[4] sinr[-13] ucAckNack[0]\n"
                    "[2026-12-21T02:24:02.950]rgSCHLvl1TomCrcInd: rnti[17019] rbNum[4] sinr[-12] ucAckNack[0]\n"
                    "[2026-12-21T02:24:03.000]handle_ue_ctx_rel_cmd ueid[17019]\n")
    pack = build_evidence_pack([analyze_du_logs(path)])
    assert pack.inferred_scenario == "access_drop"
    recs = {r["target_source"]: r for r in pack.followup_recommendations}
    assert set(recs) == {"SIGNALING", "PHY_FREQOFFSET"}
    release, = [e for e in pack.evidences if e.category == "ue_release"]
    assert release.severity == Severity.CRITICAL
    assert all(r["priority"] == "HIGH" and r["trigger_evidence_ids"] == [release.evidence_id]
               for r in recs.values())
    assert "信令 PCAP" in pack.prompt_digest and "PHY 频偏" in pack.prompt_digest


def test_du_low_bsr_no_signaling(tmp_path):
    path = tmp_path / "gnb_du.log"
    stamp = "[2026-12-21T02:24:01.000]"
    bsr = "".join(f"{stamp}rgSCHSlctrUpdBsr:UE[17018] BSR[{0 if i < 16 else 32}]\n" for i in range(20))
    crc = f"{stamp}rgSCHLvl1TomCrcInd: rnti[17018] rbNum[4] ucAckNack[1]\n" * 20
    path.write_text(bsr + crc)
    pack, _, guard, out = run_pipeline(du=path, out=tmp_path / "result")
    stats = pack.modules[0].summary_metrics["scheduling"]
    assert (stats["bsr_samples"], stats["bsr_zero_count"], stats["bsr_max"], stats["bsr_zero_ratio"]) == (20, 16, 32, 0.8)
    assert (stats["ul_rb_samples"], stats["ul_rb_avg"], stats["ul_rb_max"]) == (20, 4, 4)
    feature, = [e for e in pack.evidences if e.category == "scheduling_traffic"]
    assert feature.severity == Severity.INFO and "80.0%" in feature.summary
    assert guard.passed and pack.inferred_scenario == "scheduling_traffic"
    targets = {r["target_source"]: r["priority"] for r in pack.followup_recommendations}
    assert "SIGNALING" not in targets and "PCAP" not in pack.prompt_digest
    assert targets == {"CU_STATS": "HIGH", "PING": "OPTIONAL"}
    assert "无需信令抓包" in (out / "report.html").read_text(encoding="utf-8")
    for only in (bsr, crc):
        path.write_text(only)
        assert build_evidence_pack([analyze_du_logs(path)]).inferred_scenario == "scheduling_traffic"
    path.write_text(bsr + crc.replace("ucAckNack[1]", "ucAckNack[0]"))
    assert not any(e.category == "scheduling_traffic" for e in analyze_du_logs(path).evidences)


@pytest.mark.skipif(not ROOT.is_dir(), reason="未挂载七文件真机样本")
def test_real_historical_phy_does_not_fill_gap(tmp_path):
    pack, _, guard, out = run_pipeline(directory=ROOT, ping=next(ROOT.glob("ping_*.log")), out=tmp_path)
    assert len(pack.modules) == 7 and guard.passed and pack.inferred_scenario == "access_drop"
    # 真机接入抖动已恢复，不再用它模拟持续失步。另造同时间段连续 DTX 验证历史 PHY 仍不可补缺。
    real = next(e for e in pack.evidences if e.refs.get("rnti") == 17019 and e.category == "ue_release")
    assert real.metrics["recovered"] and real.metrics["min_sinr_db"] < 0 and real.severity == Severity.INFO
    assert not pack.followup_recommendations
    du = tmp_path / "sustained.log"
    du.write_text("[2026-12-21T02:24:21.210]rgSCHLvl1UtlHandleHarqDtx:DTX DL,ueid[17019]\n"
                  "[2026-12-21T02:24:21.240]rgSCHLvl1UtlHandleHarqDtx:DTX DL,ueid[17019]\n"
                  "[2026-12-21T02:24:21.263]handle_ue_ctx_rel_cmd ueid[17019]\n"
                  "[2026-12-21T02:24:21.270]rgSCHLvl1UtlHandleHarqDtx:DTX DL,ueid[17019]\n")
    pack, _, guard, out = run_pipeline(du=du, phy=list(ROOT.glob("phy*.log")), out=tmp_path/"dtx")
    assert guard.passed
    rec, = [r for r in pack.followup_recommendations if r["target_source"] == "PHY_FREQOFFSET"]
    assert (rec["target_source"], rec["priority"]) == ("PHY_FREQOFFSET", "HIGH")
    assert "已有 PHY 与本次不同时段" in rec["reason"] and "2026-12-21" in rec["reason"]
    release, = [e for e in pack.evidences if e.category == "ue_release" and e.refs.get("rnti") == 17019]
    assert release.evidence_id in rec["trigger_evidence_ids"] and release.severity == Severity.CRITICAL
    assert release.metrics["recent_dtx_run"] == 2 and pack.modules[0].summary_metrics["post_dtx_dl"] == 1
    assert len(pack.prompt_digest) <= 2400 and "缺口提示" in pack.prompt_digest
    assert "PHY 频偏" in pack.prompt_digest.split("缺口提示")[-1]
    page = (out / "report.html").read_text(encoding="utf-8")
    card = page.split("按需补证建议")[1].split("发现的异常问题")[0]
    assert rec["reason"] in card and f'href="#{release.evidence_id}"' in card


def test_128ue_pcap_du_transaction_gaps(tmp_path):
    # 复现轮转文件和并发打包场景，帧级失败已降级，不能单凭它推荐 CU。
    t = "2026-12-21T02:19:33.961"
    pcap = ModuleResult(SourceType.SIGNALING, "test.pcap", time_start_utc=t, time_end_utc=t,
                        summary_metrics={"concurrent_packing_detected": True}, evidences=[
                            EvidenceItem("", SourceType.SIGNALING, Severity.INFO, "access_failure",
                                         t, None, "并发帧级失败，仅审计")])
    a, b = tmp_path / "gnb_du_586.yzb.log", tmp_path / "gnb_du_587.yzb.log"
    a.write_text(f"[{t}]handle_ue_ctx_rel_cmd ueid[17028]\n")
    b.write_text("[2026-12-21T02:19:34.061]send_f1ap_ue_rel_req(17028:11)\n")
    clean = build_evidence_pack([pcap, analyze_du_logs([b, a])])
    assert clean.inferred_scenario == "access_drop" and not clean.followup_recommendations
    with b.open("a") as stream:
        for i in range(128):
            stream.write(f"[2026-12-21T02:19:35.000][gnb_du_ue_trans_mgr.cpp:379][ERR]"
                         f"APP_UE_TRANSACTION_NOT_SUPPORTED ueid[{17017+i}]\n")
    pack = build_evidence_pack([pcap, analyze_du_logs([b, a])])
    assert pack.groups[0].is_joint
    assert {r["target_source"] for r in pack.followup_recommendations} == {"CU_DEBUG", "CU_STATS"}
    event, = [e for e in pack.evidences if e.event_count == 128]
    assert all(r["priority"] == "MEDIUM" and event.evidence_id in r["trigger_evidence_ids"]
               for r in pack.followup_recommendations)
