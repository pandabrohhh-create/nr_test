"""DU 上下行函数分类、HARQ 反馈拆分、同 RB 功率判定与 1ue_diaoxian 真机回归测试。"""
from pathlib import Path

import pytest

from ai.hallucination_guard import verify_diagnosis
from ai.qwen_client import diagnose
from analyzers.du_drop_analyzer import analyze_du_logs
from cli import run_pipeline
from core.correlator import build_evidence_pack
from core.schemas import Severity, SourceType

DIAOXIAN = Path(r"D:\3.0CHANPIN_CESHI\3.2.2\log\AI\1ue_diaoxian")


def _ul(ts: str, rnti: int, rb: int, imcs: int, ack: int, tx: int, sinr: int, rsrp: int) -> str:
    return (f"[{ts}][MAC_COMM][t:1][rg_sch_tom_lvl1.c:456][DBG][CORE-4]"
            f"rgSCHLvl1TomCrcInd: rnti[{rnti}] rbNum[{rb}] iMcs[{imcs}] "
            f"ucAckNack[{ack}] txCntr[{tx}] sinr[{sinr}] rsrp[{rsrp}]\n")


def _dl(ts: str, rnti: int, ack: int, tx: int, rb: int = 273, imcs: int = 22) -> str:
    return (f"[{ts}][MAC_COMM][t:1][rg_sch_dhm.c:689][DBG][CORE-4]"
            f"rgSCHDhmPrcFdbkForTb: rnti[{rnti}] imcs[{imcs}] rbNum[{rb}] "
            f"Ack/Nack[{ack}] txCntr[{tx}]\n")


def test_cross_rb_bandwidth_dilution_not_flagged(tmp_path):
    """4 RB -> 265 RB 因功率谱密度摊薄 RSRP 下降但 SINR 高、CRC 正常，严禁误报同 RB 功率突降。"""
    p = tmp_path / "du_bw.log"
    lines = [
        _ul("2026-12-25T10:50:01.000", 17010, 4, 23, 1, 1, 30, -74),
        _ul("2026-12-25T10:50:01.100", 17010, 4, 23, 1, 1, 29, -75),
        _ul("2026-12-25T10:50:01.200", 17010, 265, 22, 1, 1, 24, -96),
        _ul("2026-12-25T10:50:01.300", 17010, 265, 22, 1, 1, 23, -97),
        _ul("2026-12-25T10:50:01.400", 17010, 265, 22, 1, 1, 22, -96),
        "[2026-12-25T10:50:02.000]handle_ue_ctx_rel_cmd ueid[17010]\n",
    ]
    p.write_text("".join(lines), encoding="utf-8")
    r = analyze_du_logs(p)
    assert r.status == "ok" and r.summary_metrics["release_count"] == 1
    rel = r.summary_metrics["releases"][0]
    assert rel["severity"] == Severity.NORMAL
    assert rel["air"]["same_rb_power_drop"] is None
    assert rel["air"]["causal_summary"] == ""


def test_same_rb_power_drop_and_ul_crc_vs_dtx(tmp_path):
    """同 4 RB 下 SINR 30->-13 / RSRP -77->-125 且 CRC 错，准确触发同 RB 突降并区分 CRC 错与 0 次上行 DTX。"""
    p = tmp_path / "du_drop.log"
    lines = [
        _ul("2026-12-25T10:52:23.040", 17044, 4, 23, 1, 1, 29, -77),
        _ul("2026-12-25T10:52:23.100", 17044, 4, 23, 1, 1, 30, -77),
        _ul("2026-12-25T10:52:23.120", 17044, 4, 23, 0, 1, -13, -125),
        _ul("2026-12-25T10:52:23.127", 17044, 4, 23, 0, 2, -12, -126),
        _ul("2026-12-25T10:52:23.135", 17044, 4, 23, 0, 3, -12, -127),
        _ul("2026-12-25T10:52:23.142", 17044, 4, 23, 0, 4, -13, -129),
        "[2026-12-25T10:52:23.500]handle_ue_ctx_rel_cmd ueid[17044]\n",
    ]
    p.write_text("".join(lines), encoding="utf-8")
    r = analyze_du_logs(p)
    rel = r.summary_metrics["releases"][0]
    air = rel["air"]
    assert rel["severity"] == Severity.CRITICAL and air["sustained"] is True
    drop = air["same_rb_power_drop"]
    assert drop is not None and drop["rb_num"] == 4
    assert (drop["sinr_before"], drop["sinr_after"]) == (30, -13)
    assert (drop["rsrp_before"], drop["rsrp_after"]) == (-77, -125)
    assert drop["post_drop_ul_crc_err"] == 4 and drop["post_drop_ul_dtx"] == 0
    assert air["ul_crc_err_count"] == 4 and air["ul_dtx_count"] == 0
    assert air["ul_init_tx_count"] == 3 and air["ul_retx_count"] == 3
    assert "同 4RB 上行突降" in air["causal_summary"] and "无上行 DTX" in air["causal_summary"]

    # 验证 ucAckNack[2] 单独计入 ul_dtx_count，不污染 ul_bler_pct
    p2 = tmp_path / "du_ul_dtx.log"
    p2.write_text(
        _ul("2026-12-25T10:52:23.040", 17045, 4, 23, 1, 1, 28, -80)
        + _ul("2026-12-25T10:52:23.060", 17045, 4, 23, 2, 1, -10, -120)
        + _ul("2026-12-25T10:52:23.080", 17045, 4, 23, 2, 2, -10, -120)
        + "[2026-12-25T10:52:23.500]handle_ue_ctx_rel_cmd ueid[17045]\n",
        encoding="utf-8",
    )
    r2 = analyze_du_logs(p2)
    air2 = r2.summary_metrics["releases"][0]["air"]
    assert air2["ul_dtx_count"] == 2 and air2["ul_bler_pct"] == 0.0
    assert r2.summary_metrics["ul_dl_breakdown"]["ul_dtx_count"] == 2


def test_dl_feedback_retx_split_and_sched_fail_excluded(tmp_path):
    """rgSCHDhmPrcFdbkForTb 拆出 NACK/ACK/DTX/初重传；dl new/rex fail 不计入空口误码且标记 internal。"""
    p = tmp_path / "du_dl_split.log"
    lines = [
        _ul("2026-12-25T10:50:01.000", 17020, 4, 23, 1, 1, 26, -80),
        _dl("2026-12-25T10:50:01.010", 17020, 1, 1),
        _dl("2026-12-25T10:50:01.020", 17020, 0, 1),
        _dl("2026-12-25T10:50:01.030", 17020, 0, 2),
        _dl("2026-12-25T10:50:01.040", 17020, 2, 3),
        _dl("2026-12-25T10:50:01.050", 17020, 2, 4),
        "[2026-12-25T10:50:01.060][MAC_COMM][t:1][rg_sch_selector.c:2859][WRN][CORE-4]"
        "rgSCHSlctrDlSelectUEs:dl new fail ue[17020] tb[0]\n",
        "[2026-12-25T10:50:01.070][MAC_COMM][t:1][rg_sch_selector.c:2783][WRN][CORE-4]"
        "rgSCHSlctrDlSelectUEs:dl rex fail ue[17020] tb[0]\n",
        "[2026-12-25T10:50:01.080][MAC_COMM][t:1][rg_sch_uhm.c:163][ERR][CORE-4]"
        "rgSCHUhmProcHqNack:ul harqFail ue[17020] maxHqTx[4]\n",
        "[2026-12-25T10:50:01.090][MAC_COMM][t:1][rg_sch_dhm.c:635][ERR][CORE-4]"
        "rgSCHDhmHqTbTrnsFail:dl harqFail ue[17020] maxHqTx[4]\n",
        "[2026-12-25T10:50:01.100][MAC_COMM][t:1][rg_sch_selector.c:100][DBG]"
        "rgSCHSlctrSrInd:rcv sr, ueId[17020]\n",
        "[2026-12-25T10:50:01.110][MAC_COMM][t:1][rg_sch_selector.c:200][DBG]"
        "rgSCHSlctrDlDedBoUpd:crntTime[1 2] ue:17020 lc:4 dlLc->bo:1000\n",
        "[2026-12-25T10:50:01.120][MAC_COMM][t:1][rg_sch_dhm.c:300][DBG]"
        "rgSCHDhmSchdTa: ueId[17020] TA value[31]\n",
        "[2026-12-25T10:50:02.000]handle_ue_ctx_rel_cmd ueid[17020]\n",
    ]
    p.write_text("".join(lines), encoding="utf-8")
    r = analyze_du_logs(p)
    air = r.summary_metrics["releases"][0]["air"]
    assert (air["dl_nack_count"], air["dl_ack_count"], air["dl_dtx_count"]) == (2, 1, 2)
    assert (air["dl_init_tx_count"], air["dl_retx_count"]) == (2, 3)
    assert (air["ul_harq_fail_count"], air["dl_harq_fail_count"]) == (1, 1)
    assert air["dl_sched_fail_count"] == 2
    assert (air["sr_count"], air["dl_bo_count"], air["dl_ta_count"]) == (1, 1, 1)
    # dl new/rex fail 不进入 outside_failures，且在 error_groups 中标记为 internal=True / INFO
    assert len(r.summary_metrics["outside_failures"]) == 2
    sched_groups = [g for g in r.summary_metrics["error_groups"] if g["event_tag"] == "rgSCHSlctrDlSelectUEs"]
    assert len(sched_groups) == 2 and all(g.get("internal") is True for g in sched_groups)
    sched_evs = [e for e in r.evidences if e.metrics.get("event_tag") == "rgSCHSlctrDlSelectUEs"]
    assert sched_evs and all(e.severity == Severity.INFO for e in sched_evs)


def test_rls_list_fallback_only_when_no_rel_cmd(tmp_path):
    """有 handle_ue_ctx_rel_cmd 时 rlsList 零重复计数；无 handle_ue_ctx_rel_cmd 时兜底成 DU 释放并支持离线因果定界。"""
    # A: 含 handle_ue_ctx_rel_cmd 与 rgSCHLvl1CmnAddUeToRlsList -> 不重复
    both = tmp_path / "du_both.log"
    both.write_text(
        _ul("2026-12-25T10:50:01.000", 17030, 4, 23, 1, 1, 26, -80)
        + "[2026-12-25T10:50:02.000]handle_ue_ctx_rel_cmd ueid[17030]\n"
        + "[2026-12-25T10:50:02.100][MAC_COMM]rgSCHLvl1CmnAddUeToRlsList:curTime[1:1] crnti[17030]\n",
        encoding="utf-8",
    )
    r_both = analyze_du_logs(both)
    assert r_both.summary_metrics["release_count"] == 1
    assert "fallback_trigger" not in r_both.summary_metrics["releases"][0]

    # B: 纯 MAC_COMM 仅含 rgSCHLvl1CmnAddUeToRlsList（即使末段 1.5s 无 UL 采样，仍凭同 RB 突降 + 持续 DL DTX 判 CRITICAL）
    fb = tmp_path / "du_fallback.log"
    lines = [_ul(f"2026-12-25T10:52:21.{i*20:03d}", 17044, 4, 23, 1, 1, 30, -77) for i in range(1, 6)]
    lines += [_dl(f"2026-12-25T10:52:21.{100+i*10:03d}", 17044, 0, 1) for i in range(20)]
    lines += [
        _ul("2026-12-25T10:52:21.400", 17044, 4, 23, 0, 1, -13, -125),
        _ul("2026-12-25T10:52:21.410", 17044, 4, 23, 0, 2, -12, -126),
    ]
    # 之后 UL 静默超过 2 秒，仅 DL 持续 DTX 至释放前
    lines += [_dl(f"2026-12-25T10:52:23.{i*20:03d}", 17044, 2, 1) for i in range(15)]
    lines.append("[2026-12-25T10:52:24.000][MAC_COMM]rgSCHLvl1CmnAddUeToRlsList:curTime[1:1] crnti[17044]\n")
    fb.write_text("".join(lines), encoding="utf-8")

    r_fb = analyze_du_logs(fb, output_dir=tmp_path)
    assert r_fb.summary_metrics["release_count"] == 1
    rel = r_fb.summary_metrics["releases"][0]
    assert rel["fallback_trigger"] == "rgSCHLvl1CmnAddUeToRlsList"
    assert rel["severity"] == Severity.CRITICAL and rel["air"]["sustained"] is True
    assert not any(c["kind"] == "online" for c in r_fb.summary_metrics["plot_candidates"])

    pack = build_evidence_pack([r_fb])
    diag = diagnose(pack, "mock")
    guard = verify_diagnosis(pack, diag)
    assert guard.passed is True
    assert diag.root_cause_domain == "MAC/DU"
    assert rel["air"]["causal_summary"] in pack.prompt_digest
    assert rel["air"]["causal_summary"] in diag.overall_verdict


@pytest.mark.skipif(not DIAOXIAN.is_dir(), reason="未挂载 1ue_diaoxian 真机样本")
def test_real_1ue_diaoxian_causal_chain(tmp_path):
    """1ue_diaoxian 真机端到端回归：准确检出 RNTI 17044 掉线因果链并定界 MAC/DU。"""
    pack, result, guard, _ = run_pipeline(directory=DIAOXIAN, mode="mock", out=tmp_path)
    assert guard.passed is True, (guard.invalid_evidence_ids, guard.ghost_refs, guard.warnings)
    assert result.root_cause_domain == "MAC/DU"
    du = next(m for m in pack.modules if m.source == SourceType.DU_DEBUG)
    r17044 = next(r for r in du.summary_metrics["releases"] if r["rnti"] == 17044)
    air = r17044["air"]
    assert r17044["severity"] == Severity.CRITICAL and air["sustained"] is True
    drop = air["same_rb_power_drop"]
    assert drop is not None and drop["rb_num"] == 4
    assert (drop["sinr_before"], drop["sinr_after"]) == (30, -13)
    assert (drop["rsrp_before"], drop["rsrp_after"]) == (-77, -125)
    assert drop["post_drop_ul_crc_err"] == 20 and drop["post_drop_ul_dtx"] == 0
    assert air["ul_dtx_count"] == 0
    assert air["dl_nack_phase"] is not None and air["dl_nack_phase"]["nack_count"] >= 1000
    assert air["dl_nack_phase"]["ul_normal_during"] is True
    assert air["dl_dtx_pct"] is not None and 97.5 <= air["dl_dtx_pct"] <= 99.5
    assert air["ul_harq_fail_count"] == 22 and air["dl_harq_fail_count"] >= 1860
    cs = air["causal_summary"]
    assert cs and len(cs) <= 170
    assert all(k in cs for k in ("下行先连续 NACK", "同 4RB 上行突降", "无上行 DTX", "98.34%"))
    assert cs in pack.prompt_digest
    assert cs in result.overall_verdict


def test_same_rnti_cross_generation_isolated_cmd_and_rlslist(tmp_path):
    """P0-03：同 RNTI 两次 cmd 释放与两次 RlsList 兜底释放严格隔离空口样本与 20s 时间线。"""
    # A: cmd 释放 1.5s + 8.0s（中间无新采样），第二次不得复用 1.2s 的功率突降或 CRC 错
    p_cmd = tmp_path / "du_cmd_iso.log"
    p_cmd.write_text(
        _ul("2026-12-25T10:50:01.000", 17050, 4, 23, 1, 1, 30, -77)
        + _ul("2026-12-25T10:50:01.200", 17050, 4, 23, 0, 1, -13, -125)
        + "[2026-12-25T10:50:01.500]handle_ue_ctx_rel_cmd ueid[17050]\n"
        + "[2026-12-25T10:50:08.000]handle_ue_ctx_rel_cmd ueid[17050]\n",
        encoding="utf-8",
    )
    r_cmd = analyze_du_logs(p_cmd)
    assert r_cmd.summary_metrics["release_count"] == 2
    rel1, rel2 = r_cmd.summary_metrics["releases"]
    assert rel1["air"]["same_rb_power_drop"] is not None and rel1["severity"] == Severity.CRITICAL
    assert rel2["air"]["ul_samples"] == 0 and rel2["air"]["ul_crc_err_count"] == 0
    assert rel2["air"]["same_rb_power_drop"] is None and rel2["severity"] == Severity.INFO

    # B: 第二代仅出现低功率无同代基线 -> 不得借用第一代基线误判突降
    p_reuse = tmp_path / "du_cmd_reuse.log"
    p_reuse.write_text(
        _ul("2026-12-25T10:50:01.000", 17051, 4, 23, 1, 1, 30, -77)
        + "[2026-12-25T10:50:01.500]handle_ue_ctx_rel_cmd ueid[17051]\n"
        + _ul("2026-12-25T10:50:03.000", 17051, 4, 23, 0, 1, -12, -124)
        + "[2026-12-25T10:50:03.500]handle_ue_ctx_rel_cmd ueid[17051]\n",
        encoding="utf-8",
    )
    r_reuse = analyze_du_logs(p_reuse)
    assert r_reuse.summary_metrics["releases"][1]["air"]["same_rb_power_drop"] is None

    # C: RlsList 兜底 1.5s + 2.0s（中间无新采样），第二次原始样本与时间线均归零无矛盾
    p_rls = tmp_path / "du_rls_iso.log"
    p_rls.write_text(
        _ul("2026-12-25T10:50:01.000", 17052, 4, 23, 1, 1, 30, -77)
        + _ul("2026-12-25T10:50:01.200", 17052, 4, 23, 0, 1, -13, -125)
        + "[2026-12-25T10:50:01.500][MAC_COMM]rgSCHLvl1CmnAddUeToRlsList:curTime[1:1] crnti[17052]\n"
        + "[2026-12-25T10:50:02.000][MAC_COMM]rgSCHLvl1CmnAddUeToRlsList:curTime[1:2] crnti[17052]\n",
        encoding="utf-8",
    )
    r_rls = analyze_du_logs(p_rls)
    assert r_rls.summary_metrics["release_count"] == 2
    fb1, fb2 = r_rls.summary_metrics["releases"]
    assert fb1["air"]["ul_samples"] == 2 and fb1["air"]["same_rb_power_drop"] is not None
    assert fb2["air"]["ul_samples"] == 0 and fb2["air"]["ul_crc_err_count"] == 0
    assert fb2["air"]["ul_bler_pct"] is None and fb2["severity"] == Severity.INFO


def test_historical_drop_without_late_samples_not_marked_sustained(tmp_path):
    """P1-01：仅较早时段发生突降且释放前最后 1.5s 无采样/无末段 DTX，不误判持续异常或 CRITICAL。"""
    p = tmp_path / "du_early_drop.log"
    p.write_text(
        _ul("2026-12-25T10:50:01.000", 17060, 4, 23, 1, 1, 30, -77)
        + _ul("2026-12-25T10:50:01.200", 17060, 4, 23, 0, 1, -13, -125)
        + "[2026-12-25T10:50:19.000]handle_ue_ctx_rel_cmd ueid[17060]\n",
        encoding="utf-8",
    )
    r = analyze_du_logs(p)
    rel = r.summary_metrics["releases"][0]
    assert rel["severity"] == Severity.WARN
    assert rel["air"]["sustained"] is False
    assert rel["air"]["same_rb_power_drop"] is not None
    assert rel["air"]["historical_drop_no_late"] is True
    assert rel["air"]["late_evidence_state"] == "no_late_samples"
    ev = next(e for e in r.evidences if e.category == "ue_release")
    assert "临近释放末段无空口采样" in ev.summary
    assert "释放前最后 1.5 秒无线链路持续异常" not in ev.summary


def test_historical_drop_insufficient_late_samples_and_cohort_offline_verdict(tmp_path):
    """Batch 6.1 P1-01/新增 P2：末段少量样本措辞准确；全历史突降群体独立计数且离线结论不误判掉线。"""
    # 1) 末段 1.5s 有 1 条正常样本（不足 2 条确认恢复）-> insufficient_late_samples
    p1 = tmp_path / "du_insuff_late.log"
    p1.write_text(
        _ul("2026-12-25T10:50:01.000", 17061, 4, 23, 1, 1, 30, -77)
        + _ul("2026-12-25T10:50:01.200", 17061, 4, 23, 0, 1, -13, -125)
        + _ul("2026-12-25T10:50:18.500", 17061, 4, 23, 1, 1, 30, -77)
        + "[2026-12-25T10:50:19.000]handle_ue_ctx_rel_cmd ueid[17061]\n",
        encoding="utf-8",
    )
    r1 = analyze_du_logs(p1)
    rel1 = r1.summary_metrics["releases"][0]
    assert rel1["severity"] == Severity.WARN and rel1["air"]["sustained"] is False and rel1["air"]["recovered"] is False
    assert rel1["air"]["recent_samples"] == 1 and rel1["air"]["late_evidence_state"] == "insufficient_late_samples"
    ev1 = next(e for e in r1.evidences if e.category == "ue_release")
    assert "临近释放末段仅 1 条采样不足以确认恢复" in ev1.summary
    assert "无空口采样" not in ev1.summary and "缺少空口采样" not in ev1.summary

    # 2) 6 终端全部仅为早期突降且末段无采样 -> 群体摘要单列“仅历史突降待核实”，离线结论绝不断言“存在异常掉线”
    p6 = tmp_path / "du_cohort_hist.log"
    lines = []
    for idx in range(6):
        rnti = 17080 + idx
        lines.append(_ul("2026-12-25T10:50:01.000", rnti, 4, 23, 1, 1, 30, -77))
        lines.append(_ul("2026-12-25T10:50:01.200", rnti, 4, 23, 0, 1, -13, -125))
        lines.append(f"[2026-12-25T10:50:19.{idx}00]handle_ue_ctx_rel_cmd ueid[{rnti}]\n")
    p6.write_text("".join(lines), encoding="utf-8")
    r6 = analyze_du_logs(p6)
    assert r6.summary_metrics["release_count"] == 6
    assert all(rel["air"]["historical_drop_no_late"] and not rel["air"]["sustained"] for rel in r6.summary_metrics["releases"])
    pack = build_evidence_pack([r6])
    cohort_line = next(r for g in pack.groups for r in g.rule_preliminary_findings if "群体汇总：" in r)
    assert "0 次空口异常、6 次仅历史突降待核实" in cohort_line and "0 次空口异常、6 次仅历史突降待核实" in pack.prompt_digest
    diag = diagnose(pack, "mock")
    assert verify_diagnosis(pack, diag).passed is True
    assert "存在异常掉线" not in diag.overall_verdict
    assert "存在早期空口突降，但临近释放末段证据不足，需核实是否异常掉线" in diag.overall_verdict


def test_dl_dense_nack_segments_aux_window_and_zero_rb_ignored(tmp_path):
    """P1-10 + P2-01 + P2-02：分离 NACK 不跨 100 ACK 合并；辅助计数按 20s 裁切；0 RB 不入功率基准。"""
    # 1) 两段分离的 25 条密集 NACK（4 NACK + 1 ACK 循环）中间隔 100 条 ACK
    p_nack = tmp_path / "du_nack_seg.log"
    lines = []
    for i in range(150):
        t = f"2026-12-25T10:50:{i // 10:02d}.{i % 10}00"
        if i < 25 or i >= 125:
            ack = 0 if (i % 5) < 4 else 1
        else:
            ack = 1
        lines.append(_dl(t, 17070, ack, 1))
    lines.append(
        "[2026-12-25T10:50:14.950][MAC_COMM][t:1][rg_sch_dhm.c:635][ERR][CORE-4]"
        "rgSCHDhmHqTbTrnsFail:dl harqFail ue[17070] maxHqTx[4]\n"
    )
    lines.append("[2026-12-25T10:50:15.000]handle_ue_ctx_rel_cmd ueid[17070]\n")
    p_nack.write_text("".join(lines), encoding="utf-8")
    r_nack = analyze_du_logs(p_nack)
    np = r_nack.summary_metrics["releases"][0]["air"]["dl_nack_phase"]
    assert np is not None
    assert np["nack_count"] == 20 and np["nack_pct"] >= 80.0
    assert np["end_ts"] - np["start_ts"] < 3.0

    # 2) P2-01 辅助计数按 20s 窗裁切 + P2-02 0 RB 不入功率基准
    p_aux = tmp_path / "du_aux_rb0.log"
    p_aux.write_text(
        "[2026-12-25T10:50:01.000][MAC_COMM][t:1][rg_sch_selector.c:100][DBG]"
        "rgSCHSlctrSrInd:rcv sr, ueId[17071]\n"
        + "[2026-12-25T10:50:02.000][MAC_COMM][t:1][rg_sch_selector.c:2859][WRN][CORE-4]"
        "rgSCHSlctrDlSelectUEs:dl new fail ue[17071] tb[0]\n"
        + _ul("2026-12-25T10:50:30.000", 17071, 0, 23, 1, 1, 30, -77)
        + _ul("2026-12-25T10:50:30.200", 17071, 0, 23, 0, 1, -13, -125)
        + "[2026-12-25T10:50:31.000]handle_ue_ctx_rel_cmd ueid[17071]\n",
        encoding="utf-8",
    )
    r_aux = analyze_du_logs(p_aux)
    air_aux = r_aux.summary_metrics["releases"][0]["air"]
    assert air_aux["sr_count"] == 0 and air_aux["dl_sched_fail_count"] == 0
    assert r_aux.summary_metrics["ul_dl_breakdown"]["sr_count"] == 1
    assert r_aux.summary_metrics["ul_dl_breakdown"]["dl_sched_fail_count"] == 1
    assert air_aux["same_rb_power_drop"] is None
    assert air_aux["ul_crc_err_count"] == 1 and air_aux["ul_crc_ok_count"] == 1
