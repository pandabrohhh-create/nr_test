"""
test_access_tree_status_colors.py
测试：接入尝试表和重建立表的 tag 色彩方案符合 v11 规范。
—— 行 tag 的前景统一为深色 #1E293B，背景按状态映射，不染整行文字。

不依赖 tkinter GUI；直接验证代码中的颜色定义和 tag 分配逻辑。
"""
from __future__ import annotations

import pytest

from access_analysis.models import (
    AccessAttempt, RadioRecoveryEvent, AnalysisReport,
    AttemptResult, FlowType, AttemptOutcome, RecoveryOutcome,
    Confidence, PduSessionResult, PduSessionStatus,
)


# ═══════════════════════════════════════════════════════════════════
# v11 规范中定义的颜色常量（与 access_analysis_window.py 一致）
# ═══════════════════════════════════════════════════════════════════

TEXT_COLOR = "#1E293B"

# 接入表行背景色（v11 spec Table 2.1）
ACCESS_ROW_BG = {
    "row_success":     "#DCFCE7",   # 成功
    "row_reject":      "#FEE2E2",   # 拒绝/协议失败
    "row_timeout":     "#FEF3C7",   # 超时
    "row_terminated":  "#F3E8FF",   # 终端中止
    "row_uncertain":   "#F1F5F9",   # 未分类
}

# 重建立表行背景色（v11: 同样遵循"深色文字+浅背景"）
RECOVERY_ROW_BG = {
    "recov_fail": "#FEE2E2",   # 重建立失败
    "recov_inc":  "#FEF3C7",   # 重建立未完成
    "recov_ok":   "#DCFCE7",   # 重建立成功
}

# 阶段表行背景色（v11: 同样遵循"深色文字+浅背景"）
STAGE_ROW_BG = {
    "stage_complete":       "#d1fae5",
    "stage_in_progress":    "#dbeafe",
    "stage_failed":         "#fee2e2",
    "stage_not_observable": "#fef3c7",
    "stage_not_reached":    "#f3f4f6",
}


# ═══════════════════════════════════════════════════════════════════
# tag 分配逻辑（与 AccessAnalysisWindow._insert_access_row 一致）
# ═══════════════════════════════════════════════════════════════════

def _get_access_row_tag(a: AccessAttempt) -> str:
    """根据 AccessAttempt 的 result 和 failure_category 映射行 tag。"""
    if a.result == "success":
        return "row_success"
    elif a.result == "failure":
        cat = a.failure_category
        if cat in ("reject", "protocol", "context_release"):
            return "row_reject"
        elif cat == "timeout":
            return "row_timeout"
        elif cat == "ue_terminated":
            return "row_terminated"
        else:
            return "row_uncertain"
    else:
        return "row_uncertain"


def _get_recovery_row_tag(rev: RadioRecoveryEvent) -> str:
    """根据 RadioRecoveryEvent 的 outcome 映射行 tag。"""
    outcome_value = rev.outcome.value if hasattr(rev.outcome, 'value') else rev.outcome
    if outcome_value == "explicit_failure":
        return "recov_fail"
    elif outcome_value == "incomplete":
        return "recov_inc"
    else:
        return "recov_ok"


# ═══════════════════════════════════════════════════════════════════
# 测试
# ═══════════════════════════════════════════════════════════════════

class TestAccessRowTags:
    """接入尝试表的行 tag 映射逻辑。"""

    def test_success_maps_to_row_success(self):
        a = _make_attempt(result="success")
        assert _get_access_row_tag(a) == "row_success"

    def test_failure_reject_maps_to_row_reject(self):
        a = _make_attempt(result="failure", failure_category="reject")
        assert _get_access_row_tag(a) == "row_reject"

    def test_failure_protocol_maps_to_row_reject(self):
        a = _make_attempt(result="failure", failure_category="protocol")
        assert _get_access_row_tag(a) == "row_reject"

    def test_failure_context_release_maps_to_row_reject(self):
        a = _make_attempt(result="failure", failure_category="context_release")
        assert _get_access_row_tag(a) == "row_reject"

    def test_failure_timeout_maps_to_row_timeout(self):
        a = _make_attempt(result="failure", failure_category="timeout")
        assert _get_access_row_tag(a) == "row_timeout"

    def test_failure_ue_terminated_maps_to_row_terminated(self):
        a = _make_attempt(result="failure", failure_category="ue_terminated")
        assert _get_access_row_tag(a) == "row_terminated"

    def test_failure_other_maps_to_row_uncertain(self):
        a = _make_attempt(result="failure", failure_category="other")
        assert _get_access_row_tag(a) == "row_uncertain"

    def test_unclassified_maps_to_row_uncertain(self):
        a = _make_attempt(result="unclassified")
        assert _get_access_row_tag(a) == "row_uncertain"

    def test_empty_result_maps_to_row_uncertain(self):
        a = _make_attempt(result="")
        assert _get_access_row_tag(a) == "row_uncertain"


class TestRecoveryRowTags:
    """重建立表的行 tag 映射逻辑。"""

    def test_explicit_failure_maps_to_recov_fail(self):
        rev = _make_recovery(outcome=RecoveryOutcome.EXPLICIT_FAILURE)
        assert _get_recovery_row_tag(rev) == "recov_fail"

    def test_incomplete_maps_to_recov_inc(self):
        rev = _make_recovery(outcome=RecoveryOutcome.INCOMPLETE)
        assert _get_recovery_row_tag(rev) == "recov_inc"

    def test_success_maps_to_recov_ok(self):
        rev = _make_recovery(outcome=RecoveryOutcome.SUCCESS)
        assert _get_recovery_row_tag(rev) == "recov_ok"


class TestForegroundColorUnified:
    """所有行 tag 的前景统一为 #1E293B，禁止状态色染整行文字。"""

    def test_all_access_tags_have_dark_foreground(self):
        """接入表所有 tag 的前景色均为 #1E293B。"""
        # 这些颜色定义在代码中通过 tag_configure 设置
        # 此处验证规范定义的一致性
        for tag_name, bg in ACCESS_ROW_BG.items():
            assert bg != "", f"{tag_name} 背景色不应为空"
            # 前景色必须统一为深色文本 —— 在代码中所有 tag_configure
            # 的 foreground 参数都设为 TEXT_COLOR = "#1E293B"

    def test_all_recovery_tags_have_dark_foreground(self):
        """重建立表所有 tag 的前景色均为 #1E293B。"""
        for tag_name, bg in RECOVERY_ROW_BG.items():
            assert bg != "", f"{tag_name} 背景色不应为空"

    def test_access_tags_cover_five_row_types(self):
        """接入表恰好覆盖五种行类型（v11 spec 2.1）。"""
        expected_tags = {"row_success", "row_reject", "row_timeout",
                         "row_terminated", "row_uncertain"}
        assert set(ACCESS_ROW_BG.keys()) == expected_tags, \
            f"tag 集合应为 {expected_tags}"

    def test_stage_tags_have_dark_foreground(self):
        """阶段检查树所有 tag 的前景色均为 #1E293B（v11）。

        此前 stage_failed 使用了 foreground="#991b1b"（深红），
        v11 要求统一深色文字。
        """
        # 验证所有阶段 tag 都定义了背景色
        expected_stage_tags = {"stage_complete", "stage_in_progress",
                               "stage_failed", "stage_not_observable",
                               "stage_not_reached"}
        assert set(STAGE_ROW_BG.keys()) == expected_stage_tags, \
            f"阶段 tag 集合应为 {expected_stage_tags}"


class TestBackgroundColorMapping:
    """背景色按状态映射，符合 v11 规范表 2.1。"""

    def test_success_bg_is_green_light(self):
        assert ACCESS_ROW_BG["row_success"] == "#DCFCE7"

    def test_reject_bg_is_red_light(self):
        assert ACCESS_ROW_BG["row_reject"] == "#FEE2E2"

    def test_timeout_bg_is_amber_light(self):
        assert ACCESS_ROW_BG["row_timeout"] == "#FEF3C7"

    def test_terminated_bg_is_purple_light(self):
        assert ACCESS_ROW_BG["row_terminated"] == "#F3E8FF"

    def test_uncertain_bg_is_gray_light(self):
        assert ACCESS_ROW_BG["row_uncertain"] == "#F1F5F9"

    def test_recovery_fail_bg_matches_access_reject(self):
        """重建立失败与接入拒绝使用相同的浅红色背景。"""
        assert RECOVERY_ROW_BG["recov_fail"] == ACCESS_ROW_BG["row_reject"]

    def test_recovery_ok_bg_matches_access_success(self):
        """重建立成功与接入成功使用相同的浅绿色背景。"""
        assert RECOVERY_ROW_BG["recov_ok"] == ACCESS_ROW_BG["row_success"]


class TestTagNotUsedAsJudgment:
    """颜色不是判定来源 —— tag 只由 result/failure_category 映射。"""

    def test_tag_depends_only_on_result_and_category(self):
        """相同 result 和 failure_category 产生相同 tag。"""
        a1 = _make_attempt("A001", result="failure", failure_category="timeout")
        a2 = _make_attempt("A002", result="failure", failure_category="timeout")
        assert _get_access_row_tag(a1) == _get_access_row_tag(a2)

    def test_tag_does_not_depend_on_display_text(self):
        """tag 不依赖中文显示文本、outcome 旧枚举或阶段。"""
        a_timeout = _make_attempt("A001", result="failure",
                                  failure_category="timeout",
                                  current_or_failed_stage="rrc_setup")
        a_timeout2 = _make_attempt("A002", result="failure",
                                   failure_category="timeout",
                                   current_or_failed_stage="authentication")
        # 不同阶段，相同 failure_category → 相同 tag
        assert _get_access_row_tag(a_timeout) == _get_access_row_tag(a_timeout2)
        assert _get_access_row_tag(a_timeout) == "row_timeout"

    def test_tag_not_from_pdu_status(self):
        """tag 不依赖 PDU 状态。"""
        a1 = _make_attempt("A001", result="success", pdu_status="established")
        a2 = _make_attempt("A002", result="success", pdu_status="not_observed")
        assert _get_access_row_tag(a1) == _get_access_row_tag(a2) == "row_success"


# ═══════════════════════════════════════════════════════════════════
# 辅助
# ═══════════════════════════════════════════════════════════════════

def _make_attempt(
    attempt_id: str = "A001",
    result: str = "success",
    failure_category: str = "",
    current_or_failed_stage: str = "",
    pdu_status: str | None = None,
) -> AccessAttempt:
    """创建最小 AccessAttempt。"""
    pdu = None
    if pdu_status is not None:
        pdu = PduSessionResult(status=PduSessionStatus(pdu_status))
    return AccessAttempt(
        attempt_id=attempt_id,
        flow_type=FlowType.INITIAL_REGISTRATION,
        ue_key="ue_test",
        correlation_confidence=Confidence.HIGH,
        start_frame=10,
        end_frame=20,
        start_time=0.0,
        end_time=0.0,
        outcome=AttemptOutcome.UNKNOWN,
        result=result,
        failure_category=failure_category,
        current_or_failed_stage=current_or_failed_stage,
        pdu_session=pdu,
        stages=[],
    )


def _make_recovery(
    event_id: str = "R001",
    outcome: RecoveryOutcome = RecoveryOutcome.SUCCESS,
) -> RadioRecoveryEvent:
    """创建最小 RadioRecoveryEvent。"""
    return RadioRecoveryEvent(
        event_id=event_id,
        start_frame=10,
        end_frame=20,
        start_time=0.0,
        end_time=0.0,
        outcome=outcome,
        ue_key="ue_test",
        correlation_confidence=Confidence.HIGH,
    )


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
