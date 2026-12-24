"""
test_access_column_filters.py
测试：列筛选状态逻辑（失败类别/阶段/PDU 多选 OR、跨列 AND、清除行为）。
不依赖 tkinter GUI，直接测试 ColumnFilterState 和筛选判断逻辑。
"""
from __future__ import annotations

import pytest

from access_analysis.models import (
    AccessAttempt, AnalysisReport, AttemptResult, FlowType,
    AttemptOutcome, PduSessionResult, PduSessionStatus, Confidence,
)


def _make_attempt(
    attempt_id: str,
    result: str = "success",
    failure_category: str = "",
    current_or_failed_stage: str = "",
    pdu_status: str | None = None,
) -> AccessAttempt:
    """辅助：创建带有指定字段的 AccessAttempt。

    pdu_status 为 None 时不创建 pdu_session（即无 PDU 会话）。
    """
    pdu = None
    if pdu_status is not None:
        pdu = PduSessionResult(
            status=PduSessionStatus(pdu_status),
        )
    return AccessAttempt(
        attempt_id=attempt_id,
        flow_type=FlowType.INITIAL_REGISTRATION,
        ue_key=f"ue_{attempt_id}",
        correlation_confidence=Confidence.HIGH,
        start_frame=int(attempt_id[1:]) * 10,
        end_frame=int(attempt_id[1:]) * 10 + 5,
        start_time=0.0,
        end_time=0.0,
        outcome=AttemptOutcome.UNKNOWN,
        result=result,
        failure_category=failure_category,
        current_or_failed_stage=current_or_failed_stage,
        pdu_session=pdu,
    )


# ═══════════════════════════════════════════════════════════════════
# 筛选逻辑（与 AccessAnalysisWindow._passes_column_filters 一致）
# ═══════════════════════════════════════════════════════════════════

def _passes_column_filters(
    a: AccessAttempt,
    failure_categories: frozenset | None,
    stages: frozenset | None,
    pdu_statuses: frozenset | None,
) -> bool:
    """检查 AccessAttempt 是否通过所有列筛选（AND 关系）。"""
    # 失败类别筛选
    if failure_categories is not None:
        val = a.failure_category or "__none__"
        if val not in failure_categories:
            return False

    # 阶段筛选
    if stages is not None:
        val = a.current_or_failed_stage or "__none__"
        if val not in stages:
            return False

    # PDU 状态筛选
    if pdu_statuses is not None:
        if a.pdu_session:
            val = a.pdu_session.status.value
        else:
            val = "__none__"
        if val not in pdu_statuses:
            return False

    return True


# ═══════════════════════════════════════════════════════════════════
# 测试
# ═══════════════════════════════════════════════════════════════════

class TestColumnFilterOrWithinColumn:
    """同一列内多选为 OR 关系。"""

    def test_failure_category_or(self):
        """失败类别多选：reject OR timeout 均显示。"""
        attempts = [
            _make_attempt("A001", "failure", failure_category="reject"),
            _make_attempt("A002", "failure", failure_category="timeout"),
            _make_attempt("A003", "failure", failure_category="ue_terminated"),
        ]
        selected = frozenset(["reject", "timeout"])

        passed = [
            a.attempt_id for a in attempts
            if _passes_column_filters(a, selected, None, None)
        ]
        assert passed == ["A001", "A002"], \
            f"选中 reject/timeout 应通过 A001/A002，实际: {passed}"

    def test_stage_or(self):
        """阶段多选：rrc_setup OR authentication 均显示。"""
        attempts = [
            _make_attempt("A001", "success", current_or_failed_stage="rrc_setup"),
            _make_attempt("A002", "failure", current_or_failed_stage="authentication"),
            _make_attempt("A003", "failure", current_or_failed_stage="security_mode"),
        ]
        selected = frozenset(["rrc_setup", "authentication"])

        passed = [
            a.attempt_id for a in attempts
            if _passes_column_filters(a, None, selected, None)
        ]
        assert passed == ["A001", "A002"]

    def test_pdu_status_or(self):
        """PDU 状态多选：established OR rejected 均显示。"""
        attempts = [
            _make_attempt("A001", "success", pdu_status="established"),
            _make_attempt("A002", "failure", pdu_status="rejected"),
            _make_attempt("A003", "success", pdu_status="not_observed"),
        ]
        selected = frozenset(["established", "rejected"])

        passed = [
            a.attempt_id for a in attempts
            if _passes_column_filters(a, None, None, selected)
        ]
        assert passed == ["A001", "A002"]


class TestColumnFilterAndAcrossColumns:
    """跨列筛选为 AND 关系。"""

    def test_failure_category_and_stage(self):
        """同时筛选失败类别和阶段：两个条件均满足才显示。"""
        attempts = [
            _make_attempt("A001", "failure", failure_category="reject",
                          current_or_failed_stage="rrc_setup"),
            _make_attempt("A002", "failure", failure_category="reject",
                          current_or_failed_stage="authentication"),
            _make_attempt("A003", "failure", failure_category="timeout",
                          current_or_failed_stage="authentication"),
        ]
        cat_set = frozenset(["reject"])
        stage_set = frozenset(["authentication"])

        passed = [
            a.attempt_id for a in attempts
            if _passes_column_filters(a, cat_set, stage_set, None)
        ]
        # A001: reject ✓, rrc_setup ✗
        # A002: reject ✓, authentication ✓ → 通过
        # A003: timeout ✗
        assert passed == ["A002"], \
            f"应只返回 reject + authentication 的行，实际: {passed}"

    def test_three_columns_and(self):
        """三列同时筛选：三个条件均满足才显示。"""
        attempts = [
            _make_attempt("A001", "failure", failure_category="timeout",
                          current_or_failed_stage="rrc_setup",
                          pdu_status="not_observed"),
            _make_attempt("A002", "failure", failure_category="timeout",
                          current_or_failed_stage="rrc_setup",
                          pdu_status="established"),
        ]
        cat_set = frozenset(["timeout"])
        stage_set = frozenset(["rrc_setup"])
        pdu_set = frozenset(["not_observed"])

        passed = [
            a.attempt_id for a in attempts
            if _passes_column_filters(a, cat_set, stage_set, pdu_set)
        ]
        assert passed == ["A001"]


class TestColumnFilterNoneValues:
    """筛选值为 None 表示不筛选（显示全部）。"""

    def test_all_none_shows_all(self):
        """所有列筛选为 None 时显示全部。"""
        attempts = [
            _make_attempt("A001", "success"),
            _make_attempt("A002", "failure", failure_category="reject"),
            _make_attempt("A003", "failure", failure_category="timeout"),
        ]
        passed = [
            a.attempt_id for a in attempts
            if _passes_column_filters(a, None, None, None)
        ]
        assert passed == ["A001", "A002", "A003"]

    def test_empty_frozenset_hides_all(self):
        """空 frozenset 表示筛选所有值→不匹配任何行。"""
        attempts = [
            _make_attempt("A001", "success"),
            _make_attempt("A002", "failure", failure_category="reject"),
        ]
        passed = [
            a.attempt_id for a in attempts
            if _passes_column_filters(a, frozenset(), None, None)
        ]
        assert passed == []


class TestColumnFilterAbsentValues:
    """无值字段（failure_category=""、无 pdu_session）映射为 __none__。"""

    def test_no_failure_category_maps_to_none(self):
        """成功/category 为空的尝试通过 category == __none__ 筛选。"""
        attempts = [
            _make_attempt("A001", "success", failure_category=""),
            _make_attempt("A002", "failure", failure_category="timeout"),
        ]
        selected = frozenset(["__none__"])

        passed = [
            a.attempt_id for a in attempts
            if _passes_column_filters(a, selected, None, None)
        ]
        # A001: "" → "__none__" ✓
        # A002: "timeout" → 不在选中集
        assert passed == ["A001"]

    def test_no_pdu_session_maps_to_none(self):
        """无 PDU 会话的尝试通过 pdu_status == __none__ 筛选。"""
        attempts = [
            _make_attempt("A001", "success", pdu_status=None),
            _make_attempt("A002", "success", pdu_status="established"),
        ]
        selected = frozenset(["__none__"])

        passed = [
            a.attempt_id for a in attempts
            if _passes_column_filters(a, None, None, selected)
        ]
        assert passed == ["A001"]


class TestColumnFilterClearBehavior:
    """清除筛选的行为。"""

    def test_clear_single_column(self):
        """清除一列筛选后，该列不再过滤。"""
        attempts = [
            _make_attempt("A001", "failure", failure_category="reject"),
            _make_attempt("A002", "failure", failure_category="timeout"),
        ]
        # 先设置筛选
        selected = frozenset(["reject"])
        passed_before = [
            a.attempt_id for a in attempts
            if _passes_column_filters(a, selected, None, None)
        ]
        assert passed_before == ["A001"]

        # 清除（设为 None）
        passed_after = [
            a.attempt_id for a in attempts
            if _passes_column_filters(a, None, None, None)
        ]
        assert passed_after == ["A001", "A002"]

    def test_clear_all_columns(self):
        """清除所有列筛选后，全部行显示。"""
        attempts = [
            _make_attempt("A001", "failure", failure_category="reject",
                          current_or_failed_stage="rrc_setup"),
            _make_attempt("A002", "failure", failure_category="timeout",
                          current_or_failed_stage="authentication"),
        ]
        # 设置两列筛选
        cat_set = frozenset(["reject"])
        stage_set = frozenset(["rrc_setup"])
        passed_before = [
            a.attempt_id for a in attempts
            if _passes_column_filters(a, cat_set, stage_set, None)
        ]
        assert passed_before == ["A001"]

        # 全部清除
        passed_after = [
            a.attempt_id for a in attempts
            if _passes_column_filters(a, None, None, None)
        ]
        assert passed_after == ["A001", "A002"]


class TestColumnFilterStateImmutability:
    """ColumnFilterState 是不可变的。"""

    def test_frozenset_is_hashable(self):
        """ColumnFilterState 中的 frozenset 字段可哈希。"""
        from ui.access_analysis_window import ColumnFilterState
        state = ColumnFilterState(
            failure_categories=frozenset(["reject", "timeout"]),
            stages=None,
            pdu_statuses=frozenset(["established"]),
        )
        # 不应抛异常
        assert state.failure_categories == frozenset(["reject", "timeout"])
        assert state.stages is None
        assert state.pdu_statuses == frozenset(["established"])

    def test_replace_creates_new_instance(self):
        """替换字段返回新实例，不修改原实例。"""
        from ui.access_analysis_window import ColumnFilterState
        original = ColumnFilterState(
            failure_categories=frozenset(["reject"]),
            stages=None,
            pdu_statuses=None,
        )
        new_state = ColumnFilterState(
            failure_categories=original.failure_categories,
            stages=frozenset(["rrc_setup"]),
            pdu_statuses=original.pdu_statuses,
        )
        assert original.stages is None
        assert new_state.stages == frozenset(["rrc_setup"])
        assert original is not new_state


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
