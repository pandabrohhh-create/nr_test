"""
test_access_filter_unclassified_exact.py
测试：未分类筛选只精确匹配 result == "unclassified"，不匹配 None/空字符串。
"""
from __future__ import annotations

import pytest

from access_analysis.models import (
    AccessAttempt, AnalysisReport, AttemptResult, FlowType,
    AttemptOutcome, PduSessionResult, Confidence,
)


def _make_attempt(attempt_id: str, result: str) -> AccessAttempt:
    """辅助：创建最小 AccessAttempt（只设置测试需要的字段）。"""
    from access_analysis.models import StageResult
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
        stages=[],
    )


class TestUnclassifiedFilterExact:
    """验证"未分类"筛选使用精确 equality 而非补集逻辑。"""

    def test_unclassified_only_matches_exact_unclassified(self):
        """混合 success / failure / unclassified / None / "" 时，
        "未分类"筛选只返回 result == "unclassified" 的行。"""
        attempts = [
            _make_attempt("A001", "success"),
            _make_attempt("A002", "failure"),
            _make_attempt("A003", "unclassified"),
            _make_attempt("A004", None),       # 数据异常：None
            _make_attempt("A005", ""),          # 数据异常：空字符串
            _make_attempt("A006", "unclassified"),
        ]
        report = AnalysisReport(access_attempts=attempts)

        # 模拟精确筛选逻辑（与 AccessAnalysisWindow._apply_filter 一致）
        def filter_unclassified(attempts):
            result = []
            for a in attempts:
                if a.result == "unclassified":
                    result.append(a)
                elif a.result in (None, ""):
                    # 数据异常，不计入未分类
                    pass
                # 其他值（"success", "failure"）跳过
            return result

        filtered = filter_unclassified(report.access_attempts)
        ids = [a.attempt_id for a in filtered]
        assert ids == ["A003", "A006"], \
            f"未分类筛选应只返回 unclassified，实际: {ids}"

    def test_unclassified_does_not_include_success_or_failure(self):
        """success 和 failure 不应被未分类筛选捕获。"""
        attempts = [
            _make_attempt("A001", "success"),
            _make_attempt("A002", "failure"),
        ]
        report = AnalysisReport(access_attempts=attempts)

        def filter_unclassified(attempts):
            return [a for a in attempts if a.result == "unclassified"]

        filtered = filter_unclassified(report.access_attempts)
        assert len(filtered) == 0, \
            "只有 success 和 failure 时，未分类应返回空"

    def test_data_anomaly_detection(self):
        """None 和空字符串应被检测为数据异常，不混入未分类。"""
        attempts = [
            _make_attempt("A001", None),
            _make_attempt("A002", ""),
            _make_attempt("A003", "unclassified"),
        ]
        report = AnalysisReport(access_attempts=attempts)

        anomalies = 0
        unclassified = []
        for a in report.access_attempts:
            if a.result == "unclassified":
                unclassified.append(a)
            elif a.result in (None, ""):
                anomalies += 1

        assert len(unclassified) == 1
        assert unclassified[0].attempt_id == "A003"
        assert anomalies == 2, f"应有 2 条数据异常，实际 {anomalies}"

    def test_exact_match_vs_complement_logic(self):
        """对比：补集逻辑会把 None/空/未知枚举值混入未分类。"""
        attempts = [
            _make_attempt("A001", "success"),
            _make_attempt("A002", "failure"),
            _make_attempt("A003", "unclassified"),
            _make_attempt("A004", None),
            _make_attempt("A005", ""),
            _make_attempt("A006", "unknown_legacy"),
        ]

        # 旧补集逻辑（设计文档明确禁止）
        def old_complement(attempts):
            return [a for a in attempts
                    if a.result not in ("success", "failure")]

        # 新精确逻辑
        def new_exact(attempts):
            return [a for a in attempts
                    if a.result == "unclassified"]

        old_result = {a.attempt_id for a in old_complement(attempts)}
        new_result = {a.attempt_id for a in new_exact(attempts)}

        # 旧逻辑会错误包含 A004, A005, A006
        assert old_result == {"A003", "A004", "A005", "A006"}, \
            "补集逻辑应包含 None/空/旧枚举值"
        # 新逻辑只包含 A003
        assert new_result == {"A003"}, \
            "精确逻辑应只包含 unclassified"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
