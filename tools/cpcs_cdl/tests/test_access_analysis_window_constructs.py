"""
tests/test_access_analysis_window_constructs.py —— v10: 窗口构造防崩测试

验证：
1. 用最小 AnalysisReport 创建 AccessAnalysisWindow 不会 NameError
2. PDU 和重建立标签的 parent 为 self._ov_biz_cell（不是未定义变量 biz_cell）
3. 窗口创建失败不影响 AnalysisReport 数据完整性
"""
import sys
import tkinter as tk
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_window_constructs_with_minimal_report():
    """验证用最小 AnalysisReport 创建窗口不抛出 NameError。"""
    from access_analysis.models import (
        AnalysisReport, AccessAttempt, CaptureMetadata,
        FlowType, AttemptOutcome, Confidence,
    )
    from ui.access_analysis_window import AccessAnalysisWindow

    # 构建最小 report
    report = AnalysisReport(
        access_attempts=[],
        radio_recovery_events=[],
        total_attempts=0,
        success_count=0,
        failure_total=0,
    )

    # 创建隐藏的 root（不显示 GUI）
    root = tk.Tk()
    root.withdraw()

    try:
        # 关键断言：窗口创建不抛出异常（特别是 NameError: name 'biz_cell' is not defined）
        window = AccessAnalysisWindow(root, report)
        window.destroy()
        result = "OK"
    except NameError as e:
        result = f"NameError: {e}"
    except Exception as e:
        result = f"Exception: {type(e).__name__}: {e}"
    finally:
        root.destroy()

    assert result == "OK", f"Window creation failed: {result}"
    print("✅ test_window_constructs_with_minimal_report PASSED")


def test_biz_cell_parent_correct():
    """验证 PDU 和重建立标签的 parent 是 self._ov_biz_cell。"""
    from access_analysis.models import (
        AnalysisReport, AccessAttempt,
        FlowType, AttemptOutcome, Confidence,
    )
    from ui.access_analysis_window import AccessAnalysisWindow

    report = AnalysisReport(
        access_attempts=[],
        total_attempts=0,
        success_count=0,
    )

    root = tk.Tk()
    root.withdraw()

    try:
        window = AccessAnalysisWindow(root, report)

        # 验证 _ov_biz_cell 被正确创建
        assert hasattr(window, '_ov_biz_cell'), "Missing _ov_biz_cell attribute"
        ov_biz = window._ov_biz_cell
        assert isinstance(ov_biz, tk.Frame), "_ov_biz_cell should be a Frame"

        # 验证 PDU 和重建立标签的 master 是 _ov_biz_cell
        assert hasattr(window, '_ov_pdu_rate_val'), "Missing _ov_pdu_rate_val"
        pdu_parent = window._ov_pdu_rate_val.master
        assert pdu_parent is ov_biz, \
            f"_ov_pdu_rate_val parent should be _ov_biz_cell, got {pdu_parent}"

        assert hasattr(window, '_ov_recovery_val'), "Missing _ov_recovery_val"
        recovery_parent = window._ov_recovery_val.master
        assert recovery_parent is ov_biz, \
            f"_ov_recovery_val parent should be _ov_biz_cell, got {recovery_parent}"

        window.destroy()
    finally:
        root.destroy()

    print("✅ test_biz_cell_parent_correct PASSED")


def test_window_with_attempts_no_nameerror():
    """验证包含 attempts 的 report 创建窗口不崩。"""
    from access_analysis.models import (
        AnalysisReport, AccessAttempt, CaptureMetadata,
        FlowType, AttemptOutcome, Confidence,
    )
    from ui.access_analysis_window import AccessAnalysisWindow

    # 创建包含 attempt 的 report
    attempt = AccessAttempt(
        attempt_id="A001",
        flow_type=FlowType.INITIAL_REGISTRATION,
        ue_key="test_ue",
        correlation_confidence=Confidence.HIGH,
        start_frame=1,
        end_frame=10,
        start_time=0.0,
        end_time=1.0,
        outcome=AttemptOutcome.SUCCESS,
        result="success",
        lifecycle_state="succeeded",
    )

    report = AnalysisReport(
        access_attempts=[attempt],
        total_attempts=1,
        success_count=1,
        failure_total=0,
    )

    root = tk.Tk()
    root.withdraw()

    try:
        window = AccessAnalysisWindow(root, report)
        window.destroy()
        result = "OK"
    except NameError as e:
        result = f"NameError: {e}"
    except Exception as e:
        result = f"Exception: {type(e).__name__}: {e}"
    finally:
        root.destroy()

    assert result == "OK", f"Window creation with attempts failed: {result}"
    print("✅ test_window_with_attempts_no_nameerror PASSED")


if __name__ == "__main__":
    test_window_constructs_with_minimal_report()
    test_biz_cell_parent_correct()
    test_window_with_attempts_no_nameerror()
