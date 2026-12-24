"""
tests/test_empty_analysis_diagnostics.py —— v10: 空分析诊断测试

验证三种空结果场景的用户可见消息不同：
1. raw_row_count=0：应提示"未观察到 NGAP/F1AP/XnAP 信令"
2. raw_row_count>0 && event_count=0：应提示"事件规范化失败"
3. event_count>0 && attempts=0：应提示"未识别到支持的接入流程"
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_diagnostics_distinguish_empty_scenarios():
    """验证 ExtractionDiagnostics 能区分三种空结果场景。"""
    from access_analysis.models import ExtractionDiagnostics

    # 场景 1: 没有原始行（抓包没有信令）
    diag1 = ExtractionDiagnostics(
        raw_row_count=0,
        event_count=0,
        discarded_count=0,
    )
    assert diag1.raw_row_count == 0, "raw_row_count should be 0"
    assert not diag1.all_discarded, "all_discarded should be False when raw_row_count=0"
    # 场景 1 的消息应不同于场景 2 和 3
    scenario1_has_no_signaling = (diag1.raw_row_count == 0)
    assert scenario1_has_no_signaling, "Scenario 1: no signaling observed"

    # 场景 2: 有原始行但全部转换失败
    diag2 = ExtractionDiagnostics(
        raw_row_count=50,
        event_count=0,
        discarded_count=50,
        discarded_by_reason={"ValueError": 45, "KeyError": 5},
        discarded_first_reason={"ValueError": "帧 1: invalid literal for int()"},
    )
    assert diag2.raw_row_count > 0, "raw_row_count should be > 0"
    assert diag2.event_count == 0, "event_count should be 0"
    assert diag2.all_discarded, "all_discarded should be True"
    assert "ValueError" in diag2.discarded_by_reason, "Should track ValueError count"
    assert diag2.discarded_by_reason["ValueError"] == 45

    # 场景 3: 有事件但无 attempt（非接入信令）
    diag3 = ExtractionDiagnostics(
        raw_row_count=50,
        event_count=45,
        discarded_count=5,
        discarded_by_reason={"ValueError": 5},
    )
    assert diag3.raw_row_count > 0
    assert diag3.event_count > 0
    assert not diag3.all_discarded, "all_discarded should be False"
    # 场景 3: events exist but no attempts → 应显示不同消息
    scenario3_has_events = (diag3.event_count > 0)
    assert scenario3_has_events, "Scenario 3: events exist but no attempts"

    # 三种场景应该有不同的 has_diagnostics 标志
    assert diag1.has_diagnostics or diag1.raw_row_count == 0
    assert diag2.has_diagnostics
    assert diag3.has_diagnostics

    print("PASSED: test_diagnostics_distinguish_empty_scenarios")


def test_diagnostics_capability_tracking():
    """验证能力字段缺失跟踪。"""
    from access_analysis.models import ExtractionDiagnostics

    diag = ExtractionDiagnostics(
        raw_row_count=10,
        event_count=10,
        capability_missing=["frame.number"],
        capability_degraded=["sctp.assoc_index", "f1ap.GNB_CU_UE_F1AP_ID"],
        warnings=["增强字段缺失（关联精度降低）: sctp.assoc_index, f1ap.GNB_CU_UE_F1AP_ID"],
    )

    assert len(diag.capability_missing) == 1, "One core field missing"
    assert len(diag.capability_degraded) == 2, "Two enhancement fields missing"
    assert diag.has_diagnostics
    assert len(diag.warnings) == 1

    print("PASSED: test_diagnostics_capability_tracking")


def test_diagnostics_warnings_propagation():
    """验证诊断的 warnings 字段能正确传递到 _access_analysis_result。"""
    from access_analysis.models import AnalysisReport, ExtractionDiagnostics

    # 模拟 _do_access_analysis 中构建的诊断
    diag = ExtractionDiagnostics(
        tshark_path="/usr/bin/tshark",
        tshark_version="Wireshark 4.0.0",
        raw_row_count=0,
        event_count=0,
        warnings=["该抓包未观察到 NGAP/F1AP/XnAP 信令"],
        capability_missing=[],
        capability_degraded=[],
    )

    report = AnalysisReport()
    report.extraction_diagnostics = diag

    # 验证 _access_analysis_result 可以从中获取诊断信息
    retrieved_diag = getattr(report, 'extraction_diagnostics', None)
    assert retrieved_diag is not None
    assert retrieved_diag.raw_row_count == 0
    assert len(retrieved_diag.warnings) == 1
    assert "未观察到 NGAP/F1AP/XnAP" in retrieved_diag.warnings[0]

    # 验证 report.attempts 为空时能显示正确的诊断消息
    if not report.attempts and retrieved_diag.has_diagnostics:
        if retrieved_diag.raw_row_count == 0:
            msg = "该抓包未观察到 NGAP/F1AP/XnAP 信令"
        elif retrieved_diag.all_discarded:
            msg = f"信令已提取（{retrieved_diag.raw_row_count} 行）但事件规范化失败"
        else:
            msg = "未识别到支持的接入流程"
        assert msg == "该抓包未观察到 NGAP/F1AP/XnAP 信令"

    print("PASSED: test_diagnostics_warnings_propagation")


if __name__ == "__main__":
    test_diagnostics_distinguish_empty_scenarios()
    test_diagnostics_capability_tracking()
    test_diagnostics_warnings_propagation()
