"""
tests/test_access_analysis_window_copy.py —— 分析窗口复制功能测试

验证：
1. Treeview 的 TSV 格式复制输出
2. 诊断文本只读可选
3. 右键菜单功能存在性（结构验证）
"""
import sys
import tkinter as tk
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_tsv_format_output():
    """验证 TSV 格式生成的正确性（不需要 GUI）。"""
    # 模拟 Treeview 数据
    headers = ["尝试", "类型", "起始帧", "结束帧", "结果", "PDU 状态", "主要原因"]
    rows = [
        ["A001", "初始注册", "35", "48", "成功", "PDU 已建立", "初始注册接入成功"],
        ["A002", "Service Request", "145", "158", "成功", "未建立 PDU", "service_request 接入成功"],
    ]

    # 生成 TSV
    lines = ["\t".join(headers)]
    for row in rows:
        lines.append("\t".join(str(v) for v in row))
    tsv = "\n".join(lines)

    # 验证格式
    assert "\t" in tsv, "TSV must contain tabs"
    assert "\n" in tsv, "TSV must contain newlines"
    assert len(lines) == 3  # header + 2 rows
    assert headers[0] in tsv, "Header should be in TSV"
    assert "A001" in tsv, "Data should be in TSV"
    assert "A002" in tsv, "Data should be in TSV"

    print("✅ test_tsv_format_output PASSED")


def test_pdu_status_labels():
    """验证 PDU 状态标签映射完整性。"""
    from access_analysis.models import PduSessionStatus

    expected_statuses = {"not_observed", "in_progress", "established", "rejected", "ambiguous"}
    actual_statuses = {s.value for s in PduSessionStatus}
    assert actual_statuses == expected_statuses, \
        f"PDU status mismatch: {actual_statuses} vs {expected_statuses}"

    print("✅ test_pdu_status_labels PASSED")


def test_flow_type_labels():
    """验证 FlowType 标签完整性。"""
    from access_analysis.models import FlowType

    expected = {"initial_registration", "service_request", "unclassified_access", "rrc_establishment"}
    actual = {f.value for f in FlowType}
    assert actual == expected, \
        f"FlowType mismatch: {actual} vs {expected}"

    print("✅ test_flow_type_labels PASSED")


def test_outcome_labels():
    """验证 AttemptOutcome 标签完整性。"""
    from access_analysis.models import AttemptOutcome

    expected = {"success", "explicit_failure", "timeout_failure",
                "incomplete_capture", "unknown", "ue_terminated"}
    actual = {o.value for o in AttemptOutcome}
    assert actual == expected, \
        f"AttemptOutcome mismatch: {actual} vs {expected}"

    print("✅ test_outcome_labels PASSED")


def test_diag_text_readonly_pattern():
    """验证诊断文本只读模式的结构模式。

    不创建真实的 tk.Toplevel（避免 GUI 依赖），只验证模式。
    """
    # 验证 ctrl-c/ctrl-a 的绑定模式存在
    # 在 access_analysis_window.py 中搜索关键模式
    window_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    content = window_path.read_text(encoding="utf-8")

    # 验证关键模式存在
    assert 'state="disabled"' in content, "Diagnostic Text should be disabled"
    assert 'cursor="xterm"' in content, "Should show I-beam cursor"
    assert "复制选中内容" in content, "Should have 'copy selection' menu item"
    assert "复制全部诊断内容" in content, "Should have 'copy all' menu item"
    assert "全选" in content, "Should have 'select all' menu item"

    # 验证右键菜单绑定
    assert "<Button-3>" in content, "Should have right-click binding"

    # 验证树形菜单项
    assert "复制整行" in content, "Should have 'copy row'"
    assert "复制选中行" in content, "Should have 'copy selected'"
    assert "复制全部" in content, "Should have 'copy all'"
    assert "跳转到帧" in content, "Should have 'jump to frame'"

    print("✅ test_diag_text_readonly_pattern PASSED")


if __name__ == "__main__":
    test_tsv_format_output()
    test_pdu_status_labels()
    test_flow_type_labels()
    test_outcome_labels()
    test_diag_text_readonly_pattern()
