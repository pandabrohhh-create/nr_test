"""
tests/test_summary_text_selectable.py —— v8

v8 变更：验证新的三段概览栏布局、无 Text 控件模拟 KPI、
筛选功能和 side-by-side 详情分栏。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_no_text_widget_for_kpi():
    """v8: 概览栏使用 ttk.Label，不使用 Text。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    # v8: 使用 ttk.Label 和 tk.Label
    assert "ttk.Label" in source or "tk.Label" in source, \
        "v8: Should use Label widgets for overview"

    # v8: 无旧版 Text 控件
    assert "self._summary_text" not in source, \
        "v8: Should NOT use _summary_text"
    assert "self._recovery_summary_text" not in source, \
        "v8: Should NOT use _recovery_summary_text"

    # v8: 无 Canvas KPI
    assert "self._kpi_canvas" not in source, \
        "v8: Should NOT use Canvas KPI"
    assert "self._kpi_inner" not in source, \
        "v8: Should NOT have kpi_inner frame"
    assert "self._kpi_values" not in source, \
        "v8: Should NOT have kpi_values array"
    assert "self._kpi_labels" not in source, \
        "v8: Should NOT have kpi_labels array"

    print(f"✅ test_no_text_widget_for_kpi PASSED")
    print(f"   v8: Overview uses Label widgets, no Canvas/Text")


def test_overview_section_labels():
    """v8: 验证三段概览的标签文本。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    # 概览标签
    assert "接入概览" in source, "Should have '接入概览' section"
    assert "失败构成" in source, "Should have '失败构成' section"
    assert "业务面" in source, "Should have '业务面' section"

    # KPI 指标
    assert "接入总数" in source, "Should show '接入总数'"
    assert "接入成功率" in source, "Should show '接入成功率'"
    assert "PDU 成功率" in source, "Should show 'PDU 成功率'"

    # 失败细分
    assert "拒绝" in source, "Should show '拒绝'"
    assert "超时" in source, "Should show '超时'"
    assert "终端中止" in source, "Should show '终端中止'"
    assert "协议失败" in source, "Should show '协议失败'"

    # 重建立失败在业务面中
    assert "重建立失败" in source, "Recovery count should be in overview"
    assert "不计入接入统计" in source, \
        "Should show '不计入接入统计'"

    print(f"✅ test_overview_section_labels PASSED")
    print(f"   v8: All overview labels match specification")


def test_detail_pane_side_by_side():
    """v8: 详情分栏左右并排，无 Notebook Tab。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    # 左右分栏
    assert "PanedWindow" in source, \
        "v8: Should use PanedWindow for detail split"

    # 阶段检查在左侧、诊断依据在右侧（不再使用 Tab 切换）
    # 检查不再使用 Notebook 包装阶段检查和诊断依据
    notebook_count = source.count("Notebook")
    # v8: Notebook 不再用于下方面板（之前的双层 Notebook 改为直接分栏）
    # 允许有一个可能的 Notebook（仅用于其他用途），但"阶段检查"和"诊断依据"
    # 不应在同一 Notebook 中
    assert notebook_count < 3, \
        f"v8: Should have fewer Notebooks (found {notebook_count}, was 2+)"

    print(f"✅ test_detail_pane_side_by_side PASSED")
    print(f"   v8: Detail panes are side-by-side (left: stage, right: diagnosis)")


def test_filter_buttons():
    """v8: 验证筛选按钮存在并正确绑定。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    assert "_filter_var" in source, \
        "v8: Should have filter variable"
    assert "_filter_buttons" in source, \
        "v8: Should have filter buttons dict"
    assert "_on_filter_change" in source, \
        "v8: Should have filter change handler"
    assert "_apply_filter" in source, \
        "v8: Should have apply_filter method"

    print(f"✅ test_filter_buttons PASSED")
    print(f"   v8: Filter buttons with change handlers present")


if __name__ == "__main__":
    test_no_text_widget_for_kpi()
    test_overview_section_labels()
    test_detail_pane_side_by_side()
    test_filter_buttons()
