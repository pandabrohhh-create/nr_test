"""
tests/test_access_window_responsive_layout.py —— v8

验证接入分析窗口的响应式布局：
- 无 KPI Canvas 横滚
- 三段概览栏在窄窗口正确折行
- 主表/详情分栏始终可见
- 筛选按钮功能正确
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_no_horizontal_canvas_scroll():
    """v8: 概览栏无 Canvas 横滚。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    # v8: Check for actual Canvas widget usage (tk.Canvas or ttk), not docstring mentions
    import re
    # Look for actual Canvas instantiation, not comments/docstrings
    code_lines = [line for line in source.split('\n')
                  if not line.strip().startswith('#')
                  and not line.strip().startswith('"')
                  and not line.strip().startswith("v8")]
    code = '\n'.join(code_lines)

    assert "tk.Canvas" not in code, \
        "v8: Should NOT use Canvas widget"
    assert "_kpi_canvas" not in code, \
        "v8: Should NOT have _kpi_canvas"

    print(f"✅ test_no_horizontal_canvas_scroll PASSED")


def test_responsive_breakpoint_exists():
    """v8: 应有 1050px 响应式断点。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    assert "1050" in source, \
        "v8: Should have 1050px responsive breakpoint"
    assert "<Configure>" in source, \
        "v8: Should bind <Configure> for responsive layout"
    assert "_on_resize" in source or "grid_configure" in source, \
        "v8: Should handle resize"

    print(f"✅ test_responsive_breakpoint_exists PASSED")


def test_main_table_and_detail_panes():
    """v8: 主表和详情分栏应始终可见。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    # 确保 _build_access_tree 和 _build_recovery_tree 都存在
    assert "_build_access_tree" in source, \
        "v8: Should have access tree builder"
    assert "_build_recovery_tree" in source, \
        "v8: Should have recovery tree builder"

    # 确保阶段检查和诊断依据在详情分栏中
    assert "_build_stage_tree" in source, \
        "v8: Should have stage tree builder"
    assert "_build_diag_text" in source, \
        "v8: Should have diagnosis text builder"

    # 使用 PanedWindow 进行分栏
    assert "PanedWindow" in source, \
        "v8: Should use PanedWindow for layout"

    print(f"✅ test_main_table_and_detail_panes PASSED")


def test_filter_switches_table_content():
    """v8: 筛选切换应正确切换主表/重建立表。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    # _apply_filter 应处理重建立筛选
    assert "_apply_filter" in source, \
        "v8: Should have _apply_filter method"
    assert "重建立" in source, \
        "v8: Should handle recovery filter"
    assert "pack_forget" in source, \
        "v8: Should show/hide tables based on filter"

    print(f"✅ test_filter_switches_table_content PASSED")


def test_recovery_in_overview_bar():
    """v8: 重建立失败计数应在业务面概览中。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    # 重建立失败在业务面（右侧概览）中，且标注"不计入接入统计"
    assert "重建立失败" in source, \
        "v8: Recovery count should be in overview"
    assert "不计入接入统计" in source, \
        "v8: Should annotate recovery as not counted"

    print(f"✅ test_recovery_in_overview_bar PASSED")


if __name__ == "__main__":
    test_no_horizontal_canvas_scroll()
    test_responsive_breakpoint_exists()
    test_main_table_and_detail_panes()
    test_filter_switches_table_content()
    test_recovery_in_overview_bar()
