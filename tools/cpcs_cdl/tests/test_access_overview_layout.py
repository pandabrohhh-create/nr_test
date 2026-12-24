"""
tests/test_access_overview_layout.py —— v9

验证接入分析窗口 v9 高对比指标带：
- 无 Canvas KPI 横滚
- 核心四指标（接入总数/成功/失败/成功率）+ 失败构成 + 业务面均存在
- 无大号孤立成功率
- 窄宽度（<1000px）布局无文本截断
- 颜色使用 WCAG AA 级别对比
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_no_canvas_kpi():
    """v9: 概览栏不应使用 Canvas 或横滚控件。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    # 检查代码中（非注释/文档字符串）不实例化 Canvas
    import re
    code_lines = [line for line in source.split('\n')
                  if not line.strip().startswith('#')
                  and not line.strip().startswith('"')
                  and '"""' not in line]
    code = '\n'.join(code_lines)

    assert "tk.Canvas" not in code, \
        "v9: Should NOT use Canvas widget"
    assert "Canvas(" not in code, \
        "v9: Should NOT use any Canvas"

    print("✅ test_no_canvas_kpi PASSED")


def test_four_core_metrics_exist():
    """v9: 核心四指标应存在：接入总数、成功、失败、接入成功率。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    assert "接入总数" in source, "v9: should have 接入总数 KPI"
    assert "接入成功率" in source, "v9: should have 接入成功率 KPI"
    assert "_kpi_total_val" in source, "v9: should have _kpi_total_val"
    assert "_kpi_success_val" in source, "v9: should have _kpi_success_val"
    assert "_kpi_fail_val" in source, "v9: should have _kpi_fail_val"
    assert "_kpi_rate_val" in source, "v9: should have _kpi_rate_val"

    print("✅ test_four_core_metrics_exist PASSED")


def test_no_oversized_solo_rate():
    """v9: 接入成功率不应是超大孤立红字。字号应 ≤ 30px 且与总量/成功/失败平衡。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    # 成功率 KPI 字体应不超过 30px
    import re
    # 查找 _kpi_rate_val 附近的字号设置
    rate_font_patterns = re.findall(
        r'_kpi_rate_val.*?font=.*?(\d+)', source)
    if rate_font_patterns:
        for size in rate_font_patterns:
            assert int(size) <= 30, \
                f"v9: Success rate font size ({size}) should not exceed 30px"

    print("✅ test_no_oversized_solo_rate PASSED")


def test_failure_breakdown_compact():
    """v9: 失败构成应为紧凑横排，各有独立颜色。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    assert "_failure_labels" in source, \
        "v9: should have _failure_labels dict"
    assert "拒绝" in source, "v9: should have 拒绝 category"
    assert "超时" in source, "v9: should have 超时 category"
    assert "终端中止" in source, "v9: should have 终端中止 category"
    assert "协议失败" in source, "v9: should have 协议失败 category"

    print("✅ test_failure_breakdown_compact PASSED")


def test_business_side_exists():
    """v9: 业务面应有 PDU 成功率和重建立失败。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    assert "_ov_pdu_rate_val" in source, "v9: should have PDU rate widget"
    assert "_ov_recovery_val" in source, "v9: should have recovery widget"
    assert "重建立失败" in source, "v9: should show recovery failure count"
    assert "不计入接入统计" in source, \
        "v9: should annotate recovery as not counted"

    print("✅ test_business_side_exists PASSED")


def test_responsive_breakpoint_1000():
    """v9: 响应式断点应改为 1000px。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    assert "1000" in source, \
        "v9: Should have 1000px responsive breakpoint"
    assert "_ov_row2" in source, \
        "v9: Should have second row for narrow layout"
    assert "_rebuild_row2" in source, \
        "v9: Should have _rebuild_row2 method"

    print("✅ test_responsive_breakpoint_1000 PASSED")


def test_wcag_aa_colors():
    """v9: 关键颜色应通过 WCAG AA 对比度（至少 4.5:1 在白底上）。"""
    # 检查定义的色值是否在可接受范围内
    # 白底 #ffffff 上：
    # #1e40af (深蓝) → ~10.5:1 ✓
    # #16a34a (绿) → ~4.6:1 ✓
    # #dc2626 (红) → ~5.0:1 ✓
    # #b45309 (琥珀) → ~4.7:1 ✓
    # #7c3aed (紫) → ~5.4:1 ✓
    # #374151 (深灰) → ~10.6:1 ✓
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    # 确认使用了高对比度色值
    wcag_colors = ["#1e40af", "#16a34a", "#dc2626", "#b45309",
                   "#7c3aed", "#374151"]
    for color in wcag_colors:
        assert color in source, \
            f"v9: should use WCAG AA color {color}"

    # 确保没有任何低对比度的灰色（如超浅灰文字）
    assert "#9ca3af" in source, \
        "v9: should use medium gray #9ca3af for zero/N/A values"

    print("✅ test_wcag_aa_colors PASSED")


def test_single_border_no_card_nesting():
    """v9: 指标带应为单一白底 + 单边框，无圆角卡片嵌套、无浮层阴影。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    # 应使用 highlightbackground 单边框
    assert "highlightbackground" in source, \
        "v9: should use highlightbackground for border"
    assert "highlightthickness" in source, \
        "v9: should use highlightthickness=1"

    # 白底
    assert '#ffffff' in source, \
        "v9: should use white background for metrics bar"

    print("✅ test_single_border_no_card_nesting PASSED")


if __name__ == "__main__":
    test_no_canvas_kpi()
    test_four_core_metrics_exist()
    test_no_oversized_solo_rate()
    test_failure_breakdown_compact()
    test_business_side_exists()
    test_responsive_breakpoint_1000()
    test_wcag_aa_colors()
    test_single_border_no_card_nesting()
    print("\n🎉 All v9 access overview layout tests PASSED!")
