"""
tests/test_kpi_strip_layout.py —— v8

v8 验证：顶部使用三段式概览栏（无 Canvas 横滚），
筛选芯片，垂直分栏布局。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_overview_three_sections():
    """验证 v8 三段概览栏存在，无 Canvas KPI。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    # v8: 三段概览标题
    required_sections = [
        "接入概览", "失败构成", "业务面",
    ]
    for sec in required_sections:
        assert sec in source, \
            f"Overview section '{sec}' not found in source"

    # v8: 没有 Canvas KPI
    assert "_kpi_canvas" not in source, \
        "v8: Should NOT have Canvas KPI strip"
    assert "_kpi_scroll" not in source, \
        "v8: Should NOT have horizontal KPI scrollbar"
    assert "_kpi_inner" not in source, \
        "v8: Should NOT have inner KPI frame"

    # v8: 无 Notebook 双层布局
    assert "_table_nb" not in source, \
        "v8: Should NOT have Notebook for access/recovery tabs"

    print(f"✅ test_overview_three_sections PASSED")
    print(f"   Three overview sections present, no Canvas KPI")


def test_filter_chips_exist():
    """验证 v8 筛选芯片存在。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    filter_labels = ["全部", "失败", "成功", "未分类", "重建立"]
    for label in filter_labels:
        assert label in source, \
            f"Filter chip '{label}' not found in source"

    assert "_FILTER_OPTIONS" in source, \
        "v8: Should define _FILTER_OPTIONS"

    print(f"✅ test_filter_chips_exist PASSED")
    print(f"   All {len(filter_labels)} filter chips present")


def test_vertical_split_layout():
    """验证 v8 垂直分栏布局。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    # 垂直 PanedWindow 分栏
    assert "PanedWindow" in source, \
        "v8: Should use PanedWindow for vertical split"
    # 左右分栏：阶段检查 + 诊断依据
    assert "阶段检查" in source, \
        "v8: Should have '阶段检查' section"
    assert "诊断依据" in source, \
        "v8: Should have '诊断依据' section"

    print(f"✅ test_vertical_split_layout PASSED")


def test_new_color_scheme():
    """验证 v8 新配色方案。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    # v8: 新背景色
    assert "#F6F7F9" in source, \
        "v8: Should use new bg color #F6F7F9"
    # v8: 深青色 accent
    assert "#0F766E" in source, \
        "v8: Should use dark cyan accent #0F766E"
    # v8: 新边框色
    assert "#D9DEE7" in source, \
        "v8: Should use new border color #D9DEE7"
    # 语义色保留
    assert 'CLR["success"]' in source
    assert 'CLR["fail"]' in source
    assert 'CLR["warn"]' in source

    print(f"✅ test_new_color_scheme PASSED")


def test_responsive_layout():
    """验证 v8 响应式布局支持。"""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "access_analysis_window.py"
    source = source_path.read_text(encoding="utf-8")

    # 响应式绑定
    assert "<Configure>" in source, \
        "v8: Should bind <Configure> for responsive layout"
    assert "1050" in source, \
        "v8: Should have 1050px breakpoint"

    print(f"✅ test_responsive_layout PASSED")


if __name__ == "__main__":
    test_overview_three_sections()
    test_filter_chips_exist()
    test_vertical_split_layout()
    test_new_color_scheme()
    test_responsive_layout()
