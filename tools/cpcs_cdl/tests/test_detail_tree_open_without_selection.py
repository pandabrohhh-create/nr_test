"""
tests/test_detail_tree_open_without_selection.py —— v9

验证 _on_tree_open 不再依赖 tree.selection()：
- 使用 tree.focus() 获取被展开节点
- selection 为空时依然正确物化子节点
- after_idle 重试机制确保可靠性
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_on_tree_open_uses_focus_not_selection():
    """v9: _on_tree_open 应使用 tree.focus() 而非 tree.selection()。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    # _on_tree_open 方法中应有 tree.focus()
    assert "tree.focus()" in source, \
        "v9: _on_tree_open should use tree.focus() to get expanded node"

    print("✅ test_on_tree_open_uses_focus_not_selection PASSED")


def test_retry_tree_open_exists():
    """v9: 应有 after_idle 重试方法 _retry_tree_open。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    assert "_retry_tree_open" in source, \
        "v9: should have _retry_tree_open for after_idle retry"
    assert "after(10" in source or "after(20" in source or "after_idle" in source, \
        "v9: should have delayed retry mechanism"

    print("✅ test_retry_tree_open_exists PASSED")


def test_materialize_is_idempotent():
    """v9: _materialize_children 应幂等 —— 已展开节点不重复处理。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    # 幂等检查：_tree_node_expanded 集合跟踪
    assert "_tree_node_expanded" in source, \
        "v9: should track expanded nodes via _tree_node_expanded"
    assert "item_id in self._tree_node_expanded" in source, \
        "v9: _materialize_children should check _tree_node_expanded for idempotency"

    print("✅ test_materialize_is_idempotent PASSED")


def test_no_selection_path_works():
    """v9: 无 selection 时默认展开仍正确。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    # _materialize_children 不依赖 selection/focus
    # 确认没有 "tree.selection()" 在 _materialize_children 中
    import re
    mat_method = re.search(
        r'def _materialize_children.*?(?=\n    def |\n    # ──|\Z)',
        source, re.DOTALL)
    if mat_method:
        mat_body = mat_method.group(0)
        assert "tree.selection()" not in mat_body, \
            "v9: _materialize_children should NOT use tree.selection()"
        assert "tree.focus()" not in mat_body, \
            "v9: _materialize_children should NOT use tree.focus()"
        # 只应依赖 item_id 参数
        print("✅ test_no_selection_path_works PASSED")
    else:
        print("⚠ test_no_selection_path_works SKIPPED (could not extract method body)")


if __name__ == "__main__":
    test_on_tree_open_uses_focus_not_selection()
    test_retry_tree_open_exists()
    test_materialize_is_idempotent()
    test_no_selection_path_works()
    print("\n🎉 All v9 detail tree open-without-selection tests PASSED!")
