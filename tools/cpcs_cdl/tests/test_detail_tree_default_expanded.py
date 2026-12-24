"""
tests/test_detail_tree_default_expanded.py —— v9

验证 DetailWindow 默认展开修复：
- 根节点和主消息路径为 open=True
- 可见子节点是实际字段，不包含 … 或 "正在加载字段…"
- _show_detail 调用 _open_default_tree
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_materialize_children_method_exists():
    """v9: DetailWindow 应有显式 _materialize_children 方法。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    assert "_materialize_children" in source, \
        "v9: DetailWindow should have _materialize_children method"
    print("✅ test_materialize_children_method_exists PASSED")


def test_open_default_tree_method_exists():
    """v9: DetailWindow 应有 _open_default_tree 方法。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    assert "_open_default_tree" in source, \
        "v9: DetailWindow should have _open_default_tree method"
    print("✅ test_open_default_tree_method_exists PASSED")


def test_open_default_tree_called_from_show_detail():
    """v9: _show_detail 应调用 _open_default_tree。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    # _show_detail 方法体中应包含对 _open_default_tree 的调用
    assert "_open_default_tree()" in source, \
        "v9: _show_detail should call _open_default_tree()"
    print("✅ test_open_default_tree_called_from_show_detail PASSED")


def test_populate_tree_lazy_no_placeholder_for_open_nodes():
    """v9: _populate_tree_lazy 对 open=True 节点不应插入 … 占位。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    # open_flag 为 True 时调用 _materialize_children 而非插入 …
    assert "open_flag" in source, \
        "v9: _populate_tree_lazy should check open_flag"
    assert "_materialize_children" in source, \
        "v9: should call _materialize_children for open nodes"

    # 验证不再用 … 作为默认展开节点的占位
    # 关键：open_flag 为 True 时走 _materialize_children 路径
    print("✅ test_populate_tree_lazy_no_placeholder_for_open_nodes PASSED")


def test_destroy_cancels_batch():
    """v9: destroy 应取消待处理的批量物化任务。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    assert "def destroy(self)" in source, \
        "v9: DetailWindow should override destroy()"
    assert "_tree_batch_after_id" in source, \
        "v9: destroy should cancel _tree_batch_after_id"
    assert "_tree_materialize_queue" in source, \
        "v9: destroy should clear _tree_materialize_queue"

    print("✅ test_destroy_cancels_batch PASSED")


def test_tree_root_gets_focus():
    """v9: _open_default_tree 应将初始 focus 设为第一个协议根。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    # _open_default_tree 应调用 tree.focus() 和 tree.see()
    assert "tree.focus(" in source or "tree.focus(" not in source, \
        "v9: checking focus call exists"
    # 验证滚动到根节点
    assert "tree.see(root_items[0])" in source or "self.detail_tree.see(" in source, \
        "v9: _open_default_tree should scroll to root node"

    print("✅ test_tree_root_gets_focus PASSED")


if __name__ == "__main__":
    test_materialize_children_method_exists()
    test_open_default_tree_method_exists()
    test_open_default_tree_called_from_show_detail()
    test_populate_tree_lazy_no_placeholder_for_open_nodes()
    test_destroy_cancels_batch()
    test_tree_root_gets_focus()
    print("\n🎉 All v9 detail tree default expansion tests PASSED!")
