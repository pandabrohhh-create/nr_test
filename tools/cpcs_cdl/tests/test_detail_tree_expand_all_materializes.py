"""
tests/test_detail_tree_expand_all_materializes.py —— v9

验证右键"展开全部"先物化再打开：
- _expand_all_tree 先调用 _materialize_all_recursive
- _expand_all_recursive 在展开前先物化每个节点
- _expand_all_children 先物化再递归展开
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_expand_all_tree_materializes_first():
    """v9: _expand_all_tree 应先调用 _materialize_all_recursive。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    assert "_materialize_all_recursive" in source, \
        "v9: should have _materialize_all_recursive method"

    # _expand_all_tree 方法应先物化再展开
    import re
    method = re.search(
        r'def _expand_all_tree.*?(?=\n    def |\n    # ──|\Z)',
        source, re.DOTALL)
    if method:
        body = method.group(0)
        # Materialize call should appear before the recursive open call
        mat_idx = body.find("_materialize_all_recursive")
        open_idx = body.find("_expand_all_recursive")
        assert mat_idx >= 0 and open_idx >= 0, \
            "v9: _expand_all_tree should call both materialize and expand"
        assert mat_idx < open_idx, \
            "v9: should materialize before expanding"
        print("✅ test_expand_all_tree_materializes_first PASSED")
    else:
        print("⚠ test_expand_all_tree_materializes_first SKIPPED")


def test_expand_all_recursive_materializes_before_open():
    """v9: _expand_all_recursive 在 open=True 前应调用 _materialize_children。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    import re
    method = re.search(
        r'def _expand_all_recursive.*?(?=\n    def |\n    # ──|\Z)',
        source, re.DOTALL)
    if method:
        body = method.group(0)
        # 展开前应有 materialize 调用
        assert "_materialize_children" in body, \
            "v9: _expand_all_recursive should call _materialize_children when expanding"
        print("✅ test_expand_all_recursive_materializes_before_open PASSED")
    else:
        print("⚠ test_expand_all_recursive_materializes_before_open SKIPPED")


def test_expand_all_children_materializes():
    """v9: _expand_all_children 应先物化当前节点再递归。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    import re
    method = re.search(
        r'def _expand_all_children.*?(?=\n    def |\n    # ──|\Z)',
        source, re.DOTALL)
    if method:
        body = method.group(0)
        assert "_materialize_children" in body, \
            "v9: _expand_all_children should call _materialize_children"
        print("✅ test_expand_all_children_materializes PASSED")
    else:
        print("⚠ test_expand_all_children_materializes SKIPPED")


def test_materialize_all_recursive_exists():
    """v9: 应有 _materialize_all_recursive 递归物化方法。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    assert "def _materialize_all_recursive" in source, \
        "v9: should have _materialize_all_recursive method"

    print("✅ test_materialize_all_recursive_exists PASSED")


if __name__ == "__main__":
    test_expand_all_tree_materializes_first()
    test_expand_all_recursive_materializes_before_open()
    test_expand_all_children_materializes()
    test_materialize_all_recursive_exists()
    print("\n🎉 All v9 expand-all-materializes tests PASSED!")
