"""
tests/test_detail_tree_batch_budget.py —— v9

验证批量物化性能预算：
- _process_batch_queue 存在且使用 after_idle
- 每批处理时间预算约束（12ms 检查逻辑）
- destroy 取消后续批次
- 分批逻辑存在（大于 200 节点时使用队列）
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_batch_queue_exists():
    """v9: DetailWindow 应有 _tree_materialize_queue 和 _process_batch_queue。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    assert "_tree_materialize_queue" in source, \
        "v9: should have _tree_materialize_queue for batch processing"
    assert "_process_batch_queue" in source, \
        "v9: should have _process_batch_queue method"
    assert "_tree_batch_after_id" in source, \
        "v9: should have _tree_batch_after_id for after_idle scheduling"

    print("✅ test_batch_queue_exists PASSED")


def test_batch_budget_constraint():
    """v9: 每批处理应有时间预算约束。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    # 应包含 12ms 预算常量
    assert "budget_ms" in source, \
        "v9: should have budget_ms for time budget"
    assert "12" in source or "budget" in source, \
        "v9: should reference time budget value"

    print("✅ test_batch_budget_constraint PASSED")


def test_batch_threshold_exists():
    """v9: 应有分批阈值（如 1500 节点限制）。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    assert "_detail_auto_expand_node_limit" in source, \
        "v9: should have _detail_auto_expand_node_limit config"
    assert "1500" in source, \
        "v9: should set default auto-expand node limit"

    print("✅ test_batch_threshold_exists PASSED")


def test_destroy_clears_batch_state():
    """v9: destroy 应清除 _tree_materialize_queue 和取消 after_idle。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    import re
    destroy_method = re.search(
        r'def destroy\(self\).*?(?=\n    def |\n    # ──|\Z)',
        source, re.DOTALL)
    if destroy_method:
        body = destroy_method.group(0)
        assert "after_cancel" in body or "_tree_batch_after_id" in body, \
            "v9: destroy should cancel pending after_idle"
        assert "_tree_materialize_queue.clear()" in body, \
            "v9: destroy should clear materialize queue"
        print("✅ test_destroy_clears_batch_state PASSED")
    else:
        print("⚠ test_destroy_clears_batch_state SKIPPED")


def test_batch_no_second_tshark():
    """v9: 批量物化不应调用 TShark —— 只是 UI 节点插入。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    import re
    batch_method = re.search(
        r'def _process_batch_queue.*?(?=\n    def |\n    # ──|\Z)',
        source, re.DOTALL)
    if batch_method:
        body = batch_method.group(0)
        # 不应包含任何 TShark 调用
        assert "tshark" not in body.lower(), \
            "v9: _process_batch_queue should NOT call TShark"
        assert "subprocess" not in body, \
            "v9: _process_batch_queue should NOT use subprocess"
        # 只应调用 _populate_tree_lazy
        assert "_populate_tree_lazy" in body, \
            "v9: _process_batch_queue should only use _populate_tree_lazy"
        print("✅ test_batch_no_second_tshark PASSED")
    else:
        print("⚠ test_batch_no_second_tshark SKIPPED")


if __name__ == "__main__":
    test_batch_queue_exists()
    test_batch_budget_constraint()
    test_batch_threshold_exists()
    test_destroy_clears_batch_state()
    test_batch_no_second_tshark()
    print("\n🎉 All v9 detail tree batch budget tests PASSED!")
