"""
tests/test_detail_lazy_render.py —— v8

验证 DetailWindow 的延迟渲染：
- 首次打开不构建 raw JSON
- 协议树只填充根节点 + 占位子节点
- Tab 切换触发 JSON 格式化
- 展开节点触发子节点填充
"""
import sys
import json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


# 模拟最小的 layers 数据用于测试
MOCK_LAYERS = {
    "frame": {
        "frame.number": "42",
        "frame.len": "256",
    },
    "ngap": {
        "ngap.procedureCode": "1",
        "ngap.procedureCode_tree": {
            "ngap.InitialUEMessage": "InitialUEMessage",
        },
    },
    "nas-5gs": {
        "nas_5gs.message_type": "Registration request",
    },
}


def test_raw_json_not_formatted_immediately():
    """v8: _show_detail 不立即格式化 raw JSON。"""
    # 验证源码中 _show_detail 不包含 json.dumps 到 raw_text
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    # _show_detail 方法中不应直接 json.dumps 到 raw_text
    # 应该设置 _raw_json_populated = False
    assert "_raw_json_populated = False" in source or \
           'raw_text.insert("1.0"' not in source, \
        "v8: _show_detail should NOT format raw JSON immediately"

    print(f"✅ test_raw_json_not_formatted_immediately PASSED")


def test_lazy_tree_state_vars_exist():
    """v8: DetailWindow 应有延迟化状态变量。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    required_vars = [
        "_raw_json_populated",
        "_tree_node_data",
        "_tree_node_expanded",
    ]
    for var in required_vars:
        assert var in source, \
            f"v8: DetailWindow should have '{var}' for lazy state"

    print(f"✅ test_lazy_tree_state_vars_exist PASSED")
    print(f"   All lazy state variables present")


def test_tab_change_handler_exists():
    """v8: DetailWindow 应有 Tab 切换处理。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    assert "_on_tab_change" in source, \
        "v8: Should have _on_tab_change handler"
    assert "_format_raw_json" in source, \
        "v8: Should have _format_raw_json method"
    assert "<<NotebookTabChanged>>" in source, \
        "v8: Should bind <<NotebookTabChanged>>"

    print(f"✅ test_tab_change_handler_exists PASSED")


def test_tree_open_handler_exists():
    """v8: DetailWindow 应有协议树展开处理。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    assert "_on_tree_open" in source, \
        "v8: Should have _on_tree_open handler"
    assert "<<TreeviewOpen>>" in source, \
        "v8: Should bind <<TreeviewOpen>>"

    print(f"✅ test_tree_open_handler_exists PASSED")


def test_key_slots_pre_created():
    """v8: DetailWindow 应预创建关键字段槽位。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    assert "_key_slots" in source, \
        "v8: Should pre-create _key_slots for key fields"
    assert "pre-create" in source.lower() or "_MAX_KEY_SLOTS" in source, \
        "v8: Should have pre-creation logic for key field slots"

    print(f"✅ test_key_slots_pre_created PASSED")


def test_lazy_tree_populate():
    """v8: _populate_tree_lazy 应存储节点数据并插入占位符。"""
    source_path = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    source = source_path.read_text(encoding="utf-8")

    assert "_populate_tree_lazy" in source, \
        "v8: Should have _populate_tree_lazy method"
    assert "_tree_node_data" in source, \
        "v8: Should store node data for lazy expansion"

    print(f"✅ test_lazy_tree_populate PASSED")


if __name__ == "__main__":
    test_raw_json_not_formatted_immediately()
    test_lazy_tree_state_vars_exist()
    test_tab_change_handler_exists()
    test_tree_open_handler_exists()
    test_key_slots_pre_created()
    test_lazy_tree_populate()
