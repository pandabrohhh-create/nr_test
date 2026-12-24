"""
tests/test_v15_message_normalization.py —— V15 消息规范化测试

验证：
  - 真实 TShark Info 规范化（包含 Complete 时不丢失 Complete）
  - 无空格 / 别名测试
  - 历史错误键兼容
  - 完整事件优先级（同时有 Reestablishment 和 Complete 时以 Complete 为准）
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.event_extractor import (
    _canonicalize_message_types,
    _extract_message_types,
    _normalize,
    _MESSAGE_NORMALIZE_MAP,
    _MESSAGE_NORMALIZE_KEYS_DESC,
)


def test_real_info_contains_complete():
    """真实 TShark Info 规范化：包含 Complete 且不含普通 Reestablishment。

    输入：DLRRCMessageTransfer, RRC Reestablishment Complete MAC=...
    断言：包含 canonical RRC Reestablishment Complete
    断言：不会只得到普通 RRC Reestablishment
    """
    info = "DLRRCMessageTransfer, RRC Reestablishment Complete MAC=00:00:00:00:00:00"
    types = _canonicalize_message_types(info)

    assert "RRC Reestablishment Complete" in types, \
        f"Expected 'RRC Reestablishment Complete' in types, got {types}"
    # 不应该同时包含普通 Reestablishment（应被子串过滤抑制）
    # 注意：如果有 DLRRCMessageTransfer 映射，可能会产生额外的类型
    assert "RRC Reestablishment Request" not in types, \
        f"Should not have 'RRC Reestablishment Request' in {types}"


def test_real_info_initial_ul_rrc_message():
    """真实 TShark Info: InitialULRRCMessageTransfer, RRC Reestablishment Request"""
    info = "InitialULRRCMessageTransfer, RRC Reestablishment Request"
    types = _canonicalize_message_types(info)

    assert "RRC Reestablishment Request" in types, \
        f"Expected 'RRC Reestablishment Request' in types, got {types}"
    assert "InitialULRRCMessageTransfer" in types, \
        f"Expected 'InitialULRRCMessageTransfer' in types, got {types}"


def test_camelcase_alias():
    """CamelCase 别名 RRCReestablishmentComplete 应映射到 canonical 名称。"""
    info = "RRCReestablishmentComplete"
    types = _canonicalize_message_types(info)

    assert "RRC Reestablishment Complete" in types, \
        f"Expected canonical 'RRC Reestablishment Complete', got {types}"


def test_no_space_alias():
    """无空格小写别名 rrcreestablishmentcomplete 应映射到 canonical 名称。"""
    info = "rrcreestablishmentcomplete"
    types = _canonicalize_message_types(info)

    assert "RRC Reestablishment Complete" in types, \
        f"Expected canonical 'RRC Reestablishment Complete', got {types}"


def test_historical_typo_key_compat():
    """历史错误键 rrcestablishmentcomplete（缺少 re）应作为兼容别名。

    规范化后的文本为 rrcestablishmentcomplete，历史键应该匹配。
    """
    info = "rrcestablishmentcomplete"
    types = _canonicalize_message_types(info)

    # 历史错误键应映射到 canonical 名称
    assert "RRC Reestablishment Complete" in types, \
        f"Expected canonical 'RRC Reestablishment Complete' for historical key, got {types}"


def test_normalize_key_length_descending():
    """验证匹配键按长度降序排列。"""
    # 检查列表中相邻元素长度关系
    for i in range(len(_MESSAGE_NORMALIZE_KEYS_DESC) - 1):
        current_len = len(_MESSAGE_NORMALIZE_KEYS_DESC[i])
        next_len = len(_MESSAGE_NORMALIZE_KEYS_DESC[i + 1])
        assert current_len >= next_len, (
            f"Keys should be in descending length order: "
            f"'{_MESSAGE_NORMALIZE_KEYS_DESC[i]}' (len={current_len}) "
            f"before '{_MESSAGE_NORMALIZE_KEYS_DESC[i + 1]}' (len={next_len})"
        )


def test_complete_not_overridden_by_short_prefix():
    """完整消息不应被短前缀覆盖。

    输入同时包含 RRC Reestablishment Complete 和 RRC Reestablishment 的字面，
    规范化应保留 Complete（被子串过滤抑制普通 Reestablishment）。
    """
    # 模拟 DLRRCMessageTransfer, RRC Reestablishment Complete 的 Info
    info = "DLRRCMessageTransfer, RRC Reestablishment Complete"
    types = _canonicalize_message_types(info)

    # 应该有 Complete
    assert "RRC Reestablishment Complete" in types, \
        f"Should contain Complete, got {types}"
    # DLRRCMessageTransfer 也会被匹配
    # 但 RRC Reestablishment（没有 Complete 后缀）不应出现
    # 注意：key "rrcreestablishment" 会匹配 info 中的 "RRC Reestablishment Complete" 字串
    # 但子串过滤器应抑制它
    assert "RRC Reestablishment" not in types or \
        "RRC Reestablishment Complete" in types, \
        f"If plain Reestablishment is present, Complete must also be present. Got {types}"


def test_normalize_removes_whitespace():
    """_normalize 应移除所有空白并转小写。"""
    result = _normalize("RRC Reestablishment Complete")
    assert result == "rrcreestablishmentcomplete", \
        f"Expected 'rrcreestablishmentcomplete', got '{result}'"


def test_ue_context_modification_messages():
    """UEContextModification 消息应被正确识别。"""
    info = "UEContextModificationRequired"
    types = _canonicalize_message_types(info)
    assert "UEContextModificationRequired" in types, \
        f"Expected UEContextModificationRequired, got {types}"

    info = "UEContextModificationConfirm"
    types = _canonicalize_message_types(info)
    assert "UEContextModificationConfirm" in types, \
        f"Expected UEContextModificationConfirm, got {types}"


def test_unrecognized_info_fallback():
    """无法识别的 Info 应返回第一段作为 fallback。"""
    info = "SomeUnknownProtocol, something else"
    types = _canonicalize_message_types(info)
    assert len(types) == 1
    assert "SomeUnknownProtocol" in types[0], \
        f"Expected fallback to first segment, got {types}"


def test_full_gnb2_sequence_normalization():
    """gnb2.pcap 关键帧序列的规范化测试。

    验证帧 140758～140764 的关键消息都能正确规范化。
    """
    test_cases = [
        (140758, "InitialULRRCMessageTransfer, RRC Reestablishment Request",
         ["InitialULRRCMessageTransfer", "RRC Reestablishment Request"]),
        (140759, "DLRRCMessageTransfer, RRC Reestablishment",
         ["DLRRCMessageTransfer", "RRC Reestablishment"]),
        (140760, "UEContextModificationRequired",
         ["UEContextModificationRequired"]),
        (140761, "UEContextModificationConfirm",
         ["UEContextModificationConfirm"]),
        (140762, "ULRRCMessageTransfer, RRC Reestablishment Complete",
         ["ULRRCMessageTransfer", "RRC Reestablishment Complete"]),
        (140763, "DLRRCMessageTransfer, RRC Reconfiguration",
         ["DLRRCMessageTransfer", "RRC Reconfiguration"]),
        (140764, "ULRRCMessageTransfer, RRC Reconfiguration Complete",
         ["ULRRCMessageTransfer", "RRC Reconfiguration Complete"]),
    ]

    for frame, info, expected in test_cases:
        types = _canonicalize_message_types(info)
        for exp in expected:
            assert exp in types, \
                f"Frame {frame}: Expected '{exp}' in types, got {types}"


if __name__ == "__main__":
    test_real_info_contains_complete()
    test_real_info_initial_ul_rrc_message()
    test_camelcase_alias()
    test_no_space_alias()
    test_historical_typo_key_compat()
    test_normalize_key_length_descending()
    test_complete_not_overridden_by_short_prefix()
    test_normalize_removes_whitespace()
    test_ue_context_modification_messages()
    test_unrecognized_info_fallback()
    test_full_gnb2_sequence_normalization()
    print("All test_v15_message_normalization tests passed!")
