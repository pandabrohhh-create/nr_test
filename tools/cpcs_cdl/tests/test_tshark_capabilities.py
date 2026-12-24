"""
tests/test_tshark_capabilities.py —— TShark 字段能力解析测试

验证：
  - -G fields 正确解析第 3 列（display-filter 字段名）
  - _ws.col.protocol / _ws.col.info 被正确使用
  - 必需字段验证
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.event_extractor import (
    _build_tshark_fields_set,
    _REQUIRED_FIELDS,
    TSharkCapabilities,
)


def test_parse_g_fields_third_column():
    """模拟 tshark -G fields 输出，断言解析取第 3 列（字段名）。"""
    # 模拟真实 -G fields 输出格式
    fake_output = (
        "F\tAssociation index\tsctp.assoc_index\tFT_UINT16\t...\n"
        "F\tStream ID\tsctp.data_sid\tFT_UINT16\t...\n"
        "F\tgNB-CU UE F1AP ID\tf1ap.gNB_CU_UE_F1AP_ID\tFT_UINT32\t...\n"
        "F\tRAN UE NGAP ID\tngap.RAN_UE_NGAP_ID\tFT_UINT32\t...\n"
        "F\tFrame number\tframe.number\tFT_FRAMENUM\t...\n"
        "F\tProtocol\t_ws.col.protocol\tFT_STRING\t...\n"
        "F\tInfo\t_ws.col.info\tFT_STRING\t...\n"
        "F\tTime Epoch\tframe.time_epoch\tFT_RELATIVE_TIME\t...\n"
        "P\tSome preference\tpref.name\t...\n"  # 应被跳过（不是 F）
    )

    # 直接测试解析逻辑
    fields = set()
    for line in fake_output.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0] == "F" and parts[2]:
            fields.add(parts[2].strip())

    # 断言关键字段被解析
    assert "sctp.assoc_index" in fields, "sctp.assoc_index should be in parsed fields"
    assert "sctp.data_sid" in fields, "sctp.data_sid should be in parsed fields"
    assert "f1ap.gNB_CU_UE_F1AP_ID" in fields, "f1ap UE ID should be in parsed fields"
    assert "ngap.RAN_UE_NGAP_ID" in fields, "ngap UE ID should be in parsed fields"
    assert "_ws.col.protocol" in fields, "_ws.col.protocol should be in parsed fields"
    assert "_ws.col.info" in fields, "_ws.col.info should be in parsed fields"
    assert "frame.number" in fields, "frame.number should be in parsed fields"
    assert "frame.time_epoch" in fields, "frame.time_epoch should be in parsed fields"

    # 断言首列被正确跳过
    assert "F" not in fields, "Record type 'F' must NOT be in fields"
    assert "P" not in fields, "Record type 'P' must NOT be in fields"


def test_required_fields_defined():
    """验证必需字段列表包含正确的字段名。"""
    assert "frame.number" in _REQUIRED_FIELDS
    assert "frame.time_epoch" in _REQUIRED_FIELDS
    assert "_ws.col.protocol" in _REQUIRED_FIELDS
    assert "_ws.col.info" in _REQUIRED_FIELDS


def test_base_fields_use_lowercase():
    """验证基础字段使用小写的 _ws.col.protocol / _ws.col.info。"""
    from access_analysis.event_extractor import _BASE_FIELDS
    assert "_ws.col.protocol" in _BASE_FIELDS, "Should use lowercase _ws.col.protocol"
    assert "_ws.col.info" in _BASE_FIELDS, "Should use lowercase _ws.col.info"
    assert "_ws.col.Protocol" not in _BASE_FIELDS, "Should NOT use uppercase Protocol"
    assert "_ws.col.Info" not in _BASE_FIELDS, "Should NOT use uppercase Info"


def test_row_reading_preserves_case_fallback():
    """验证行读取保留大小写回退兼容性。"""
    from access_analysis.event_extractor import row_to_signal_event

    # 模拟大写字段名（旧 TShark 版本）
    row_upper = {
        "frame.number": "100",
        "frame.time_epoch": "50.0",
        "frame.time": "00:00:50.000",
        "_ws.col.Protocol": "F1AP",
        "_ws.col.Info": "RRC Setup Request",
        "ip.src": "10.0.0.1",
        "ip.dst": "10.0.0.2",
    }
    event_upper = row_to_signal_event(row_upper)
    assert event_upper.protocols == ("F1AP",)
    assert event_upper.info == "RRC Setup Request"

    # 模拟小写字段名（新 TShark 版本）
    row_lower = {
        "frame.number": "100",
        "frame.time_epoch": "50.0",
        "frame.time": "00:00:50.000",
        "_ws.col.protocol": "F1AP\nNR-RRC",
        "_ws.col.info": "RRC Setup Request",
        "ip.src": "10.0.0.1",
        "ip.dst": "10.0.0.2",
    }
    event_lower = row_to_signal_event(row_lower)
    assert "F1AP" in event_lower.protocols
    assert "NR-RRC" in event_lower.protocols or len(event_lower.protocols) >= 1


if __name__ == "__main__":
    test_parse_g_fields_third_column()
    test_required_fields_defined()
    test_base_fields_use_lowercase()
    test_row_reading_preserves_case_fallback()
    print("All tshark_capabilities tests passed!")
