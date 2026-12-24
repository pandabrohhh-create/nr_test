"""
test_signal_event_field_integrity.py —— P0-1 回归测试：SignalEvent with_direction() 字段完整性

验证方向归一化前后所有 PDU/NAS/资源字段逐项相等。
"""
from __future__ import annotations

import sys
from pathlib import Path

# 确保 access_analysis 可导入
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import SignalEvent, ProtocolCause


def _make_full_event(**overrides) -> SignalEvent:
    """创建一个填充了所有字段的 SignalEvent。"""
    defaults = dict(
        frame=1,
        epoch_time=100.0,
        display_time="00:00:100.000",
        protocols=("f1ap", "nr-rrc", "nas-5gs"),
        message_types=("Registration request",),
        direction="",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        sctp_src_port=38412,
        sctp_dst_port=38413,
        sctp_assoc_index=1,
        sctp_data_stream_id=2,
        f1_cu_ue_id="1",
        f1_du_ue_id="2",
        ran_ue_ngap_id="3",
        amf_ue_ngap_id="4",
        rrc_initial_ue_id="0xABCD",
        rrc_transaction_id="1",
        nas_5g_tmsi="0x12345678",
        nas_mm_type=1,
        nas_sm_type=193,
        nas_5gmm_cause=0,
        nas_5gsm_cause=0,
        pdu_session_id="5",
        dnn="internet",
        s_nssai_sst="1",
        s_nssai_sd="010203",
        ssc_mode="1",
        nas_sm_decoded_name="PDU session establishment request",
        protocol_causes=(
            ProtocolCause(protocol="ngap", cause_group="radioNetwork",
                          cause_value=1, cause_display="NGAP radioNetwork #1"),
        ),
        info="Registration request, PDU session establishment request",
    )
    defaults.update(overrides)
    return SignalEvent(**defaults)


def test_with_direction_preserves_pdu_fields():
    """方向归一化后，所有 PDU/NAS/资源字段逐项相等。"""
    ev = _make_full_event()
    result = ev.with_direction("gNB → UE")

    assert result.direction == "gNB → UE"
    # 逐项断言非 direction 字段完全一致
    assert result.frame == ev.frame
    assert result.epoch_time == ev.epoch_time
    assert result.display_time == ev.display_time
    assert result.protocols == ev.protocols
    assert result.message_types == ev.message_types
    assert result.src_ip == ev.src_ip
    assert result.dst_ip == ev.dst_ip
    assert result.sctp_src_port == ev.sctp_src_port
    assert result.sctp_dst_port == ev.sctp_dst_port
    assert result.sctp_assoc_index == ev.sctp_assoc_index
    assert result.sctp_data_stream_id == ev.sctp_data_stream_id
    assert result.f1_cu_ue_id == ev.f1_cu_ue_id
    assert result.f1_du_ue_id == ev.f1_du_ue_id
    assert result.ran_ue_ngap_id == ev.ran_ue_ngap_id
    assert result.amf_ue_ngap_id == ev.amf_ue_ngap_id
    assert result.rrc_initial_ue_id == ev.rrc_initial_ue_id
    assert result.rrc_transaction_id == ev.rrc_transaction_id
    assert result.nas_5g_tmsi == ev.nas_5g_tmsi
    assert result.nas_mm_type == ev.nas_mm_type
    assert result.nas_sm_type == ev.nas_sm_type
    assert result.nas_5gmm_cause == ev.nas_5gmm_cause
    assert result.nas_5gsm_cause == ev.nas_5gsm_cause
    # ── P0-1 关键字段：v12/v13 新增字段 ──
    assert result.pdu_session_id == ev.pdu_session_id, "pdu_session_id should be preserved"
    assert result.dnn == ev.dnn, "dnn should be preserved"
    assert result.s_nssai_sst == ev.s_nssai_sst, "s_nssai_sst should be preserved"
    assert result.s_nssai_sd == ev.s_nssai_sd, "s_nssai_sd should be preserved"
    assert result.ssc_mode == ev.ssc_mode, "ssc_mode should be preserved"
    assert result.nas_sm_decoded_name == ev.nas_sm_decoded_name, \
        "nas_sm_decoded_name should be preserved"
    assert result.protocol_causes == ev.protocol_causes
    assert result.info == ev.info
    # 验证是不同对象（frozen 不可变语义）
    assert result is not ev


def test_with_direction_default_fields():
    """只有默认值的字段在方向归一化后也保持一致。"""
    ev = _make_full_event(
        pdu_session_id=None, dnn=None, s_nssai_sst=None,
        s_nssai_sd=None, ssc_mode=None, nas_sm_decoded_name="",
    )
    result = ev.with_direction("UE → gNB")

    assert result.pdu_session_id is None
    assert result.dnn is None
    assert result.s_nssai_sst is None
    assert result.s_nssai_sd is None
    assert result.ssc_mode is None
    assert result.nas_sm_decoded_name == ""
    assert result.direction == "UE → gNB"


def test_with_direction_idempotent():
    """连续两次 with_direction 也不丢字段。"""
    ev = _make_full_event()
    r1 = ev.with_direction("A")
    r2 = r1.with_direction("B")
    assert r2.direction == "B"
    assert r2.pdu_session_id == ev.pdu_session_id
    assert r2.nas_sm_decoded_name == ev.nas_sm_decoded_name


def test_with_direction_all_fields_enumerated():
    """验证 with_direction 覆盖所有字段（None/默认值也逐项校验）。

    使用 dataclasses.fields() 校验所有字段都在 with_direction 后保持一致或更新。
    """
    from dataclasses import fields

    ev = _make_full_event()
    result = ev.with_direction("5GC → gNB")

    all_field_names = {f.name for f in fields(SignalEvent)}
    for fname in all_field_names:
        if fname == "direction":
            assert getattr(result, fname) == "5GC → gNB"
        else:
            assert getattr(result, fname) == getattr(ev, fname), \
                f"Field '{fname}' mismatch after with_direction()"


if __name__ == "__main__":
    test_with_direction_preserves_pdu_fields()
    test_with_direction_default_fields()
    test_with_direction_idempotent()
    test_with_direction_all_fields_enumerated()
    print("P0-1 tests: all passed ✓")
