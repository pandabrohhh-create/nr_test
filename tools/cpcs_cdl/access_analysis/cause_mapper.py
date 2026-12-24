"""
access_analysis/cause_mapper.py —— 5GMM / 5GSM / NGAP / F1AP cause 值映射

提供版本化的 cause 数值到中文含义的映射。未知 cause 返回原始类别和数值。
"""
from __future__ import annotations


# ═══════════════════════════════════════════════════════════════════
# 5GMM Cause (TS 24.501)
# ═══════════════════════════════════════════════════════════════════

_5GMM_CAUSE_MAP: dict[int, str] = {
    # Network side (Illegal/General UE)
    3: "非法 UE",
    5: "非法 ME",
    6: "5GS 服务不被允许",
    7: "UE 标识不能被网络识别",
    11: "PLMN 不被允许",
    12: "跟踪区域不被允许",
    13: "此 PLMN 中漫游不被允许",
    15: "此跟踪区域中没有合适小区",
    20: "MAC 失败",
    21: "同步失败",
    22: "拥塞",
    23: "UE 安全能力不匹配",
    24: "安全模式被拒绝、未接受",
    25: "非 5G 鉴权不被接受",
    26: "非空完整性保护不被接受",
    27: "N1 模式不被允许",
    28: "服务区域受限",
    29: "LADN 信息无法获取",
    31: "重定向到 5GCN",
    32: "UPU 不被允许",
    33: "UE 最大 PDU 会话数已达上限",
    34: "业务区域受限",
    35: "请求的 NSSAI 不被允许",
    36: "常规 PDU 会话建立失败",
    38: "网络故障",
    39: "请求的 PDU 会话类型不被支持",
    41: "最大上行数据速率超限",
    42: "严格的上行数据速率监管",
    43: "LADN 不可用",
    44: "UPU 重试失败",
    45: "PCI 不匹配",
    46: "OoS 策略不匹配",
    47: "非 3GPP 接入到 5GCN 不被允许",
    48: "NSSAI 不被支持",
    49: "SMF 未订阅或 SMF 上下文不可用",
    50: "S-NSSAI 的 PDU 会话已经存在",
    51: "SSC 模式不被允许",
    52: "UPU 重试成功",
    53: "PDU 会话已释放",
    54: "T3346 扩展等待时间",
    55: "卫星回传不可用",
    56: "S-NSSAI 不在归属 PLMN 中",
    57: "不允许的 S-NSSAI",
}

# 5GSM Cause (TS 24.501)
_5GSM_CAUSE_MAP: dict[int, str] = {
    8: "操作者决定的限制",
    26: "资源不足",
    27: "请求的服务选项不支持",
    28: "请求的服务选项未签约",
    29: "服务选项暂时不可用",
    30: "SSC 模式不允许",
    31: "PDU 地址类型不支持",
    32: "PDU 地址已分配",
    33: "PDU 地址不可达",
    34: "请求的事务超时",
    35: "PDU 会话最大数量已达上限",
    36: "正则去活",
    37: "QoS 不被接受",
    38: "网络故障",
    39: "PDU 会话释放",
    40: "SSC 模式 2 升级",
    41: "SSC 模式 3 升级",
    42: "S-NSSAI 改变",
    43: "没有响应的事务标识",
    44: "SM 拥塞",
    45: "PDU 会话 ID 无效",
    46: "没有建立 PDU 会话",
    47: "PDU 类型不匹配",
    48: "PDU 地址类型不支持",
    49: "PDU 会话不存在",
    50: "PDU 会话已存在",
    51: "PDU 地址无效",
    52: "PDU 会话建立拒绝",
    53: "PDU 会话修改拒绝",
    54: "PDU 会话释放拒绝",
}


# ═══════════════════════════════════════════════════════════════════
# NGAP Cause (TS 38.413)
# ═══════════════════════════════════════════════════════════════════

_NGAP_RADIO_NETWORK_CAUSE: dict[int, str] = {
    0: "未指定",
    1: "信令超时（T_reloc）",
    2: "切换成功",
    3: "部分切换",
    4: "切换失败的目标小区不可用",
    5: "目标小区不允许",
    6: "AMF 发起的释放",
    7: "RAN 发起的释放",
    8: "UE 不可达",
    9: "未知的 UE ID",
    10: "UE 上下文释放",
    11: "无线链路失败",
    12: "上行信令传输失败",
    13: "下行信令传输失败",
    14: "目标小区中的无线资源不可用",
    15: "无效的 AMF Set ID",
    16: "UE 不可达（寻呼无响应）",
    17: "接收到的 Handover Request 中的 UE 能力不支持",
    18: "安全模式过程中无线资源不可用",
    19: "UE 能力不支持（核心网发起的）",
    20: "上行信令传输失败（由于上行覆盖问题）",
    21: "UE 不在 RRC 连接状态",
    22: "UE 上下文已存在",
    23: "PDU 会话资源不可用",
    24: "无线资源不足",
    25: "UE 安全能力不匹配",
    26: "AMF 未授权",
    27: "AMF 过载",
    28: "AMF 不可用",
    29: "UE 能力不可用",
    30: "RAN 功能不支持",
    31: "目标小区中 UE 安全能力不匹配",
    32: "UE 可达性不连续",
    33: "网络资源不足",
    34: "UE 安全策略不匹配",
    35: "UE 上下文已经释放",
    36: "QoS 不可用",
    37: "UE 安全参数不匹配",
    38: "非 UE 关联的信令传输失败",
    39: "UE 在 RRC_INACTIVE 状态",
}

_NGAP_TRANSPORT_CAUSE: dict[int, str] = {
    0: "传输资源不可用",
    1: "未指定",
}

_NGAP_NAS_CAUSE: dict[int, str] = {
    0: "正常释放",
    1: "鉴权失败",
    2: "去活",
    3: "未指定",
    4: "UE 安全策略不匹配",
}

_NGAP_PROTOCOL_CAUSE: dict[int, str] = {
    0: "传输语法错误",
    1: "抽象语法错误（拒绝）",
    2: "抽象语法错误（忽略并通知）",
    3: "消息与接收者状态不兼容",
    4: "语义错误",
    5: "抽象语法错误（误解释）",
    6: "未指定",
}

_NGAP_MISC_CAUSE: dict[int, str] = {
    0: "控制处理过载",
    1: "未指定",
    2: "硬件故障",
    3: "O&M 干预",
    4: "资源不足",
    5: "未知 PLMN",
}


# ═══════════════════════════════════════════════════════════════════
# F1AP Cause (TS 38.473)
# ═══════════════════════════════════════════════════════════════════

_F1AP_RADIO_NETWORK_CAUSE: dict[int, str] = {
    0: "未指定",
    1: "UE 上下文不可用",
    2: "无线资源不可用",
    3: "与 UE 的无线连接丢失",
    4: "无线承载资源不足",
    5: "UE 能力不支持",
    6: "UE 安全能力不匹配",
    7: "UE 安全策略不匹配",
    8: "DU 过载",
    9: "DU 不可用",
    10: "CU 过载",
    11: "CU 不可用",
    12: "UE 上下文已经建立",
    13: "UE 上下文修改未支持",
    14: "UE 不再需要",
    15: "正常释放",
    16: "动作描述符不可用",
    17: "非 UE 关联的信令传输失败",
    18: "UE 上下文建立失败",
    19: "UE 上下文修改失败",
    20: "UE 上下文释放失败",
}

_F1AP_TRANSPORT_CAUSE: dict[int, str] = {
    0: "传输资源不可用",
    1: "未指定",
}

_F1AP_PROTOCOL_CAUSE: dict[int, str] = {
    0: "传输语法错误",
    1: "抽象语法错误（拒绝）",
    2: "抽象语法错误（忽略并通知）",
    3: "消息与接收者状态不兼容",
    4: "语义错误",
    5: "未指定",
}

_F1AP_MISC_CAUSE: dict[int, str] = {
    0: "控制处理过载",
    1: "未指定",
    2: "硬件故障",
    3: "O&M 干预",
    4: "资源不足",
}


# ═══════════════════════════════════════════════════════════════════
# 映射 API
# ═══════════════════════════════════════════════════════════════════

# cause 类别前缀 → 中文类别名
CAUSE_CATEGORY_CN: dict[str, str] = {
    "radioNetwork": "无线网络层",
    "transport": "传输层",
    "nas": "NAS 层",
    "protocol": "协议层",
    "misc": "杂项",
}


def map_5gmm_cause(cause_value: int) -> str:
    """映射 5GMM cause 值到中文含义。"""
    if cause_value in _5GMM_CAUSE_MAP:
        return f"5GMM Cause #{cause_value}: {_5GMM_CAUSE_MAP[cause_value]}"
    return f"5GMM Cause #{cause_value} (未知)"


def map_5gsm_cause(cause_value: int) -> str:
    """映射 5GSM cause 值到中文含义。"""
    if cause_value in _5GSM_CAUSE_MAP:
        return f"5GSM Cause #{cause_value}: {_5GSM_CAUSE_MAP[cause_value]}"
    return f"5GSM Cause #{cause_value} (未知)"


def map_ngap_cause(cause_group: str, cause_value: int) -> str:
    """映射 NGAP cause 到中文含义。"""
    group_label = CAUSE_CATEGORY_CN.get(cause_group, cause_group)

    cause_map = {
        "radioNetwork": _NGAP_RADIO_NETWORK_CAUSE,
        "transport": _NGAP_TRANSPORT_CAUSE,
        "nas": _NGAP_NAS_CAUSE,
        "protocol": _NGAP_PROTOCOL_CAUSE,
        "misc": _NGAP_MISC_CAUSE,
    }.get(cause_group, {})

    if cause_value in cause_map:
        return f"NGAP {group_label} Cause #{cause_value}: {cause_map[cause_value]}"
    return f"NGAP {group_label} Cause #{cause_value} (未知)"


def map_f1ap_cause(cause_group: str, cause_value: int) -> str:
    """映射 F1AP cause 到中文含义。"""
    group_label = CAUSE_CATEGORY_CN.get(cause_group, cause_group)

    cause_map = {
        "radioNetwork": _F1AP_RADIO_NETWORK_CAUSE,
        "transport": _F1AP_TRANSPORT_CAUSE,
        "protocol": _F1AP_PROTOCOL_CAUSE,
        "misc": _F1AP_MISC_CAUSE,
    }.get(cause_group, {})

    if cause_value in cause_map:
        return f"F1AP {group_label} Cause #{cause_value}: {cause_map[cause_value]}"
    return f"F1AP {group_label} Cause #{cause_value} (未知)"


def map_any_cause(protocol: str, cause_group: str, cause_value: int) -> str:
    """统一的 cause 映射接口。"""
    proto_lower = protocol.lower()
    if "ngap" in proto_lower:
        return map_ngap_cause(cause_group, cause_value)
    if "f1ap" in proto_lower:
        return map_f1ap_cause(cause_group, cause_value)
    if "nas-5gs" in proto_lower or "nas_5gs" in proto_lower:
        if "sm" in cause_group.lower():
            return map_5gsm_cause(cause_value)
        return map_5gmm_cause(cause_value)
    return f"{protocol} {CAUSE_CATEGORY_CN.get(cause_group, cause_group)} Cause #{cause_value}"
