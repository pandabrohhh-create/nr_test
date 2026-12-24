"""5G 信令解码工具（Windows 桌面版）—— Wireshark 级别字段详情。

依赖：Wireshark / TShark。程序会自动查找 tshark.exe，也可在界面中指定路径。

功能：
  - 批量提取 NGAP / F1AP 信令到表格
  - **双击信令** → 实时解码该帧完整协议树（类似 Wireshark Packet Details）
  - 自动提取关键 5G 字段：UEID、PCI、gNB-ID、TAC、NSSAI 等
  - 导出信令清单为 CSV
  - 接入流程分析：切分接入尝试、成功/失败判定
"""
from __future__ import annotations

import csv
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

# ── 项目运行时 ──
from project_runtime import (
    runtime_root, config_dir, cache_dir, tshark_dir,
    find_tshark, find_editcap, pcap_fingerprint, DecodeContext,
)

# ── 复用组件 ──
from frame_detail_cache import FrameDetailCache
# protocol_port_detector 仅在 CLI 使用，GUI 中未调用 detect_sctp_ports
from access_analysis.task_coordinator import DecodeTaskCoordinator, DecodeTask, TaskPriority

APP_DIR = runtime_root()
OUT_DIR = APP_DIR / "outputs"
OUT_DIR.mkdir(exist_ok=True)

# ═══════════════════════════════════════════════════════════════
# 现代配色方案
# ═══════════════════════════════════════════════════════════════
CLR = {
    "bg":            "#f0f2f5",  # 页面背景
    "surface":       "#ffffff",  # 卡片 / 面板
    "primary":       "#4f46e5",  # 主色调（靛蓝）
    "primary_dark":  "#3730a3",  # 深靛蓝（标题）
    "primary_light": "#eef2ff",  # 浅靛蓝（选中）
    "text":          "#1e293b",  # 主文字
    "text_sec":      "#64748b",  # 次要文字
    "border":        "#e2e8f0",  # 边框
    "entry_bg":      "#f8fafc",  # 输入框背景
    "success":       "#10b981",  # 成功绿
    "success_dark":  "#059669",
    "success_light": "#34d399",
    "warn":          "#f59e0b",  # 警告
    "info":          "#0ea5e9",  # 信息蓝
    "header_fg":     "#312e81",  # 标题文字
    "key_fg":        "#4338ca",  # 关键字段名
    "key_val_fg":    "#1e293b",  # 关键字段值
    "dir_fg":        "#dc2626",  # 方向标签（改为更克制的红）
    "status_fg":     "#4338ca",  # 状态栏文字
}


# ═══════════════════════════════════════════════════════════════
# 工具函数
# ═══════════════════════════════════════════════════════════════

# find_tshark() 已由 project_runtime.py 统一提供，见顶部 import


def clean(text: str) -> str:
    """规范化空白字符。"""
    return " ".join(text.replace("\r", " ").replace("\n", " ").split())


# 传输/Transfer 类消息 — 这类消息只是"信封"，真正的信令内容在逗号后面
_TRANSPORT_MSGS = {
    "DLRRCMessageTransfer", "ULRRCMessageTransfer",
    "InitialULRRCMessageTransfer", "DownlinkNASTransport",
    "UplinkNASTransport", "DownlinkUEAssociatedNRPPaTransport",
    "UplinkUEAssociatedNRPPaTransport", "DownlinkNonUEAssociatedNRPPaTransport",
    "UplinkNonUEAssociatedNRPPaTransport", "DownlinkRANStatusTransfer",
    "UplinkRANStatusTransfer",
    "ULInformationTransfer", "DLInformationTransfer",
}


def _normalize(s: str) -> str:
    """移除所有空白并转小写，用于模糊匹配。"""
    return re.sub(r"\s+", "", s).lower()


# NAS-5GS (5GMM / 5GSM) 消息类型 —— Wireshark Info 中显示的名称
_NAS_5GS_MESSAGES = [
    # 5GMM — 移动性管理
    "Registration request", "Registration accept", "Registration complete",
    "Registration reject",
    "Deregistration request (UE originating)", "Deregistration accept (UE originating)",
    "Deregistration request (UE terminated)", "Deregistration accept (UE terminated)",
    "Service request", "Service accept", "Service reject",
    "Configuration update command", "Configuration update complete",
    "Authentication request", "Authentication response", "Authentication reject",
    "Authentication failure", "Authentication result",
    "Identity request", "Identity response",
    "Security mode command", "Security mode complete", "Security mode reject",
    "5GMM status", "5GMM cause",
    "Notification", "Notification response",
    "UL NAS transport", "DL NAS transport",
    # 5GSM — 会话管理
    "PDU session establishment request", "PDU session establishment accept",
    "PDU session establishment reject",
    "PDU session authentication command", "PDU session authentication complete",
    "PDU session authentication result",
    "PDU session modification request", "PDU session modification reject",
    "PDU session modification command", "PDU session modification complete",
    "PDU session modification command reject",
    "PDU session release request", "PDU session release reject",
    "PDU session release command", "PDU session release complete",
    "5GSM status",
]


def message_name(protocol: str, info: str) -> str:
    """从 Wireshark Info 中提取已知信令名，省略传输层前缀。

    关键改进：
    - 去除空格后匹配（如 Wireshark 的 "RRC Setup" → known 中的 "RRCSetup"）
    - 当 Info 包含多个消息时（逗号分隔），优先返回有业务意义的非传输类消息
    - Transport/Transfer 类前缀自动跳过，显示其承载的真实信令名
    """
    known = [
        "RRCSetupRequest", "RRCSetup", "RRCSetupComplete",
        "RRCReconfiguration", "RRCReconfigurationComplete",
        "RRCResumeRequest", "RRCResume", "RRCResumeComplete",
        "RRCReestablishmentRequest", "RRCReestablishment", "RRCReestablishmentComplete",
        "RRCRelease", "RRCReleaseComplete",
        "RRCReject", "RRCSecurityModeCommand", "RRCSecurityModeComplete",
        "UECapabilityEnquiry", "UECapabilityInformation",
        "ULInformationTransfer", "DLInformationTransfer",
        "MeasurementReport", "RRCSystemInfoRequest",
        "NGSetupRequest", "NGSetupResponse", "NGSetupFailure",
        "InitialUEMessage", "InitialContextSetupRequest", "InitialContextSetupResponse",
        "InitialContextSetupFailure",
        "UplinkNASTransport", "DownlinkNASTransport",
        "F1SetupRequest", "F1SetupResponse", "F1SetupFailure",
        "InitialULRRCMessageTransfer", "DLRRCMessageTransfer", "ULRRCMessageTransfer",
        "UEContextReleaseCommand", "UEContextReleaseRequest", "UEContextReleaseComplete",
        "UEContextSetupRequest", "UEContextSetupResponse", "UEContextSetupFailure",
        "UEContextModificationRequest", "UEContextModificationResponse",
        "UEContextModificationFailure",
        "PDUSessionResourceSetupRequest", "PDUSessionResourceSetupResponse",
        "PDUSessionResourceModifyRequest", "PDUSessionResourceModifyResponse",
        "PDUSessionResourceReleaseCommand", "PDUSessionResourceReleaseResponse",
        "HandoverRequest", "HandoverRequestAcknowledge", "HandoverRequired",
        "HandoverCommand", "HandoverPreparationFailure", "HandoverFailure",
        "HandoverCancel", "HandoverCancelAcknowledge", "HandoverSuccess",
        "HandoverNotify", "ErrorIndication", "Reset", "ResetAcknowledge", "Paging",
        "AMFConfigurationUpdate", "AMFConfigurationUpdateAcknowledge",
        "AMFConfigurationUpdateFailure",
        "RANConfigurationUpdate", "RANConfigurationUpdateAcknowledge",
        "RANConfigurationUpdateFailure",
        "NGReset", "NGResetAcknowledge",
        "OverloadStart", "OverloadStop",
        "WriteReplaceWarningRequest", "WriteReplaceWarningResponse",
        "PWSCancelRequest", "PWSCancelResponse",
        "PWSRestartIndication", "PWSFailureIndication",
        "TraceStart", "TraceFailureIndication",
        "DeactivateTrace", "CellTrafficTrace",
        "LocationReportingControl", "LocationReportingFailureIndication",
        "LocationReport", "UERadioCapabilityCheckRequest",
        "UERadioCapabilityCheckResponse", "UERadioCapabilityInfoIndication",
        "DownlinkUEAssociatedNRPPaTransport", "UplinkUEAssociatedNRPPaTransport",
        "DownlinkNonUEAssociatedNRPPaTransport", "UplinkNonUEAssociatedNRPPaTransport",
        "UETNLABindingReleaseRequest",
        "DownlinkRANStatusTransfer", "UplinkRANStatusTransfer",
        "SecondaryRATDataUsageReport",
        "UERadioCapabilityIDMappingRequest", "UERadioCapabilityIDMappingResponse",
        "RRCInactiveTransitionReport",
        # XnAP 信令
        "XnSetupRequest", "XnSetupResponse", "XnSetupFailure",
        "NG-RANNodeConfigurationUpdate", "NG-RANNodeConfigurationUpdateAcknowledge",
        "NG-RANNodeConfigurationUpdateFailure",
        "HandoverRequest", "HandoverRequestAcknowledge", "HandoverFailure",
        "HandoverCancel", "HandoverCancelAcknowledge",
        "SNStatusTransfer", "UEContextRelease",
        "HandoverSuccess", "HandoverNotify",
        "ErrorIndication", "XnResetRequest", "XnResetResponse",
        "XnRemovalRequest", "XnRemovalResponse", "XnRemovalFailure",
        "ResourceStatusRequest", "ResourceStatusResponse", "ResourceStatusFailure",
        *_NAS_5GS_MESSAGES,
    ]
    # 标准化后进行匹配，支持带空格的名称（如 "Registration request"）
    info_norm = _normalize(info)

    # 收集所有匹配的 known 项（去重）
    matches: list[str] = []
    matched_norms: set[str] = set()
    for item in known:
        item_norm = _normalize(item)
        if item_norm in matched_norms:
            continue
        if re.search(re.escape(item_norm), info_norm):
            matches.append(item)
            matched_norms.add(item_norm)

    if not matches:
        return clean(info).split(",")[-1].strip()[:100] or protocol

    # 去除子串匹配：若 "RRCSetup" 是 "RRCSetupComplete" 的子串，只保留更长的
    _filtered: list[str] = []
    for item in matches:
        item_n = _normalize(item)
        if any(item_n != _normalize(o) and item_n in _normalize(o) for o in matches):
            continue
        _filtered.append(item)
    matches = _filtered

    # 过滤掉传输类前缀，返回有业务意义的信令
    non_transport = [m for m in matches if m not in _TRANSPORT_MSGS]
    if non_transport:
        # 多个有效信令（如 RRC + NAS 同时出现）用逗号连接显示
        if len(non_transport) >= 2:
            return ", ".join(non_transport[:3])
        return non_transport[0]

    return matches[0]


def direction(protocol: str, msg: str, src: str, dst: str) -> tuple[str, str, str]:
    """推断信令方向：(源端, 目的端, '源端 → 目的端')。"""
    p, m = protocol.upper(), msg.upper()
    # RRC：协议名含 RRC（如 F1AP/NR RRC/NAS-5GS）
    if "RRC" in p or "RRC" in m:
        # 内含 NAS 消息 → 根据 NAS 方向推断 RRC 传输方向
        if "NAS" in p:
            nas_dir = _nas_direction(m)
            # NAS UE→5GC 的上行消息 → RRC UE→gNB
            if "UE → 5GC" in nas_dir[2]:
                return "UE", "gNB", "UE → gNB"
            # NAS 5GC→UE 的下行消息 → RRC gNB→UE
            else:
                return "gNB", "UE", "gNB → UE"
        # 纯 RRC 消息
        if any(x in m for x in ("REQUEST", "COMPLETE", "ULRRC",
                                 "MEASUREMENTREPORT",
                                 "UECAPABILITYINFORMATION")):
            return "UE", "gNB", "UE → gNB"
        return "gNB", "UE", "gNB → UE"
    if "NGAP" in p:
        # 内含 NAS 消息 → 根据 NAS 方向推断 NGAP 传输方向
        if "NAS" in p:
            nas_dir = _nas_direction(m)
            if "UE → 5GC" in nas_dir[2]:
                return "gNB", "5GC", "gNB → 5GC"
            else:
                return "5GC", "gNB", "5GC → gNB"
        return _ngap_direction(m, src, dst)
    if "F1AP" in p:
        # 内含 NAS 消息 → 根据 NAS 方向推断 F1AP 传输方向
        if "NAS" in p:
            nas_dir = _nas_direction(m)
            if "UE → 5GC" in nas_dir[2]:
                return "gNB-DU", "gNB-CU", "gNB-DU → gNB-CU"
            else:
                return "gNB-CU", "gNB-DU", "gNB-CU → gNB-DU"
        return _f1ap_direction(m, src, dst)
    if "XNAP" in p:
        return _xnap_direction(m, src, dst)
    return src, dst, f"{src} → {dst}"


# ── NGAP 方向白名单 ────────────────────────────────────────────
# gNB → 5GC（上行 / gNB 发起）
_NGAP_GNB_TO_5GC = {
    "NGSETUPREQUEST", "INITIALUEMESSAGE",
    "UPLINKNASTRANSPORT", "UPLINKRANSTATUSTRANSFER",
    "UPLINKUEASSOCIATEDNRPPATRANSPORT",
    "UPLINKNONUEASSOCIATEDNRPPATRANSPORT",
    "UERADIOCAPABILITYINFOINDICATION",
    "LOCATIONREPORT", "PATHSWITCHREQUEST",
    "HANDOVERREQUIRED", "HANDOVERNOTIFY", "HANDOVERCANCEL",
    "HANDOVERREQUESTACKNOWLEDGE", "HANDOVERFAILURE",
    "RANCONFIGURATIONUPDATE",
    "UECONTEXTRELEASEREQUEST", "UECONTEXTRELEASECOMPLETE",
    "INITIALCONTEXTSETUPRESPONSE", "INITIALCONTEXTSETUPFAILURE",
    "UECONTEXTSETUPRESPONSE", "UECONTEXTSETUPFAILURE",
    "UECONTEXTMODIFICATIONRESPONSE", "UECONTEXTMODIFICATIONFAILURE",
    "PDUSESSIONRESOURCESETUPRESPONSE",
    "PDUSESSIONRESOURCEMODIFYRESPONSE",
    "PDUSESSIONRESOURCERELEASERESPONSE",
    "AMFCONFIGURATIONUPDATEACKNOWLEDGE",
    "AMFCONFIGURATIONUPDATEFAILURE",
    "RANCONFIGURATIONUPDATEACKNOWLEDGE",
    "RANCONFIGURATIONUPDATEFAILURE",
    "UERADIOCAPABILITYCHECKRESPONSE",
    "UERADIOCAPABILITYIDMAPPINGRESPONSE",
    "SECONDARYRATDATAUSAGEREPORT",
    "RRCINACTIVETRANSITIONREPORT",
    "WRITEREPLACEWARNINGRESPONSE",
    "PWSCANCELRESPONSE", "PWSRESTARTINDICATION", "PWSFAILUREINDICATION",
    "TRACEFAILUREINDICATION", "DEACTIVATETRACE", "CELLTRAFFICTRACE",
    "LOCATIONREPORTINGFAILUREINDICATION",
    "UETNLABINDINGRELEASEREQUEST",
    "ERRORINDICATION", "RESET", "RESETACKNOWLEDGE",
    "UPLINKRIMINFORMATIONTRANSFER",
}
# 5GC → gNB（下行 / 5GC 发起）
_NGAP_5GC_TO_GNB = {
    "NGSETUPRESPONSE", "NGSETUPFAILURE",
    "DOWNLINKNASTRANSPORT",
    "DOWNLINKUEASSOCIATEDNRPPATRANSPORT",
    "DOWNLINKNONUEASSOCIATEDNRPPATRANSPORT",
    "INITIALCONTEXTSETUPREQUEST",
    "UECONTEXTSETUPREQUEST",
    "UECONTEXTMODIFICATIONREQUEST",
    "UECONTEXTRELEASECOMMAND",
    "PDUSESSIONRESOURCESETUPREQUEST",
    "PDUSESSIONRESOURCEMODIFYREQUEST",
    "PDUSESSIONRESOURCERELEASECOMMAND",
    "HANDOVERCOMMAND", "HANDOVERPREPARATIONFAILURE",
    "AMFCONFIGURATIONUPDATE",
    "OVERLOADSTART", "OVERLOADSTOP",
    "PAGING",
    "WRITEREPLACEWARNINGREQUEST",
    "PWSCANCELREQUEST", "TRACESTART",
    "UERADIOCAPABILITYCHECKREQUEST",
    "UERADIOCAPABILITYIDMAPPINGREQUEST",
    "LOCATIONREPORTINGCONTROL",
    "DOWNLINKRANSTATUSTRANSFER",
    "DOWNLINKRIMINFORMATIONTRANSFER",
}


def _ngap_direction(m: str, src: str, dst: str) -> tuple[str, str, str]:
    """NGAP 方向：根据消息名匹配双向白名单。"""
    # 优先精确匹配白名单
    for kw in _NGAP_GNB_TO_5GC:
        if kw in m:
            return "gNB", "5GC", "gNB → 5GC"
    for kw in _NGAP_5GC_TO_GNB:
        if kw in m:
            return "5GC", "gNB", "5GC → gNB"
    # 兜底：含 RESPONSE/COMPLETE/ACKNOWLEDGE 的是 gNB→5GC
    if any(x in m for x in ("RESPONSE", "COMPLETE", "ACKNOWLEDGE", "FAILURE",
                             "INDICATION", "NOTIFY", "REPORT")):
        return "gNB", "5GC", "gNB → 5GC"
    return "5GC", "gNB", "5GC → gNB"


# ── F1AP 方向 ──────────────────────────────────────────────────
_F1AP_DU_TO_CU = {
    "F1SETUPREQUEST", "INITIALULRRCMESSAGETRANSFER",
    "ULRRCMESSAGETRANSFER", "UECONTEXTRELEASEREQUEST",
    "UECONTEXTMODIFICATIONRESPONSE", "UECONTEXTMODIFICATIONFAILURE",
    "UECONTEXTSETUPRESPONSE", "UECONTEXTSETUPFAILURE",
    "UECONTEXTRELEASECOMPLETE",
    "GNBDUUEF1APIDSETUP",
    "GNBCUCONFIGURATIONUPDATEACKNOWLEDGE",
    "GNBCUCONFIGURATIONUPDATEFAILURE",
    "GNBDUCONFIGURATIONUPDATE",
    "ERRORINDICATION", "RESET", "RESETACKNOWLEDGE",
}
_F1AP_CU_TO_DU = {
    "F1SETUPRESPONSE", "F1SETUPFAILURE",
    "DLRRCMESSAGETRANSFER",
    "UECONTEXTSETUPREQUEST",
    "UECONTEXTMODIFICATIONREQUEST",
    "UECONTEXTRELEASECOMMAND",
    "GNBCUCONFIGURATIONUPDATE",
    "GNBDUCONFIGURATIONUPDATEACKNOWLEDGE",
    "GNBDUCONFIGURATIONUPDATEFAILURE",
    "GNBDUUEIDUPDATE",
}


def _f1ap_direction(m: str, src: str, dst: str) -> tuple[str, str, str]:
    """F1AP 方向。"""
    for kw in _F1AP_DU_TO_CU:
        if kw in m:
            return "gNB-DU", "gNB-CU", "gNB-DU → gNB-CU"
    for kw in _F1AP_CU_TO_DU:
        if kw in m:
            return "gNB-CU", "gNB-DU", "gNB-CU → gNB-DU"
    # 兜底：含 RESPONSE/COMPLETE/REQUEST 的判断
    if any(x in m for x in ("RESPONSE", "COMPLETE")):
        return "gNB-DU", "gNB-CU", "gNB-DU → gNB-CU"
    return "gNB-CU", "gNB-DU", "gNB-CU → gNB-DU"


# ── XnAP 方向 ──────────────────────────────────────────────────
def _xnap_direction(m: str, src: str, dst: str) -> tuple[str, str, str]:
    """XnAP 方向：gNB 间对等信令。"""
    if any(x in m for x in ("REQUEST", "REQUIRED", "INDICATION",
                             "NOTIFY", "REPORT", "TRANSFER")):
        return f"gNB({src})", f"gNB({dst})", f"gNB({src}) → gNB({dst})"
    return f"gNB({dst})", f"gNB({src})", f"gNB({dst}) → gNB({src})"


# ── NAS-5GS 方向 ────────────────────────────────────────────────
# UE → 5GC（上行 NAS）
_NAS_UE_TO_5GC = {
    "REGISTRATION REQUEST", "REGISTRATION COMPLETE",
    "SERVICE REQUEST",
    "DEREGISTRATION REQUEST (UE ORIGINATING)",
    "DEREGISTRATION ACCEPT (UE TERMINATED)",
    "AUTHENTICATION RESPONSE", "AUTHENTICATION FAILURE",
    "SECURITY MODE COMPLETE", "SECURITY MODE REJECT",
    "IDENTITY RESPONSE",
    "CONFIGURATION UPDATE COMPLETE",
    "NOTIFICATION RESPONSE",
    "UL NAS TRANSPORT",
    "PDU SESSION ESTABLISHMENT REQUEST",
    "PDU SESSION MODIFICATION REQUEST",
    "PDU SESSION MODIFICATION COMMAND REJECT",
    "PDU SESSION RELEASE REQUEST",
    "PDU SESSION RELEASE COMPLETE",
    "PDU SESSION AUTHENTICATION COMPLETE",
    "5GMM STATUS", "5GSM STATUS",
}
# 5GC → UE（下行 NAS）
_NAS_5GC_TO_UE = {
    "REGISTRATION ACCEPT", "REGISTRATION REJECT",
    "SERVICE ACCEPT", "SERVICE REJECT",
    "DEREGISTRATION REQUEST (UE TERMINATED)",
    "DEREGISTRATION ACCEPT (UE ORIGINATING)",
    "AUTHENTICATION REQUEST", "AUTHENTICATION REJECT",
    "AUTHENTICATION RESULT",
    "SECURITY MODE COMMAND",
    "IDENTITY REQUEST",
    "CONFIGURATION UPDATE COMMAND",
    "NOTIFICATION",
    "DL NAS TRANSPORT",
    "PDU SESSION ESTABLISHMENT ACCEPT",
    "PDU SESSION ESTABLISHMENT REJECT",
    "PDU SESSION MODIFICATION COMMAND",
    "PDU SESSION MODIFICATION REJECT",
    "PDU SESSION RELEASE COMMAND",
    "PDU SESSION RELEASE REJECT",
    "PDU SESSION AUTHENTICATION COMMAND",
    "PDU SESSION AUTHENTICATION RESULT",
    "5GMM CAUSE",
}


def _nas_direction(m: str) -> tuple[str, str, str]:
    """NAS-5GS 方向：UE ↔ 5GC（不经过 gNB）。"""
    # 精确匹配白名单
    for kw in _NAS_UE_TO_5GC:
        if kw in m:
            return "UE", "5GC", "UE → 5GC"
    for kw in _NAS_5GC_TO_UE:
        if kw in m:
            return "5GC", "UE", "5GC → UE"
    # 兜底关键词
    if any(x in m for x in ("REQUEST (UE ORIGINATING)", "RESPONSE",
                             "COMPLETE", "FAILURE", "UL NAS")):
        return "UE", "5GC", "UE → 5GC"
    return "5GC", "UE", "5GC → UE"


# ═══════════════════════════════════════════════════════════════
# 关键字段提取
# ═══════════════════════════════════════════════════════════════

# 字段名 (中文显示) → 匹配正则列表（在 JSON key 上搜索，忽略大小写）
KEY_FIELD_PATTERNS: list[tuple[str, list[str]]] = [
    ("RAN UE NGAP ID",   [r"ran.?ue.?ngap.?id\b", r"RAN-UE-NGAP-ID"]),
    ("AMF UE NGAP ID",   [r"amf.?ue.?ngap.?id\b", r"AMF-UE-NGAP-ID"]),
    ("gNB-ID",           [r"global.?gnb.?id\b", r"GlobalGNB-ID", r"global.?ran.?node.?id\b"]),
    ("gNB-CU UE F1AP ID",[r"gnb.?cu.?ue.?f1ap.?id\b", r"GNB-CU-UE-F1AP-ID"]),
    ("gNB-DU UE F1AP ID",[r"gnb.?du.?ue.?f1ap.?id\b", r"GNB-DU-UE-F1AP-ID"]),
    ("PCI",              [r"\bpci\b", r"phys.?cell.?id\b", r"PhysCellId", r"pCI\b"]),
    ("NR Cell ID",       [r"nr.?cell.?id", r"NRCellIdentity", r"nrcellidentity"]),
    # ── 测量结果（MeasurementReport 等）──
    ("SS-RSRP",          [r"\brsrp\b", r"SS-RSRP", r"ss.?rsrp", r"resultsSSB.*rsrp"]),
    ("SS-RSRQ",          [r"\brsrq\b", r"SS-RSRQ", r"ss.?rsrq", r"resultsSSB.*rsrq"]),
    ("SS-SINR",          [r"\bsinr\b", r"SS-SINR", r"ss.?sinr", r"resultsSSB.*sinr"]),
    ("CSI-RSRP",         [r"csi.?rsrp", r"CSI-RSRP", r"resultsCSI.*rsrp"]),
    ("CSI-RSRQ",         [r"csi.?rsrq", r"CSI-RSRQ", r"resultsCSI.*rsrq"]),
    ("CSI-SINR",         [r"csi.?sinr", r"CSI-SINR", r"resultsCSI.*sinr"]),
    ("SSB Index",        [r"ssb.?index\b", r"SSB-Index", r"ssbindex"]),
    ("Serv Cell ID",     [r"serv.?cell.?id\b", r"ServCellId", r"servcellid"]),
    ("SSB Frequency",    [r"ssb.?freq", r"SSBFrequency", r"ssbFrequency"]),
    ("Meas ID",          [r"meas.?id\b", r"MeasId", r"measurement.?id"]),
    ("PLMN",             [r"plmn.?identity\b", r"PLMN-Identity", r"plmn\b"]),
    ("TAC",              [r"tracking.?area.?code\b", r"\btac\b", r"tAC\b"]),
    ("5G-S-TMSI",        [r"5g.?s.?tmsi\b", r"FiveG-S-TMSI", r"fivetmsi\b"]),
    ("5G-TMSI",          [r"5g.?tmsi\b", r"FiveG-TMSI", r"amf.?5g.?tmsi\b"]),
    ("AMF Set ID",       [r"amf.?set.?id\b", r"AMFSetID"]),
    ("AMF Region ID",    [r"amf.?region.?id\b", r"AMFRegionID"]),
    ("GUAMI",            [r"\bguami\b", r"GUAMI"]),
    ("NSSAI",            [r"\bnssai\b", r"NSSAI"]),
    ("S-NSSAI",          [r"\bs.?nssai\b", r"S-NSSAI", r"s_nssai\b"]),
    ("SST",              [r"\bsst\b", r"slice.?service.?type\b"]),
    ("SD",               [r"\bsd\b", r"slice.?differentiator\b"]),
    ("PDU Session ID",   [r"pdu.?session.?id\b", r"PDUSessionID"]),
    ("QoS Flow ID (QFI)",[r"qos.?flow.?id", r"QoSFlowIdentifier", r"\bqfi\b", r"qos_flow_identifier"]),
    ("RRC Cause",        [r"establishment.?cause\b", r"EstablishmentCause", r"rrc.*cause\b"]),
    ("NAS 消息类型",      [r"nas.*message.*type", r"NASMessageType", r"5gs.*message.*type"]),
    ("Procedure Code",   [r"procedure.?code\b", r"ProcedureCode"]),
    ("Cause Value",      [r"cause_value", r"cause.*group", r"cause_radio_network"]),
    ("AMF Name",         [r"amf.?name\b", r"AMFName"]),
    ("gNB Name",         [r"gnb.?name\b", r"GNBName"]),
    ("UE 安全能力",       [r"ue.?security.?cap", r"UESecurityCapabilities"]),
    ("UE 聚合最大比特率",  [r"ue.?aggregate.?max", r"UEAggregateMaximumBitRate"]),
    ("移动性限制列表",     [r"mobility.?restrict", r"MobilityRestrictionList"]),
    ("RRC 容器",          [r"rrc.?container\b", r"RRCContainer"]),
    ("TAI",              [r"\btai\b", r"TrackingAreaIdentity", r"tAI\b"]),
    ("DU ID",            [r"du.?id\b", r"gNB-DU-ID"]),
    ("CU ID",            [r"cu.?id\b", r"gNB-CU-ID"]),
    ("NR PCI (F1)",      [r"nr.?pci\b", r"NR-PCI", r"nr_pci\b"]),
    ("CGI",              [r"\bcgi\b", r"CellGlobalId", r"nrcgi\b", r"NR-CGI"]),
    ("SUPI",             [r"\bsupi\b", r"SUPI", r"subscription.*permanent"]),
    ("SUCI",             [r"\bsuci\b", r"SUCI", r"subscription.*concealed"]),
    ("PEI",              [r"\bpei\b", r"PEI", r"permanent.*equipment"]),
    ("DNN",              [r"\bdnn\b", r"DNN", r"data.*network.*name"]),
    ("S-NSSAI LIST",     [r"s.?nssai.*list", r"s_nssai.*list"]),
    ("Allowed NSSAI",    [r"allowed.?nssai", r"AllowedNSSAI"]),
    ("Requested NSSAI",  [r"requested.?nssai", r"RequestedNSSAI"]),
    ("Security Key",     [r"security.*key\b", r"SecurityKey"]),
    ("RRC 状态",          [r"rrc.*state\b", r"RRCState"]),
    ("NR ARFCN",         [r"\barfcn\b", r"ARFCN", r"nr.*arfcn"]),
    ("频段",              [r"frequency.*band", r"freqBandIndicator", r"nr.*band\b"]),
    ("SSB 信息",          [r"\bssb\b", r"SSB", r"ss.*block"]),
    # ── XnAP 特有字段 ──
    ("XnAP UE ID (src)",  [r"source.?ng.?ran.?node.*ue.?xnap.?id",
                           r"SourceNG-RANNodeUEXnAPID",
                           r"source.*xnap.*id"]),
    ("XnAP UE ID (dst)",  [r"target.?ng.?ran.?node.*ue.?xnap.?id",
                           r"TargetNG-RANNodeUEXnAPID",
                           r"target.*xnap.*id"]),
    ("XnAP Cause",        [r"xnap.*cause", r"CauseRadioNetwork"]),
]


def extract_key_fields(layers: dict) -> list[tuple[str, str]]:
    """从 TShark JSON layers 中提取关键 5G 字段。

    递归搜索所有 key，匹配已知关键字段模式。
    返回 [(中文名, 值), ...]，按优先级排序。
    """
    found: dict[str, str] = {}

    def _walk(obj, _depth=0):
        if _depth > 25:
            return
        if isinstance(obj, dict):
            for key, value in obj.items():
                key_lower = key.lower()
                if key_lower.endswith("_tree"):
                    # _tree 子结构包含更深层的字段，必须递归进入
                    if isinstance(value, (dict, list)):
                        _walk(value, _depth + 1)
                    continue
                if isinstance(value, (str, int, float)) and str(value).strip():
                    for name, patterns in KEY_FIELD_PATTERNS:
                        if name in found:
                            continue
                        for pat in patterns:
                            if re.search(pat, key_lower):
                                found[name] = str(value)
                                break
                if isinstance(value, (dict, list)):
                    _walk(value, _depth + 1)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item, _depth + 1)

    _walk(layers)

    # 按 KEY_FIELD_PATTERNS 定义的优先级排序
    priority = {name: i for i, (name, _) in enumerate(KEY_FIELD_PATTERNS)}
    result = sorted(found.items(), key=lambda x: priority.get(x[0], 999))
    return result


# ═══════════════════════════════════════════════════════════════
# JSON → 协议树 解析
# ═══════════════════════════════════════════════════════════════


def _extract_nr_rrc_msg_type(layers: dict) -> str:
    """从 TShark JSON layers 中提取 NR RRC 消息类型（如 rrcSetupComplete）。"""
    for key, val in layers.items():
        if not isinstance(val, dict):
            continue
        if key.lower().startswith(("nr-rrc", "nr_rrc")):
            def _search(obj, depth=0):
                if depth > 12 or not isinstance(obj, dict):
                    return ""
                if "c1" in obj and isinstance(obj["c1"], dict):
                    for c1_key in obj["c1"]:
                        if not c1_key.startswith("_"):
                            return c1_key
                for v in obj.values():
                    r = _search(v, depth + 1)
                    if r:
                        return r
                return ""
            return _search(val)
    return ""


def _extract_nas_msg_type(layers: dict) -> str:
    """从 TShark JSON layers 中提取 NAS-5GS 消息类型（如 Registration request）。"""
    for key, val in layers.items():
        if not isinstance(val, dict):
            continue
        if key.lower().startswith(("nas-5gs", "nas_5gs")):
            for field_key, field_val in val.items():
                if isinstance(field_val, str) and "message" in field_key.lower() and "type" in field_key.lower():
                    # 去掉 "(0x41)" 这类 hex 后缀
                    return re.sub(r"\s*\(0x[0-9a-fA-F]+\)", "", field_val).strip()
    return ""


def _extract_5g_msg_types(layers: dict) -> str:
    """从 TShark JSON layers 中联合提取 NR RRC 消息类型和 NAS-5GS 消息类型。"""
    parts = []
    rrc = _extract_nr_rrc_msg_type(layers)
    if rrc:
        parts.append(rrc)
    nas = _extract_nas_msg_type(layers)
    if nas:
        parts.append(nas)
    return ", ".join(parts) if parts else ""

# 协议层显示顺序 & 中文标签
LAYER_LABELS: dict[str, str] = {
    "frame":      "Frame",
    "eth":        "Ethernet II",
    "sll":        "Linux cooked capture",
    "ip":         "Internet Protocol Version 4",
    "ipv6":       "Internet Protocol Version 6",
    "sctp":       "Stream Control Transmission Protocol (SCTP)",
    "tcp":        "Transmission Control Protocol (TCP)",
    "udp":        "User Datagram Protocol (UDP)",
    "ngap":       "NG Application Protocol (NGAP)",
    "f1ap":       "F1 Application Protocol (F1AP)",
    "nas-eps":    "NAS-EPS",
    "nas-5gs":    "NAS-5GS",
    "rrc":        "Radio Resource Control (RRC)",
    "nr-rrc":     "NR Radio Resource Control (NR RRC)",
    "lte-rrc":    "LTE Radio Resource Control (LTE RRC)",
    "gtp":        "GPRS Tunneling Protocol (GTP)",
    "gtpv2":      "GTPv2-C",
    "pfcp":       "Packet Forwarding Control Protocol (PFCP)",
    "xnap":       "NG-RAN Xn Application Protocol (XnAP)",
    "e1ap":       "E1 Application Protocol (E1AP)",
    "http2":      "HTTP/2",
    "data":       "Data",
    "_ws.malformed": "Malformed Packet",
}

LAYER_ORDER = list(LAYER_LABELS.keys())


def _layer_sort_key(layer_name: str) -> int:
    name_lower = layer_name.lower()
    for i, prefix in enumerate(LAYER_ORDER):
        if name_lower == prefix or name_lower.startswith(prefix + "."):
            return i
    return len(LAYER_ORDER)


# 详情窗口中需要保留的 5G 协议层（过滤掉 Frame/Ethernet/IP/SCTP 等传输层）
_DETAIL_5G_LAYERS = {"ngap", "f1ap", "xnap", "nas-5gs", "nas-eps", "nr-rrc", "rrc", "lte-rrc"}

_PROTOCOL_FIELD_PREFIXES = (
    "nr-rrc.", "nr_rrc.", "lte-rrc.", "lte_rrc.",
    "nas-5gs.", "nas_5gs.", "nas-eps.", "nas_eps.",
    "f1ap.", "ngap.", "xnap.", "e1ap.", "rrc.",
)


def _clean_protocol_field_name(key: str, layer_prefix: str = "") -> str:
    """去除常见协议前缀与尾部 _element 后缀，保留纯字段名。"""
    short = key
    if layer_prefix and short.startswith(layer_prefix + "."):
        short = short[len(layer_prefix) + 1:]
    else:
        low = short.lower()
        for pfx in _PROTOCOL_FIELD_PREFIXES:
            if low.startswith(pfx):
                short = short[len(pfx):]
                break
    if short.endswith("_element") and len(short) > 8:
        short = short[:-8]
    return short


def parse_tshark_pdml_to_tree(
    pdml_xml: str,
    layer_filter: set[str] | None = None,
) -> tuple[list[dict], dict[str, str], str]:
    """将 TShark -T pdml XML 解析为原生 Wireshark 协议树、关键字段与 5G 消息类型。

    - 完整保留同帧多个 <proto name="ngap"> / <proto name="f1ap">，不发生重名键覆盖；
    - 跳过所有 hide="yes" 与 per.* 内部编码噪音节点；
    - 跳过 fake-field-wrapper 包装层并直接提升子节点；
    - 节点标签优先采用 Wireshark 原生 showname（天然包含真实枚举文本且无前缀/_element 后缀）。
    """
    import xml.etree.ElementTree as ET

    if not pdml_xml or not pdml_xml.strip():
        return [], {}, ""
    try:
        root = ET.fromstring(pdml_xml)
    except ET.ParseError:
        return [], {}, ""

    packet = root if root.tag == "packet" else root.find("packet")
    if packet is None:
        return [], {}, ""

    found_keys: dict[str, str] = {}
    msg_parts: list[str] = []
    seen_msgs: set[str] = set()

    def _add_msg(text: str):
        val = text.strip()
        if val and val not in seen_msgs:
            seen_msgs.add(val)
            msg_parts.append(val)

    def _collect_meta(el, active_proto: str):
        el_name = (el.attrib.get("name") or "").strip()
        if not el_name:
            return
        name_lower = el_name.lower()
        showname = (el.attrib.get("showname") or "").strip()
        show = (el.attrib.get("show") or "").strip()

        # 提取 5G 消息类型（NR RRC c1 与 NAS-5GS message_type）
        if active_proto.startswith(("nr-rrc", "nr_rrc")) and name_lower in ("nr-rrc.c1", "nr_rrc.c1"):
            rrc_msg = ""
            if ": " in showname:
                rrc_msg = re.sub(r"\s*\(\d+\)\s*$", "", showname.split(": ", 1)[1]).strip()
            if not rrc_msg:
                for ch in el:
                    if ch.attrib.get("hide") == "yes":
                        continue
                    ch_sn = (ch.attrib.get("showname") or "").strip()
                    ch_nm = (ch.attrib.get("name") or "").strip()
                    cand = ch_sn or _clean_protocol_field_name(ch_nm, active_proto)
                    if cand:
                        rrc_msg = cand.split(":", 1)[0].strip()
                        break
            if rrc_msg:
                _add_msg(rrc_msg)
        elif active_proto.startswith(("nas-5gs", "nas_5gs")) and "message_type" in name_lower:
            raw_nas = showname.split(": ", 1)[1] if ": " in showname else show
            nas_msg = re.sub(r"\s*\(0x[0-9a-fA-F]+\)\s*$", "", raw_nas).strip()
            if nas_msg and not nas_msg.lower().startswith("0x"):
                _add_msg(nas_msg)

        # 提取关键字段摘要（优先取 showname 冒号后的友好枚举文本）
        val = showname.split(": ", 1)[1].strip() if ": " in showname else show
        if not val:
            return
        for kname, patterns in KEY_FIELD_PATTERNS:
            if kname in found_keys:
                continue
            for pat in patterns:
                if re.search(pat, name_lower):
                    found_keys[kname] = val
                    break

    def _build_children(parent_el, active_proto: str) -> list[dict]:
        nodes: list[dict] = []
        for el in parent_el:
            if el.tag not in ("field", "proto"):
                continue
            if el.attrib.get("hide") == "yes":
                continue
            el_name = (el.attrib.get("name") or "").strip()
            if el_name.lower().startswith("per."):
                continue
            if el_name == "fake-field-wrapper":
                nodes.extend(_build_children(el, active_proto))
                continue

            child_proto = el_name if (el.tag == "proto" and el_name) else active_proto
            if el.tag == "field":
                _collect_meta(el, child_proto)

            showname = (el.attrib.get("showname") or "").strip()
            show = (el.attrib.get("show") or "").strip()
            if showname:
                label = showname
            elif el_name:
                cleaned = _clean_protocol_field_name(el_name, child_proto)
                label = f"{cleaned}: {show}" if show else cleaned
            elif show:
                label = show
            else:
                label = ""

            children = _build_children(el, child_proto)
            if not label:
                if children:
                    nodes.extend(children)
                continue
            nodes.append({"label": label, "children": children, "open": True})
        return nodes

    def _collect_top_proto(proto_el) -> list[dict]:
        if proto_el.attrib.get("hide") == "yes":
            return []
        pname = (proto_el.attrib.get("name") or "").strip()
        if pname == "fake-field-wrapper":
            out: list[dict] = []
            for ch in proto_el:
                if ch.tag == "proto":
                    out.extend(_collect_top_proto(ch))
                elif layer_filter is None:
                    out.extend(_build_children(proto_el, ""))
                    break
            return out
        if layer_filter is not None and pname not in layer_filter:
            return []
        label = (proto_el.attrib.get("showname") or "").strip() or LAYER_LABELS.get(pname, pname.upper())
        return [{"label": label, "children": _build_children(proto_el, pname), "open": True}]

    root_nodes: list[dict] = []
    for proto in packet.findall("proto"):
        root_nodes.extend(_collect_top_proto(proto))

    key_fields = {name: found_keys[name] for name, _ in KEY_FIELD_PATTERNS if name in found_keys}
    msg_types_5g = ", ".join(msg_parts)
    return root_nodes, key_fields, msg_types_5g


def parse_tshark_json_to_tree(layers: dict, layer_filter: set[str] | None = None) -> list[dict]:
    """将 TShark -T json 的 layers 解析为协议树节点列表。

    每个节点: {"label": str, "children": list[dict], "open": bool}
    layer_filter: 只保留指定的协议层（None 表示保留全部）
    """
    root_nodes: list[dict] = []

    for layer_name in sorted(layers.keys(), key=_layer_sort_key):
        if layer_filter and layer_name not in layer_filter:
            continue
        layer_data = layers[layer_name]
        if not isinstance(layer_data, dict):
            continue

        label = _make_layer_label(layer_name, layer_data)
        node: dict = {"label": label, "children": [], "open": True}
        node["children"] = _parse_fields(layer_data, layer_name)
        root_nodes.append(node)

    return root_nodes


def _make_layer_label(name: str, data: dict) -> str:
    """为协议层生成显示标题。"""
    base = LAYER_LABELS.get(name, name.upper())
    if name == "frame":
        num = data.get("frame.number", "?")
        length = data.get("frame.len", "?")
        return f"Frame {num}: {length} bytes on wire"
    if name == "sctp":
        src = data.get("sctp.srcport", "?")
        dst = data.get("sctp.dstport", "?")
        return f"SCTP: {src} → {dst}"
    if name in ("ip", "ipv6"):
        src = data.get("ip.src", data.get("ipv6.src", "?"))
        dst = data.get("ip.dst", data.get("ipv6.dst", "?"))
        return f"{base}: {src} → {dst}"
    return base


def _parse_fields(data: dict, layer_prefix: str) -> list[dict]:
    """解析一个 layer 中的所有字段，返回子节点列表。"""
    nodes: list[dict] = []

    # 只处理非 _tree 的 base keys
    base_keys = {k for k in data if not k.endswith("_tree")}

    for key in sorted(base_keys, key=_field_sort_key):
        raw_value = data.get(key)
        tree_value = data.get(key + "_tree")
        node = _build_field_node(key, raw_value, tree_value, layer_prefix)
        if node is not None:
            nodes.append(node)

    return nodes


def _field_sort_key(key: str) -> tuple:
    """字段排序：把重要的字段排前面。"""
    k = key.lower()
    # 重要字段优先
    priority = 0
    if any(w in k for w in ("procedurecode", "procid", "message", "protocolies", "value")):
        priority = -2
    elif any(w in k for w in ("_raw", "_tree")):
        priority = 2
    elif any(w in k for w in ("timestamps", "padding")):
        priority = 1
    return (priority, k)


def _build_field_node(key: str, raw_value, tree_value, layer_prefix: str) -> dict | None:
    """为单个字段构建树节点。"""
    # 过滤 PER 内部编码噪音字段（如 per.enum_index / per.choice_index / per.open_type_length）
    if key.lower().startswith("per."):
        return None

    # 清洗协议前缀与尾部 _element 后缀
    short = _clean_protocol_field_name(key, layer_prefix)

    # 构建标签
    if tree_value is not None:
        if isinstance(raw_value, (str, int, float)) and str(raw_value).strip():
            label = f"{short}: {raw_value}"
        else:
            label = short
    else:
        if isinstance(raw_value, (str, int, float)) and str(raw_value).strip():
            label = f"{short}: {raw_value}"
        else:
            label = short

    # ★ 将 tree 中 Wireshark 风格的显示文字提升到父标签
    #   e.g. rsrp: 70  →  rsrp: 70  [-94dBm <= SS-RSRP < -93dBm]
    _display_infos: list[str] = []
    if isinstance(tree_value, dict):
        for _tk, _tv in tree_value.items():
            if isinstance(_tv, str) and _tv.strip() and not _tk.endswith("_tree"):
                if any(c in _tv for c in ("dB", "<=", ">=", "(0x")):
                    _display_infos.append(_tv.strip())
        if _display_infos:
            label = f"{label}  [{'; '.join(_display_infos[:4])}]"

    # ★ 对 rsrp/rsrq/sinr 原始数值自动计算 Wireshark 风格解释
    if not _display_infos and isinstance(raw_value, (str, int, float)):
        try:
            raw_int = int(raw_value)
            if 0 <= raw_int <= 127:
                meas_text = _try_format_meas(short.lower(), raw_int)
                if meas_text:
                    label = f"{label}  [{meas_text}]"
        except (ValueError, TypeError):
            pass

    # 是否自动展开（关键节点）
    open_flag = _should_auto_expand(short)
    node: dict = {"label": label, "children": [], "open": open_flag}

    # 解析子树
    if isinstance(tree_value, dict):
        node["children"] = _parse_tree_dict(tree_value, f"{layer_prefix}.{short}")
    elif isinstance(tree_value, list):
        node["children"] = _parse_tree_list(tree_value, f"{layer_prefix}.{short}")
    elif tree_value is not None:
        # tree_value 是简单值 → 已经是叶节点，补充到标签中
        node["label"] = f"{short}: {tree_value}"
    elif isinstance(raw_value, dict):
        # 嵌套 dict：每个子 key 可能在该 dict 内有对应的 _tree
        for sub_k, sub_v in raw_value.items():
            if sub_k.endswith("_tree"):
                continue
            sub_tree = raw_value.get(sub_k + "_tree")
            sub_node = _build_field_node(sub_k, sub_v, sub_tree, layer_prefix)
            if sub_node:
                node["children"].append(sub_node)
    elif isinstance(raw_value, list):
        for i, item in enumerate(raw_value):
            sub_node = _build_field_node(f"[{i}]", item, None, layer_prefix)
            if sub_node:
                node["children"].append(sub_node)

    return node


def _should_auto_expand(short_name: str) -> bool:
    """判断节点是否应该默认展开。—— 始终展开，便于查看完整信令内容。"""
    return True


# ── NR 测量值 → Wireshark 风格显示文字（TS 38.133）──

def _format_rsrp(raw: int) -> str:
    """SS-RSRP: 0-127 → dBm 范围。"""
    if raw == 0:
        return "SS-RSRP < -156dBm"
    if raw >= 127:
        return "SS-RSRP >= -31dBm"
    lo = raw - 157  # e.g. 62 → -95
    hi = raw - 156  # e.g. 62 → -94
    return f"{lo}dBm <= SS-RSRP < {hi}dBm ({raw})"


def _format_rsrq(raw: int) -> str:
    """SS-RSRQ: 0-127 → dB 范围（0.5 dB 步长）。"""
    if raw == 0:
        return "SS-RSRQ < -43dB"
    if raw >= 127:
        return "SS-RSRQ >= 20dB"
    lo = (raw - 1) * 0.5 - 43.0
    hi = raw * 0.5 - 43.0
    return f"{lo:.1f}dB <= SS-RSRQ < {hi:.1f}dB ({raw})"


def _format_sinr(raw: int) -> str:
    """SS-SINR: 0-127 → dB 范围（0.5 dB 步长）。"""
    if raw == 0:
        return "SS-SINR < -23dB"
    if raw >= 127:
        return "SS-SINR >= 40dB"
    lo = (raw - 1) * 0.5 - 23.0
    hi = raw * 0.5 - 23.0
    return f"{lo:.1f}dB <= SS-SINR < {hi:.1f}dB ({raw})"


def _try_format_meas(short_lower: str, raw_int: int) -> str | None:
    """识别测量字段名并返回 Wireshark 风格显示文字。"""
    if short_lower.endswith("rsrp") and not short_lower.endswith("csi-rsrp"):
        return _format_rsrp(raw_int)
    if short_lower.endswith("rsrq") and not short_lower.endswith("csi-rsrq"):
        return _format_rsrq(raw_int)
    if short_lower.endswith("sinr") and not short_lower.endswith("csi-sinr"):
        return _format_sinr(raw_int)
    return None


def _parse_tree_dict(tree: dict, parent_path: str) -> list[dict]:
    """解析 _tree 字典为子节点列表。"""
    nodes: list[dict] = []
    # 收集 keys
    raw_dict: dict = {}
    tree_dict: dict = {}

    for key, value in tree.items():
        if key.endswith("_tree"):
            tree_dict[key[:-5]] = value
        else:
            raw_dict[key] = value

    # 按排序键排列
    for key in sorted(raw_dict.keys(), key=_field_sort_key):
        raw_val = raw_dict[key]
        tree_val = tree_dict.get(key)
        sub_path = f"{parent_path}.{key}"
        node = _build_field_node(key, raw_val, tree_val, sub_path)
        if node is not None:
            nodes.append(node)

    return nodes


def _parse_tree_list(tree: list, parent_path: str) -> list[dict]:
    """解析 _tree 列表为子节点列表。"""
    nodes: list[dict] = []
    for i, item in enumerate(tree):
        if isinstance(item, dict):
            # 尝试找到有意义的标签
            item_label = None
            for candidate in ("id", "name", "Item"):
                if candidate in item:
                    item_label = str(item[candidate])
                    break
            if item_label is None:
                # 看第一个非 per.* key 的值
                first_key = next((k for k in item if not k.lower().startswith("per.") and not k.endswith("_tree")), None)
                if first_key:
                    clean_first = _clean_protocol_field_name(first_key, parent_path)
                    fv = item[first_key]
                    item_label = f"{clean_first}: {fv}" if isinstance(fv, (str, int, float)) and str(fv).strip() else clean_first
                else:
                    item_label = f"Item {i}"

            node: dict = {"label": item_label, "children": [], "open": True}
            # 递归解析 item 内部字段
            for sub_key, sub_val in item.items():
                sub_node = _build_field_node(sub_key, sub_val,
                                              item.get(sub_key + "_tree"),
                                              parent_path)
                if sub_node:
                    node["children"].append(sub_node)
            nodes.append(node)
        elif isinstance(item, list):
            nodes.extend(_parse_tree_list(item, f"{parent_path}[{i}]"))
        else:
            nodes.append({"label": f"[{i}]: {item}", "children": [], "open": False})
    return nodes


# ═══════════════════════════════════════════════════════════════
# 信令详情弹窗（独立窗口）
# ═══════════════════════════════════════════════════════════════

class DetailWindow(tk.Toplevel):
    """双击信令时弹出的独立详情窗口。

    展示该帧的完整协议树（类似 Wireshark Packet Details），
    以及关键 5G 字段摘要。
    """

    def __init__(self, master, row: dict, tshark_path: str, cap_path: str,
                 coordinator=None, cached_layers=None):
        super().__init__(master)
        self.row = row
        self.tshark_path = tshark_path
        self.cap_path = cap_path
        self._loaded = False
        self._coordinator = coordinator  # v6: DecodeTaskCoordinator
        self._cached_layers = cached_layers  # v6: 预缓存的 layers dict
        self._load_start_time = time.time()

        # v8: 延迟化状态
        self._layers: dict = {}                 # 原始 layers dict（延迟访问用）
        self._raw_pdml: str = ""                # v11: 原生 PDML XML（延迟访问用）
        self._raw_json_populated = False        # 原始数据是否已格式化
        self._tree_node_data: dict[str, dict] = {}  # iid -> raw node dict (label, children, open, _depth)
        self._tree_node_expanded: set[str] = set()  # 已 materialize 子节点的 iid
        # v9: 默认展开与批量物化
        self._tree_materialize_queue: list[str] = []  # 待物化的 item 队列
        self._tree_batch_after_id: str | None = None  # after_idle 调度 ID
        self._detail_auto_expand_node_limit: int = 1500  # 默认展开阈值
        self._tree_total_nodes_inserted: int = 0  # 已插入节点总数

        frame_num = row["frame"]
        self.title(f"信令详情 — 帧 {frame_num}: {row['message']}")
        self.geometry("1050x850")
        self.minsize(750, 600)

        # ── 顶部摘要栏 ──
        src_name, dst_name, arrow = direction(
            row["protocol"], row["message"], row["src"], row["dst"])
        header_text = (f"▶ 帧 {frame_num}  |  {row['message']}"
                       f"  |  {row['protocol']}"
                       f"  |  {src_name} → {dst_name}  |  {row['time']}")
        self.header_var = tk.StringVar(value=header_text)
        self.header_label = tk.Entry(self, textvariable=self.header_var,
                           state="readonly", cursor="xterm",
                           readonlybackground=CLR["entry_bg"],
                           borderwidth=0, highlightthickness=0,
                           font=("Microsoft YaHei UI", 11, "bold"),
                           fg=CLR["header_fg"])
        self.header_label.pack(fill="x", padx=6, pady=6)

        # ── 关键字段摘要区（v8: 预创建固定槽位，复用控件）──
        self.key_frame = ttk.LabelFrame(self, text="关键字段", padding=6)
        self.key_frame.pack(fill="x", padx=10, pady=(4, 6))
        self.key_placeholder = ttk.Label(self.key_frame,
                                          text="正在加载关键字段…",
                                          foreground=CLR["text_sec"])
        self.key_placeholder.pack(anchor="w")

        # v8: 预创建 20 个关键字段槽位（5 行 × 4 列）
        self._key_slots: list[tuple[ttk.Label, tk.Entry, tk.StringVar]] = []
        _MAX_KEY_SLOTS = 20
        _KEY_COLS = 4
        for i in range(_MAX_KEY_SLOTS):
            r, c = divmod(i, _KEY_COLS)
            lbl = ttk.Label(self.key_frame, text="",
                           font=("Microsoft YaHei UI", 9, "bold"),
                           foreground=CLR["key_fg"])
            val_var = tk.StringVar(value="")
            val = tk.Entry(self.key_frame, borderwidth=0,
                          highlightthickness=0, cursor="xterm",
                          readonlybackground=CLR["entry_bg"],
                          font=("Microsoft YaHei UI", 9),
                          fg=CLR["key_val_fg"], state="readonly",
                          width=22)
            val.config(textvariable=val_var)
            self._key_slots.append((lbl, val, val_var))
            # 初始隐藏，加载后按需显示

        # ── Notebook：协议树 + 原始 JSON ──
        self._nb = nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        # Tab 1: 协议树
        tree_tab = ttk.Frame(nb)
        nb.add(tree_tab, text="协议树")

        # 搜索栏（协议树内）
        det_search = ttk.Frame(tree_tab)
        det_search.pack(fill="x", pady=(0, 4))
        ttk.Label(det_search, text="🔍 搜索字段:").pack(side="left")
        self.detail_search_var = tk.StringVar()
        self.detail_search_var.trace_add("write", lambda *a: self._search_tree())
        self.detail_search_entry = ttk.Entry(det_search,
                                              textvariable=self.detail_search_var, width=30)
        self.detail_search_entry.pack(side="left", padx=4)
        ttk.Button(det_search, text="↓ 下一个",
                   command=lambda: self._search_tree_next()).pack(side="left", padx=(0, 2))
        ttk.Button(det_search, text="↑ 上一个",
                   command=lambda: self._search_tree_prev()).pack(side="left", padx=(0, 2))
        ttk.Button(det_search, text="✕ 清除",
                   command=lambda: self._search_tree_clear()).pack(side="left")
        ttk.Button(det_search, text="📋 显示全部",
                   command=lambda: self._search_tree_show_all()).pack(
                   side="left", padx=(2, 0))
        self._tree_match_items: list[str] = []
        self._tree_match_idx: int = -1

        # ── 协议树 + 滚动条（grid 布局，横向滚动条可正确工作）──
        tree_grid = ttk.Frame(tree_tab)
        tree_grid.pack(fill="both", expand=True)
        self.detail_tree = ttk.Treeview(tree_grid, show="tree")
        dt_ys = ttk.Scrollbar(tree_grid, orient="vertical",
                             command=self.detail_tree.yview)
        dt_xs = ttk.Scrollbar(tree_grid, orient="horizontal",
                             command=self.detail_tree.xview)
        self.detail_tree.configure(yscrollcommand=dt_ys.set,
                                   xscrollcommand=dt_xs.set)
        self.detail_tree.grid(row=0, column=0, sticky="nsew")
        dt_ys.grid(row=0, column=1, sticky="ns")
        dt_xs.grid(row=1, column=0, sticky="ew")
        tree_grid.grid_rowconfigure(0, weight=1)
        tree_grid.grid_columnconfigure(0, weight=1)
        # Ctrl+C 复制选中节点文字
        self.detail_tree.bind("<Control-c>", self._copy_detail_selection)
        # 右键菜单
        self.detail_tree.bind("<Button-3>", self._on_detail_right_click)
        self._build_detail_context_menu()

        # v8: 懒加载协议树 —— 展开节点时才填充子节点
        self.detail_tree.bind("<<TreeviewOpen>>", self._on_tree_open)

        # v8: 显示骨架加载提示
        self._tree_skeleton = self.detail_tree.insert(
            "", "end", text="正在解码协议字段…")

        # Tab 2: 原始 JSON
        raw_tab = ttk.Frame(nb)
        nb.add(raw_tab, text="原始数据")
        self.raw_text = tk.Text(raw_tab, wrap="word",
                                font=("Consolas", 9),
                                bg=CLR["entry_bg"], fg=CLR["text"],
                                borderwidth=0, padx=8, pady=6)
        raw_ys = ttk.Scrollbar(raw_tab, orient="vertical",
                              command=self.raw_text.yview)
        self.raw_text.configure(yscrollcommand=raw_ys.set)
        self.raw_text.pack(side="left", fill="both", expand=True)
        raw_ys.pack(side="right", fill="y")

        # v8: 延迟原始 JSON —— 只在切换到"原始数据"Tab 时格式化
        nb.bind("<<NotebookTabChanged>>", self._on_tab_change)

        # ── 状态栏 ──
        self.status_var = tk.StringVar(value="正在解码协议字段…")
        self.status_entry = tk.Entry(self, textvariable=self.status_var,
                           state="readonly", cursor="xterm",
                           readonlybackground=CLR["entry_bg"],
                           borderwidth=0, highlightthickness=0, width=70,
                           font=("Microsoft YaHei UI", 9),
                           fg=CLR["status_fg"])
        self.status_entry.pack(fill="x", padx=6, pady=(0, 6))

        # v6: 启动加载
        if self._cached_layers is not None:
            # 缓存命中：直接在主线程渲染
            self.after(10, self._load_from_cache)
        elif self._coordinator is not None and self._coordinator.analysis_running:
            # 分析进行中：通过 coordinator 排队
            self.status_var.set("接入流程分析进行中，详情将在分析完成后加载…")
            self._coordinator.submit_detail_tshark(
                fn=self._do_load_detail,
                on_done=lambda result: self.after(0, self._on_load_done, result),
                on_error=lambda exc: self.after(0, self._show_error, str(exc)),
                description=f"detail_frame_{frame_num}",
            )
        else:
            # 无 coordinator 或分析未运行：直接后台加载
            threading.Thread(target=self._run_load_detail, daemon=True).start()

    def destroy(self):
        """v9: 关闭窗口时取消待处理的批量物化任务。"""
        if self._tree_batch_after_id is not None:
            self.after_cancel(self._tree_batch_after_id)
            self._tree_batch_after_id = None
        self._tree_materialize_queue.clear()
        super().destroy()

    # ── 后台加载 ───────────────────────────────────────────

    def _load_detail(self):
        """后台线程：获取单帧信令详情。

        优先从主窗口的 JSON 缓存读取（瞬时），
        缓存未就绪时降级使用两步法（提取帧→独立解码）。
        """
        frame_num = self.row["frame"]

        # ── ★ 优先检查缓存（分析完成后后台预加载的 JSON）──
        master = self.master
        cache = getattr(master, '_detail_cache', None)
        if cache and frame_num in cache:
            layers = cache[frame_num]
            tree_nodes = parse_tshark_json_to_tree(layers, _DETAIL_5G_LAYERS)
            key_fields = extract_key_fields(layers)
            msg_types_5g = _extract_5g_msg_types(layers)
            self.after(0, self._show_detail, tree_nodes, key_fields,
                       layers, msg_types_5g)
            return

        # ── 降级：两步法（缓存未就绪时使用）──
        import tempfile as _tempfile
        tmp_path = ""
        try:
            # 步骤 1：用 editcap 提取目标帧（只复制原始字节，不解码，极快）
            tmp_path = os.path.join(_tempfile.gettempdir(),
                                     f"_5g_detail_f{frame_num}.pcapng")
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

            # 优先用 editcap（比 tshark -w 快很多，因为不解码）
            editcap_exe = str(Path(self.tshark_path).parent / "editcap.exe")
            if os.path.isfile(editcap_exe):
                extract_cmd = [editcap_exe, "-r",
                               self.cap_path, tmp_path, str(frame_num)]
            else:
                # 降级：用 tshark -w
                extract_cmd = [
                    self.tshark_path, "-n",
                    "-r", self.cap_path,
                    "-Y", f"frame.number=={frame_num}",
                    "-w", tmp_path,
                ]
            ext_result = subprocess.run(
                extract_cmd, capture_output=True, text=True,
                encoding="utf-8", errors="replace",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                check=False, timeout=15)

            if ext_result.returncode or not os.path.isfile(tmp_path) \
                    or os.path.getsize(tmp_path) < 24:
                self.after(0, self._show_error,
                           f"帧 {frame_num} 提取失败（帧号可能不存在）")
                return

            # 步骤 2：解码临时 pcap，带 decode-as
            decode_cmd = [
                self.tshark_path, "-n",
                "-r", tmp_path,
                "-d", "sctp.port==38412,ngap",
                "-d", "sctp.port==38472,f1ap",
                "-d", "sctp.port==38473,f1ap",
                "-d", "sctp.port==38482,xnap",
                "-T", "json",
            ]
            result = subprocess.run(
                decode_cmd, capture_output=True, text=True,
                encoding="utf-8", errors="replace",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                check=False, timeout=15)

            if result.returncode or not result.stdout.strip():
                self.after(0, self._show_error,
                           f"帧 {frame_num} 解码失败或返回空数据")
                return

            data = json.loads(result.stdout)
            if not data or not isinstance(data, list) or len(data) == 0:
                self.after(0, self._show_error, f"帧 {frame_num} 无数据")
                return

            packet = data[0]
            layers = packet.get("_source", {}).get("layers", {})

            tree_nodes = parse_tshark_json_to_tree(layers, _DETAIL_5G_LAYERS)
            key_fields = extract_key_fields(layers)
            msg_types_5g = _extract_5g_msg_types(layers)

            self.after(0, self._show_detail, tree_nodes, key_fields,
                       layers, msg_types_5g)
        except subprocess.TimeoutExpired:
            self.after(0, self._show_error,
                       f"帧 {frame_num} 解码超时（>15s）")
        except json.JSONDecodeError as e:
            self.after(0, self._show_error,
                       f"帧 {frame_num} JSON 解析失败: {e}")
        except Exception as exc:
            self.after(0, self._show_error,
                       f"帧 {frame_num} 解码异常: {exc}")
        finally:
            if tmp_path and os.path.isfile(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    # ── v6: 新加载方法 ──────────────────────────────────────

    def _load_from_cache(self):
        """从缓存直接渲染详情（主线程）。"""
        layers = self._cached_layers
        frame_num = self.row["frame"]
        try:
            tree_nodes = parse_tshark_json_to_tree(layers, _DETAIL_5G_LAYERS)
            key_fields = extract_key_fields(layers)
            msg_types_5g = _extract_5g_msg_types(layers)
            self._show_detail(tree_nodes, key_fields, layers, msg_types_5g)
            elapsed = (time.time() - self._load_start_time) * 1000
            self.status_var.set(f"缓存命中，加载完成（{elapsed:.0f}ms）")
        except Exception as exc:
            self._show_error(f"帧 {frame_num} 缓存解析失败: {exc}")

    def _do_load_detail(self):
        """执行实际加载（用于 coordinator 调度）。优先 PDML 原生协议树，失败平滑回退 JSON。"""
        frame_num = self.row["frame"]
        master = self.master
        decode_ctx = getattr(master, "_decode_context", None)
        decode_rules = list(getattr(decode_ctx, "decode_rules", None) or (
            "-d", "sctp.port==38412,ngap",
            "-d", "sctp.port==38472,f1ap",
            "-d", "sctp.port==38473,f1ap",
            "-d", "sctp.port==38482,xnap",
        ))
        flat_rules: list[str] = []
        for r in decode_rules:
            flat_rules.extend(r) if isinstance(r, (list, tuple)) else flat_rules.append(str(r))

        # ── 主路径 1：优先从磁盘帧缓存获取 PDML ──
        disk_cache = getattr(master, '_frame_detail_cache', None)
        if disk_cache and hasattr(disk_cache, "get_frame_pdml") and self.cap_path and os.path.isfile(self.cap_path):
            try:
                pdml_xml = disk_cache.get_frame_pdml(self.cap_path, int(frame_num))
                if pdml_xml:
                    tree_nodes, key_fields, msg_types_5g = parse_tshark_pdml_to_tree(
                        pdml_xml, _DETAIL_5G_LAYERS)
                    if tree_nodes:
                        return (tree_nodes, key_fields, {}, msg_types_5g, "pdml_cache", pdml_xml)
            except Exception:
                pass

        # ── 主路径 2：直接 editcap + tshark -T pdml ──
        import tempfile as _tempfile
        tmp_path = ""
        if self.cap_path and os.path.isfile(self.cap_path) and self.tshark_path and os.path.isfile(self.tshark_path):
            try:
                tmp_path = os.path.join(_tempfile.gettempdir(),
                                         f"_5g_detail_pdml_f{frame_num}_{threading.get_ident()}.pcapng")
                if os.path.exists(tmp_path):
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
                editcap_exe = str(Path(self.tshark_path).parent / "editcap.exe")
                if os.path.isfile(editcap_exe):
                    extract_cmd = [editcap_exe, "-r", self.cap_path, tmp_path, str(frame_num)]
                else:
                    extract_cmd = [
                        self.tshark_path, "-n", "-r", self.cap_path,
                        "-Y", f"frame.number=={frame_num}", "-w", tmp_path,
                    ]
                ext_result = subprocess.run(
                    extract_cmd, capture_output=True, text=True,
                    encoding="utf-8", errors="replace",
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    check=False, timeout=15)
                if not ext_result.returncode and os.path.isfile(tmp_path) and os.path.getsize(tmp_path) >= 24:
                    pdml_cmd = [self.tshark_path, "-n", "-r", tmp_path, *flat_rules, "-T", "pdml"]
                    pdml_res = subprocess.run(
                        pdml_cmd, capture_output=True, text=True,
                        encoding="utf-8", errors="replace",
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                        check=False, timeout=15)
                    if not pdml_res.returncode and pdml_res.stdout.strip():
                        tree_nodes, key_fields, msg_types_5g = parse_tshark_pdml_to_tree(
                            pdml_res.stdout, _DETAIL_5G_LAYERS)
                        if tree_nodes:
                            return (tree_nodes, key_fields, {}, msg_types_5g, "pdml", pdml_res.stdout)
            except Exception:
                pass
            finally:
                if tmp_path and os.path.isfile(tmp_path):
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
                tmp_path = ""

        # ── 平滑降级路径：JSON 缓存 / JSON TShark（已做 per.* 过滤与前缀/_element 清洗）──
        cache = getattr(master, '_detail_cache', None)
        if cache and frame_num in cache:
            layers = cache[frame_num]
            tree_nodes = parse_tshark_json_to_tree(layers, _DETAIL_5G_LAYERS)
            key_fields = extract_key_fields(layers)
            msg_types_5g = _extract_5g_msg_types(layers)
            return (tree_nodes, key_fields, layers, msg_types_5g, "cache")

        if disk_cache:
            try:
                json_str = disk_cache.get_frame_detail(
                    self.cap_path, int(frame_num))
                if json_str:
                    import json as _json
                    layers = _json.loads(json_str)
                    if isinstance(layers, list) and len(layers) > 0:
                        layers = layers[0].get("_source", {}).get("layers", {})
                    tree_nodes = parse_tshark_json_to_tree(layers, _DETAIL_5G_LAYERS)
                    key_fields = extract_key_fields(layers)
                    msg_types_5g = _extract_5g_msg_types(layers)
                    return (tree_nodes, key_fields, layers, msg_types_5g, "disk_cache")
            except Exception:
                pass

        # 需要 TShark JSON 兜底
        try:
            tmp_path = os.path.join(_tempfile.gettempdir(),
                                     f"_5g_detail_f{frame_num}.pcapng")
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

            editcap_exe = str(Path(self.tshark_path).parent / "editcap.exe")
            if os.path.isfile(editcap_exe):
                extract_cmd = [editcap_exe, "-r",
                               self.cap_path, tmp_path, str(frame_num)]
            else:
                extract_cmd = [
                    self.tshark_path, "-n",
                    "-r", self.cap_path,
                    "-Y", f"frame.number=={frame_num}",
                    "-w", tmp_path,
                ]
            ext_result = subprocess.run(
                extract_cmd, capture_output=True, text=True,
                encoding="utf-8", errors="replace",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                check=False, timeout=15)

            if ext_result.returncode or not os.path.isfile(tmp_path) \
                    or os.path.getsize(tmp_path) < 24:
                raise RuntimeError(f"帧 {frame_num} 提取失败")

            decode_cmd = [self.tshark_path, "-n", "-r", tmp_path, *flat_rules, "-T", "json"]
            result = subprocess.run(
                decode_cmd, capture_output=True, text=True,
                encoding="utf-8", errors="replace",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                check=False, timeout=15)

            if result.returncode or not result.stdout.strip():
                raise RuntimeError(f"帧 {frame_num} TShark 解码失败")

            data = json.loads(result.stdout)
            if not isinstance(data, list) or not data:
                raise RuntimeError(f"帧 {frame_num} 无数据")

            packet = data[0]
            layers = packet.get("_source", {}).get("layers", {})

            tree_nodes = parse_tshark_json_to_tree(layers, _DETAIL_5G_LAYERS)
            key_fields = extract_key_fields(layers)
            msg_types_5g = _extract_5g_msg_types(layers)
            return (tree_nodes, key_fields, layers, msg_types_5g, "tshark")
        finally:
            if tmp_path and os.path.isfile(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    def _run_load_detail(self):
        """直接后台线程加载（无 coordinator 时使用，窗口已销毁时安全退出）。"""
        try:
            result = self._do_load_detail()
            try:
                self.after(0, self._on_load_done, result)
            except (tk.TclError, RuntimeError):
                pass
        except Exception as exc:
            try:
                self.after(0, self._show_error, str(exc))
            except (tk.TclError, RuntimeError):
                pass

    def _on_load_done(self, result):
        """coordinator 完成回调（主线程）。"""
        # P0-4: 窗口存活检查，防止已关闭窗口的回调崩溃
        try:
            if not self.winfo_exists():
                return
        except Exception:
            return
        tree_nodes, key_fields, layers, msg_types_5g, source = result[:5]
        raw_pdml = result[5] if len(result) > 5 else ""
        self._show_detail(tree_nodes, key_fields, layers, msg_types_5g, raw_pdml=raw_pdml)
        elapsed = (time.time() - self._load_start_time) * 1000
        source_label = {"cache": "内存缓存", "disk_cache": "磁盘缓存",
                        "pdml_cache": "PDML 缓存", "pdml": f"PDML {elapsed:.0f}ms",
                        "tshark": f"TShark {elapsed:.0f}ms"}.get(source, source)
        self.status_var.set(f"详情加载完成（{source_label}）")

    # ── 展示结果 ───────────────────────────────────────────

    def _show_detail(self, tree_nodes: list, key_fields, layers: dict,
                      msg_types_5g: str = "", raw_pdml: str = ""):
        """v8 主线程：更新关键字段（复用控件）、填充协议树根节点、延迟原始数据。"""
        self._loaded = True
        self._layers = layers or {}  # v8: 保存供延迟访问
        self._raw_pdml = raw_pdml or ""
        kf_items = list(key_fields.items()) if isinstance(key_fields, dict) else list(key_fields or ())

        # 更新窗口标题和头部：优先使用提取的 5G 消息类型
        if msg_types_5g:
            self.title(f"信令详情 — 帧 {self.row['frame']}: {msg_types_5g}")
            src_name, dst_name, arrow = direction(
                self.row["protocol"], self.row["message"],
                self.row["src"], self.row["dst"])
            self.header_var.set(
                f"▶ 帧 {self.row['frame']}  |  {msg_types_5g}"
                f"  |  {self.row['protocol']}"
                f"  |  {src_name} → {dst_name}  |  {self.row['time']}")

        # v8: 更新预创建的关键字段槽位（复用控件）
        self.key_placeholder.pack_forget()
        if kf_items:
            for i, (name, value) in enumerate(kf_items):
                if i >= len(self._key_slots):
                    break
                lbl, val, val_var = self._key_slots[i]
                lbl.configure(text=f"  {name}:  ")
                val_var.set(f"{value}  ")
                r, c = divmod(i, 4)
                lbl.grid(row=r, column=c * 2, sticky="w", padx=(2, 0), pady=1)
                val.grid(row=r, column=c * 2 + 1, sticky="w", pady=1)
            # 隐藏多余槽位
            for i in range(len(kf_items), len(self._key_slots)):
                lbl, val, _ = self._key_slots[i]
                lbl.grid_remove()
                val.grid_remove()
        else:
            for lbl, val, _ in self._key_slots:
                lbl.grid_remove()
                val.grid_remove()
            self.key_placeholder.configure(
                text="(未提取到关键字段 — 请查看协议树)")
            self.key_placeholder.pack(anchor="w")

        # v9: 协议树 —— 填充根节点并默认展开主消息路径
        self.detail_tree.delete(*self.detail_tree.get_children())
        self._tree_node_data.clear()
        self._tree_node_expanded.clear()
        self._tree_total_nodes_inserted = 0
        self._tree_materialize_queue.clear()
        if self._tree_batch_after_id is not None:
            self.after_cancel(self._tree_batch_after_id)
            self._tree_batch_after_id = None
        self._populate_tree_lazy("", tree_nodes, layers)
        # v9: 默认展开协议根和主消息路径
        self._open_default_tree()
        # 重置搜索状态
        self._tree_match_items.clear()
        self._tree_match_idx = -1

        # v8: 原始数据延迟格式化 —— 不在此处填充
        self._raw_json_populated = False
        self.raw_text.delete("1.0", tk.END)
        self.raw_text.insert("1.0", '（切换到"原始数据"标签页查看完整数据）')

        self.status_var.set(
            f"帧 {self.row['frame']} 详情已加载"
            f" — {len(kf_items)} 个关键字段, "
            f"{len(tree_nodes)} 个协议层")

    def _show_error(self, msg: str):
        """显示加载失败信息。"""
        # P0-4: 窗口存活检查
        try:
            if not self.winfo_exists():
                return
        except Exception:
            return
        self.key_placeholder.configure(text=msg)
        self.key_placeholder.pack(anchor="w")
        # 隐藏所有槽位
        for lbl, val, _ in self._key_slots:
            lbl.grid_remove()
            val.grid_remove()
        self.status_var.set(msg)

    def _populate_tree_lazy(self, parent: str, nodes: list, raw_data=None, depth: int = 0):
        """v9: 填充节点并存储原始数据供延迟展开。

        对每个节点，存储其原始数据到 _tree_node_data。
        若节点默认打开（open=True），立即物化子节点，不插入 … 占位。
        否则插入占位子节点，等待用户手动展开触发 _on_tree_open。
        """
        for i, node in enumerate(nodes):
            label = str(node.get("label", ""))
            children = node.get("children", [])
            open_flag = node.get("open", False)

            item = self.detail_tree.insert(parent, "end",
                                           text=label, open=open_flag)
            self._tree_total_nodes_inserted += 1

            if children:
                # 存储原始 node 供延迟展开
                node["_depth"] = depth
                self._tree_node_data[item] = node
                if open_flag:
                    # v9: 默认打开 → 立即物化子节点，不显示 …
                    self._materialize_children(item)
                else:
                    # 插入占位节点（触发 <<TreeviewOpen>> 后会被替换）
                    self.detail_tree.insert(item, "end", text="…")

    # ── v9: 显式物化 / 默认展开 ──────────────────────────────

    def _materialize_children(self, item_id: str):
        """v9: 按 item id 直接物化子节点，幂等且不依赖 selection/focus。

        删除所有 … 占位子节点，从存储的 node data 中插入真实子节点。
        已物化的节点不会重复处理。

        若子节点超过阈值，使用分批插入保证 UI 不卡顿。
        """
        if item_id in self._tree_node_expanded:
            return
        self._tree_node_expanded.add(item_id)

        node_data = self._tree_node_data.get(item_id)
        if not node_data:
            return

        tree = self.detail_tree
        children = node_data.get("children", [])
        if not children:
            # 可能还有 _raw_layer 需要按需解析
            raw_layer = node_data.get("_raw_layer")
            if raw_layer:
                parsed_children = _parse_fields(raw_layer, node_data.get("_layer_name", ""))
                node_data["children"] = parsed_children
                children = parsed_children
            if not children:
                return

        # 删除占位/旧子节点
        for child in tree.get_children(item_id):
            tree.delete(child)

        # v9: 小批量直接插入，大批量使用 after_idle 分批
        child_count = len(children)
        if child_count <= 200:
            # 直接插入全部子节点
            depth = node_data.get("_depth", 0) + 1
            self._populate_tree_lazy(item_id, children, depth=depth)
        else:
            # 分批插入：先插入前 100 个（关键路径优先），剩余排队
            first_batch = children[:100]
            rest = children[100:]
            depth = node_data.get("_depth", 0) + 1
            self._populate_tree_lazy(item_id, first_batch, depth=depth)
            # 将剩余节点加入队列，通过 after_idle 分批处理
            remaining_data = dict(node_data)
            remaining_data["children"] = rest
            remaining_data["_depth"] = depth - 1
            batch_entry = (item_id, remaining_data, 0)
            self._tree_materialize_queue.append(batch_entry)
            if self._tree_batch_after_id is None:
                self._tree_batch_after_id = self.after_idle(self._process_batch_queue)

    def _process_batch_queue(self):
        """v9: after_idle 分批处理待物化节点的剩余子节点。

        每批处理上限 200 个节点，执行时间上限 12ms。
        """
        self._tree_batch_after_id = None
        if not self._tree_materialize_queue:
            return

        import time as _time
        batch_start = _time.time()
        budget_ms = 12.0
        processed = 0
        max_per_batch = 200

        while self._tree_materialize_queue and processed < max_per_batch:
            parent_id, node_data, offset = self._tree_materialize_queue.pop(0)
            children = node_data.get("children", [])
            depth = node_data.get("_depth", 0) + 1

            # 取这一批的子节点
            batch_children = children[offset:offset + max_per_batch]
            new_offset = offset + len(batch_children)

            if batch_children:
                self._populate_tree_lazy(parent_id, batch_children, depth=depth)
                processed += len(batch_children)

            # 如果还有剩余，放回队列
            if new_offset < len(children):
                self._tree_materialize_queue.insert(0, (parent_id, node_data, new_offset))

            # 检查时间预算
            elapsed = (_time.time() - batch_start) * 1000
            if elapsed > budget_ms and self._tree_materialize_queue:
                break

        # 如果队列还有剩余，继续调度
        if self._tree_materialize_queue:
            self._tree_batch_after_id = self.after_idle(self._process_batch_queue)

    def _open_default_tree(self):
        """v9: 默认展开协议根节点和主消息路径。

        根节点在 _populate_tree_lazy 中已经因其 open=True 而被立即物化。
        此处确保根节点下一级的关键结构节点也被展开，让用户一打开就能看到
        协议层 → PDU → 消息类型 → value/protocolIEs。
        不依赖 <<TreeviewOpen>> 事件。
        """
        tree = self.detail_tree
        root_items = tree.get_children("")
        if not root_items:
            return

        # 对每个根协议节点，再展开一层关键子节点
        for root_item in root_items:
            # 根节点已由 _populate_tree_lazy 自动物化
            for child in tree.get_children(root_item):
                child_text = tree.item(child, "text").lower()
                # 展开关键的容器节点：PDU、消息类型、value、protocolIEs
                is_key_container = any(
                    kw in child_text for kw in (
                        "pdu:", "initiatingmessage", "successfuloutcome",
                        "unsuccessfuloutcome", "procedurecode",
                        "protocolies", "value", "c1"
                    )
                )
                if is_key_container:
                    tree.item(child, open=True)
                    # 继续展开一层到具体 IE
                    for grandchild in tree.get_children(child):
                        gc_text = tree.item(grandchild, "text").lower()
                        if any(kw in gc_text for kw in (
                            "protocoliefield", "protocolie-field", "protocolies", "ie", "item",
                            "id:", "value",
                        )):
                            tree.item(grandchild, open=True)
                            # 物化曾孙
                            if grandchild in self._tree_node_data:
                                self._materialize_children(grandchild)

        # v9: 设置初始 focus 为第一个协议根，滚动至可见
        if root_items:
            tree.selection_set(root_items[0])
            tree.focus(root_items[0])
            tree.see(root_items[0])

    # v9: 懒加载协议树展开处理 —— 使用 focus() 而非 selection()
    def _on_tree_open(self, event):
        """Treeview 节点展开时，延迟填充子节点。

        v9 修复：不再依赖 tree.selection()（默认展开时无 selection），
        改用 tree.focus() 获取被展开节点，并增加 after_idle 重试。
        """
        tree = self.detail_tree
        item = tree.focus()
        if not item:
            # selection 和 focus 都拿不到 → after_idle 重试一次
            self.after(10, self._retry_tree_open)
            return

        self._materialize_children(item)

    def _retry_tree_open(self):
        """after_idle 重试：再次尝试获取 focus 并物化子节点。"""
        tree = self.detail_tree
        item = tree.focus()
        if item and item not in self._tree_node_expanded:
            self._materialize_children(item)

    # v8: 延迟原始 JSON
    def _on_tab_change(self, event):
        """Notebook Tab 切换：当用户选择"原始数据"Tab 时，格式化和插入 JSON。"""
        try:
            current_tab = self._nb.index(self._nb.select())
        except Exception:
            return
        # Tab 0 = 协议树, Tab 1 = 原始数据
        if current_tab == 1 and not self._raw_json_populated and (self._layers or self._raw_pdml):
            self._format_raw_json()

    def _format_raw_json(self):
        """格式化并插入原始数据（JSON 或 PDML XML）到 raw_text。"""
        if self._raw_json_populated or (not self._layers and not self._raw_pdml):
            return
        self.raw_text.delete("1.0", tk.END)
        if self._layers:
            self.raw_text.insert(
                "1.0", json.dumps(self._layers, indent=2, ensure_ascii=False,
                                  default=str))
            self.status_var.set(f"帧 {self.row['frame']} 原始 JSON 已加载")
        else:
            self.raw_text.insert("1.0", self._raw_pdml)
            self.status_var.set(f"帧 {self.row['frame']} 原始 PDML 已加载")
        self._raw_json_populated = True

    def _copy_detail_selection(self, event=None):
        """Ctrl+C：复制详情树中选中的节点文字。"""
        selection = self.detail_tree.selection()
        if not selection:
            return
        lines = []
        for item in selection:
            text = self.detail_tree.item(item, "text")
            if text:
                lines.append(text)
        if lines:
            self.clipboard_clear()
            self.clipboard_append("\n".join(lines))

    @staticmethod
    def _copy_widget_text(widget: tk.Widget):
        """Ctrl+C：复制控件上显示的文本（如 Label）。"""
        try:
            text = widget.cget("text")
        except Exception:
            return
        if text:
            widget.clipboard_clear()
            widget.clipboard_append(str(text))

    # ── 右键菜单（详情树） ─────────────────────────────────

    def _build_detail_context_menu(self):
        """构建详情树右键菜单。"""
        self._detail_menu = tk.Menu(self, tearoff=0)
        self._detail_menu.add_command(label="📋 复制节点文字",
                                       command=self._copy_detail_selection)
        self._detail_menu.add_command(label="📋 复制完整路径",
                                       command=self._menu_copy_path)
        self._detail_menu.add_command(label="📋 复制节点及全部子节点",
                                       command=self._copy_node_and_children)
        self._detail_menu.add_command(label="📋 全选",
                                       command=self._select_all_nodes)
        self._detail_menu.add_separator()
        self._detail_menu.add_command(label="📂 展开全部子节点",
                                       command=self._expand_all_children)
        self._detail_menu.add_command(label="📁 折叠全部子节点",
                                       command=self._collapse_all_children)
        self._detail_menu.add_separator()
        self._detail_menu.add_command(label="📂 展开整个树",
                                       command=self._expand_all_tree)
        self._detail_menu.add_command(label="📁 折叠整个树",
                                       command=self._collapse_all_tree)

    def _on_detail_right_click(self, event):
        """右键点击详情树 → 弹出菜单。"""
        item = self.detail_tree.identify_row(event.y)
        if item:
            self.detail_tree.selection_set(item)
        self._detail_menu.tk_popup(event.x_root, event.y_root)

    def _menu_copy_path(self):
        """复制选中节点的完整路径（父节点 → 当前节点）。"""
        sel = self.detail_tree.selection()
        if not sel:
            return
        path_parts = []
        item = sel[0]
        while item:
            path_parts.insert(0, self.detail_tree.item(item, "text"))
            item = self.detail_tree.parent(item)
        text = " → ".join(path_parts)
        self.clipboard_clear()
        self.clipboard_append(text)

    def _select_all_nodes(self):
        """全选详情树中所有节点。"""
        self._expand_all_recursive("", True)  # 先展开才能选中
        all_items = self._collect_all_items("")
        if all_items:
            self.detail_tree.selection_set(all_items)

    def _collect_all_items(self, parent: str) -> list:
        """递归收集树中所有 item ID。"""
        items = []
        for child in self.detail_tree.get_children(parent):
            items.append(child)
            items.extend(self._collect_all_items(child))
        return items

    def _copy_node_and_children(self):
        """复制选中节点及其全部子节点的文字内容。"""
        sel = self.detail_tree.selection()
        if not sel:
            return
        lines = []
        for item in sel:
            lines.extend(self._collect_node_tree(item, indent=0))
        if lines:
            self.clipboard_clear()
            self.clipboard_append("\n".join(lines))

    def _collect_node_tree(self, item: str, indent: int) -> list[str]:
        """递归收集节点及子节点的文字（带缩进）。"""
        lines = []
        text = self.detail_tree.item(item, "text")
        if text:
            lines.append("  " * indent + text)
        for child in self.detail_tree.get_children(item):
            lines.extend(self._collect_node_tree(child, indent + 1))
        return lines

    def _expand_all_children(self):
        """v9: 展开选中节点的全部子节点 —— 先物化再展开。"""
        sel = self.detail_tree.selection()
        if not sel:
            return
        item = sel[0]
        # 物化当前节点
        self._materialize_children(item)
        # 递归物化并展开所有后代
        self._expand_all_recursive(item, True)

    def _collapse_all_children(self):
        """折叠选中节点的全部子节点。"""
        sel = self.detail_tree.selection()
        if not sel:
            return
        self._expand_all_recursive(sel[0], False)

    def _expand_all_tree(self):
        """v9: 展开整个树 —— 先物化所有节点再展开。"""
        # 递归物化所有有数据的节点
        self._materialize_all_recursive("")
        # 然后展开
        self._expand_all_recursive("", True)

    def _collapse_all_tree(self):
        self._expand_all_recursive("", False)

    def _materialize_all_recursive(self, parent: str):
        """v9: 递归物化所有节点（不展开）。"""
        for child in self.detail_tree.get_children(parent):
            if child in self._tree_node_data:
                self._materialize_children(child)
                # 递归子节点
                for grandchild in self.detail_tree.get_children(child):
                    self._materialize_all_recursive(grandchild)

    def _expand_all_recursive(self, parent: str, expand: bool):
        """v9: 递归展开/折叠所有后代（展开前先物化）。"""
        for child in self.detail_tree.get_children(parent):
            if expand:
                # v9: 展开前确保已物化
                self._materialize_children(child)
            self.detail_tree.item(child, open=expand)
            self._expand_all_recursive(child, expand)

    # ── 详情树搜索 ─────────────────────────────────────────

    def _search_tree(self):
        """搜索协议树：收集匹配节点（用于导航）。"""
        keyword = self.detail_search_var.get().strip()
        self._tree_match_items.clear()
        self._tree_match_idx = -1

        if not keyword:
            self.status_var.set("搜索已清除，显示全部节点")
            return

        keyword_lower = keyword.lower()
        self._collect_tree_matches("", keyword_lower)
        if self._tree_match_items:
            self._tree_match_idx = 0
            self._goto_tree_match()
        else:
            self.status_var.set(
                f"搜索 \"{keyword}\"：无匹配（所有节点仍显示）")

    def _collect_tree_matches(self, parent: str, keyword: str):
        """递归收集匹配搜索关键字的节点。"""
        for child in self.detail_tree.get_children(parent):
            text = self.detail_tree.item(child, "text").lower()
            if keyword in text:
                self._tree_match_items.append(child)
            self._collect_tree_matches(child, keyword)

    def _search_tree_next(self):
        """跳转到下一个匹配节点。"""
        if not self._tree_match_items:
            return
        self._tree_match_idx = (self._tree_match_idx + 1) % len(self._tree_match_items)
        self._goto_tree_match()

    def _search_tree_prev(self):
        """跳转到上一个匹配节点。"""
        if not self._tree_match_items:
            return
        self._tree_match_idx = ((self._tree_match_idx - 1)
                                % len(self._tree_match_items))
        self._goto_tree_match()

    def _search_tree_show_all(self):
        """显示全部搜索结果：弹出独立窗口列出所有匹配节点，点击可跳转。"""
        keyword = self.detail_search_var.get().strip()
        if not keyword:
            return
        # 收集所有匹配节点
        matches: list[dict] = []
        self._collect_matches_for_list("", keyword.lower(), "", matches)
        if not matches:
            self.status_var.set(f"搜索 \"{keyword}\"：无匹配结果")
            return

        def _jump(match, match_idx):
            self._tree_match_items = [match["node_id"]]
            self._tree_match_idx = 0
            self._goto_tree_match()

        def _navigate(match, match_idx):
            self._tree_match_items = [match["node_id"]]
            self._tree_match_idx = 0
            self._goto_tree_match()

        MatchListWindow(self, f"搜索字段：\"{keyword}\"", matches, _jump, _navigate)
        self.status_var.set(
            f"搜索 \"{keyword}\"：{len(matches)} 条匹配 → 结果窗口已打开")

    def _collect_matches_for_list(self, parent: str, keyword: str,
                                   path: str, out: list):
        """递归收集匹配节点及其路径，供搜索结果列表使用。"""
        for child in self.detail_tree.get_children(parent):
            text = self.detail_tree.item(child, "text")
            text_lower = text.lower()
            current_path = f"{path} → {text}" if path else text
            if keyword in text_lower:
                out.append({
                    "idx": len(out) + 1,
                    "node_id": child,
                    "text": current_path[:200],
                })
            self._collect_matches_for_list(child, keyword, current_path, out)

    def _search_tree_clear(self):
        """清除搜索（显示全部节点）。"""
        self.detail_search_var.set("")
        self._tree_match_items.clear()
        self._tree_match_idx = -1
        self.status_var.set("搜索已清除，显示全部节点")

    def _goto_tree_match(self):
        """跳转到当前匹配节点：展开路径、选中、滚动到可见。"""
        idx = self._tree_match_idx
        if idx < 0 or idx >= len(self._tree_match_items):
            return
        target = self._tree_match_items[idx]
        # 展开所有祖先
        parent = self.detail_tree.parent(target)
        while parent:
            self.detail_tree.item(parent, open=True)
            parent = self.detail_tree.parent(parent)
        # 选中并滚动
        self.detail_tree.selection_set(target)
        self.detail_tree.see(target)
        self.status_var.set(
            f"搜索匹配 {idx + 1}/{len(self._tree_match_items)}: "
            f"{self.detail_tree.item(target, 'text')[:80]}")



# ═══════════════════════════════════════════════════════════════
# 搜索结果列表弹窗
# ═══════════════════════════════════════════════════════════════

class MatchListWindow(tk.Toplevel):
    """搜索结果列表——"显示全部"时弹出，列出所有匹配项。

    点击任一匹配项可跳转到对应位置；提供上一个/下一个导航。
    """

    def __init__(self, master, title: str, matches: list[dict],
                 on_jump, on_navigate):
        """
        matches: [{"idx": int, "text": str}, ...]
        on_jump(match_dict): 点击某项时回调，跳转到该匹配
        on_navigate(direction): direction 为 "prev" / "next"，在当前选中基础上移动
        """
        super().__init__(master)
        self.matches = matches
        self._on_jump = on_jump
        self._on_navigate = on_navigate
        self._current_idx = -1

        self.title(title)
        self.geometry("700x550")
        self.minsize(500, 350)

        # ── 顶部信息 ──
        info = ttk.Label(self,
                         text=f"共 {len(matches)} 条匹配结果，点击可跳转",
                         font=("Microsoft YaHei UI", 10, "bold"),
                         foreground=CLR["header_fg"], padding=(10, 6))
        info.pack(fill="x")

        # ── 匹配列表（grid 布局，横向滚动条可正确工作）──
        list_frame = ttk.Frame(self)
        list_frame.pack(fill="both", expand=True, padx=10, pady=4)

        columns = ("idx", "text")
        self.tree = ttk.Treeview(list_frame, columns=columns,
                                  show="headings", selectmode="browse")
        self.tree.heading("idx", text="#", anchor="w")
        self.tree.heading("text", text="匹配内容（可横向滚动查看完整消息）", anchor="w")
        self.tree.column("idx", width=45, minwidth=40, anchor="w")
        self.tree.column("text", width=800, minwidth=300, anchor="w")
        # 滚动条
        ys = ttk.Scrollbar(list_frame, orient="vertical",
                           command=self.tree.yview)
        xs = ttk.Scrollbar(list_frame, orient="horizontal",
                           command=self.tree.xview)
        self.tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        # grid 布局（替代 pack，避免横向滚动条被挤到右下角）
        self.tree.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        xs.grid(row=1, column=0, sticky="ew")
        list_frame.grid_rowconfigure(0, weight=1)
        list_frame.grid_columnconfigure(0, weight=1)

        for i, m in enumerate(matches):
            self.tree.insert("", "end", iid=str(i),
                             values=(m.get("idx", i + 1), m.get("text", "")))

        self.tree.bind("<Double-1>", self._on_double_click)
        self.tree.bind("<ButtonRelease-1>", self._on_select)
        self.tree.bind("<Control-c>",
                       lambda e: self._copy_result())
        # 右键菜单
        self.tree.bind("<Button-3>", self._on_right_click)
        self._matchlist_menu = tk.Menu(self, tearoff=0)
        self._matchlist_menu.add_command(label="📋 复制当前项",
                                          command=self._copy_result)
        self._matchlist_menu.add_command(label="📋 全选",
                                          command=self._select_all)
        self._matchlist_menu.add_command(label="📋 复制全部",
                                          command=self._copy_all)

        # ── 工具栏：导航 + 跳转 ──
        toolbar = ttk.Frame(self)
        toolbar.pack(fill="x", padx=10, pady=6)
        ttk.Button(toolbar, text="◀ 上一个",
                   command=lambda: self._nav("prev")).pack(side="left")
        ttk.Button(toolbar, text="下一个 ▶",
                   command=lambda: self._nav("next")).pack(side="left", padx=4)
        ttk.Button(toolbar, text="跳转到选中项",
                   command=self._jump_current).pack(side="left", padx=(12, 4))
        ttk.Button(toolbar, text="复制当前项",
                   command=self._copy_result).pack(side="left", padx=4)
        ttk.Button(toolbar, text="关闭",
                   command=self.destroy).pack(side="right")

        # ── 状态 ──
        self.status_var = tk.StringVar(value="双击或点击「跳转」定位到对应位置")
        tk.Entry(toolbar, textvariable=self.status_var, state="readonly",
                 cursor="xterm", readonlybackground=CLR["entry_bg"],
                 borderwidth=0, highlightthickness=0, width=60,
                 font=("Microsoft YaHei UI", 9),
                 fg=CLR["status_fg"]).pack(side="left", fill="x", expand=True, padx=6)

        if matches:
            self.tree.selection_set("0")
            self._current_idx = 0

    def _on_select(self, event):
        sel = self.tree.selection()
        if sel:
            try:
                self._current_idx = int(sel[0])
            except Exception:
                pass

    def _on_double_click(self, event):
        self._jump_current()

    def _jump_current(self):
        if 0 <= self._current_idx < len(self.matches):
            self._on_jump(self.matches[self._current_idx], self._current_idx)
            self.status_var.set(
                f"已跳转到 #{self._current_idx + 1}: "
                f"{self.matches[self._current_idx].get('text', '')[:80]}")

    def _nav(self, direction: str):
        if not self.matches:
            return
        if self._current_idx < 0:
            self._current_idx = 0
        elif direction == "prev":
            self._current_idx = (self._current_idx - 1) % len(self.matches)
        else:
            self._current_idx = (self._current_idx + 1) % len(self.matches)
        iid = str(self._current_idx)
        self.tree.selection_set(iid)
        self.tree.see(iid)
        self._on_navigate(self.matches[self._current_idx], self._current_idx)
        self.status_var.set(
            f"跳转到 #{self._current_idx + 1}/{len(self.matches)}: "
            f"{self.matches[self._current_idx].get('text', '')[:80]}")

    def _copy_result(self):
        sel = self.tree.selection()
        if sel:
            vals = [self.tree.set(sel[0], col) for col in ("idx", "text")]
            text = "\t".join(str(v) for v in vals if v)
            if text:
                self.clipboard_clear()
                self.clipboard_append(text)

    def _on_right_click(self, event):
        """右键菜单。"""
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
        self._matchlist_menu.tk_popup(event.x_root, event.y_root)

    def _select_all(self):
        """右键：全选列表中所有行。"""
        all_items = self.tree.get_children()
        if all_items:
            self.tree.selection_set(all_items)

    def _copy_all(self):
        """右键：复制全部内容到剪贴板。"""
        all_items = self.tree.get_children()
        lines = []
        for item in all_items:
            vals = [self.tree.set(item, col) for col in ("idx", "text")]
            lines.append("\t".join(str(v) for v in vals if v))
        if lines:
            self.clipboard_clear()
            self.clipboard_append("\n".join(lines))


# ═══════════════════════════════════════════════════════════════
# 主窗口
# ═══════════════════════════════════════════════════════════════

class Decoder(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("5G 信令解码工具")
        self.geometry("1320x950")
        self.minsize(1050, 750)
        self.capture = tk.StringVar()
        self.tshark = tk.StringVar(value=find_tshark() or "")
        self.status = tk.StringVar(value="请选择 .pcap 或 .pcapng 文件")
        self.rows: list[dict[str, str]] = []
        self._row_attempt_ids: list[set[str]] = []    # 内部精确尝试集合（绝不写入 self.rows，防 CSV 泄漏）
        self._row_c_rntis: list[set[str]] = []        # 内部精确 C-RNTI 集合（绝不写入 self.rows，防 CSV 泄漏）
        self._row_imsis: list[set[str]] = []          # 内部精确 IMSI 集合（绝不写入 self.rows，防 CSV 泄漏）
        self._frame_to_row_indices: dict[int, list[int]] = {}
        self._visible_indices: list[int] = []
        self._inserted_iids: set[str] = set()
        self._pending_select_idx: int | None = None
        self._table_refresh_gen: int = 0
        self._table_refresh_after_id: str | None = None
        self._decode_generation: int = 0
        self._truncation_warning: str = ""
        self._hide_mr_paging_var = tk.BooleanVar(value=False)
        self._auto_correlate_var = tk.BooleanVar(value=True)
        self._filter_attempt_id: str | None = None
        self._filter_crnti_var = tk.StringVar(value="全部")
        self._filter_imsi_var = tk.StringVar(value="全部")
        self._available_c_rntis: list[str] = []
        self._available_imsis: list[str] = []
        self._filter_status_var = tk.StringVar(value="")
        self._tshark_version_cache: dict[str, str] = {}
        self._last_refresh_first_batch_ms: float = 0.0
        self._last_refresh_total_ms: float = 0.0
        self._last_backfill_ms: float = 0.0
        # ── V19: 搜索状态（方案 Section 3.1）──
        self._search_match_indices: list[int] = []   # 原始 self.rows 的匹配索引
        self._search_match_pos: int = -1              # 当前匹配位置
        self._search_anchor_frame: int | None = None  # 搜索/清除前的当前选中帧号
        self._search_keyword: str = ""                # 已执行的关键词
        # ── 接入分析状态 ──
        self._analysis_report = None         # AnalysisReport | None
        self._analysis_generation = 0        # generation id：旧任务结果不得写回
        self._analysis_running = False
        self._analysis_open_window = True    # 后台静默关联不弹窗，手动点击可升级为弹窗
        self._backfill_applied = False       # 是否已通过缓存或分析完成主表用户列回填
        self._loaded_capture_path: str = ""  # 当前主表已加载行绑定的源抓包路径
        self._analysis_columns_visible = False
        self._frame_detail_cache: FrameDetailCache | None = None
        self._decode_context: DecodeContext | None = None
        # v10: ParsedCaptureSnapshot 缓存（避免重复 TShark 查询）
        self._parsed_snapshot = None  # ParsedCaptureSnapshot | None
        self._task_coordinator = DecodeTaskCoordinator()  # v6: 统一解码任务调度
        self.configure(background=CLR["bg"])
        self._style()
        self._build()
        # P0-4: 关闭流程——失效 generation、终止子进程、关闭协调器
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        # 全局：鼠标悬停在文字上时显示 I 型光标
        self._bind_label_cursors()
        # v11: 默认最大化（只执行一次，保留标题栏和控制按钮）
        self.after_idle(self._maximize_main)

    def _maximize_main(self):
        """最大化主窗口。若平台不支持 zoomed，回退为屏幕工作区的 geometry。"""
        try:
            self.state("zoomed")
        except Exception:
            try:
                w = self.winfo_screenwidth()
                h = self.winfo_screenheight()
                self.geometry(f"{int(w*0.9)}x{int(h*0.9)}+{int(w*0.05)}+{int(h*0.05)}")
            except Exception:
                pass

    def _on_close(self):
        """P0-4: 幂等的主窗口关闭处理。

        1. 失效 UI generation
        2. 取消所有任务令牌
        3. 终止活跃 TShark/editcap
        4. 调用协调器 shutdown() 并 join worker
        5. 销毁 Tk 根窗口
        """
        try:
            # 1. 失效当前解码、分析与分批刷新 generation
            self._decode_generation += 1
            self._analysis_generation += 1
            self._cancel_table_refresh()
            # 2-3. 终止活跃子进程
            self._task_coordinator.terminate_all_subprocesses()
            # 4. 关闭协调器
            self._task_coordinator.shutdown()
        except Exception:
            pass
        # 5. 释放 bind_class 回调命令（避免 Tcl 解释器与 Tk 实例循环引用泄漏）并销毁窗口
        for _cmd in getattr(self, "_class_bind_cmds", ()):
            try:
                self.tk.deletecommand(_cmd)
            except Exception:
                pass
        try:
            self.destroy()
        except Exception:
            pass

    def _bind_label_cursors(self):
        """为真正支持文字选择的控件（Entry / Text）绑定 I 型光标。
        Label/TLabel 不支持框选文字，不设置 I 型光标。"""
        def _enter(e):
            try:
                e.widget.config(cursor="xterm")
            except Exception:
                pass

        def _leave(e):
            try:
                e.widget.config(cursor="")
            except Exception:
                pass

        # 只在真正支持文字选择的控件上显示 I 型光标
        self._class_bind_cmds = []
        for cls_name in ("Entry", "TEntry", "Text"):
            for seq, fn in (("<Enter>", _enter), ("<Leave>", _leave)):
                fid = self.bind_class(cls_name, seq, fn, add="+")
                if fid:
                    self._class_bind_cmds.append(fid)

    def _style(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        # ── 全局默认 ──
        style.configure(".", background=CLR["bg"], foreground=CLR["text"],
                        fieldbackground=CLR["entry_bg"],
                        troughcolor=CLR["border"])
        # ── 标题 ──
        style.configure("Header.TLabel",
                        font=("Microsoft YaHei UI", 16, "bold"),
                        foreground=CLR["header_fg"])
        # ── 按钮 ──
        style.configure("TButton", padding=(10, 6),
                        font=("Microsoft YaHei UI", 10))
        # ── 接入流程分析按钮（深青绿分析语义色）──
        style.configure("AnalysisAction.TButton",
                        padding=(10, 6),
                        font=("Microsoft YaHei UI", 10),
                        background="#0F766E",
                        foreground="#ffffff",
                        borderwidth=1,
                        focusthickness=2,
                        focuscolor="#99F6E4")
        style.map("AnalysisAction.TButton",
                  background=[("active", "#115E59"),
                              ("pressed", "#115E59"),
                              ("disabled", "#CCFBF1")],
                  foreground=[("disabled", "#64748B")],
                  focuscolor=[("!disabled", "#99F6E4")])
        # ── 主表格 ──
        style.configure("Treeview", rowheight=28,
                        font=("Microsoft YaHei UI", 9),
                        background=CLR["surface"],
                        fieldbackground=CLR["surface"])
        style.configure("Treeview.Heading",
                        font=("Microsoft YaHei UI", 9, "bold"),
                        background=CLR["border"],
                        foreground=CLR["text"])
        style.map("Treeview",
                  background=[("selected", CLR["primary_light"])],
                  foreground=[("selected", CLR["primary_dark"])])
        # ── 详情树 ──
        style.configure("Detail.Treeview", rowheight=25,
                        font=("Microsoft YaHei UI", 9))
        # ── 方向标签 ──
        style.configure("DirHeader.TLabel",
                        font=("Microsoft YaHei UI", 10, "bold"),
                        foreground=CLR["dir_fg"])
        # ── 关键字段 ──
        style.configure("KeyName.TLabel",
                        font=("Microsoft YaHei UI", 9, "bold"),
                        foreground=CLR["key_fg"])
        style.configure("KeyValue.TLabel",
                        font=("Microsoft YaHei UI", 9),
                        foreground=CLR["key_val_fg"])
        # ── 进度条 ──
        style.configure("Green.Horizontal.TProgressbar",
                        troughcolor=CLR["border"],
                        background=CLR["success"],
                        lightcolor=CLR["success_light"],
                        darkcolor=CLR["success_dark"])
        # ── 标签框 ──
        style.configure("TLabelframe", background=CLR["bg"],
                        bordercolor=CLR["border"])
        style.configure("TLabelframe.Label", background=CLR["bg"],
                        foreground=CLR["text_sec"],
                        font=("Microsoft YaHei UI", 9))
        # ── 输入框 ──
        style.configure("TEntry", fieldbackground=CLR["entry_bg"])
        # ── 主操作按钮（淡绿色）──
        style.configure(
            "PrimaryAction.TButton",
            background="#dcfce7",
            foreground="#166534",
            font=("Microsoft YaHei UI", 10, "bold"),
            padding=(12, 7),
        )
        style.map(
            "PrimaryAction.TButton",
            background=[
                ("pressed", "#86efac"),
                ("active", "#bbf7d0"),
                ("disabled", "#e5e7eb"),
            ],
            foreground=[("disabled", "#9ca3af")],
        )

    # ── 通用复制支持 ──────────────────────────────────────────

    def _copy_treeview_selection(self, tree: ttk.Treeview, columns=None):
        """将 Treeview 中选中的内容复制到剪贴板。"""
        selection = tree.selection()
        if not selection:
            return
        lines: list[str] = []
        for item in selection:
            if columns:
                # 带列的表格式 Treeview：复制各列值
                vals = [tree.item(item, "text")]
                vals += [tree.set(item, col) for col in columns]
                lines.append("\t".join(str(v) for v in vals if v))
            else:
                # 纯 tree 模式：复制节点文本
                text = tree.item(item, "text")
                if text:
                    lines.append(text)
        if lines:
            self.clipboard_clear()
            self.clipboard_append("\n".join(lines))
            self.status.set("已复制到剪贴板")

    @staticmethod
    def _copy_label_text(widget: tk.Widget):
        """复制 Label / 控件上的文本。"""
        text = ""
        if hasattr(widget, "cget"):
            try:
                text = widget.cget("text")
            except Exception:
                pass
        if text:
            widget.clipboard_clear()
            widget.clipboard_append(str(text))

    # ── 构建 UI ──────────────────────────────────────────────

    def _build(self):
        root = ttk.Frame(self, padding=16)
        root.pack(fill="both", expand=True)

        # ── 标题 ──
        ttk.Label(root, text="5G 信令解码工具", style="Header.TLabel").pack(anchor="w")
        ttk.Label(root,
                  text="提取 NGAP / F1AP 信令；双击一条信令 → Wireshark 级别字段详情",
                  foreground=CLR["text_sec"]).pack(anchor="w", pady=(2, 12))

        # ── 工具栏 1：PCAP 路径（只读，统一经选择按钮切换以触发代次与清理保护）──
        bar = ttk.Frame(root)
        bar.pack(fill="x")
        self._cap_entry = ttk.Entry(bar, textvariable=self.capture, state="readonly")
        self._cap_entry.pack(side="left", fill="x", expand=True)
        ttk.Button(bar, text="选择 PCAP…", command=self.choose_capture).pack(
            side="left", padx=(8, 0))
        self.run_button = ttk.Button(bar, text="▶ 分析并提取信令",
                                     style="PrimaryAction.TButton",
                                     command=self.run_analysis)
        self.run_button.pack(side="left", padx=(8, 0))

        # ── 工具栏 1b：接入流程分析按钮（位于选择 PCAP 正下方）──
        bar2 = ttk.Frame(root)
        bar2.pack(fill="x", pady=(4, 0))
        ttk.Entry(bar2, textvariable=self.tshark, width=75).pack(
            side="left", fill="x", expand=True)
        ttk.Button(bar2, text="选择 TShark…", command=self.choose_tshark).pack(
            side="left", padx=(8, 0))
        self.access_button = ttk.Button(bar2, text="接入流程分析",
                                        command=self._run_access_analysis,
                                        state="disabled",
                                        style="AnalysisAction.TButton")
        self.access_button.pack(side="left", padx=(8, 0))
        ttk.Button(bar2, text="导出 CSV", command=self.export_csv).pack(side="right")

        # ── 工具栏 3：搜索栏（输入文字 → 点「搜索」或按 Enter 才开始查找）──
        table_frame = ttk.Labelframe(
            root, text="已提取信令（双击一条消息查看字段详情 ▶）", padding=6)
        table_frame.pack(fill="both", expand=True)

        # ── 搜索栏（输入文字 → 点「搜索」或按 Enter 才开始查找）──
        search_frame = ttk.Frame(table_frame)
        search_frame.pack(fill="x", pady=(0, 4))
        ttk.Label(search_frame, text="🔍 搜索:").pack(side="left")
        self.search_var = tk.StringVar()
        self.search_entry = ttk.Entry(search_frame, textvariable=self.search_var, width=35)
        self.search_entry.pack(side="left", padx=4)
        # Enter 键触发搜索
        self.search_entry.bind("<Return>", lambda e: self._do_search())
        ttk.Button(search_frame, text="搜索",
                   command=self._do_search).pack(side="left", padx=(2, 0))
        ttk.Button(search_frame, text="◀ 上一个",
                   command=self._search_prev_match).pack(side="left", padx=(2, 0))
        ttk.Button(search_frame, text="下一个 ▶",
                   command=self._search_next_match).pack(side="left", padx=(2, 0))
        ttk.Button(search_frame, text="✕ 清除",
                   command=self._search_clear).pack(side="left", padx=(6, 0))
        ttk.Button(search_frame, text="📋 显示全部",
                   command=self._search_show_all).pack(side="left", padx=(2, 0))

        # ── 筛选栏：C-RNTI / IMSI / 隐藏 MR/寻呼 / 清除过滤 ──
        filter_frame = ttk.Frame(table_frame)
        filter_frame.pack(fill="x", pady=(0, 4))
        ttk.Label(filter_frame, text="C-RNTI:").pack(side="left")
        self._crnti_combo = ttk.Combobox(
            filter_frame, textvariable=self._filter_crnti_var,
            values=("全部",), width=12)
        self._crnti_combo.pack(side="left", padx=(4, 10))
        self._crnti_combo.bind("<<ComboboxSelected>>", lambda e: self._on_filter_changed())
        self._crnti_combo.bind("<Return>", lambda e: self._on_filter_changed())
        ttk.Label(filter_frame, text="IMSI:").pack(side="left")
        self._imsi_combo = ttk.Combobox(
            filter_frame, textvariable=self._filter_imsi_var,
            values=("全部",), width=18)
        self._imsi_combo.pack(side="left", padx=(4, 12))
        self._imsi_combo.bind("<<ComboboxSelected>>", lambda e: self._on_filter_changed())
        self._imsi_combo.bind("<Return>", lambda e: self._on_filter_changed())
        ttk.Checkbutton(filter_frame, text="隐藏测量报告/寻呼",
                        variable=self._hide_mr_paging_var,
                        command=self._on_filter_changed).pack(side="left")
        ttk.Checkbutton(filter_frame, text="解码后自动关联用户",
                        variable=self._auto_correlate_var).pack(side="left", padx=(10, 0))
        self._clear_filter_btn = ttk.Button(filter_frame, text="✕ 清除过滤",
                                            command=self._clear_table_filters,
                                            state="disabled")
        self._clear_filter_btn.pack(side="right", padx=(6, 0))
        ttk.Label(filter_frame, textvariable=self._filter_status_var,
                  foreground=CLR["primary_dark"]).pack(side="right", padx=(6, 0))

        # v5: 删除 ports 列，分析列永久显示
        BASE_COLUMNS = ("frame", "time", "protocol", "message", "direction", "src", "dst")
        ANALYSIS_COLUMNS = ("attempt_id", "c_rnti", "imsi", "analysis_text")
        ALL_COLUMNS = BASE_COLUMNS + ANALYSIS_COLUMNS

        self.tree = ttk.Treeview(table_frame, columns=ALL_COLUMNS,
                                  show="headings", selectmode="browse",
                                  displaycolumns=ALL_COLUMNS)
        labels = {
            "frame": "帧号", "time": "时间", "protocol": "协议",
            "message": "信令消息", "direction": "方向",
            "src": "源 IP", "dst": "目的 IP",
            "attempt_id": "接入尝试", "c_rnti": "C-RNTI", "imsi": "IMSI",
            "analysis_text": "分析结果",
        }
        widths = {
            "frame": 60, "time": 190, "protocol": 90,
            "message": 260, "direction": 170,
            "src": 125, "dst": 125,
            "attempt_id": 75, "c_rnti": 75, "imsi": 135, "analysis_text": 110,
        }
        for col in ALL_COLUMNS:
            self.tree.heading(col, text=labels[col])
            self.tree.column(col, width=widths[col], minwidth=50, anchor="w")
        yscroll = ttk.Scrollbar(table_frame, orient="vertical",
                                 command=self.tree.yview)
        self.tree.configure(yscrollcommand=yscroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        yscroll.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", self._on_double_click)
        self.tree.bind("<ButtonRelease-1>", self._on_select)
        self.tree.bind("<Control-c>",
                       lambda e: self._copy_treeview_selection(
                           self.tree, columns=ALL_COLUMNS))
        # 右键菜单
        self.tree.bind("<Button-3>", self._on_table_right_click)
        self._build_table_context_menu()

        # ── 状态栏 ──
        tk.Entry(root, textvariable=self.status, state="readonly",
                 cursor="xterm", readonlybackground=CLR["entry_bg"],
                 borderwidth=0, highlightthickness=0, width=120,
                 font=("Microsoft YaHei UI", 9),
                 fg=CLR["status_fg"]).pack(fill="x", pady=(10, 0))

        # ── 进度条 ──
        self.progress = ttk.Progressbar(root, mode="indeterminate",
                                        style="TProgressbar")
        self.progress.pack(fill="x", padx=6, pady=(4, 0))

    # ── 文件 / TShark 选择 ───────────────────────────────────

    def _set_status(self, text: str):
        """统一更新状态栏，保留截断告警（不被选中行/搜索清空覆盖）。"""
        if self._truncation_warning and self._truncation_warning not in text:
            self.status.set(f"{text}  |  {self._truncation_warning}")
        else:
            self.status.set(text)

    def _cancel_table_refresh(self):
        """取消正在进行的分批插入任务并递增表格刷新版本号。"""
        self._table_refresh_gen += 1
        if self._table_refresh_after_id is not None:
            try:
                self.after_cancel(self._table_refresh_after_id)
            except Exception:
                pass
            self._table_refresh_after_id = None

    def _rebuild_frame_index(self) -> dict[int, list[int]]:
        """O(R) 预建物理帧号 → self.rows 原始下标列表映射。"""
        idx_map: dict[int, list[int]] = {}
        for idx, row in enumerate(self.rows):
            try:
                fn = int(row.get("frame", ""))
            except (ValueError, TypeError):
                continue
            idx_map.setdefault(fn, []).append(idx)
        self._frame_to_row_indices = idx_map
        return idx_map

    @staticmethod
    def _is_pure_mr_or_paging(row: dict[str, str]) -> bool:
        """判断行是否为纯测量报告/寻呼（若同帧含释放/拒绝/建链等关键信令则保留）。"""
        msg_norm = (row.get("message") or "").replace(" ", "").lower()
        if msg_norm not in ("measurementreport", "paging"):
            return False
        info_norm = (row.get("info") or "").replace(" ", "").lower()
        keep_tokens = (
            "release", "reject", "failure", "deregistr", "setup",
            "reconfig", "registration", "service", "pdu", "auth",
            "security", "identity", "reestablishment",
        )
        return not any(tok in info_norm for tok in keep_tokens)

    def _active_filter_crnti(self) -> str | None:
        val = (self._filter_crnti_var.get() or "").strip()
        return None if not val or val == "全部" else val

    def _active_filter_imsi(self) -> str | None:
        val = (self._filter_imsi_var.get() or "").strip()
        return None if not val or val == "全部" else val

    def _has_active_table_filter(self) -> bool:
        return bool(
            self._filter_attempt_id
            or self._active_filter_crnti()
            or self._active_filter_imsi()
            or self._hide_mr_paging_var.get()
        )

    def _reset_identity_filter_options(self):
        self._available_c_rntis = []
        self._available_imsis = []
        self._filter_crnti_var.set("全部")
        self._filter_imsi_var.set("全部")
        if hasattr(self, "_crnti_combo"):
            self._crnti_combo.configure(values=("全部",))
        if hasattr(self, "_imsi_combo"):
            self._imsi_combo.configure(values=("全部",))

    def _update_filter_bar(self):
        parts: list[str] = []
        if self._filter_attempt_id:
            parts.append(f"尝试: {self._filter_attempt_id}")
        target_crnti = self._active_filter_crnti()
        if target_crnti:
            parts.append(f"C-RNTI: {target_crnti}")
        target_imsi = self._active_filter_imsi()
        if target_imsi:
            parts.append(f"IMSI: {target_imsi}")
        if self._hide_mr_paging_var.get():
            parts.append("已隐藏 MR/寻呼")
        if parts:
            self._filter_status_var.set("当前过滤：" + " · ".join(parts))
            self._clear_filter_btn.configure(state="normal")
        else:
            self._filter_status_var.set("")
            self._clear_filter_btn.configure(state="disabled")

    def _on_filter_changed(self):
        self._update_filter_bar()
        self._refresh_table_display(select_first=False)

    def _filter_by_attempt(self, attempt_id: str | None):
        """主表按精确 attempt_id 过滤关联帧（严禁 A001 子串误中 A0010）。"""
        self._filter_attempt_id = (attempt_id or "").strip() or None
        self._update_filter_bar()
        self._refresh_table_display(select_first=True)
        try:
            self.lift()
        except Exception:
            pass
        if self._filter_attempt_id:
            self._set_status(
                f"已过滤尝试 {self._filter_attempt_id}：共 {len(self._visible_indices)} 条关联帧")

    def _filter_by_crnti(self, crnti: str | None):
        """主表按精确 C-RNTI 过滤关联帧（严禁子串误匹配）。"""
        val = (crnti or "").strip()
        self._filter_crnti_var.set(val if val else "全部")
        self._update_filter_bar()
        self._refresh_table_display(select_first=True)
        try:
            self.lift()
        except Exception:
            pass
        if val:
            self._set_status(f"已过滤 C-RNTI {val}：共 {len(self._visible_indices)} 条关联帧")

    def _filter_by_imsi(self, imsi: str | None):
        """主表按精确 IMSI 过滤关联帧（严禁子串误匹配）。"""
        val = (imsi or "").strip()
        self._filter_imsi_var.set(val if val else "全部")
        self._update_filter_bar()
        self._refresh_table_display(select_first=True)
        try:
            self.lift()
        except Exception:
            pass
        if val:
            self._set_status(f"已过滤 IMSI {val}：共 {len(self._visible_indices)} 条关联帧")

    def _clear_table_filters(self):
        """一键清除主表尝试/C-RNTI/IMSI 过滤与 MR/寻呼隐藏，并立即启动替代分批刷新。"""
        self._filter_attempt_id = None
        self._filter_crnti_var.set("全部")
        self._filter_imsi_var.set("全部")
        self._hide_mr_paging_var.set(False)
        self._update_filter_bar()
        self._refresh_table_display(select_first=False)
        self._set_status(f"已清除过滤，显示全部 {len(self._visible_indices)} 条信令")

    def _compute_visible_indices(self) -> list[int]:
        """计算通过当前主表过滤条件的原始行下标列表（C-RNTI / IMSI / attempt_id 均为精确集合匹配）。"""
        target_aid = self._filter_attempt_id
        target_crnti = self._active_filter_crnti()
        target_imsi = self._active_filter_imsi()
        hide_mr = bool(self._hide_mr_paging_var.get())
        if not target_aid and not target_crnti and not target_imsi and not hide_mr:
            return list(range(len(self.rows)))
        indices: list[int] = []
        row_aids = self._row_attempt_ids
        row_crntis = self._row_c_rntis
        row_imsis = self._row_imsis
        for idx, row in enumerate(self.rows):
            if target_aid:
                aid_set = row_aids[idx] if idx < len(row_aids) else set()
                if target_aid not in aid_set:
                    continue
            if target_crnti:
                crnti_set = row_crntis[idx] if idx < len(row_crntis) else set()
                if target_crnti not in crnti_set:
                    continue
            if target_imsi:
                imsi_set = row_imsis[idx] if idx < len(row_imsis) else set()
                if target_imsi not in imsi_set:
                    continue
            if hide_mr and self._is_pure_mr_or_paging(row):
                continue
            indices.append(idx)
        return indices

    @staticmethod
    def _norm_cap_path(path: str) -> str:
        p = (path or "").strip()
        if not p:
            return ""
        try:
            return os.path.normcase(str(Path(p).resolve()))
        except OSError:
            return os.path.normcase(p)

    def _abort_running_analysis(self, restore_buttons: bool = True):
        """安全废弃进行中的接入分析/后台关联，确保 _analysis_running 与协调器状态同步释放。"""
        self._analysis_generation += 1
        was_running = self._analysis_running
        self._analysis_running = False
        self._analysis_open_window = False
        if restore_buttons:
            self.run_button.configure(state="normal")
            self.access_button.configure(state="normal" if self.rows else "disabled")
        if was_running:
            self._task_coordinator.notify_analysis_finished()

    def choose_capture(self):
        path = filedialog.askopenfilename(
            title="选择抓包文件",
            filetypes=[("抓包文件", "*.pcap *.pcapng *.cap"), ("所有文件", "*.*")])
        if path:
            self._decode_generation += 1
            self._cancel_table_refresh()
            self._task_coordinator.terminate_all_subprocesses()
            self.progress.stop()
            self._abort_running_analysis(restore_buttons=True)
            self._parsed_snapshot = None
            self._loaded_capture_path = ""
            if hasattr(self, "_detail_cache"):
                self._detail_cache = {}
            self.capture.set(path)
            self._show_rows([])
            self._set_status("已选择新抓包文件，请点击「分析并提取信令」")

    def _clear_analysis(self):
        """清空接入分析结果与过滤状态。"""
        self._analysis_report = None
        self._abort_running_analysis(restore_buttons=False)
        self._backfill_applied = False
        self._filter_attempt_id = None
        self._reset_identity_filter_options()
        self._update_filter_bar()
        self._row_attempt_ids = [set() for _ in self.rows]
        self._row_c_rntis = [set() for _ in self.rows]
        self._row_imsis = [set() for _ in self.rows]
        for row in self.rows:
            row["attempt_id"] = ""
            row["c_rnti"] = ""
            row["imsi"] = ""
            row["analysis_marker"] = ""
            row["analysis_text"] = ""
        self.access_button.configure(state="disabled")

    def choose_tshark(self):
        path = filedialog.askopenfilename(
            title="选择 tshark.exe",
            filetypes=[("TShark", "tshark.exe"), ("可执行文件", "*.exe")])
        if path:
            self.tshark.set(path)

    # ── 批量分析 ────────────────────────────────────────────

    def run_analysis(self):
        cap, ts = Path(self.capture.get()), Path(self.tshark.get())
        if not cap.is_file():
            messagebox.showerror("未找到文件", "请选择有效的 PCAP/PCAPNG 抓包文件。")
            return
        if not ts.is_file():
            messagebox.showerror("未找到 TShark",
                                 "请安装 Wireshark（含 TShark）或手动选择 tshark.exe。")
            return
        self._decode_generation += 1
        decode_gen = self._decode_generation
        self._cancel_table_refresh()
        self._task_coordinator.terminate_all_subprocesses()
        self._truncation_warning = ""
        self._loaded_capture_path = ""
        self._clear_analysis()
        self.run_button.configure(state="disabled")
        self.access_button.configure(state="disabled")
        self.progress.configure(mode="indeterminate", style="Green.Horizontal.TProgressbar")
        self.progress.start(10)
        self.status.set("正在解码抓包，请稍候…")
        threading.Thread(target=self._decode, args=(str(ts), str(cap), decode_gen),
                         daemon=True).start()

    def _decode(self, tshark: str, cap: str, decode_gen: int | None = None):
        """后台线程：TShark 批量提取信令列表（独立 stderr 排空、去冗余计帧、退出码 14 截断容错）。"""
        from collections import deque

        if decode_gen is None:
            decode_gen = self._decode_generation
        _source_cap = cap
        fields = [
            "frame.number", "frame.time",
            "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
            "_ws.col.Protocol", "_ws.col.Info",
            "sctp.srcport", "sctp.dstport",
        ]
        t_start = time.time()
        _cap_cleanup = False
        decode_ok = False
        rows: list[dict[str, str]] = []

        try:
            # ── 预检：验证 TShark 可用 ──
            try:
                ver = subprocess.run(
                    [tshark, "--version"], capture_output=True, text=True,
                    encoding="utf-8", errors="replace",
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    check=False, timeout=10)
                if ver.returncode != 0:
                    raise RuntimeError(
                        f"TShark 启动失败（缺少 VC++ 运行库？）\n{clean(ver.stderr)}")
            except FileNotFoundError:
                raise RuntimeError(f"找不到 TShark: {tshark}")
            except subprocess.TimeoutExpired:
                raise RuntimeError("TShark 启动超时")

            # ── 拷贝 pcap 到临时目录（避免中文路径导致 TShark 失败）──
            _cap_orig = Path(cap)
            if any(ord(c) > 127 for c in cap):
                import tempfile as _tf
                _tmp_cap = Path(_tf.gettempdir()) / f"_5g_{_cap_orig.name}"
                shutil.copy2(cap, _tmp_cap)
                cap = str(_tmp_cap)
                _cap_cleanup = True

            # 不定长进度条 + 实时已解析条数（移除启动前冗余全包计帧）
            self.after(0, lambda g=decode_gen: (
                self.progress.configure(mode="indeterminate", style="Green.Horizontal.TProgressbar")
                if g == self._decode_generation else None))

            command = [
                tshark, "-n",
                "-r", cap,
                "-d", "sctp.port==38412,ngap",
                "-d", "sctp.port==38472,f1ap",
                "-d", "sctp.port==38473,f1ap",
                "-d", "sctp.port==38482,xnap",
                "-Y", "ngap or f1ap or xnap",
                "-t", "ad",
                "-T", "fields",
                "-E", "header=y",
                "-E", "separator=\t",
            ]
            for f in fields:
                command += ["-e", f]

            proc = subprocess.Popen(
                command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", errors="replace",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            self._task_coordinator.register_subprocess(proc)

            output_lines: list[str] = []
            stderr_tail: deque[str] = deque(maxlen=32)
            reader_done = threading.Event()
            stderr_done = threading.Event()
            reader_error: list[Exception | None] = [None]
            _progress_state = {"last_status": 0.0, "parsed": 0}

            def _read_stderr():
                try:
                    if proc.stderr is not None:
                        for line in proc.stderr:
                            s = line.rstrip("\n\r")
                            if s:
                                stderr_tail.append(s)
                except Exception:
                    pass
                finally:
                    stderr_done.set()

            def _read_stdout():
                """读者线程：逐行读取 TShark stdout 并实时刷新已解析条数。"""
                try:
                    if proc.stdout is not None:
                        for line in proc.stdout:
                            stripped = line.rstrip("\n\r")
                            output_lines.append(stripped)
                            first_tab = stripped.find("\t")
                            fn_str = (stripped[:first_tab].strip()
                                      if first_tab > 0 else stripped.strip())
                            if fn_str.isdigit():
                                _progress_state["parsed"] += 1
                                now = time.time()
                                if now - _progress_state["last_status"] > 0.2:
                                    cnt = _progress_state["parsed"]
                                    try:
                                        self.after(0, lambda c=cnt, f=fn_str, g=decode_gen: (
                                            self.status.set(f"正在解析信令：已提取 {c} 条（当前帧 {f}）")
                                            if g == self._decode_generation else None))
                                    except Exception:
                                        pass
                                    _progress_state["last_status"] = now
                except Exception as exc:
                    reader_error[0] = exc
                finally:
                    reader_done.set()

            threading.Thread(target=_read_stderr, daemon=True, name="tshark-stderr").start()
            threading.Thread(target=_read_stdout, daemon=True, name="tshark-reader").start()

            TSHARK_DECODE_TIMEOUT = 300
            if not reader_done.wait(timeout=TSHARK_DECODE_TIMEOUT):
                try:
                    proc.terminate()
                except Exception:
                    pass
                reader_done.wait(timeout=5.0)
                if not reader_done.is_set():
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    reader_done.wait(timeout=2.0)
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                        proc.wait(timeout=2)
                    except Exception:
                        pass
                stderr_done.wait(timeout=1.0)
                raise RuntimeError("TShark 解析超时（300s），已终止进程")

            if reader_error[0] is not None:
                raise RuntimeError(f"TShark 读取异常: {reader_error[0]}")

            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
            stderr_done.wait(timeout=2.0)

            if decode_gen != self._decode_generation:
                return  # 已切换抓包或关闭窗口，静默丢弃

            # ── 解析合法数字帧行（stderr 已独立排空，不污染 stdout CSV）──
            reader = csv.DictReader(output_lines, delimiter="\t")
            for row in reader:
                fn_raw = (row.get("frame.number") or "").strip()
                if not fn_raw.isdigit():
                    continue
                protocol = row.get("_ws.col.protocol",
                                   row.get("_ws.col.Protocol", ""))
                info = row.get("_ws.col.info", row.get("_ws.col.Info", ""))
                src = row.get("ip.src") or row.get("ipv6.src") or "—"
                dst = row.get("ip.dst") or row.get("ipv6.dst") or "—"
                msg = message_name(protocol, info)
                _, _, arrow = direction(protocol, msg, src, dst)
                rows.append({
                    "row_id": f"frame:{fn_raw}",
                    "frame": fn_raw,
                    "time": row.get("frame.time", ""),
                    "protocol": protocol,
                    "message": msg,
                    "direction": arrow,
                    "src": src,
                    "dst": dst,
                    "info": clean(info),
                    "attempt_id": "",
                    "c_rnti": "",
                    "imsi": "",
                    "analysis_marker": "",
                    "analysis_text": "",
                })

            rc = proc.returncode or 0
            trunc_warn = ""
            if rc == 14 and rows:
                trunc_warn = "⚠ 抓包文件尾包截断（退出码 14），已部分加载完整信令帧"
            elif rc != 0:
                err_tail = "\n".join(stderr_tail) if stderr_tail else f"TShark 非 0 退出（退出码 {rc}）"
                raise RuntimeError(clean(err_tail[-500:]) or f"TShark 解码失败（退出码 {rc}）")

            elapsed = time.time() - t_start
            decode_ok = bool(rows)
            self.after(0, lambda r=rows, el=elapsed, tw=trunc_warn, g=decode_gen, sc=_source_cap: (
                self._show_rows(r, el, truncation_warning=tw, source_cap=sc, decode_gen=g)
                if g == self._decode_generation else None))

        except Exception as exc:
            if decode_gen != self._decode_generation:
                return
            err_msg = str(exc)
            detail = (f"TShark: {tshark}\n抓包: {cap}\n\n错误: {err_msg}"
                      f"\n\n请确认 tshark.exe 可独立运行"
                      f"\n（若无 Wireshark，需 VC++ 运行库）")
            self.after(0, lambda m=detail: messagebox.showerror("分析失败", m))
            self.after(0, lambda m=err_msg:
                self.status.set(f"分析失败: {m[:80]}"))
        finally:
            self._task_coordinator.register_subprocess(None)
            if _cap_cleanup:
                try:
                    Path(cap).unlink(missing_ok=True)
                except Exception:
                    pass
            if decode_gen == self._decode_generation:
                self.after(0, lambda: self.progress.stop())
                self.after(0, lambda: self.run_button.configure(state="normal"))
                # 失败或空表（含切包丢弃）时绝不启用接入分析按钮
                self.after(0, lambda ok=decode_ok: self.access_button.configure(
                    state="normal" if (ok and bool(self.rows)) else "disabled"))

    # ── 详情 JSON 缓存 ─────────────────────────────────────────

    def _cache_detail_json(self, tshark: str, cap: str):
        """后台线程：一次性获取所有 NGAP/F1AP 帧的完整 JSON 并缓存。

        这样双击详情时直接从内存读取，无需再调 TShark（从 ~2-3s 降到 0s）。
        """
        self._detail_cache: dict[str, dict] = {}
        try:
            cmd = [
                tshark, "-n",
                "-r", cap,
                "-d", "sctp.port==38412,ngap",
                "-d", "sctp.port==38472,f1ap",
                "-d", "sctp.port==38473,f1ap",
                "-d", "sctp.port==38482,xnap",
                "-Y", "ngap or f1ap or xnap",
                "-T", "json",
            ]
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                encoding="utf-8", errors="replace",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                check=False, timeout=120)

            if result.returncode or not result.stdout.strip():
                return

            data = json.loads(result.stdout)
            if not isinstance(data, list):
                return

            for packet in data:
                layers = packet.get("_source", {}).get("layers", {})
                fn = (layers.get("frame", {}).get("frame.number", "") or
                      layers.get("frame", {}).get("Frame.number", ""))
                if fn:
                    self._detail_cache[fn] = layers

            # 更新状态栏提示缓存就绪
            if self._detail_cache:
                self.after(0, lambda:
                    self.status.set(
                        self.status.get() +
                        f"  [详情缓存就绪：{len(self._detail_cache)} 帧]"))
        except Exception:
            pass  # 缓存失败不影响主功能，详情窗口降级使用两步法

    def _show_rows(self, rows: list[dict[str, str]], elapsed: float = 0,
                   truncation_warning: str = "", source_cap: str | None = None,
                   decode_gen: int | None = None):
        """主线程：统一走分批刷新路径填充表格（校验源抓包路径与代次，防止跨包错填）。"""
        if decode_gen is not None and decode_gen != self._decode_generation:
            return
        cur_cap = (self.capture.get() or "").strip()
        if source_cap is not None and cur_cap and self._norm_cap_path(source_cap) != self._norm_cap_path(cur_cap):
            return
        for row in rows:
            row.setdefault("c_rnti", "")
            row.setdefault("imsi", "")
        self.rows = rows
        self._row_attempt_ids = [set() for _ in rows]
        self._row_c_rntis = [set() for _ in rows]
        self._row_imsis = [set() for _ in rows]
        self._rebuild_frame_index()
        self._analysis_report = None
        self._backfill_applied = False
        self._analysis_columns_visible = False
        self._filter_attempt_id = None
        self._reset_identity_filter_options()
        self._truncation_warning = truncation_warning
        self._search_match_indices = []
        self._search_match_pos = -1
        self._search_keyword = ""
        self._pending_select_idx = None
        self._update_filter_bar()

        self.access_button.configure(state="normal" if rows else "disabled")
        if rows:
            cap_path = source_cap if source_cap is not None else cur_cap
            self._loaded_capture_path = cap_path
            tshark_path = self.tshark.get()
            cached_payload = self._try_load_backfill_cache(cap_path, tshark_path)
            if cached_payload is not None:
                self._apply_backfill_payload_to_rows(cached_payload)
                self._refresh_table_display(select_first=True)
                self._set_status(
                    f"分析完成：提取到 {len(rows)} 条 NGAP / F1AP 信令（耗时 {elapsed:.1f}s） · "
                    f"已复用工作台分析缓存（自动投屏 AXX / C-RNTI / IMSI）")
            else:
                self._refresh_table_display(select_first=True)
                self._set_status(
                    f"分析完成：提取到 {len(rows)} 条 NGAP / F1AP 信令"
                    f"（耗时 {elapsed:.1f}s）。双击信令打开独立协议详情窗口。")
                if (self._auto_correlate_var.get()
                        and cap_path and Path(cap_path).is_file()
                        and tshark_path and Path(tshark_path).is_file()):
                    cur_dec_gen = self._decode_generation
                    self.after(20, lambda g=cur_dec_gen, cp=cap_path: (
                        self._start_access_analysis(open_window=False, expected_cap=cp, expected_decode_gen=g)
                        if (g == self._decode_generation and self.rows
                            and self._norm_cap_path(cp) == self._norm_cap_path(self._loaded_capture_path)
                            and not self._analysis_running and not self._backfill_applied)
                        else None
                    ))
            self._start_detail_preheat()
        else:
            self._loaded_capture_path = ""
            self._cancel_table_refresh()
            self.tree.delete(*self.tree.get_children())
            self._visible_indices = []
            self._inserted_iids.clear()
            self._clear_detail()

    # ── v10: 详情预热 ─────────────────────────────────────────

    def _start_detail_preheat(self):
        """首屏详情预热：前 8-12 条可见行 + 选中帧 ±3 邻居。

        B3 修复：Tk 线程仅做缓存命中检查（内存 layers 缓存，极快），
        不在 UI 线程调用 get_frame_detail()（可能触发 TShark 阻塞主界面）。
        所有未命中帧提交到 DETAIL_TSHARK 队列由后台 worker 执行。
        保留 300ms 预算作为同步阶段迭代上限；
        不改变详情树默认展开策略。
        """
        if not self._frame_detail_cache or not self.rows:
            return

        cap_path = self.capture.get()
        if not cap_path or not Path(cap_path).is_file():
            return

        # 收集预热帧号：首屏 10 条 + 选中帧 ±3
        preheat_frames: set[int] = set()
        visible_count = min(10, len(self.rows))
        for i in range(visible_count):
            try:
                fn = int(self.rows[i]["frame"])
                preheat_frames.add(fn)
            except (ValueError, KeyError):
                pass

        # 选中帧（第一行）前后各 3 帧
        try:
            selected_fn = int(self.rows[0]["frame"])
            for offset in range(-3, 4):
                neighbor_fn = selected_fn + offset
                if neighbor_fn > 0:
                    preheat_frames.add(neighbor_fn)
        except (ValueError, KeyError, IndexError):
            pass

        if not preheat_frames:
            return

        # B3 修复：Tk 线程仅检查内存 layers 缓存命中（极快，无 IO/子进程），
        # 不在 UI 线程调用 get_frame_detail()（可能触发 TShark 阻塞主界面）。
        # 保留 300ms 预算作为迭代上限（get_frame_layers 是 O(1) 字典查找，
        # 实际远低于预算），未命中帧全部提交到 DETAIL_TSHARK 队列。
        import time as _time
        budget_ms = 300
        t_start = _time.time()
        # 收集全部未命中帧（缓存命中检查在 300ms 预算内）
        pending_frames: list[int] = []
        for fn in sorted(preheat_frames):
            if (_time.time() - t_start) * 1000 > budget_ms:
                break
            if not self._frame_detail_cache.has_frame_pdml_in_memory(cap_path, fn):
                pending_frames.append(fn)

        # 全部未命中帧提交到 DETAIL_TSHARK 队列，由后台 worker 执行（优先预热 PDML）
        for fn in pending_frames:
            self._task_coordinator.submit_detail_tshark(
                fn=lambda f=fn, cp=cap_path: self._frame_detail_cache.get_frame_pdml(cp, f),
                on_done=lambda r, f=fn, cp=cap_path: None,
                description=f"preheat_frame_{fn}",
            )

    def _preheat_neighbor_frames(self, center_frame: int, radius: int = 3):
        """预热选中帧的邻居帧（高优先级）。"""
        if not self._frame_detail_cache:
            return
        cap_path = self.capture.get()
        if not cap_path or not Path(cap_path).is_file():
            return

        for offset in range(-radius, radius + 1):
            if offset == 0:
                continue
            fn = center_frame + offset
            if fn <= 0:
                continue
            if self._frame_detail_cache.has_frame_pdml_in_memory(cap_path, fn):
                continue
            self._task_coordinator.submit_detail_tshark(
                fn=lambda f=fn, cp=cap_path: self._frame_detail_cache.get_frame_pdml(cp, f),
                on_done=lambda r, f=fn: None,
                description=f"neighbor_preheat_{fn}",
            )

    # v5: _set_analysis_columns_visible 已删除——分析列永久显示

    # ── 双击/单击 → iid → 原始行号 映射 ─────────────────

    def _iid_to_row(self, iid: int) -> dict | None:
        """将表格 iid 映射回 self.rows 中的行。

        V19: iid 始终等于 self.rows 的原始索引。
        搜索不再过滤主表，只影响选中和导航。
        """
        if 0 <= iid < len(self.rows):
            return self.rows[iid]
        return None

    # ── V19: 统一定位与选中辅助函数（方案 Section 3.3 规则 5）──

    def _locate_main_row(self, row_idx: int):
        """定位、选中并滚动到 self.rows[row_idx] 对应的主表行。
        若目标行尚未分批插入，则登记延迟选中，在该行插入后自动高亮定位。"""
        if row_idx < 0 or row_idx >= len(self.rows):
            return
        iid = str(row_idx)
        if iid not in self._inserted_iids:
            self._pending_select_idx = row_idx
            return
        self._pending_select_idx = None
        self.tree.selection_set(iid)
        self.tree.see(iid)
        self.tree.focus(iid)
        self._on_select(None)

    def _selected_main_frame(self) -> int | None:
        """返回当前主表选中行的帧号，无选中时返回 None。"""
        sel = self.tree.selection()
        if not sel:
            return None
        try:
            row_idx = int(sel[0])
        except (ValueError, IndexError):
            return None
        if 0 <= row_idx < len(self.rows):
            return int(self.rows[row_idx].get("frame", 0) or 0)
        return None

    # ── 双击 → 弹出独立详情窗口 ────────────────────────────

    def _on_double_click(self, event):
        """双击信令行 → 弹出新窗口显示该帧的完整协议解码。

        v6: 使用 DecodeTaskCoordinator 调度，避免与接入分析竞争 TShark。
        """
        selection = self.tree.selection()
        if not selection:
            return
        try:
            iid = int(selection[0])
        except (ValueError, IndexError):
            return
        row = self._iid_to_row(iid)
        if row is None:
            return

        frame_num = row["frame"]
        cap_path = self.capture.get()
        tshark_path = self.tshark.get()
        has_live_files = bool(cap_path and Path(cap_path).is_file() and tshark_path and Path(tshark_path).is_file())

        # 主路径：真实抓包与 TShark 就绪时走 DetailWindow 原生 PDML 加载（含 PDML 三层缓存与 JSON 平滑回退）
        if has_live_files:
            DetailWindow(self, row, tshark_path, cap_path,
                         coordinator=self._task_coordinator,
                         cached_layers=None)
            if self._analysis_running:
                self._set_status(
                    f"接入流程分析进行中，帧 {frame_num} 详情将在分析完成后加载")
            else:
                self._set_status(f"已打开帧 {frame_num} 的信令详情窗口")
            return

        # 兼容兜底：无真实抓包文件时回退内存 JSON 缓存
        cache = getattr(self, '_detail_cache', None)
        if cache and frame_num in cache:
            DetailWindow(self, row, tshark_path, cap_path,
                         coordinator=self._task_coordinator,
                         cached_layers=cache[frame_num])
            self._set_status(f"已打开帧 {frame_num} 的信令详情窗口（缓存命中）")
            return

        DetailWindow(self, row, tshark_path, cap_path,
                     coordinator=self._task_coordinator,
                     cached_layers=None)
        self._set_status(f"已打开帧 {frame_num} 的信令详情窗口")

    # ── 单击选中 → 状态栏提示 ─────────────────────────

    def _on_select(self, event):
        """单击信令行 → 更新状态栏提示 + v10 邻居预热。"""
        selection = self.tree.selection()
        if not selection:
            return
        try:
            iid = int(selection[0])
        except (ValueError, IndexError):
            return
        row = self._iid_to_row(iid)
        if row is None:
            return
        self._set_status(f"选中帧 {row['frame']} — {row['message']} — 双击打开完整协议详情窗口")
        # v10: 预热选中帧的邻居帧（后台低优先级）
        try:
            center_fn = int(row["frame"])
            self._preheat_neighbor_frames(center_fn, radius=3)
        except (ValueError, KeyError):
            pass

    def _clear_detail(self):
        """清空状态——预览面板已移除，仅更新状态栏。"""
        self.status.set("请选择 .pcap 或 .pcapng 文件")

    # ── 搜索（V19: 方案 Section 3）─────────────────────────────

    def _rebuild_search_matches(self, keyword: str | None = None) -> list[int]:
        """基于当前可见索引重建搜索命中列表（确保切过滤后不跳向隐藏行）。"""
        kw = (self._search_keyword if keyword is None else keyword).strip().lower()
        if not kw:
            self._search_match_indices = []
            self._search_match_pos = -1
            return []
        visible = self._visible_indices if self._visible_indices or self._has_active_table_filter() else list(range(len(self.rows)))
        matches: list[int] = []
        for idx in visible:
            if 0 <= idx < len(self.rows):
                row = self.rows[idx]
                haystack = " ".join(
                    str(row.get(k, "")) for k in ("protocol", "message", "direction",
                                                  "src", "dst", "frame", "attempt_id",
                                                  "c_rnti", "imsi", "analysis_text"))
                if kw in haystack.lower():
                    matches.append(idx)
        self._search_match_indices = matches
        if not matches or self._search_match_pos >= len(matches):
            self._search_match_pos = -1
        return matches

    def _do_search(self):
        """搜索按钮 / Enter 键：在当前可见索引中计算匹配，仅选中并滚动到下一条匹配。"""
        keyword = self.search_var.get().strip().lower()
        visible_total = len(self._visible_indices) if self._visible_indices or self._has_active_table_filter() else len(self.rows)
        if not keyword:
            self._search_clear()
            return

        self._search_anchor_frame = self._selected_main_frame()
        self._search_keyword = keyword
        self._rebuild_search_matches(keyword)

        if not self._search_match_indices:
            self._search_match_pos = -1
            self._set_status(
                f"搜索 \"{self.search_var.get()}\"：无匹配（当前可见 {visible_total} 条）")
            return

        cur_row_idx = self._current_selected_row_idx()
        target_match_pos = 0
        for pos, orig_idx in enumerate(self._search_match_indices):
            if orig_idx > cur_row_idx:
                target_match_pos = pos
                break
        else:
            target_match_pos = 0

        self._search_match_pos = target_match_pos
        orig_idx = self._search_match_indices[target_match_pos]
        self._locate_main_row(orig_idx)
        self._set_status(
            f"搜索 \"{self.search_var.get()}\"：匹配 "
            f"{target_match_pos + 1}/{len(self._search_match_indices)}"
            f"（可见 {visible_total} 条），使用 ◀/▶ 导航")

    def _search_clear(self):
        """清除搜索：清空关键词与匹配状态，保持当前选中帧。"""
        saved_frame = self._selected_main_frame()
        self.search_var.set("")
        self._search_match_indices = []
        self._search_match_pos = -1
        self._search_keyword = ""
        total = len(self.rows)

        if saved_frame is not None and self.rows:
            vis_set = set(self._visible_indices) if self._visible_indices else None
            for idx in self._frame_to_row_indices.get(saved_frame, ()):
                if vis_set is None or idx in vis_set:
                    self._locate_main_row(idx)
                    break

        self._set_status(
            f"分析完成：提取到 {total} 条 NGAP / F1AP 信令。"
            f"双击信令打开独立协议详情窗口。")

    def _search_prev_match(self):
        """跳转到上一个匹配行。"""
        self._navigate_matches(-1)

    def _search_next_match(self):
        """跳转到下一个匹配行。"""
        self._navigate_matches(1)

    def _navigate_matches(self, direction: int):
        """在当前可见区的 _search_match_indices 中循环导航。"""
        if not self._search_match_indices:
            keyword = self.search_var.get().strip().lower()
            if not keyword:
                return
            self._search_keyword = keyword
            self._rebuild_search_matches(keyword)
            if not self._search_match_indices:
                return
            self._search_match_pos = 0

        cur_row_idx = self._current_selected_row_idx()
        cur_pos = -1
        for pos, orig_idx in enumerate(self._search_match_indices):
            if orig_idx == cur_row_idx:
                cur_pos = pos
                break
        if cur_pos < 0:
            cur_pos = -1 if direction > 0 else 0

        new_pos = (cur_pos + direction) % len(self._search_match_indices)
        self._search_match_pos = new_pos
        orig_idx = self._search_match_indices[new_pos]
        self._locate_main_row(orig_idx)
        self._set_status(
            f"匹配 {new_pos + 1}/{len(self._search_match_indices)}: "
            f"帧 {self.rows[orig_idx]['frame']} — {self.rows[orig_idx]['message']}")

    def _search_show_all(self):
        """显示全部搜索结果（基于当前可见索引）。"""
        keyword = self.search_var.get().strip()
        if not keyword:
            return
        self._search_keyword = keyword.lower()
        hit_indices = self._rebuild_search_matches(self._search_keyword)
        matches = []
        for idx in hit_indices:
            row = self.rows[idx]
            matches.append({
                "idx": len(matches) + 1,
                "row_idx": idx,
                "text": (f"帧{row['frame']} | {row['protocol']}"
                         f" | {row['message']}"
                         f" | {row['direction']}"
                         f" | {row['src']}→{row['dst']}"),
            })
        if not matches:
            self._set_status(f"搜索 \"{keyword}\"：无匹配结果")
            return

        self._search_match_indices = [m["row_idx"] for m in matches]
        self._search_match_pos = -1

        def _jump(match, _match_idx):
            self._search_match_pos = _match_idx
            self._locate_main_row(match["row_idx"])

        def _navigate(match, match_idx):
            self._search_match_pos = match_idx
            self._locate_main_row(match["row_idx"])

        MatchListWindow(self, f"搜索结果：\"{keyword}\"", matches, _jump, _navigate)
        self._set_status(
            f"搜索 \"{keyword}\"：{len(matches)} 条匹配 → 结果窗口已打开")

    def _current_selected_row_idx(self) -> int:
        """返回当前主表选中行在 self.rows 中的索引，无选中时返回 -1。"""
        sel = self.tree.selection()
        if not sel:
            return -1
        try:
            return int(sel[0])
        except (ValueError, IndexError):
            return -1

    # ── 右键菜单（主窗口表格） ─────────────────────────────────

    def _build_table_context_menu(self):
        """构建表格右键菜单。"""
        self._table_menu = tk.Menu(self, tearoff=0)
        self._table_menu.add_command(label="📋 复制整行", command=self._menu_copy_row)
        self._table_menu.add_command(label="📋 复制单元格", command=self._menu_copy_cell)
        self._table_menu.add_command(label="📋 全选", command=self._select_all_rows)
        self._table_menu.add_separator()
        self._table_menu.add_command(label="🔍 打开信令详情", command=self._menu_open_detail)
        self._table_menu.add_separator()
        self._table_menu.add_command(label="只看此 C-RNTI 关联帧", command=self._menu_filter_crnti, state="disabled")
        self._table_menu.add_command(label="只看此 IMSI 关联帧", command=self._menu_filter_imsi, state="disabled")
        self._table_menu.add_separator()
        self._table_menu.add_command(label="📤 导出 CSV", command=self.export_csv)
        self._table_menu.add_separator()
        self._table_menu.add_command(label="✕ 清除搜索", command=self._search_clear)

    def _on_table_right_click(self, event):
        """右键点击表格 → 弹出菜单。"""
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
            self._on_select(None)
        row_idx = self._current_selected_row_idx()
        has_crnti = bool(0 <= row_idx < len(self._row_c_rntis) and self._row_c_rntis[row_idx])
        has_imsi = bool(0 <= row_idx < len(self._row_imsis) and self._row_imsis[row_idx])
        self._table_menu.entryconfigure("只看此 C-RNTI 关联帧", state="normal" if has_crnti else "disabled")
        self._table_menu.entryconfigure("只看此 IMSI 关联帧", state="normal" if has_imsi else "disabled")
        self._table_menu.tk_popup(event.x_root, event.y_root)

    def _menu_filter_crnti(self):
        row = self._get_selected_row()
        if not row:
            return
        first = next((x.strip() for x in (row.get("c_rnti") or "").split(",") if x.strip()), "")
        if first:
            self._filter_by_crnti(first)

    def _menu_filter_imsi(self):
        row = self._get_selected_row()
        if not row:
            return
        first = next((x.strip() for x in (row.get("imsi") or "").split(",") if x.strip()), "")
        if first:
            self._filter_by_imsi(first)

    def _get_selected_row(self) -> dict | None:
        """获取当前选中行的数据。

        V19: iid 始终等于 self.rows 索引，搜索不再改变 iid 映射。
        """
        sel = self.tree.selection()
        if not sel:
            return None
        try:
            iid = int(sel[0])
        except (ValueError, IndexError):
            return None
        return self._iid_to_row(iid)

    def _menu_copy_row(self):
        """右键菜单：复制整行到剪贴板。"""
        self._copy_treeview_selection(
            self.tree, columns=("frame", "time", "protocol", "message",
                                "direction", "src", "dst"))

    def _menu_copy_cell(self):
        """右键菜单：复制当前选中单元格。"""
        sel = self.tree.selection()
        if not sel:
            return
        col = self.tree.identify_column(self.tree.winfo_pointerx() -
            self.tree.winfo_rootx())
        if col:
            try:
                col_idx = int(col.replace("#", "")) - 1
                cols = ("frame", "time", "protocol", "message", "direction", "src", "dst")
                if 0 <= col_idx < len(cols):
                    val = self.tree.set(sel[0], cols[col_idx])
                    if val:
                        self.clipboard_clear()
                        self.clipboard_append(val)
            except Exception:
                pass

    def _select_all_rows(self):
        """右键菜单：全选表格中所有行。"""
        all_items = self.tree.get_children()
        if all_items:
            self.tree.selection_set(all_items)

    def _menu_open_detail(self):
        """右键菜单：打开选中信令的详情窗口。"""
        row = self._get_selected_row()
        if row:
            # P0-4: 传递 coordinator 确保详情 TShark 受调度器管理
            DetailWindow(self, row, self.tshark.get(), self.capture.get(),
                        coordinator=self._task_coordinator)
            self.status.set(f"已打开帧 {row['frame']} 的信令详情窗口")

    # ── 接入流程分析与共享回填缓存 ────────────────────────────

    def _compute_backfill_key(
        self, cap_path: str, tshark_path: str, decode_ctx=None,
        tshark_ver: str = "", profile_fp: str = "", unpacker_ver: str = "",
    ) -> str:
        if not cap_path or not Path(cap_path).is_file():
            return ""
        try:
            from access_analysis.backfill_cache import make_backfill_cache_key
            from access_analysis.event_extractor import get_tshark_profile_fingerprint
            from access_analysis.pdu_unpacker import UNPACKER_VERSION
            ctx = decode_ctx or DecodeContext.create(tshark_path or "", cap_path)
            ver = tshark_ver or (self._probe_tshark_version(tshark_path) if tshark_path and Path(tshark_path).is_file() else "")
            pfp = profile_fp or get_tshark_profile_fingerprint()
            uver = unpacker_ver or UNPACKER_VERSION
            return make_backfill_cache_key(cap_path, ver, pfp, uver, ctx.decode_rules)
        except Exception:
            return ""

    def _try_load_backfill_cache(self, cap_path: str, tshark_path: str) -> dict | None:
        if not cap_path or not Path(cap_path).is_file():
            return None
        try:
            from access_analysis.backfill_cache import load_backfill_cache
            key = self._compute_backfill_key(cap_path, tshark_path)
            return load_backfill_cache(key) if key else None
        except Exception:
            return None

    def _open_access_analysis_window(self, report):
        from ui.access_analysis_window import AccessAnalysisWindow
        AccessAnalysisWindow(
            self, report,
            on_jump_to_frame=self._jump_to_frame,
            on_filter_attempt=self._filter_by_attempt,
            on_filter_crnti=self._filter_by_crnti,
            on_filter_imsi=self._filter_by_imsi,
        )

    def _run_access_analysis(self):
        """手动点击「接入流程分析」：复用已有有效分析结果，或启动带结果窗的分析任务。"""
        self._start_access_analysis(open_window=True)

    def _start_access_analysis(
        self, open_window: bool = True,
        expected_cap: str | None = None,
        expected_decode_gen: int | None = None,
    ):
        """统一接入分析入口：支持后台静默关联（open_window=False）与完整弹窗（open_window=True）。"""
        if not self.rows:
            return
        if expected_decode_gen is not None and expected_decode_gen != self._decode_generation:
            return
        if self._analysis_running:
            if open_window:
                self._analysis_open_window = True
                self._set_status("后台接入关联进行中，完成后将自动打开结果窗口…")
            return
        cap_path = expected_cap if expected_cap is not None else (self._loaded_capture_path or self.capture.get())
        if self._loaded_capture_path and self._norm_cap_path(cap_path) != self._norm_cap_path(self._loaded_capture_path):
            return
        cur_cap = (self.capture.get() or "").strip()
        if expected_cap is not None and cur_cap and self._norm_cap_path(expected_cap) != self._norm_cap_path(cur_cap):
            return
        tshark_path = self.tshark.get()
        if not Path(cap_path).is_file() or not Path(tshark_path).is_file():
            return

        # 手动点击且后台静默关联已产出有效报告 + 有效快照 → 直接秒开结果窗
        if open_window and self._analysis_report is not None and self._parsed_snapshot is not None:
            try:
                from access_analysis.event_extractor import get_tshark_profile_fingerprint
                from access_analysis.pdu_unpacker import UNPACKER_VERSION
                ctx = DecodeContext.create(tshark_path, cap_path)
                if self._is_snapshot_reusable(
                    self._parsed_snapshot, ctx, str(Path(tshark_path).resolve()),
                    self._probe_tshark_version(tshark_path), get_tshark_profile_fingerprint(), UNPACKER_VERSION,
                ):
                    self._open_access_analysis_window(self._analysis_report)
                    return
            except Exception:
                pass

        self._analysis_running = True
        self._analysis_open_window = open_window
        self._analysis_generation += 1
        gen = self._analysis_generation
        dec_gen = self._decode_generation
        if open_window:
            self.access_button.configure(state="disabled")
            self.run_button.configure(state="disabled")
            self._set_status("正在分析接入流程…")
        else:
            self._set_status("正在后台自动关联用户（AXX / C-RNTI / IMSI）…")

        self._task_coordinator.new_generation()
        self._task_coordinator.notify_analysis_started()

        threading.Thread(
            target=self._do_access_analysis,
            args=(tshark_path, cap_path, gen, open_window, dec_gen),
            daemon=True,
        ).start()

    def _probe_tshark_version(self, tshark_path: str) -> str:
        norm = str(Path(tshark_path).resolve())
        cached = self._tshark_version_cache.get(norm)
        if cached is not None:
            return cached
        version = "unknown"
        try:
            res = subprocess.run(
                [tshark_path, "--version"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            lines = res.stdout.decode("utf-8", errors="replace").splitlines()
            if lines:
                version = lines[0].strip()
        except Exception:
            pass
        self._tshark_version_cache[norm] = version
        return version

    @staticmethod
    def _is_snapshot_reusable(
        snapshot,
        decode_ctx,
        tshark_path: str,
        tshark_version: str,
        profile_fp: str,
        unpacker_version: str,
    ) -> bool:
        """核对完整快照缓存键；降级快照严禁冒充精确结果复用。"""
        if snapshot is None or not getattr(snapshot, "signal_events", None):
            return False
        if getattr(snapshot, "unpack_degraded", False):
            return False
        return (
            snapshot.pcap_fingerprint == decode_ctx.pcap_fingerprint
            and snapshot.decode_context is not None
            and getattr(snapshot.decode_context, "decode_rules", None) == decode_ctx.decode_rules
            and getattr(snapshot, "tshark_path", "") == str(Path(tshark_path).resolve())
            and getattr(snapshot, "tshark_version", "") == tshark_version
            and getattr(snapshot, "tshark_profile_fingerprint", "") == profile_fp
            and getattr(snapshot, "unpacker_version", "") == unpacker_version
        )

    def _do_access_analysis(
        self, tshark_path: str, cap_path: str, gen: int,
        open_window: bool = True, expected_decode_gen: int | None = None,
    ):
        """后台：执行接入分析（v2.1 统一 Phase A 拆包链、默认规则回退、隐私安全快照与共享回填缓存）。"""
        try:
            from access_analysis.models import (
                CaptureMetadata, AnalysisConfig, AnalysisReport,
                ParsedCaptureSnapshot,
            )
            from access_analysis.event_extractor import (
                TSharkCapabilities,
                extract_signaling_events_unified,
                strip_sensitive_nas_columns,
                get_tshark_profile_fingerprint,
            )
            from access_analysis.pdu_unpacker import UNPACKER_VERSION
            from access_analysis.analyzer import analyze_access

            # 加载配置：源码模式缺失 access_analysis_rules.json 时安全回退默认 AnalysisConfig()
            used_default_rules = False
            config_path = config_dir() / "access_analysis_rules.json"
            if config_path.is_file():
                config = AnalysisConfig.from_file(config_path)
            else:
                config = AnalysisConfig()
                used_default_rules = True

            # 创建 DecodeContext
            decode_ctx = DecodeContext.create(tshark_path, cap_path)
            self.after(0, lambda: setattr(self, '_decode_context', decode_ctx))

            tshark_norm = str(Path(tshark_path).resolve())
            tshark_ver = self._probe_tshark_version(tshark_path)
            profile_fp = get_tshark_profile_fingerprint()
            snapshot = self._parsed_snapshot
            snapshot_valid = self._is_snapshot_reusable(
                snapshot, decode_ctx, tshark_norm, tshark_ver, profile_fp, UNPACKER_VERSION,
            )

            decode_rules_list = list(decode_ctx.decode_rules)
            result_cap = cap_path if expected_decode_gen is not None else None

            if snapshot_valid:
                events = list(snapshot.signal_events)
                diag = snapshot.extraction_diagnostics
                if diag is not None and "复用主解析快照" not in " ".join(diag.warnings):
                    diag.warnings.append("（复用主解析快照，未重新查询 TShark）")
            else:
                caps = TSharkCapabilities(tshark_path)
                _coord = self._task_coordinator
                ext_res = extract_signaling_events_unified(
                    tshark_path,
                    cap_path,
                    decode_rules=decode_rules_list,
                    capabilities=caps,
                    on_subprocess=lambda p: _coord.register_subprocess(p),
                    direction_fn=direction,
                )
                raw_rows = ext_res.raw_rows
                events = ext_res.events
                diag = ext_res.diagnostics

                if not raw_rows:
                    empty_report = AnalysisReport()
                    empty_report.extraction_diagnostics = diag
                    empty_report.warnings.append("该抓包未观察到 NGAP/F1AP/XnAP 信令")
                    if caps.missing_core_fields:
                        empty_report.warnings.append(
                            f"TShark 核心字段缺失: {', '.join(caps.missing_core_fields)}")
                    if caps.missing_enhancement_fields:
                        empty_report.warnings.append(
                            f"增强字段缺失（关联精度降低）: {', '.join(caps.missing_enhancement_fields)}")
                    if used_default_rules:
                        empty_report.warnings.append("使用默认分析规则（未找到 access_analysis_rules.json）")
                    self.after(0, lambda g=gen, r=empty_report, ow=open_window, cp=result_cap, dg=expected_decode_gen:
                        self._access_analysis_result(r, g, "", open_window=ow, expected_cap=cp, expected_decode_gen=dg))
                    return

                if not events:
                    if diag is not None:
                        diag.warnings.append(f"信令已提取（{len(raw_rows)} 行）但事件规范化失败")
                        if diag.discarded_first_reason:
                            first_reason = list(diag.discarded_first_reason.values())[0]
                            diag.warnings.append(f"首个失败原因: {first_reason}")
                    empty_report = AnalysisReport()
                    empty_report.extraction_diagnostics = diag
                    self.after(0, lambda g=gen, r=empty_report, ow=open_window, cp=result_cap, dg=expected_decode_gen:
                        self._access_analysis_result(r, g, "", open_window=ow, expected_cap=cp, expected_decode_gen=dg))
                    return

                # 隐私硬要求：写入快照前必须剥离原始 NAS 载荷列
                sanitized_rows = strip_sensitive_nas_columns(raw_rows)
                if gen == self._analysis_generation:
                    self._parsed_snapshot = ParsedCaptureSnapshot(
                        decode_context=decode_ctx,
                        capabilities=caps,
                        raw_signaling_rows=sanitized_rows,
                        signal_events=list(events),
                        discarded_rows=diag.discarded_count if diag else 0,
                        discarded_reasons=dict(diag.discarded_by_reason) if diag else {},
                        extraction_diagnostics=diag,
                        pcap_fingerprint=decode_ctx.pcap_fingerprint,
                        created_at=time.time(),
                        tshark_path=tshark_norm,
                        tshark_version=diag.tshark_version if diag else tshark_ver,
                        tshark_profile_fingerprint=diag.tshark_profile_fingerprint if diag else profile_fp,
                        unpacker_version=diag.unpacker_version if diag else UNPACKER_VERSION,
                        unpack_degraded=bool(diag.unpack_degraded) if diag else False,
                    )

            first_time = events[0].epoch_time if events else None
            last_time = events[-1].epoch_time if events else None
            total_frames = max(e.frame for e in events) if events else 0
            capture = CaptureMetadata(
                pcap_path=cap_path,
                total_frames=total_frames,
                first_frame_time=first_time,
                last_frame_time=last_time,
                capture_duration_s=(last_time - first_time) if last_time and first_time else None,
                pcap_fingerprint=decode_ctx.pcap_fingerprint,
            )

            report = analyze_access(events, capture, config)
            report.extraction_diagnostics = diag
            if used_default_rules:
                default_note = "使用默认分析规则（未找到 access_analysis_rules.json）"
                if diag is not None and default_note not in diag.warnings:
                    diag.warnings.append(default_note)
                if default_note not in report.warnings:
                    report.warnings.append(default_note)

            if not report.attempts:
                if diag is not None:
                    diag.warnings.append(
                        f"已提取 {len(events)} 个信令事件，但未识别到初始注册/"
                        f"Service Request/RRC 建链")
                report.warnings.append(
                    f"已提取 {len(events)} 个信令事件，"
                    f"未识别到支持的接入流程类型。"
                    f"可能是非接入信令（如 XnAP 切换）或纯数据面抓包。")

            if report.total_attempts > 0 and not (diag and getattr(diag, "unpack_degraded", False)):
                try:
                    from access_analysis.backfill_cache import build_backfill_payload, save_backfill_cache
                    cache_key = self._compute_backfill_key(
                        cap_path, tshark_path, decode_ctx=decode_ctx,
                        tshark_ver=getattr(diag, "tshark_version", "") if diag else tshark_ver,
                        profile_fp=getattr(diag, "tshark_profile_fingerprint", "") if diag else profile_fp,
                        unpacker_ver=getattr(diag, "unpacker_version", "") if diag else UNPACKER_VERSION,
                    )
                    if cache_key:
                        save_backfill_cache(cache_key, build_backfill_payload(report))
                except Exception:
                    pass

            self.after(0, lambda g=gen, r=report, ow=open_window, cp=result_cap, dg=expected_decode_gen:
                self._access_analysis_result(r, g, "", open_window=ow, expected_cap=cp, expected_decode_gen=dg))

        except Exception as exc:
            import traceback
            traceback.print_exc()
            self.after(0, lambda g=gen, e=str(exc), ow=open_window, cp=result_cap, dg=expected_decode_gen:
                self._access_analysis_result(None, g, f"分析失败: {e}", open_window=ow, expected_cap=cp, expected_decode_gen=dg))

    def _apply_backfill_payload_to_rows(self, payload: dict) -> float:
        """O(F + R) 将轻量回填载荷（来自共享缓存或 AnalysisReport）回填到主表物理帧行与精确过滤集合。"""
        t0 = time.perf_counter()
        for row in self.rows:
            row["attempt_id"] = ""
            row["c_rnti"] = ""
            row["imsi"] = ""
            row["analysis_marker"] = ""
            row["analysis_text"] = ""
        self._row_attempt_ids = [set() for _ in self.rows]
        self._row_c_rntis = [set() for _ in self.rows]
        self._row_imsis = [set() for _ in self.rows]

        frame_to_rows = self._frame_to_row_indices
        if not frame_to_rows and self.rows:
            frame_to_rows = self._rebuild_frame_index()

        frames_map = payload.get("frames") or {}
        for fn_key, info in frames_map.items():
            try:
                fn = int(fn_key)
            except (ValueError, TypeError):
                continue
            row_indices = frame_to_rows.get(fn)
            if not row_indices:
                continue
            aid_s = info.get("attempt_id", "")
            rnti_s = info.get("c_rnti", "")
            imsi_s = info.get("imsi", "")
            marker = info.get("marker", "")
            text = info.get("text", "")
            aid_set = set(info.get("attempt_ids") or ())
            rnti_set = set(info.get("c_rntis") or ())
            imsi_set = set(info.get("imsis") or ())
            for r_idx in row_indices:
                row = self.rows[r_idx]
                row["attempt_id"] = aid_s
                row["c_rnti"] = rnti_s
                row["imsi"] = imsi_s
                row["analysis_marker"] = marker
                row["analysis_text"] = text
                self._row_attempt_ids[r_idx] = set(aid_set)
                self._row_c_rntis[r_idx] = set(rnti_set)
                self._row_imsis[r_idx] = set(imsi_set)

        self._available_c_rntis = list(payload.get("available_c_rntis") or ())
        self._available_imsis = list(payload.get("available_imsis") or ())
        if hasattr(self, "_crnti_combo"):
            self._crnti_combo.configure(values=("全部",) + tuple(self._available_c_rntis))
        if hasattr(self, "_imsi_combo"):
            self._imsi_combo.configure(values=("全部",) + tuple(self._available_imsis))
        self._backfill_applied = True
        self._last_backfill_ms = (time.perf_counter() - t0) * 1000.0
        return self._last_backfill_ms

    def _apply_report_to_rows(self, report) -> float:
        """O(E + R) 从 report.event_ownership 精确聚合回填到物理帧行（与共享缓存共用统一聚合逻辑）。"""
        from access_analysis.backfill_cache import build_backfill_payload
        return self._apply_backfill_payload_to_rows(build_backfill_payload(report))

    def _access_analysis_result(
        self, report, gen: int, error: str, open_window: bool | None = None,
        expected_cap: str | None = None, expected_decode_gen: int | None = None,
    ):
        """主线程：处理分析结果（try/finally 保证不挂死，写回前校验源路径与代次，后台自动关联默认不弹窗）。"""
        if gen != self._analysis_generation:
            return  # 旧任务结果，丢弃

        should_open = self._analysis_open_window if open_window is None else bool(open_window or self._analysis_open_window)
        try:
            if expected_decode_gen is not None and expected_decode_gen != self._decode_generation:
                return
            if (expected_cap is not None and self._loaded_capture_path
                    and self._norm_cap_path(expected_cap) != self._norm_cap_path(self._loaded_capture_path)):
                return
            if error:
                self._set_status(error)
                return

            if report is None or not report.attempts:
                diag = getattr(report, 'extraction_diagnostics', None) if report else None
                warnings = getattr(report, 'warnings', []) if report else []

                if diag is not None and diag.has_diagnostics:
                    if diag.raw_row_count == 0:
                        msg = "该抓包未观察到 NGAP/F1AP/XnAP 信令"
                    elif diag.all_discarded:
                        msg = (f"信令已提取（{diag.raw_row_count} 行）"
                               f"但事件规范化失败")
                    else:
                        msg = "未识别到支持的接入流程"
                elif warnings:
                    msg = warnings[0]
                else:
                    msg = "未识别到支持的接入流程"

                self._set_status(msg)
                if should_open and diag is not None:
                    try:
                        self._open_access_analysis_window(report)
                    except Exception as exc:
                        import traceback
                        traceback.print_exc()
                        self._set_status(f"{msg}（窗口打开失败：{exc}）")
                return

            self._analysis_report = report
            self._apply_report_to_rows(report)
            self._refresh_table_display()

            if should_open:
                status_parts = [
                    f"接入分析完成：{report.total_attempts} 次尝试",
                    f"成功 {report.success_count}",
                    f"失败 {report.explicit_failure_count}",
                ]
                diag = getattr(report, 'extraction_diagnostics', None)
                if diag is not None and diag.discarded_count > 0:
                    status_parts.append(f"丢弃 {diag.discarded_count} 行")
                if any("使用默认分析规则" in w for w in getattr(report, "warnings", ())):
                    status_parts.append("使用默认分析规则")
                status_parts.append(f"耗时 {report.analysis_time_s:.1f}s")
                self._set_status("，".join(status_parts))

                # 打开结果窗口（独立 try/except，窗口失败不影响分析结果和按钮恢复）
                try:
                    self._open_access_analysis_window(report)
                except Exception as exc:
                    import traceback
                    traceback.print_exc()
                    self._set_status(f"接入结果窗口打开失败：{exc}")
            else:
                self._set_status(
                    f"后台关联完成：{report.total_attempts} 次尝试（成功 {report.success_count}，"
                    f"失败 {report.explicit_failure_count}），已自动投屏 AXX / C-RNTI / IMSI")
        finally:
            self._analysis_done(gen)

    def _analysis_done(self, gen: int):
        """分析完成/取消后恢复按钮状态（幂等：重复调用安全）。"""
        if gen != self._analysis_generation:
            return
        if not self._analysis_running:
            return
        self._analysis_running = False
        self._analysis_open_window = True
        self.access_button.configure(state="normal")
        self.run_button.configure(state="normal")
        self._task_coordinator.notify_analysis_finished()

    def _refresh_table_display(self, select_first: bool = False):
        """统一分批刷新表格：先取消旧批次并递增 _table_refresh_gen，立即启动替代批次，使用 iid=str(orig_idx)。"""
        self._cancel_table_refresh()
        refresh_gen = self._table_refresh_gen

        self.tree.delete(*self.tree.get_children())
        self._inserted_iids.clear()
        indices = self._compute_visible_indices()
        self._visible_indices = indices
        if self._search_keyword:
            self._rebuild_search_matches(self._search_keyword)

        # 配置 tags（深色文字 + 浅色背景，含同帧复合冲突标记）
        self.tree.tag_configure("success", background="#DCFCE7", foreground="#1E293B")
        self.tree.tag_configure("fail", background="#FEE2E2", foreground="#1E293B")
        self.tree.tag_configure("timeout", background="#FEF3C7", foreground="#1E293B")
        self.tree.tag_configure("uncertain", background="#F1F5F9", foreground="#1E293B")
        self.tree.tag_configure("mixed", background="#FED7AA", foreground="#1E293B")

        BATCH_SIZE = 500
        t_start = time.perf_counter()

        def _insert_batch(start: int):
            if refresh_gen != self._table_refresh_gen:
                return  # 旧批次已取消
            self._table_refresh_after_id = None
            end = min(start + BATCH_SIZE, len(indices))
            for i in range(start, end):
                orig_idx = indices[i]
                if orig_idx >= len(self.rows):
                    continue
                row = self.rows[orig_idx]
                vals = tuple(row.get(k, "") for k in (
                    "frame", "time", "protocol", "message",
                    "direction", "src", "dst",
                    "attempt_id", "c_rnti", "imsi", "analysis_text"))
                iid_str = str(orig_idx)
                item = self.tree.insert("", "end", iid=iid_str, values=vals)
                self._inserted_iids.add(iid_str)
                marker = row.get("analysis_marker", "")
                if marker == "mixed_conflict":
                    self.tree.item(item, tags=("mixed",))
                elif marker == "success_terminal":
                    self.tree.item(item, tags=("success",))
                elif marker == "failure_point":
                    self.tree.item(item, tags=("fail",))
                elif marker == "timeout_point":
                    self.tree.item(item, tags=("timeout",))
                elif marker in ("incomplete", "unknown"):
                    self.tree.item(item, tags=("uncertain",))

            if start == 0:
                self._last_refresh_first_batch_ms = (time.perf_counter() - t_start) * 1000.0
                if select_first and indices and self._pending_select_idx is None:
                    first_iid = str(indices[0])
                    self.tree.selection_set(first_iid)
                    self.tree.focus(first_iid)

            if self._pending_select_idx is not None and str(self._pending_select_idx) in self._inserted_iids:
                target_idx = self._pending_select_idx
                self._pending_select_idx = None
                self._locate_main_row(target_idx)

            if end < len(indices):
                self._table_refresh_after_id = self.after(10, lambda e=end: _insert_batch(e))
            else:
                self._last_refresh_total_ms = (time.perf_counter() - t_start) * 1000.0

        _insert_batch(0)

    def _jump_to_frame(self, frame_num: int):
        """在主表中定位到指定帧号：若被过滤隐藏则自动解除冲突过滤，未插完则登记延迟选中。"""
        self.search_var.set("")
        self._search_match_indices = []
        self._search_match_pos = -1
        self._search_keyword = ""

        row_indices = self._frame_to_row_indices.get(frame_num)
        if not row_indices:
            self._rebuild_frame_index()
            row_indices = self._frame_to_row_indices.get(frame_num)
        if not row_indices:
            self._set_status(f"未找到帧 {frame_num}")
            return

        target_idx = row_indices[0]
        need_refresh = False
        if self._filter_attempt_id:
            aid_set = self._row_attempt_ids[target_idx] if target_idx < len(self._row_attempt_ids) else set()
            if self._filter_attempt_id not in aid_set:
                self._filter_attempt_id = None
                need_refresh = True
        target_crnti = self._active_filter_crnti()
        if target_crnti:
            crnti_set = self._row_c_rntis[target_idx] if target_idx < len(self._row_c_rntis) else set()
            if target_crnti not in crnti_set:
                self._filter_crnti_var.set("全部")
                need_refresh = True
        target_imsi = self._active_filter_imsi()
        if target_imsi:
            imsi_set = self._row_imsis[target_idx] if target_idx < len(self._row_imsis) else set()
            if target_imsi not in imsi_set:
                self._filter_imsi_var.set("全部")
                need_refresh = True
        if self._hide_mr_paging_var.get() and self._is_pure_mr_or_paging(self.rows[target_idx]):
            self._hide_mr_paging_var.set(False)
            need_refresh = True

        if need_refresh:
            self._update_filter_bar()
            self._pending_select_idx = target_idx
            self._refresh_table_display(select_first=False)
        else:
            self._locate_main_row(target_idx)
        self._set_status(f"已定位到帧 {frame_num}")

    # ── CSV 导出 ────────────────────────────────────────────

    def export_csv(self):
        if not self.rows:
            messagebox.showinfo("暂无数据", "请先完成抓包分析。")
            return
        default = OUT_DIR / f"{Path(self.capture.get()).stem}_5g_signaling.csv"
        target = filedialog.asksaveasfilename(
            title="导出信令清单",
            initialfile=default.name,
            initialdir=default.parent,
            defaultextension=".csv",
            filetypes=[("CSV 文件", "*.csv")])
        if target:
            has_analysis = (self._analysis_report is not None) or self._backfill_applied
            fieldnames = [
                k for k, v in self.rows[0].items()
                if not isinstance(v, (set, list, dict, tuple))
            ] if self.rows else []
            if not has_analysis:
                fieldnames = [k for k in fieldnames
                              if k not in ("attempt_id", "c_rnti", "imsi", "analysis_marker", "analysis_text")]
            with open(target, "w", newline="", encoding="utf-8-sig") as h:
                writer = csv.DictWriter(h, fieldnames=fieldnames, extrasaction='ignore')
                writer.writeheader()
                writer.writerows(self.rows)
            self._set_status(f"已导出：{target}")


if __name__ == "__main__":
    Decoder().mainloop()
