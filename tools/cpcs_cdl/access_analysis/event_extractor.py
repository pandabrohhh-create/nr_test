"""
access_analysis/event_extractor.py —— TShark 轻量字段 -> SignalEvent 规范化器

从 TShark -T fields 输出中提取包括 F1AP UE ID、NGAP UE ID、RRC 标识、
NAS 消息类型和 SCTP 流在内的完整关联字段，生成稳定的 SignalEvent。

所有字段名使用候选键列表，禁止只写一个键名。
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path
from typing import Sequence, Callable

from .models import SignalEvent, ProtocolCause, ExtractionDiagnostics, ExtractionResult


# ═══════════════════════════════════════════════════════════════════
# TShark 字段定义
# ═══════════════════════════════════════════════════════════════════

# 基础字段（主列表现有字段）
_BASE_FIELDS = [
    "frame.number", "frame.time_epoch", "frame.time",
    "_ws.col.protocol", "_ws.col.info",
    "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
    "sctp.srcport", "sctp.dstport",
]

# 核心字段（硬要求）：缺少任何一个 → 无法继续，报告明确错误
_CORE_FIELDS = [
    "frame.number", "frame.time_epoch",
    "_ws.col.protocol", "_ws.col.info",
]

# 增强字段（可降级）：缺少时仍生成可用事件，降低关联置信度
_ENHANCEMENT_FIELDS = [
    "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
    "sctp.srcport", "sctp.dstport",
    "sctp.assoc_index", "sctp.data_sid",
]

# 向后兼容别名
_REQUIRED_FIELDS = _CORE_FIELDS

# 新增关联字段（第 5 节要求）
_CORRELATION_FIELDS = [
    "sctp.assoc_index",
    "sctp.data_sid",
]

# F1AP UE ID 候选键（大小写变体）
_F1_CU_UE_ID_KEYS = [
    "f1ap.GNB_CU_UE_F1AP_ID",
    "f1ap.gNB_CU_UE_F1AP_ID",
    "f1ap.gnb_cu_ue_f1ap_id",
]
_F1_DU_UE_ID_KEYS = [
    "f1ap.GNB_DU_UE_F1AP_ID",
    "f1ap.gNB_DU_UE_F1AP_ID",
    "f1ap.gnb_du_ue_f1ap_id",
]
_F1_C_RNTI_KEYS = ["f1ap.C_RNTI", "f1ap.c_rnti"]
_NAS_SUCI_SCHEME_ID_KEYS = ["nas-5gs.mm.suci.scheme_id", "nas_5gs.mm.suci.scheme_id"]
_E212_MCC_KEYS = ["e212.mcc"]
_E212_MNC_KEYS = ["e212.mnc"]
_NAS_SUCI_MSIN_KEYS = ["nas-5gs.mm.suci.msin", "nas_5gs.mm.suci.msin"]
_E212_IMSI_KEYS = ["e212.imsi"]

# NGAP UE ID 候选键
_NGAP_RAN_UE_ID_KEYS = [
    "ngap.RAN_UE_NGAP_ID",
    "ngap.ran_ue_ngap_id",
]
_NGAP_AMF_UE_ID_KEYS = [
    "ngap.AMF_UE_NGAP_ID",
    "ngap.amf_ue_ngap_id",
]

# RRC 标识字段候选键
_RRC_TRANSACTION_ID_KEYS = [
    "nr-rrc.rrc_TransactionIdentifier",
    "nr_rrc.rrc_TransactionIdentifier",
    "nr-rrc.rrc_transaction_identifier",
]
_RRC_INITIAL_UE_ID_KEYS = [
    "nr-rrc.randomValue",
    "nr_rrc.randomValue",
]
_RRC_5G_TMSI_KEYS = [
    "nr-rrc.ng_5G_S_TMSI_Part1",
    "nr_rrc.ng_5G_S_TMSI_Part1",
]

# NGAP Cause 字段
_NGAP_CAUSE_GROUP_KEYS = [
    "ngap.cause.causegroup",
    "ngap.Cause.causegroup",
]
_NGAP_CAUSE_VALUE_KEYS = [
    "ngap.cause.causevalue",
    "ngap.Cause.causevalue",
]

# F1AP Cause 字段
_F1AP_CAUSE_GROUP_KEYS = [
    "f1ap.cause.causegroup",
    "f1ap.Cause.causegroup",
]
_F1AP_CAUSE_VALUE_KEYS = [
    "f1ap.cause.causevalue",
    "f1ap.Cause.causevalue",
]

# NAS 字段
_NAS_MM_TYPE_KEYS = [
    "nas-5gs.mm.message_type",
    "nas_5gs.mm.message_type",
]
_NAS_SM_TYPE_KEYS = [
    "nas-5gs.sm.message_type",
    "nas_5gs.sm.message_type",
]
_NAS_5G_TMSI_KEYS = [
    "nas-5gs.5g_tmsi",
    "nas_5gs.5g_tmsi",
]
_NAS_5GMM_CAUSE_KEYS = [
    "nas-5gs.mm.5gmm_cause",
    "nas_5gs.mm.5gmm_cause",
]
_NAS_5GSM_CAUSE_KEYS = [
    "nas-5gs.sm.5gsm_cause",
    "nas_5gs.sm.5gsm_cause",
]

# v12: NAS-5GS PDU Session ID 候选键
_NAS_PDU_SESSION_ID_KEYS = [
    "nas-5gs.sm.pdu_session_id",
    "nas_5gs.sm.pdu_session_id",
    "nas-5gs.pdu_session_id",
    "nas_5gs.pdu_session_id",
    "nas-5gs.sm.pdu_session_identity",
    "nas_5gs.sm.pdu_session_identity",
]

# v12: DNN 候选键
_NAS_DNN_KEYS = [
    "nas-5gs.sm.dnn",
    "nas_5gs.sm.dnn",
    "nas-5gs.dnn",
    "nas_5gs.dnn",
]

# v12: S-NSSAI 候选键
_NAS_SNSSAI_SST_KEYS = [
    "nas-5gs.sm.s_nssai_sst",
    "nas_5gs.sm.s_nssai_sst",
    "nas-5gs.s_nssai.sst",
    "nas_5gs.s_nssai.sst",
]
_NAS_SNSSAI_SD_KEYS = [
    "nas-5gs.sm.s_nssai_sd",
    "nas_5gs.sm.s_nssai_sd",
    "nas-5gs.s_nssai.sd",
    "nas_5gs.s_nssai.sd",
]

# v12: SSC mode 候选键
_NAS_SSC_MODE_KEYS = [
    "nas-5gs.sm.ssc_mode",
    "nas_5gs.sm.ssc_mode",
    "nas-5gs.ssc_mode",
    "nas_5gs.ssc_mode",
]

# v13: NAS 5GSM decoded message name 候选键
_NAS_SM_DECODED_NAME_KEYS = [
    "nas-5gs.sm.message",
    "nas_5gs.sm.message",
]

# v13: PDUSessionResource 相关字段候选键
# v18: 补充实测可用的 ngap.pDUSessionID 和 f1ap.PDUSessionID，
# 保留不同 TShark 版本的兼容字段。
_NGAP_PDU_RESOURCE_SESSION_ID_KEYS = [
    "ngap.pDUSessionID",
    "f1ap.PDUSessionID",
    "ngap.PDUSessionResourceSetupRequest_pduSessionID",
    "ngap.pduSessionResourceSetupRequest_pduSessionID",
    "ngap.pdu_session_id",
]

# v2.1: 多 PDU 根计数与证据驱动桥接字段
_NGAP_PDU_ROOT_KEYS = ["ngap.NGAP_PDU"]
_F1AP_PDU_ROOT_KEYS = ["f1ap.F1AP_PDU"]
_RRC_DEDICATED_NAS_KEYS = ["nr-rrc.dedicatedNAS_Message", "nr_rrc.dedicatedNAS_Message"]
_NGAP_NAS_PDU_KEYS = ["ngap.NAS_PDU", "ngap.nas_pdu"]
_RRC_EST_CAUSE_KEYS = ["nr-rrc.establishmentCause", "nr_rrc.establishmentCause"]
_NGAP_EST_CAUSE_KEYS = ["ngap.RRCEstablishmentCause", "ngap.rrcEstablishmentCause"]
_F1AP_PLMN_KEYS = ["f1ap.pLMN_Identity", "f1ap.PLMN_Identity"]
_F1AP_CELL_ID_KEYS = ["f1ap.nRCellIdentity", "f1ap.NRCellIdentity"]
_NGAP_PLMN_KEYS = ["ngap.pLMNIdentity", "ngap.pLMN_Identity"]
_NGAP_CELL_ID_KEYS = ["ngap.NRCellIdentity", "ngap.nRCellIdentity"]
_SENSITIVE_NAS_COLUMNS = frozenset(_RRC_DEDICATED_NAS_KEYS + _NGAP_NAS_PDU_KEYS)


def compute_nas_payload_digest(raw_hex: str | None) -> str | None:
    """规范化十六进制 NAS 载荷并仅返回内存 SHA-256 摘要，禁止保留原始字节。"""
    if raw_hex is None or "," in raw_hex:
        return None
    s = raw_hex.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    s = re.sub(r"[\s:-]+", "", s)
    if not s or not re.fullmatch(r"[0-9a-f]+", s):
        return None
    return hashlib.sha256(s.encode("ascii")).hexdigest()


def normalize_establishment_cause(val: str | None) -> str | None:
    """归一化 RRC/NGAP 建立原因编码，空值或冲突多值返回 None。"""
    if val is None:
        return None
    parts = [p.strip() for p in val.split(",") if p.strip()]
    if not parts:
        return None
    uniq = list(dict.fromkeys(parts))
    if len(uniq) != 1:
        return None
    token = uniq[0]
    if re.fullmatch(r"[+-]?\d+", token):
        return str(int(token, 10))
    return token.lower()


def normalize_nr_cgi(plmn: str | None, cell_id: str | None) -> str | None:
    """将 F1AP (5B) 与 NGAP (8B) 左对齐 36-bit NRCellIdentity 及 PLMN 归一化为一致字符串。"""
    if not cell_id:
        return None
    cell_parts = [p.strip() for p in cell_id.split(",") if p.strip()]
    if not cell_parts or len(set(cell_parts)) != 1:
        return None
    c = cell_parts[0].lower()
    if c.startswith("0x"):
        c = c[2:]
    c = re.sub(r"[\s:-]+", "", c)
    if not c or not re.fullmatch(r"[0-9a-f]+", c):
        return None
    if len(c) in (10, 16):
        c = c[:9]
    p_norm = ""
    if plmn:
        plmn_parts = [p.strip() for p in plmn.split(",") if p.strip()]
        if plmn_parts:
            p0 = plmn_parts[0].lower()
            if p0.startswith("0x"):
                p0 = p0[2:]
            p_norm = re.sub(r"[\s:-]+", "", p0)
    return f"{p_norm}:{c}" if p_norm else c


def strip_sensitive_nas_columns(rows: Sequence[dict]) -> list[dict]:
    """剥离原始 NAS 载荷列，防止快照或日志持久化敏感字节。"""
    lower_sensitive = {k.lower() for k in _SENSITIVE_NAS_COLUMNS}
    return [
        {k: v for k, v in row.items() if k.lower() not in lower_sensitive}
        for row in rows
    ]


def get_tshark_profile_fingerprint() -> str:
    """计算当前 Wireshark 用户配置指纹，确保切换 NAS 可见性偏好时快照必然失效。"""
    appdata = os.environ.get("APPDATA")
    candidates = [Path(appdata) / "Wireshark"] if appdata else []
    candidates.append(Path.home() / ".config" / "wireshark")
    entries: list[str] = []
    for base in candidates:
        if not base.is_dir():
            continue
        for rel in ("preferences", "dfilters", "disabled_protos", "enabled_protos"):
            fp = base / rel
            if fp.is_file():
                try:
                    st = fp.stat()
                    entries.append(f"{fp}:{st.st_size}:{int(st.st_mtime_ns)}")
                except OSError:
                    pass
    if not entries:
        return "default"
    return hashlib.sha256("|".join(sorted(entries)).encode("utf-8")).hexdigest()[:16]


def _pick_field(row: dict, candidate_keys: Sequence[str],
                _row_lower: dict | None = None) -> str | None:
    """从 CSV 行字典中用候选键列表查找字段值（大小写不敏感回退）。"""
    for key in candidate_keys:
        val = row.get(key)
        if val and (s := val.strip()):
            return s
    # 大小写不敏感回退
    row_lower = _row_lower if _row_lower is not None else {k.lower(): v for k, v in row.items()}
    for key in candidate_keys:
        val = row_lower.get(key.lower())
        if val and (s := val.strip()):
            return s
    return None


def _pick_int(row: dict, candidate_keys: Sequence[str],
              _row_lower: dict | None = None) -> int | None:
    """安全解析整数字段：显式 0x 前缀用 16 进制，纯十进制用 10 进制，空值或含逗号多值返回 None。"""
    val = _pick_field(row, candidate_keys, _row_lower)
    if val is None or "," in val:
        return None
    s = val.strip()
    if not s:
        return None
    try:
        if s.startswith(("0x", "0X", "-0x", "-0X", "+0x", "+0X")):
            return int(s, 16)
        return int(s, 10)
    except ValueError:
        return None


def _pick_unique_field(row: dict, candidate_keys: Sequence[str],
                       _row_lower: dict | None = None) -> str | None:
    """对可能重复同值的逗号字段去重；同值返回该值，冲突多值返回 None。"""
    val = _pick_field(row, candidate_keys, _row_lower)
    if val is None:
        return None
    if "," not in val:
        return val
    parts = [p.strip() for p in val.split(",") if p.strip()]
    uniq = list(dict.fromkeys(parts))
    return uniq[0] if len(uniq) == 1 else None


# ═══════════════════════════════════════════════════════════════════
# TShark 能力检测
# ═══════════════════════════════════════════════════════════════════

def _build_tshark_fields_set(tshark_path: str) -> set[str]:
    """通过 tshark -G fields 建立当前版本的可用字段集合。

    -G fields 每行格式：
        F\t显示名\t字段名\t类型\t...
    第 1 列是记录类型 'F'，第 3 列才是 display-filter 字段名。
    修正：只取 parts[0] == "F" 的行，并使用 parts[2]。
    """
    try:
        result = subprocess.run(
            [tshark_path, "-G", "fields"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=30,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if result.returncode != 0:
            return set()
        fields = set()
        for line in result.stdout.decode("utf-8", errors="replace").splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and parts[0] == "F" and parts[2]:
                fields.add(parts[2].strip())
        return fields
    except Exception:
        return set()


class TSharkCapabilities:
    """当前 TShark 版本的字段能力表。

    在启动时通过 tshark -G fields 建立，后续提取时忽略不可用字段。
    v5: 按 tshark_path + version 做进程内缓存，单次分析只探测一次。
    """

    _cache: dict[str, "TSharkCapabilities"] = {}

    def __new__(cls, tshark_path: str):
        # v5: 先检查缓存
        cache_key = cls._make_cache_key(tshark_path)
        if cache_key in cls._cache:
            return cls._cache[cache_key]
        instance = super().__new__(cls)
        cls._cache[cache_key] = instance
        return instance

    @classmethod
    def _make_cache_key(cls, tshark_path: str) -> str:
        """生成缓存键：tshark路径 + 版本号。"""
        try:
            import subprocess
            result = subprocess.run(
                [tshark_path, "--version"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=10,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            version_line = result.stdout.decode("utf-8", errors="replace").splitlines()
            version = version_line[0].strip() if version_line else "unknown"
        except Exception:
            version = "unknown"
        return f"{tshark_path}::{version}"

    def __init__(self, tshark_path: str):
        # 如果从缓存返回，__init__ 仍会被调用——跳过已初始化的实例
        if hasattr(self, '_available_fields'):
            return
        self._available_fields = _build_tshark_fields_set(tshark_path)
        self._tshark_path = tshark_path
        self._missing_core: list[str] = []
        self._missing_enhancement: list[str] = []
        self._validate_fields()

    def _validate_fields(self):
        """检查核心字段和增强字段的可用性。"""
        # 核心字段：硬要求
        for field in _CORE_FIELDS:
            if field not in self._available_fields:
                self._missing_core.append(field)
        # 增强字段：可降级，记录缺失但不阻塞
        for field in _ENHANCEMENT_FIELDS:
            if field not in self._available_fields:
                self._missing_enhancement.append(field)

    @property
    def is_ready(self) -> bool:
        """所有核心字段是否可用。增强字段缺失不阻塞。"""
        return len(self._missing_core) == 0

    @property
    def missing_required_fields(self) -> list[str]:
        """返回缺失的核心字段列表。"""
        return list(self._missing_core)

    @property
    def missing_core_fields(self) -> list[str]:
        """返回缺失的核心字段列表。"""
        return list(self._missing_core)

    @property
    def missing_enhancement_fields(self) -> list[str]:
        """返回缺失的增强字段列表（可降级）。"""
        return list(self._missing_enhancement)

    @property
    def degraded(self) -> bool:
        """是否有增强字段缺失（关联置信度降低）。"""
        return len(self._missing_enhancement) > 0

    def has_field(self, candidate_keys: Sequence[str]) -> bool:
        """检查候选字段中是否有任意一个在当前 TShark 版本中可用。"""
        for key in candidate_keys:
            if key in self._available_fields:
                return True
        return False

    def available_candidates(self, candidate_keys: Sequence[str]) -> list[str]:
        """返回候选键中在当前 TShark 版本可用的子集。"""
        return [k for k in candidate_keys if k in self._available_fields]

    @property
    def tshark_path(self) -> str:
        return self._tshark_path

    @property
    def available_fields(self) -> set[str]:
        return self._available_fields


# ═══════════════════════════════════════════════════════════════════
# 字段命令构建
# ═══════════════════════════════════════════════════════════════════

def build_correlation_fields_args(capabilities: TSharkCapabilities) -> list[str]:
    """构建 TShark -e 参数列表（仅包含可用字段）。"""
    all_candidates = (
        _CORRELATION_FIELDS
        + _F1_CU_UE_ID_KEYS
        + _F1_DU_UE_ID_KEYS
        + _NGAP_RAN_UE_ID_KEYS
        + _NGAP_AMF_UE_ID_KEYS
        + _RRC_INITIAL_UE_ID_KEYS
        + _RRC_TRANSACTION_ID_KEYS
        + _RRC_5G_TMSI_KEYS
        + _NAS_MM_TYPE_KEYS
        + _NAS_SM_TYPE_KEYS
        + _NAS_5G_TMSI_KEYS
        + _NAS_5GMM_CAUSE_KEYS
        + _NAS_5GSM_CAUSE_KEYS
        + _NGAP_CAUSE_GROUP_KEYS
        + _NGAP_CAUSE_VALUE_KEYS
        + _F1AP_CAUSE_GROUP_KEYS
        + _F1AP_CAUSE_VALUE_KEYS
        + _NAS_PDU_SESSION_ID_KEYS
        + _NAS_DNN_KEYS
        + _NAS_SNSSAI_SST_KEYS
        + _NAS_SNSSAI_SD_KEYS
        + _NAS_SSC_MODE_KEYS
        + _NAS_SM_DECODED_NAME_KEYS
        + _NGAP_PDU_RESOURCE_SESSION_ID_KEYS
        + _NGAP_PDU_ROOT_KEYS
        + _F1AP_PDU_ROOT_KEYS
        + _RRC_DEDICATED_NAS_KEYS
        + _NGAP_NAS_PDU_KEYS
        + _RRC_EST_CAUSE_KEYS
        + _NGAP_EST_CAUSE_KEYS
        + _F1AP_PLMN_KEYS
        + _F1AP_CELL_ID_KEYS
        + _NGAP_PLMN_KEYS
        + _NGAP_CELL_ID_KEYS
        + _F1_C_RNTI_KEYS
        + _NAS_SUCI_SCHEME_ID_KEYS
        + _E212_MCC_KEYS
        + _E212_MNC_KEYS
        + _NAS_SUCI_MSIN_KEYS
        + _E212_IMSI_KEYS
    )

    args = []
    seen: set[str] = set()
    for field in all_candidates:
        if field in capabilities._available_fields and field not in seen:
            seen.add(field)
            args.extend(["-e", field])
    return args


# ═══════════════════════════════════════════════════════════════════
# TShark 查询（轻量字段）
# ═══════════════════════════════════════════════════════════════════

def query_signaling_events(
    tshark_path: str,
    pcap_path: str,
    decode_rules: list[str] | None = None,
    capabilities: TSharkCapabilities | None = None,
    on_subprocess: Callable[[subprocess.Popen | None], None] | None = None,
    meta_out: dict | None = None,
) -> list[dict]:
    """使用 TShark -T fields 查询所有信令行，返回原始 dict 列表。

    每个 dict 包含基础字段和关联字段。
    若非 0 退出，保留诊断信息并检查字段完整性后才决定是否返回空。

    Args:
        on_subprocess: 可选回调，在 TShark 子进程启动时传入 Popen 句柄，
                       完成/超时后传入 None。用于协调器注册/注销子进程。
    """
    if capabilities is None:
        capabilities = TSharkCapabilities(tshark_path)

    # 检查必需字段可用性
    if not capabilities.is_ready:
        import logging
        logger = logging.getLogger(__name__)
        logger.error(
            "TShark 必需字段缺失: %s。TShark 路径: %s，版本可能不兼容。",
            ", ".join(capabilities.missing_required_fields),
            tshark_path,
        )
        return []

    base_field_args: list[str] = []
    for f in _BASE_FIELDS:
        base_field_args.extend(["-e", f])

    corr_field_args = build_correlation_fields_args(capabilities)

    cmd = [
        tshark_path, "-n",
        "-r", pcap_path,
        "-Y", "ngap or f1ap or xnap",
        "-t", "ad",
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=\t",
    ]
    # 添加 decode-as 规则
    if decode_rules:
        for rule in decode_rules:
            if isinstance(rule, (list, tuple)):
                cmd.extend(rule)
            else:
                cmd.append(rule)

    cmd += base_field_args + corr_field_args

    # P0-4: 使用 Popen + communicate，支持协调器注册子进程句柄
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace",
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )

    # 注册到协调器（若提供回调）
    if on_subprocess is not None:
        on_subprocess(proc)

    stdout_text = ""
    stderr_text = ""
    try:
        stdout_text, stderr_text = proc.communicate(timeout=300)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout_text, stderr_text = proc.communicate()
    finally:
        # 注销
        if on_subprocess is not None:
            on_subprocess(None)

    if proc.returncode != 0:
        import logging
        logger = logging.getLogger(__name__)
        stderr_tail = stderr_text.strip()[-300:] if stderr_text else "(empty)"
        row_hint = max(0, len((stdout_text or "").splitlines()) - 1)
        logger.warning(
            "TShark 非 0 退出 (code=%d, rows=%d)。stderr 摘要: %s",
            proc.returncode, row_hint, stderr_tail,
        )
        if meta_out is not None:
            meta_out["returncode"] = proc.returncode
            meta_out["stderr_tail"] = stderr_tail
        if not stdout_text or not stdout_text.strip():
            return []
    elif meta_out is not None:
        meta_out["returncode"] = 0
        meta_out["stderr_tail"] = (stderr_text or "").strip()[-300:]

    reader = csv.DictReader(io.StringIO(stdout_text), delimiter="\t")
    return list(reader)


# ═══════════════════════════════════════════════════════════════════
# 规范化：dict -> SignalEvent
# ═══════════════════════════════════════════════════════════════════

# 消息类型规范化映射
# 键按长度降序排列，确保最长别名优先匹配。
# 历史错误键（如 rrcestablishmentcomplete）仅作为兼容别名保留，
# 不作为唯一键使用。
_MESSAGE_NORMALIZE_MAP_RAW = [
    # (规范化键, canonical 显示名)
    # 长度降序：长键优先匹配，防止短前缀覆盖完整消息
    ("pdusessionresourcesetupresponse", "PDUSessionResourceSetupResponse"),
    ("pdusessionresourcesetuprequest", "PDUSessionResourceSetupRequest"),
    ("pdu session establishment request", "PDU session establishment request"),
    ("pdu session establishment accept", "PDU session establishment accept"),
    ("pdu session establishment reject", "PDU session establishment reject"),
    ("initialcontextsetupresponse", "InitialContextSetupResponse"),
    ("initialcontextsetupfailure", "InitialContextSetupFailure"),
    ("initialcontextsetuprequest", "InitialContextSetupRequest"),
    ("initialulrrcmessagetransfer", "InitialULRRCMessageTransfer"),
    ("uecontextreleasecomplete", "UEContextReleaseComplete"),
    ("uecontextreleaserequest", "UEContextReleaseRequest"),
    ("uecontextreleasecommand", "UEContextReleaseCommand"),
    ("rrcreestablishmentcomplete", "RRC Reestablishment Complete"),
    ("rrcreestablishmentrequest", "RRC Reestablishment Request"),
    ("rrcsecuritymodecomplete", "RRC Security Mode Complete"),
    ("rrcsecuritymodecommand", "RRC Security Mode Command"),
    ("rrcreconfigurationcomplete", "RRC Reconfiguration Complete"),
    ("uecontextsetupresponse", "UEContextSetupResponse"),
    ("uecontextsetupfailure", "UEContextSetupFailure"),
    ("uecontextsetuprequest", "UEContextSetupRequest"),
    ("deregistration request", "Deregistration request"),
    ("deregistration accept", "Deregistration accept"),
    ("rrcreconfiguration", "RRC Reconfiguration"),
    ("rrcreestablishment", "RRC Reestablishment"),
    ("ulinformationtransfer", "UL Information Transfer"),
    ("dlinformationtransfer", "DL Information Transfer"),
    ("uecapabilityinformation", "UE Capability Information"),
    ("authentication response", "Authentication response"),
    ("authentication request", "Authentication request"),
    ("authentication failure", "Authentication failure"),
    ("authentication reject", "Authentication reject"),
    ("security mode complete", "Security mode complete"),
    ("security mode command", "Security mode command"),
    ("security mode reject", "Security mode reject"),
    ("registration complete", "Registration complete"),
    ("registration request", "Registration request"),
    ("registration accept", "Registration accept"),
    ("registration reject", "Registration reject"),
    ("rrcsetupcomplete", "RRC Setup Complete"),
    ("rrcsetuprequest", "RRC Setup Request"),
    ("measurementreport", "Measurement Report"),
    ("servicerequest", "Service request"),
    ("deregistrationrequest", "Deregistration request"),
    ("deregistrationaccept", "Deregistration accept"),
    ("uecapabilityenquiry", "UE Capability Enquiry"),
    ("service request", "Service request"),
    ("service accept", "Service accept"),
    ("service reject", "Service reject"),
    ("identity request", "Identity request"),
    ("identity response", "Identity response"),
    ("rrcsetup", "RRC Setup"),
    ("rrcreject", "RRC Reject"),
    ("rrcrelease", "RRC Release"),
    ("initialuemessage", "InitialUEMessage"),
    ("dlnastransport", "DownlinkNASTransport"),
    ("ulnastransport", "UplinkNASTransport"),
    ("dlrrcmessagetransfer", "DLRRCMessageTransfer"),
    ("ulrrcmessagetransfer", "ULRRCMessageTransfer"),
    ("uecontextmodificationrequired", "UEContextModificationRequired"),
    ("uecontextmodificationconfirm", "UEContextModificationConfirm"),
    ("uecontextmodificationrefuse", "UEContextModificationRefuse"),
    ("uecontextmodificationresponse", "UEContextModificationResponse"),
    ("5gmm status", "5GMM status"),
]

# 兼容别名 → canonical 显示名（大小写变体、历史错误键等）
_COMPAT_ALIASES: dict[str, str] = {
    # 历史错误键：缺少 "re"（仅作为输入兼容别名）
    "rrcestablishmentcomplete": "RRC Reestablishment Complete",
    # CamelCase 变体
    "rrcreestablishmentcomplete": "RRC Reestablishment Complete",
    "rrcreestablishmentrequest": "RRC Reestablishment Request",
    "pdusessionresourcesetupresponse": "PDUSessionResourceSetupResponse",
    "pdusessionresourcesetuprequest": "PDUSessionResourceSetupRequest",
    "uecontextreleasecomplete": "UEContextReleaseComplete",
    "uecontextreleaserequest": "UEContextReleaseRequest",
    "uecontextreleasecommand": "UEContextReleaseCommand",
    "uecontextmodificationrequired": "UEContextModificationRequired",
    "uecontextmodificationconfirm": "UEContextModificationConfirm",
    "uecontextmodificationrefuse": "UEContextModificationRefuse",
    "uecontextmodificationresponse": "UEContextModificationResponse",
    "initialcontextsetupresponse": "InitialContextSetupResponse",
    "initialcontextsetupfailure": "InitialContextSetupFailure",
    "initialcontextsetuprequest": "InitialContextSetupRequest",
    "initialulrrcmessagetransfer": "InitialULRRCMessageTransfer",
}

# 构建查找 dict：规范化键 → canonical 显示名
# 先添加兼容别名，再添加主映射（主映射覆盖别名以确保 canonical 名称不变）
_MESSAGE_NORMALIZE_MAP: dict[str, str] = {}
for _alias, _canon in _COMPAT_ALIASES.items():
    _MESSAGE_NORMALIZE_MAP[_alias] = _canon
for _key, _display in _MESSAGE_NORMALIZE_MAP_RAW:
    _MESSAGE_NORMALIZE_MAP[_key] = _display

# 匹配键列表：按长度降序排列（最长优先匹配，预规范化避免热路径重复正则）
_MESSAGE_NORMALIZE_KEYS_DESC = sorted(
    _MESSAGE_NORMALIZE_MAP.keys(),
    key=lambda k: len(k),
    reverse=True,
)
_MESSAGE_NORMALIZE_PAIRS_DESC = [
    (re.sub(r"\s+", "", k).lower(), _MESSAGE_NORMALIZE_MAP[k])
    for k in _MESSAGE_NORMALIZE_KEYS_DESC
]


def _normalize(text: str) -> str:
    """移除所有空白并转小写。"""
    return "".join(text.split()).lower()


def _canonicalize_message_types(info: str) -> list[str]:
    """从 Info 文本中提取规范化的消息类型列表（V15 统一入口）。

    规则：
    1. 对 Info 做大小写、空白归一化；
    2. 按别名长度降序匹配（最长优先）；
    3. 先识别完整名称，后抑制其短前缀；
    4. 输出去重后的 canonical message_types；
    5. 无法识别时保留 Info 第一段作为低置信度原文。
    """
    types: list[str] = []
    info_norm = _normalize(info)

    # 按长度降序匹配，保证 "RRC Reestablishment Complete" 在 "RRC Reestablishment" 之前
    for key_norm, display in _MESSAGE_NORMALIZE_PAIRS_DESC:
        if key_norm in info_norm and display not in types:
            types.append(display)

    # 如果什么都没匹配到，返回 Info 的第一段
    if not types:
        types.append(info.split(",")[0].strip()[:80])

    return types


def normalize_c_rnti(raw: str | None) -> str | None:
    """规范化 f1ap.C_RNTI：0x 十六进制转十进制串，纯十进制保留原值，多值冲突返回 None。"""
    if not raw:
        return None
    vals = list(dict.fromkeys(p.strip() for p in str(raw).split(",") if p.strip()))
    if len(vals) != 1:
        return None
    s = vals[0]
    if s.startswith(("0x", "0X")):
        try:
            return str(int(s, 16))
        except ValueError:
            return None
    return s if s.isdigit() else None


def normalize_plaintext_imsi(
    raw_imsi: str | None,
    scheme_id: str | None,
    mcc: str | None,
    mnc: str | None,
    msin: str | None,
) -> str | None:
    """仅提取明文 IMSI：优先纯数字 e212.imsi；否则仅 scheme_id == 0 且 mcc/mnc/msin 均为纯数字时拼接。"""
    def _uniq_digits(v: str | None) -> str | None:
        if not v:
            return None
        parts = list(dict.fromkeys(p.strip() for p in str(v).split(",") if p.strip()))
        return parts[0] if len(parts) == 1 and parts[0].isdigit() else None

    if imsi := _uniq_digits(raw_imsi):
        return imsi
    s_vals = list(dict.fromkeys(p.strip() for p in str(scheme_id or "").split(",") if p.strip()))
    if len(s_vals) != 1:
        return None
    try:
        scheme_val = int(s_vals[0], 16) if s_vals[0].startswith(("0x", "0X")) else int(s_vals[0], 10)
    except ValueError:
        return None
    if scheme_val != 0:
        return None
    d_mcc, d_mnc, d_msin = _uniq_digits(mcc), _uniq_digits(mnc), _uniq_digits(msin)
    return f"{d_mcc}{d_mnc}{d_msin}" if (d_mcc and d_mnc and d_msin) else None


def _extract_message_types(protocol: str, info: str) -> list[str]:
    """从协议和 Info 文本中提取规范化的消息类型列表（委托 _canonicalize_message_types）。"""
    return _canonicalize_message_types(info)


def row_to_signal_event(row: dict, capabilities: TSharkCapabilities | None = None) -> SignalEvent:
    """将 TShark fields 输出的单行 dict 转换为 SignalEvent。"""
    # 基础字段
    frame = int(row.get("frame.number", "0") or "0")
    try:
        epoch = float(row.get("frame.time_epoch", "0") or "0")
    except ValueError:
        epoch = 0.0
    display_time = row.get("frame.time", "")
    protocol = row.get("_ws.col.Protocol", row.get("_ws.col.protocol", ""))
    info = row.get("_ws.col.Info", row.get("_ws.col.info", ""))
    src = row.get("ip.src") or row.get("ipv6.src") or "—"
    dst = row.get("ip.dst") or row.get("ipv6.dst") or "—"

    # 解析协议列表
    protocols = tuple(p.strip() for p in protocol.split("\n") if p.strip())

    # 消息类型
    msg_types = _extract_message_types(protocol, info)
    # 去重子串（"RRCSetup" 被 "RRCSetupComplete" 包含）
    msg_norms = [_normalize(m) for m in msg_types]
    filtered = [
        m for m, m_norm in zip(msg_types, msg_norms)
        if not any(o_norm != m_norm and m_norm in o_norm for o_norm in msg_norms)
    ]
    message_types = tuple(filtered)

    # 预构建单次大小写不敏感字典，避免单行内 ~25 次重复构建
    rl = {k.lower(): v for k, v in row.items()}

    # SCTP 端口
    sctp_src = _pick_int(row, ["sctp.srcport"], rl)
    sctp_dst = _pick_int(row, ["sctp.dstport"], rl)
    assoc_index = _pick_int(row, _CORRELATION_FIELDS[:1], rl)  # sctp.assoc_index
    stream_id = _pick_int(row, _CORRELATION_FIELDS[1:], rl)    # sctp.data_sid

    # F1AP UE ID
    f1_cu = _pick_field(row, _F1_CU_UE_ID_KEYS, rl)
    f1_du = _pick_field(row, _F1_DU_UE_ID_KEYS, rl)

    # NGAP UE ID
    ran_ngap = _pick_field(row, _NGAP_RAN_UE_ID_KEYS, rl)
    amf_ngap = _pick_field(row, _NGAP_AMF_UE_ID_KEYS, rl)

    # RRC ID
    rrc_initial = _pick_field(row, _RRC_INITIAL_UE_ID_KEYS, rl)
    rrc_trans = _pick_field(row, _RRC_TRANSACTION_ID_KEYS, rl)
    rrc_tmsi = _pick_field(row, _RRC_5G_TMSI_KEYS, rl)

    # NAS 字段
    mm_type = _pick_int(row, _NAS_MM_TYPE_KEYS, rl)
    sm_type = _pick_int(row, _NAS_SM_TYPE_KEYS, rl)
    nas_tmsi = _pick_field(row, _NAS_5G_TMSI_KEYS, rl)
    gmm_cause = _pick_int(row, _NAS_5GMM_CAUSE_KEYS, rl)
    gsm_cause = _pick_int(row, _NAS_5GSM_CAUSE_KEYS, rl)

    # v12: PDU Session 字段（重复同值去重，冲突多值返回 None）
    pdu_session_id = _pick_unique_field(row, _NAS_PDU_SESSION_ID_KEYS, rl)
    # v18: 当 NAS Session ID 缺失时回退到 NGAP/F1AP 资源 Session ID
    if pdu_session_id is None:
        pdu_session_id = _pick_unique_field(row, _NGAP_PDU_RESOURCE_SESSION_ID_KEYS, rl)
    dnn = _pick_field(row, _NAS_DNN_KEYS, rl)
    s_nssai_sst = _pick_field(row, _NAS_SNSSAI_SST_KEYS, rl)
    s_nssai_sd = _pick_field(row, _NAS_SNSSAI_SD_KEYS, rl)
    ssc_mode = _pick_field(row, _NAS_SSC_MODE_KEYS, rl)

    # v13: NAS 5GSM decoded message name（降级来源）
    nas_sm_decoded = _pick_field(row, _NAS_SM_DECODED_NAME_KEYS, rl) or ""

    # v2.1: 内存 NAS 载荷摘要、建立原因与 NR-CGI（绝不保留明文 NAS 字节）
    nas_raw = _pick_field(row, _RRC_DEDICATED_NAS_KEYS, rl) or _pick_field(row, _NGAP_NAS_PDU_KEYS, rl)
    nas_digest = compute_nas_payload_digest(nas_raw)
    est_cause = normalize_establishment_cause(
        _pick_field(row, _RRC_EST_CAUSE_KEYS, rl) or _pick_field(row, _NGAP_EST_CAUSE_KEYS, rl))
    nr_cgi = (
        normalize_nr_cgi(_pick_field(row, _F1AP_PLMN_KEYS, rl), _pick_field(row, _F1AP_CELL_ID_KEYS, rl))
        or normalize_nr_cgi(_pick_field(row, _NGAP_PLMN_KEYS, rl), _pick_field(row, _NGAP_CELL_ID_KEYS, rl))
    )
    c_rnti = normalize_c_rnti(_pick_field(row, _F1_C_RNTI_KEYS, rl))
    imsi = normalize_plaintext_imsi(
        _pick_field(row, _E212_IMSI_KEYS, rl),
        _pick_field(row, _NAS_SUCI_SCHEME_ID_KEYS, rl),
        _pick_field(row, _E212_MCC_KEYS, rl),
        _pick_field(row, _E212_MNC_KEYS, rl),
        _pick_field(row, _NAS_SUCI_MSIN_KEYS, rl),
    )

    # NGAP/F1AP Cause 字段
    protocol_causes: list[ProtocolCause] = []
    ngap_cause_group = _pick_field(row, _NGAP_CAUSE_GROUP_KEYS, rl)
    ngap_cause_value = _pick_int(row, _NGAP_CAUSE_VALUE_KEYS, rl)
    if ngap_cause_group is not None:
        protocol_causes.append(ProtocolCause(
            protocol="ngap",
            cause_group=ngap_cause_group,
            cause_value=ngap_cause_value,
            cause_display=f"NGAP {ngap_cause_group} #{ngap_cause_value}" if ngap_cause_value is not None else f"NGAP {ngap_cause_group}",
        ))
    f1ap_cause_group = _pick_field(row, _F1AP_CAUSE_GROUP_KEYS, rl)
    f1ap_cause_value = _pick_int(row, _F1AP_CAUSE_VALUE_KEYS, rl)
    if f1ap_cause_group is not None:
        protocol_causes.append(ProtocolCause(
            protocol="f1ap",
            cause_group=f1ap_cause_group,
            cause_value=f1ap_cause_value,
            cause_display=f"F1AP {f1ap_cause_group} #{f1ap_cause_value}" if f1ap_cause_value is not None else f"F1AP {f1ap_cause_group}",
        ))

    return SignalEvent(
        frame=frame,
        epoch_time=epoch,
        display_time=display_time,
        protocols=protocols,
        message_types=message_types,
        direction="",  # 由上游 direction() 函数填充
        src_ip=src,
        dst_ip=dst,
        sctp_src_port=sctp_src,
        sctp_dst_port=sctp_dst,
        sctp_assoc_index=assoc_index,
        sctp_data_stream_id=stream_id,
        f1_cu_ue_id=f1_cu,
        f1_du_ue_id=f1_du,
        ran_ue_ngap_id=ran_ngap,
        amf_ue_ngap_id=amf_ngap,
        rrc_initial_ue_id=rrc_initial,
        rrc_transaction_id=rrc_trans,
        nas_5g_tmsi=nas_tmsi,
        nas_mm_type=mm_type,
        nas_sm_type=sm_type,
        nas_5gmm_cause=gmm_cause,
        nas_5gsm_cause=gsm_cause,
        pdu_session_id=pdu_session_id,
        dnn=dnn,
        s_nssai_sst=s_nssai_sst,
        s_nssai_sd=s_nssai_sd,
        ssc_mode=ssc_mode,
        nas_sm_decoded_name=nas_sm_decoded,
        protocol_causes=tuple(protocol_causes),
        info=info,
        sub_index=0,
        nas_payload_digest=nas_digest,
        rrc_5g_s_tmsi_part1=rrc_tmsi,
        rrc_establishment_cause=est_cause,
        nr_cgi=nr_cgi,
        unpack_state="single_pdu",
        c_rnti=c_rnti,
        imsi=imsi,
    )


def extract_events(
    rows: list[dict],
    capabilities: TSharkCapabilities | None = None,
    direction_fn=None,
) -> list[SignalEvent]:
    """批量规范化：将 TShark fields 行列表转换为 SignalEvent 列表。

    Args:
        rows: TShark -T fields 输出解析后的 dict 列表
        capabilities: 当前 TShark 能力表
        direction_fn: 可选的 direction(src, dst, protocol, msg) 函数

    Returns:
        SignalEvent 列表（按帧号排序）
    """
    events: list[SignalEvent] = []
    for row in rows:
        event = row_to_signal_event(row, capabilities)
        # 填充方向
        if direction_fn:
            msg = ", ".join(event.message_types)
            src_name, dst_name, arrow = direction_fn(
                ", ".join(event.protocols), msg, event.src_ip, event.dst_ip)
            # P0-1: 使用 with_direction() 统一入口，确保新增字段自动保留
            event = event.with_direction(arrow)
        events.append(event)
    return events


# ═══════════════════════════════════════════════════════════════════
# v10: 带诊断的事件提取
# ═══════════════════════════════════════════════════════════════════

def extract_events_with_diagnostics(
    rows: list[dict],
    capabilities: TSharkCapabilities | None = None,
    direction_fn=None,
) -> tuple[list[SignalEvent], dict[str, int], dict[str, str]]:
    """批量规范化 + 丢弃诊断（v10）。

    与 extract_events 不同，这里：
    - 仅捕获预期的 ValueError/TypeError/KeyError，累积原因
    - 未知异常会传播（不裸吞）
    - 返回 (events, discarded_by_reason, discarded_first_reason)

    Args:
        rows: TShark -T fields 输出解析后的 dict 列表
        capabilities: 当前 TShark 能力表
        direction_fn: 可选的 direction(protocol, msg, src, dst) 函数

    Returns:
        (events, discarded_by_reason, discarded_first_reason) 三元组
    """
    events: list[SignalEvent] = []
    discarded_by_reason: dict[str, int] = {}
    discarded_first_reason: dict[str, str] = {}

    for i, row in enumerate(rows):
        try:
            event = row_to_signal_event(row, capabilities)
        except (ValueError, TypeError, KeyError) as exc:
            # 预期的转换失败：记录原因，继续处理后续行
            reason_key = type(exc).__name__
            frame_num = row.get("frame.number", f"row_{i}")
            discarded_by_reason[reason_key] = discarded_by_reason.get(reason_key, 0) + 1
            if reason_key not in discarded_first_reason:
                discarded_first_reason[reason_key] = (
                    f"帧 {frame_num}: {exc}"[:200]
                )
            continue
        # 其他异常（AttributeError, IndexError 等）不应裸吞，
        # 让上游的 try/except 处理以保留完整 traceback

        # 填充方向
        if direction_fn:
            msg = ", ".join(event.message_types)
            src_name, dst_name, arrow = direction_fn(
                ", ".join(event.protocols), msg, event.src_ip, event.dst_ip)
            # P0-1: 使用 with_direction() 统一入口，确保新增字段自动保留
            event = event.with_direction(arrow)
        events.append(event)

    return events, discarded_by_reason, discarded_first_reason


def detect_multi_pdu_candidates(
    rows: Sequence[dict],
    capabilities: TSharkCapabilities | None = None,
) -> dict[int, int | None]:
    """按 NGAP/F1AP 根总数 >= 2 检测多 PDU 候选帧（覆盖同帧 F1AP+NGAP 混合帧）。

    若两项 PDU 根字段均不可用，才退化用强 UE ID 或 sctp.data_sid 含逗号作为兼容线索；
    严禁以 nas-5gs.mm.message_type 逗号作为多 PDU 依据。
    """
    has_roots = bool(
        (capabilities and (capabilities.has_field(_NGAP_PDU_ROOT_KEYS) or capabilities.has_field(_F1AP_PDU_ROOT_KEYS)))
        or any(k in row for row in rows for k in _NGAP_PDU_ROOT_KEYS + _F1AP_PDU_ROOT_KEYS)
    )
    candidates: dict[int, int | None] = {}
    for row in rows:
        fn = _pick_int(row, ("frame.number",))
        if fn is None:
            continue
        if has_roots:
            ngap_raw = _pick_field(row, _NGAP_PDU_ROOT_KEYS) or ""
            f1ap_raw = _pick_field(row, _F1AP_PDU_ROOT_KEYS) or ""
            total = (len([x for x in ngap_raw.split(",") if x.strip()])
                     + len([x for x in f1ap_raw.split(",") if x.strip()]))
            if total >= 2:
                candidates[fn] = total
        else:
            heuristic_keys = (_F1_CU_UE_ID_KEYS + _F1_DU_UE_ID_KEYS
                              + _NGAP_RAN_UE_ID_KEYS + _NGAP_AMF_UE_ID_KEYS + ["sctp.data_sid"])
            if any("," in (_pick_field(row, [k]) or "") for k in heuristic_keys):
                candidates[fn] = None
    return candidates


def extract_signaling_events_unified(
    tshark_path: str,
    pcap_path: str,
    decode_rules: list | None = None,
    capabilities: TSharkCapabilities | None = None,
    on_subprocess: Callable[[subprocess.Popen | None], None] | None = None,
    direction_fn=None,
) -> ExtractionResult:
    """统一两阶段信令提取入口（原 GUI 与工作台共用）：Pass 1 字段查询 + 按需 Pass 2 多 PDU 拆包。"""
    from .pdu_unpacker import UNPACKER_VERSION, unpack_multi_pdu_frames

    caps = capabilities or TSharkCapabilities(tshark_path)
    rules = list(decode_rules or [])
    warnings: list[str] = []
    if not caps.is_ready:
        diag = build_extraction_diagnostics(tshark_path, caps, rules, 0, 0, {}, {})
        diag.tshark_profile_fingerprint = get_tshark_profile_fingerprint()
        return ExtractionResult([], [], diag, 0, None, [f"TShark 核心字段缺失: {', '.join(caps.missing_core_fields)}"])

    t1 = time.perf_counter()
    p1_meta: dict = {}
    raw_rows = query_signaling_events(
        tshark_path, pcap_path, decode_rules=rules, capabilities=caps,
        on_subprocess=on_subprocess, meta_out=p1_meta,
    )
    pass1_time = time.perf_counter() - t1
    pass1_rc = int(p1_meta.get("returncode", 0))
    if pass1_rc != 0:
        warnings.append(f"Pass 1 TShark 非 0 退出（退出码 {pass1_rc}），已保留已提取帧")

    candidates = detect_multi_pdu_candidates(raw_rows, caps)
    pass1_by_frame = {
        fn: row for row in raw_rows
        if (fn := _pick_int(row, ("frame.number",))) in candidates
    }
    t2 = time.perf_counter()
    unpacked_by_frame: dict[int, list[SignalEvent]] = {}
    failed_frames: set[int] = set()
    pass2_rc: int | None = None
    if candidates:
        unpacked_by_frame, failed_frames, pass2_rc, p2_warns = unpack_multi_pdu_frames(
            tshark_path, pcap_path, candidates, pass1_by_frame,
            decode_rules=rules, on_subprocess=on_subprocess, direction_fn=direction_fn,
        )
        warnings.extend(p2_warns)
    pass2_time = time.perf_counter() - t2

    tn = time.perf_counter()
    events: list[SignalEvent] = []
    discarded_by_reason: dict[str, int] = {}
    discarded_first_reason: dict[str, str] = {}
    for i, row in enumerate(raw_rows):
        fn = _pick_int(row, ("frame.number",))
        if fn is not None and fn in unpacked_by_frame:
            events.extend(unpacked_by_frame[fn])
            continue
        try:
            ev = row_to_signal_event(row, caps)
        except (ValueError, TypeError, KeyError) as exc:
            rk = type(exc).__name__
            discarded_by_reason[rk] = discarded_by_reason.get(rk, 0) + 1
            discarded_first_reason.setdefault(rk, f"帧 {row.get('frame.number', i)}: {exc}"[:200])
            continue
        if direction_fn:
            _, _, arrow = direction_fn(", ".join(ev.protocols), ", ".join(ev.message_types), ev.src_ip, ev.dst_ip)
            ev = ev.with_direction(arrow)
        if fn is not None and fn in failed_frames:
            ev = replace(ev, unpack_state="unpack_failed_mixed")
        events.append(ev)
    norm_time = time.perf_counter() - tn

    diag = build_extraction_diagnostics(
        tshark_path, caps, rules, len(raw_rows), len(events),
        discarded_by_reason, discarded_first_reason, stderr_tail=p1_meta.get("stderr_tail", ""),
    )
    diag.warnings.extend(warnings)
    diag.pass1_returncode = pass1_rc
    diag.pass2_returncode = pass2_rc
    diag.candidate_multi_pdu_frames = len(candidates)
    diag.unpacked_ok_frames = len(unpacked_by_frame)
    diag.unpacked_failed_frames = len(failed_frames)
    diag.unpacked_failed_frame_numbers = sorted(failed_frames)
    diag.unpacker_version = UNPACKER_VERSION
    diag.unpack_degraded = bool(failed_frames)
    diag.tshark_profile_fingerprint = get_tshark_profile_fingerprint()
    diag.pass1_time_s = pass1_time
    diag.pass2_time_s = pass2_time
    diag.normalize_time_s = norm_time
    return ExtractionResult(events, raw_rows, diag, pass1_rc, pass2_rc, warnings)


def build_extraction_diagnostics(
    tshark_path: str,
    capabilities: TSharkCapabilities,
    decode_rules: list[str],
    raw_row_count: int,
    event_count: int,
    discarded_by_reason: dict[str, int],
    discarded_first_reason: dict[str, str],
    command: str = "",
    stderr_tail: str = "",
) -> dict:
    """构建 ExtractionDiagnostics 字典（v10）。

    返回的字典可直接传给 models.ExtractionDiagnostics(**result)。
    """
    from .models import ExtractionDiagnostics

    # 获取 TShark 版本
    tshark_version = ""
    try:
        import subprocess
        result = subprocess.run(
            [tshark_path, "--version"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        version_line = result.stdout.decode("utf-8", errors="replace").splitlines()
        tshark_version = version_line[0].strip() if version_line else "unknown"
    except Exception:
        tshark_version = "unknown"

    return ExtractionDiagnostics(
        tshark_path=tshark_path,
        tshark_version=tshark_version,
        decode_rules=list(decode_rules),
        raw_row_count=raw_row_count,
        event_count=event_count,
        discarded_count=sum(discarded_by_reason.values()),
        discarded_by_reason=dict(discarded_by_reason),
        discarded_first_reason=dict(discarded_first_reason),
        capability_missing=list(capabilities.missing_core_fields),
        capability_degraded=list(capabilities.missing_enhancement_fields),
        command=command,
        stderr_tail=stderr_tail,
    )


# ═══════════════════════════════════════════════════════════════════
# v13: NAS-5GS 协议层检查
# ═══════════════════════════════════════════════════════════════════

_NAS_5GS_PROTOCOL_KEYWORDS = ("nas-5gs", "nas_5gs")


def has_nas_5gs_protocol(event) -> bool:
    """检查 SignalEvent 是否包含 nas-5gs 协议层。

    PDU 证据必须由 nas-5gs 协议层支撑；只有 Info 文本包含 PDU 字样
    但没有 nas-5gs 协议层的帧不能生成 PDU 证据。
    """
    if event is None:
        return False
    protocols = getattr(event, "protocols", ())
    if not protocols:
        return False
    for p in protocols:
        p_lower = p.lower().replace(" ", "").replace("_", "-")
        if "nas-5gs" in p_lower:
            return True
    return False


# ═══════════════════════════════════════════════════════════════════
# v13: NAS 5GSM message type 权威映射
# ═══════════════════════════════════════════════════════════════════

# 标准 NAS 5GSM message type 值
_NAS_SM_REQUEST_VALUES = {0xC1, 193}       # PDU Session Establishment Request
_NAS_SM_ACCEPT_VALUES = {0xC2, 194}        # PDU Session Establishment Accept
_NAS_SM_REJECT_VALUES = {0xC3, 195}        # PDU Session Establishment Reject


def classify_nas_sm_type(nas_sm_type: int | None) -> str | None:
    """将 NAS 5GSM message type 值映射为消息类别。

    Returns:
        "request" / "accept" / "reject" / None
    """
    if nas_sm_type is None:
        return None
    if nas_sm_type in _NAS_SM_REQUEST_VALUES:
        return "request"
    if nas_sm_type in _NAS_SM_ACCEPT_VALUES:
        return "accept"
    if nas_sm_type in _NAS_SM_REJECT_VALUES:
        return "reject"
    return None


def check_nas_sm_type_conflict(nas_sm_type: int | None,
                                decoded_name: str) -> bool:
    """检查 NAS SM type 与已解码消息名是否冲突。

    冲突示例：nas_sm_type=0xC1 (Request) 但 decoded_name 显示为 "Accept"
    """
    if nas_sm_type is None or not decoded_name:
        return False
    expected = classify_nas_sm_type(nas_sm_type)
    if expected is None:
        return False
    decoded_lower = decoded_name.lower().replace(" ", "")
    if "request" in decoded_lower and expected != "request":
        return True
    if "accept" in decoded_lower and expected != "accept":
        return True
    if "reject" in decoded_lower and expected != "reject":
        return True
    return False
