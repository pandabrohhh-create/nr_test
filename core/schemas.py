"""工作台数据契约。"""
import json
import math
from collections import defaultdict
from dataclasses import dataclass, field, fields
from enum import Enum
from pathlib import PurePath
from typing import Any, Literal, TypedDict

import numpy as np


class Severity(str, Enum):
    NORMAL = "NORMAL"
    INFO = "INFO"
    WARN = "WARN"
    CRITICAL = "CRITICAL"


class SourceType(str, Enum):
    SIGNALING = "SIGNALING"
    DU_DEBUG = "DU_DEBUG"
    CU_DEBUG = "CU_DEBUG"
    CU_STATS = "CU_STATS"
    PHY_FREQOFFSET = "PHY_FREQOFFSET"
    PING = "PING"


def _plain(value):
    if isinstance(value, Schema):
        return value.to_dict()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, PurePath):
        return str(value)
    if isinstance(value, np.floating):
        value = float(value)
    if isinstance(value, np.generic):
        return _plain(value.item())
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {str(_plain(k)): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return value


class Schema:
    def to_dict(self):
        return {f.name: _plain(getattr(self, f.name)) for f in fields(self)}

    def to_json(self, indent=2):
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent, allow_nan=False)


@dataclass
class EvidenceItem(Schema):
    evidence_id: str
    source: SourceType
    severity: Severity
    category: str
    timestamp_utc: str | None
    timestamp_local: str | None
    summary: str
    refs: dict[str, Any] = field(default_factory=dict)
    metrics: dict[str, Any] = field(default_factory=dict)
    scope: Literal["single_ue", "cohort_summary", "system"] = "system"
    affected_ue_count: int | None = None
    event_count: int = 1


def _ue_identity(item: EvidenceItem):
    """优先使用 UE 标识，只有 RNTI 可用时保留已知的复用代际。"""
    for key in ("ue_id", "ueid", "cu_ue_id", "du_ue_id", "rnti"):
        value = item.refs.get(key, item.metrics.get(key))
        if value is not None:
            generation = None
            if key == "rnti":
                generation = item.refs.get("release_seq", item.metrics.get("release_seq"))
            return ("ue_id" if key == "ueid" else key, str(value), generation)
    return None


def compact_evidences_by_category(
    items: list[EvidenceItem], max_detail_items: int = 5
) -> list[EvidenceItem]:
    """仅替换超限的单 UE 分组，同级保留输入顺序，汇总编号留给聚合阶段。"""
    if max_detail_items < 0:
        raise ValueError("明细上限不能为负")
    groups = defaultdict(list)
    for item in items:
        if item.scope == "single_ue":
            groups[item.source, item.category].append(item)

    rank = {level: i for i, level in enumerate(Severity)}
    result = []
    emitted = set()
    for item in items:
        key = item.source, item.category
        if item.scope != "single_ue" or len(groups[key]) <= max_detail_items:
            result.append(item)
            continue
        if key in emitted:
            continue
        emitted.add(key)
        ranked = sorted(groups[key], key=lambda e: rank[e.severity], reverse=True)
        result.extend(ranked[:max_detail_items])
        folded = ranked[max_detail_items:]
        count = sum(e.event_count for e in folded)
        identities = {_ue_identity(e) for e in folded}
        # 缺失标识时无法精确去重，避免把事件数误当作 UE 数。
        affected = None if None in identities else len(identities)
        result.append(EvidenceItem(
            evidence_id="", source=item.source, severity=folded[0].severity,
            category=item.category, timestamp_utc=None, timestamp_local=None,
            summary=f"另有 {count} 条同类事件已折叠", scope="cohort_summary",
            affected_ue_count=affected, event_count=count,
        ))
    return result


@dataclass
class ModuleResult(Schema):
    source: SourceType
    file_path: str = ""
    status: Literal["ok", "error"] = "ok"
    time_start_utc: str | None = None
    time_end_utc: str | None = None
    tz_assumed: str = "UTC"
    evidences: list[EvidenceItem] = field(default_factory=list)
    summary_metrics: dict[str, Any] = field(default_factory=dict)
    chart_paths: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    source_files: list[str] = field(default_factory=list)

    def __post_init__(self):
        if self.file_path and not self.source_files:
            self.source_files = [self.file_path]
        elif self.source_files and not self.file_path:
            self.file_path = self.source_files[0]


@dataclass
class CorrelationGroup(Schema):
    group_id: str
    is_joint: bool
    sources: list[str]
    time_range_local: str
    evidence_ids: list[str]
    rule_preliminary_findings: list[str] = field(default_factory=list)


@dataclass
class EvidencePack(Schema):
    generated_at: str
    modules: list[ModuleResult]
    evidences: list[EvidenceItem]
    groups: list[CorrelationGroup]
    prompt_digest: str
    inferred_scenario: str = "general"
    followup_recommendations: list[dict[str, Any]] = field(default_factory=list)


class Finding(TypedDict):
    title: str
    detail: str
    cited_ids: list[str]


class BugDraft(TypedDict):
    title: str
    severity: str
    phenomenon: str
    evidence_summary: str
    suspected_owner: str
    repro_and_next: str


@dataclass
class DiagnosisResult(Schema):
    mode: Literal["api", "mock", "prompt_only"]
    model: str
    overall_verdict: str
    root_cause_domain: Literal["RF/PHY", "MAC/DU", "CU/RRC", "5GC/NAS", "Transport/UPF",
                               "Normal/Expected", "Insufficient_Evidence"]
    confidence: float
    findings: list[Finding]
    next_actions: list[str]
    bug_draft: BugDraft
    raw_response: str = ""
    api_meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class GuardResult(Schema):
    passed: bool
    invalid_evidence_ids: list[str] = field(default_factory=list)
    ghost_refs: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
