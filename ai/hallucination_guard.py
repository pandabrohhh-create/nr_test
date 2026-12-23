"""核验文本中显式引用的证据、定位锚点与组边界。"""
import re

from core.schemas import DiagnosisResult, EvidencePack, GuardResult

CITATION = re.compile(r"\[(E\d+)\]")
ANCHORS = {
    "Frame": re.compile(r"(?:Frame|帧号?)\s*#?\s*(\d+)", re.I),
    "Line": re.compile(r"(?:Line\s*#?\s*|(?<![A-Za-z])L)(\d+)|第\s*(\d+)\s*行", re.I),
    "RNTI": re.compile(r"RNTI\s*[\[#:：]?\s*(\d+)", re.I),
}


def _anchors(text):
    for kind, pattern in ANCHORS.items():
        for match in pattern.finditer(text):
            yield kind, int(match[match.lastindex]), match[0]


def _texts(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _texts(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _texts(v)


def verify_diagnosis(pack: EvidencePack, diagnosis: DiagnosisResult) -> GuardResult:
    known = {e.evidence_id for e in pack.evidences}
    groups = {eid: g.group_id for g in pack.groups for eid in g.evidence_ids}
    allowed = set()
    for e in pack.evidences:
        allowed.update((k, n) for k, n, _ in _anchors(e.summary))
        for key, value in e.refs.items():
            kind = {"frames": "Frame", "frame": "Frame", "lines": "Line", "line": "Line",
                    "last_line": "Line", "first_line": "Line", "rnti": "RNTI", "du_rnti": "RNTI"}.get(key)
            if kind:
                for n in value if isinstance(value, (list, tuple)) else [value]:
                    if str(n).isdigit():
                        allowed.add((kind, int(n)))
    warnings, ghosts, cited = [], [], set()
    for i, finding in enumerate(diagnosis.findings, 1):
        ids = finding.get("cited_ids", [])
        if not isinstance(ids, list) or not ids or not all(isinstance(x, str) for x in ids):
            warnings.append(f"结论 {i} 缺少证据引用")
            ids = []
        local = set(ids)
        for text in _texts(finding):
            local.update(CITATION.findall(text))
        cited.update(local)
        if len({groups[x] for x in local if x in groups}) > 1:
            warnings.append(f"结论 {i} 存在跨组污染，引用了不同时间组的证据")
    verdict_ids = set(CITATION.findall(diagnosis.overall_verdict)) if isinstance(diagnosis.overall_verdict, str) else set()
    if len({groups[x] for x in verdict_ids if x in groups}) > 1:
        warnings.append("总体结论存在跨组污染，引用了不同时间组的证据")
    for text in _texts([diagnosis.overall_verdict, diagnosis.findings, diagnosis.next_actions, diagnosis.bug_draft]):
        cited.update(CITATION.findall(text))
        for kind, n, raw in _anchors(text):
            if (kind, n) not in allowed and raw not in ghosts:
                ghosts.append(raw)
    invalid = sorted(cited - known)
    return GuardResult(not (invalid or ghosts or warnings), invalid, ghosts, warnings)
