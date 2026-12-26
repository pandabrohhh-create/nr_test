"""离线规则诊断、仅导出模式及 OpenAI 兼容 HTTP 客户端。"""
import json
import os
import re
from http.client import HTTPException
from pathlib import Path
from typing import get_args, get_type_hints
from urllib import request
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit

from core.schemas import DiagnosisResult, EvidencePack, Severity, SourceType
from .prompt_builder import build_messages

CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"
DOMAINS = get_args(get_type_hints(DiagnosisResult)["root_cause_domain"])
UNKNOWN = "Insufficient_Evidence"


def load_config(config=None):
    llm = {}
    for name in ("settings.example.json", "settings.local.json"):
        path = CONFIG_DIR / name
        if name == "settings.example.json" or path.is_file():
            llm.update(json.loads(path.read_text(encoding="utf-8-sig")).get("llm", {}))
    dotenv = {}
    path = CONFIG_DIR.parent / ".env"
    if path.is_file():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            key, sep, value = line.strip().partition("=")
            if not sep or key.startswith("#"):
                continue
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            if value.strip():
                dotenv[key.strip()] = value
    overrides = (config or {}).get("llm", config or {})
    key_env = overrides.get("api_key_env") or llm.get("api_key_env") or "QWEN_API_KEY"
    for source in (dotenv, os.environ):
        for key, field in ((key_env, "api_key"), ("QWEN_API_KEY", "api_key"),
                           ("QWEN_BASE_URL", "base_url"), ("QWEN_MODEL", "model")):
            value = source.get(key, "").strip()
            if value:
                llm[field] = value
    llm.update({k: v for k, v in overrides.items() if v is not None and str(v).strip()})
    llm.setdefault("api_key", None)
    return llm


def _offline(pack, mode, model):
    findings = []
    domains = []
    releases = [e for e in pack.evidences if e.source == SourceType.DU_DEBUG and e.category == "ue_release"]
    normal = bool(releases) and all(e.metrics.get("expected_release") for e in releases)
    lookup = {e.evidence_id: e for e in pack.evidences}
    groups = sorted(pack.groups, key=lambda g: not g.is_joint) if mode == "mock" else []
    cohort_info: tuple[str, set[str]] | None = None
    for group in groups:
        rules = group.rule_preliminary_findings
        has_cohort = any("群体汇总：" in r for r in rules)
        used = set()
        label = "联合分析" if group.is_joint else "单项分析"
        rep_samples, rep_ids = [], []
        for rule in rules:
            ids = re.findall(r"\[(E\d+)\]", rule)
            if not ids or not set(ids) <= set(group.evidence_ids):
                continue
            used.update(ids)
            clean_rule = re.sub(r"\[E\d+\]", "", rule).strip()
            if "群体汇总：" in rule:
                if cohort_info is None:
                    cohort_info = (clean_rule, set(group.evidence_ids))
                findings.append(dict(title=f"{label}（群体汇总）", detail=clean_rule, cited_ids=ids))
            elif has_cohort and re.search(r"UE \S+（RNTI \d+）", clean_rule):
                rep_samples.append(clean_rule)
                rep_ids.extend(ids)
            else:
                if not has_cohort:
                    cs = next((lookup[i].metrics.get("causal_summary") for i in ids
                               if lookup[i].metrics.get("causal_summary")), "")
                    if cs and cs not in clean_rule:
                        clean_rule = f"{clean_rule}；上下行因果：{cs}"
                findings.append(dict(title=label, detail=clean_rule, cited_ids=ids))
        if rep_samples:
            findings.append(dict(title=f"{label}（代表样本）", detail="典型代表样本：" + "；".join(rep_samples[:3]),
                                 cited_ids=list(dict.fromkeys(rep_ids))))
        for eid in group.evidence_ids:
            e = lookup[eid]
            reject = e.source == SourceType.SIGNALING and (e.metrics.get("explicit_reject_count", 0) > 0
                     or (e.category == "access_failure" and e.metrics.get("failure_category") == "reject"
                         and e.severity in (Severity.CRITICAL, Severity.WARN)))
            if not reject and e.severity not in (Severity.CRITICAL, Severity.WARN):
                continue
            skip_dup = has_cohort and e.scope == "single_ue" and e.category in ("ue_release", "access_failure")
            if eid not in used and not skip_dup:
                findings.append(dict(title=f"{label} {e.category}", detail=e.summary, cited_ids=[eid]))
            if e.source == SourceType.DU_DEBUG and (e.metrics.get("sustained") or
                    e.category == "scheduler_timeout" or e.severity == Severity.CRITICAL):
                priority, domain = 5, "MAC/DU"
            elif reject:
                priority, domain = 4, "5GC/NAS"
            elif e.source in (SourceType.CU_STATS, SourceType.CU_DEBUG):
                priority, domain = 3, "CU/RRC"
            elif e.source == SourceType.PHY_FREQOFFSET:
                priority, domain = 1, "RF/PHY"
            else:
                priority, domain = 2, UNKNOWN
            domains.append((priority, e.severity == Severity.CRITICAL, domain, eid))

    domain, verdict, confidence = UNKNOWN, "证据不足，暂不定界", 0.0
    severity, action = "INFO", "补充同一时段的可核验记录"
    if mode == "prompt_only":
        verdict, action = "仅导出提示词，未执行推理", "在合规环境中审阅脱敏证据"
    elif normal and not any(p >= 4 for p, *_ in domains):
        verdict = "本次未发现异常空口掉线，终端释放均符合正常流程（主动注销 / 无业务超时释放）。"
        domain, confidence, severity = "Normal/Expected", 0.9, "NORMAL"
        action = "按终端操作时间复核注销和无业务释放，其他告警分开排查。"
    elif domains:
        _, _, domain, eid = max(domains, key=lambda d: d[:2])
        e = lookup[eid]
        severity = e.severity.value
        if e.category == "log_error_group":
            base_verdict = f"{'CU' if domain == 'CU/RRC' else '基站'} 调测出现异常记录，需核对业务影响。"
        elif e.metrics.get("historical_drop_no_late") and not e.metrics.get("sustained") and e.severity != Severity.CRITICAL:
            base_verdict = "存在早期空口突降，但临近释放末段证据不足，需核实是否异常掉线。"
        elif domain == UNKNOWN and releases:
            base_verdict = "释放前存在无线波动，证据不足以认定为持续空口掉线。"
        elif cs := e.metrics.get("causal_summary"):
            rnti = e.refs.get("rnti")
            who = f"RNTI {rnti} " if rnti is not None else ""
            base_verdict = f"存在异常空口掉线，优先排查 {domain}：{who}{cs}"
        else:
            base_verdict = f"建议优先检查：{e.summary}"
        if cohort_info and eid in cohort_info[1]:
            core_txt = cohort_info[0].removeprefix("群体汇总：").split("（明细仅展示前")[0].rstrip("。")
            has_drop = not re.search(r"(?<!\d)0 次空口异常", core_txt) and any(
                (lookup[ge].source == SourceType.DU_DEBUG and (
                    (lookup[ge].category == "ue_release" and not (
                        lookup[ge].metrics.get("historical_drop_no_late")
                        and not lookup[ge].metrics.get("sustained")
                        and lookup[ge].severity != Severity.CRITICAL
                    ) and (lookup[ge].severity in (Severity.CRITICAL, Severity.WARN) or lookup[ge].metrics.get("sustained")))
                    or (lookup[ge].category == "air_interface_drop" and lookup[ge].severity in (Severity.CRITICAL, Severity.WARN))
                )) or (lookup[ge].source == SourceType.SIGNALING and lookup[ge].category == "ue_release"
                       and lookup[ge].severity in (Severity.CRITICAL, Severity.WARN))
                for ge in cohort_info[1]
            )
            verdict = f"存在异常掉线，优先排查 {domain}。{core_txt}。" if has_drop else f"{base_verdict} {core_txt}。"
        else:
            verdict = base_verdict
        confidence = 0.7 if domain != UNKNOWN else 0.0
        action = f"核对 [{eid}] 对应时段的原始记录，分组复查其他告警"
    draft = dict(title=f"{domain} 复核", severity=severity, phenomenon=verdict,
                 evidence_summary=verdict, suspected_owner=domain, repro_and_next=action)
    return DiagnosisResult(mode, model, verdict, domain, confidence, findings, [action], draft)


def _parse_response(content, model):
    decoder = json.JSONDecoder()
    for start in re.finditer(r"\{", content):
        try:
            data, _ = decoder.raw_decode(content, start.start())
        except ValueError:
            continue
        if "overall_verdict" in data:
            break
    else:
        raise ValueError("模型未返回诊断 JSON")
    verdict = data.get("overall_verdict")
    domain = data.get("root_cause_domain")
    confidence = data.get("confidence")
    findings = data.get("findings")
    actions = data.get("next_actions")
    draft = data.get("bug_draft")
    if draft is None:
        draft = {}
    if (not isinstance(verdict, str) or type(confidence) not in (float, int) or not 0 <= confidence <= 1
            or not isinstance(actions, list) or not all(isinstance(a, str) for a in actions)
            or not isinstance(findings, list) or not isinstance(draft, dict)
            or (draft and not all(isinstance(k, str) and isinstance(v, str) for k, v in draft.items()))):
        raise ValueError("诊断字段不符合约定")
    for f in findings:
        if (not isinstance(f, dict) or not isinstance(f.get("title"), str)
                or not isinstance(f.get("detail"), str) or not isinstance(f.get("cited_ids"), list)
                or not all(isinstance(i, str) for i in f["cited_ids"])):
            raise ValueError("结论或证据编号格式错误")
    if domain not in DOMAINS:
        domain, confidence = UNKNOWN, 0.0
        actions.append("模型返回的根因域无效，已回退为证据不足，请人工核对")
    return DiagnosisResult("api", model, verdict, domain, confidence, findings, actions, draft)


class AIError(RuntimeError):
    """仅包含可直接向用户展示的固定错误说明。"""


def diagnose(pack: EvidencePack, mode="mock", config=None, mask_ip=False) -> DiagnosisResult:
    llm = load_config(config)
    model = llm["model"]
    if mode in ("mock", "prompt_only"):
        return _offline(pack, mode, model)
    if mode != "api":
        raise ValueError("不支持的诊断模式")
    if not llm["api_key"]:
        raise AIError("请先在 AI 接口设置中配置密钥")
    url = llm["base_url"].rstrip("/") + "/chat/completions"
    if urlsplit(url).scheme != "https":
        raise AIError("模型接口必须使用 HTTPS")
    payload = dict(model=model, messages=build_messages(pack, mask_ip),
                   temperature=llm["temperature"], max_tokens=2000, enable_thinking=False,
                   response_format={"type": "json_object"})
    for attempt in range(2):
        try:
            req = request.Request(url, data=json.dumps(payload, ensure_ascii=False).encode(),
                                  headers={"Content-Type": "application/json"})
            req.add_unredirected_header("Authorization", "Bearer " + llm["api_key"])
            with request.urlopen(req, timeout=60) as response:
                data = json.load(response)
            choice = data["choices"][0]
            content = choice["message"]["content"]
            result = _parse_response(content, model)
            usage = data.get("usage") or {}
            result.api_meta = {
                "request_id": data.get("id"),
                "response_model": data.get("model"),
                "finish_reason": choice.get("finish_reason"),
                "usage": {k: usage[k] for k in ("prompt_tokens", "completion_tokens", "total_tokens")
                          if k in usage and type(usage[k]) is int},
            }
            if llm["api_key"] in content or llm["api_key"] in json.dumps(result.api_meta, ensure_ascii=False):
                raise AIError("AI 回复含敏感凭据，已停止处理")
            result.raw_response = content
            return result
        except HTTPError as exc:
            code = exc.code
            with exc:
                if code == 400 and not attempt:
                    body = exc.read(8192).decode("utf-8", "replace").lower()
                    if "enable_thinking" in body and re.search(
                            r"unsupported|not supported|not support|unknown|unrecognized|not permitted|not allowed|unexpected|extra inputs|不支持|未知", body):
                        payload.pop("enable_thinking")
                        continue
            if code in (401, 403):
                raise AIError(f"AI 接口鉴权失败（HTTP {code}）") from None
            if code == 404:
                raise AIError("模型名称无效或接口地址错误（HTTP 404）") from None
            if code in (408, 504):
                raise AIError("AI 请求超时") from None
            if code < 500 or attempt:
                raise AIError(f"AI 接口请求失败（HTTP {code}）") from None
        except (OSError, HTTPException) as exc:
            if attempt:
                reason = exc.reason if isinstance(exc, URLError) else exc
                raise AIError("AI 请求超时" if isinstance(reason, TimeoutError) else "无法连接 AI 接口，请检查地址和网络") from None
        except (ValueError, KeyError, IndexError, TypeError):
            if attempt:
                raise AIError("AI 未返回有效 JSON") from None
