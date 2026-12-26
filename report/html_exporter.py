"""离线单文件诊断看板。动态文本只经 HTML 转义后写入页面。"""
import base64
import html
import re
from collections import Counter
from pathlib import Path

from core.correlator import LOG_NAMES
from core.schemas import DiagnosisResult, EvidencePack, GuardResult, Severity
from core.time_align import to_local_str

SOURCES = {"SIGNALING": "控制面信令", "DU_DEBUG": "DU 调测", "CU_DEBUG": "CU 调测",
           "CU_STATS": "CU 统计", "PHY_FREQOFFSET": "PHY 频偏", "PING": "Ping 时延"}
LEVELS = {"CRITICAL": "严重", "WARN": "警告", "INFO": "提示", "NORMAL": "正常"}
DOMAINS = {"Normal/Expected": "预期行为", "Insufficient_Evidence": "证据不足", "Transport/UPF": "传输与用户面"}
CITATION = re.compile(r"\[(E\d+)\]")
CSS = """
*{box-sizing:border-box}
body{margin:0;background:#F7F9F9;color:#0F1419;font:14.5px/1.55 "Microsoft YaHei UI","Segoe UI",system-ui,sans-serif}
main{max-width:1440px;margin:auto;padding:22px clamp(14px,3vw,48px) 56px;overflow-wrap:anywhere}
h1,h2,h3,p,figure{margin:0}h1{font-size:22px;font-weight:800;letter-spacing:-.4px}h2{font-size:17.5px;font-weight:800}h3{font-size:14.5px;font-weight:700;margin:18px 0 8px}
header,.bar,.meta,.filters,.chips,.cap,.shield{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
header,.bar,.cap{justify-content:space-between}header{margin-bottom:18px;padding:14px 18px;background:#FFFFFF;border:1px solid #E6EBEE;border-radius:18px}
.meta{color:#536471;gap:14px;font-size:13px}
.meta b{font:800 13.5px/1 "Microsoft YaHei UI","Segoe UI",system-ui,sans-serif;border-radius:12px;background:#1D9BF0;color:#FFFFFF;padding:10px 12px;letter-spacing:.4px}
.shield{font:700 13.5px "Microsoft YaHei UI","Segoe UI",system-ui,sans-serif;padding:7px 15px;gap:7px;border-radius:999px;border:1px solid transparent}
.NORMAL{background:rgba(0,186,124,.12);color:#00754F;border-color:rgba(0,186,124,.24)}
.INFO{background:rgba(29,155,240,.10);color:#1A8CD8;border-color:rgba(29,155,240,.22)}
.WARN{background:rgba(245,166,35,.14);color:#9A6206;border-color:rgba(245,166,35,.28)}
.CRITICAL{background:rgba(249,24,128,.10);color:#C4006B;border-color:rgba(249,24,128,.24)}
.badge,.ref{display:inline-flex;align-items:center;font:600 12px/1.6 Consolas,"Microsoft YaHei UI",monospace;font-variant-numeric:tabular-nums;padding:1px 10px;border-radius:999px;border:1px solid transparent}
.alert{margin:12px 0;padding:14px 18px;border-radius:16px;border:1px solid rgba(249,24,128,.28);border-left:4px solid #F91880}
.kpis,.plots{display:grid;gap:14px}.kpis{grid-template-columns:repeat(4,1fr);margin-bottom:16px}
.kpi,.card,figure{background:#FFFFFF;border:1px solid #E6EBEE;border-radius:18px}
.kpi{padding:14px 18px;border-left:4px solid var(--accent);color:#536471;font-size:13px}
.value{color:#0F1419;font-size:24px;font-weight:800;font-variant-numeric:tabular-nums;line-height:1.3;margin-top:5px}
small,.muted,time{font-size:12.5px;color:#536471;font-weight:400;font-variant-numeric:tabular-nums}.value small{margin-left:6px;color:#8B98A5}
.red{color:#C4006B}.amber{color:#9A6206}.green{color:#00754F}
.card{padding:20px 22px;min-width:0}.section{margin:24px 0 11px}.num{font:800 13px Consolas,monospace;font-variant-numeric:tabular-nums;color:#1D9BF0;background:rgba(29,155,240,.10);padding:2px 9px;border-radius:999px;margin-right:8px}
.verdict{border-radius:16px;background:linear-gradient(180deg,#F4FAFF,#FFFFFF 60%);border:1px solid rgba(29,155,240,.22);color:#0F1419;padding:14px 18px;margin-top:13px;font-size:15px;font-weight:600}
.issues{display:flex;flex-direction:column;gap:8px}
.issue{border:1px solid rgba(245,166,35,.26);border-left:4px solid #F5A623;background:rgba(245,166,35,.07);border-radius:14px;padding:10px 14px}
.card>.issue+.issue{margin-top:8px}
.urgent{background:rgba(249,24,128,.06);border-color:rgba(249,24,128,.22);border-left-color:#F91880}
.excluded{background:rgba(0,186,124,.07);border-color:rgba(0,186,124,.22);border-left-color:#00BA7C}
.neutral{background:#F7F9F9;border-color:#E6EBEE;border-left-color:#8B98A5}
.issue .ref{margin-right:4px}
.follow{margin-top:14px;border-radius:16px;background:#F7F9F9;border:1px solid #E6EBEE;padding:12px 16px}
.follow .bar{color:#0F1419}.follow p{margin-top:8px;font-size:13px;color:#0F1419}.follow .badge{margin-right:6px}
.ref{color:#1A8CD8;background:rgba(29,155,240,.10);border-color:rgba(29,155,240,.22);text-decoration:none;white-space:nowrap}
.basis,details small{display:block;color:#536471;margin-top:6px;font-size:12px;white-space:pre-line}
.basis .ref{padding:1px 8px;margin:2px 4px 0 0;background:rgba(29,155,240,.10);color:#1A8CD8;text-decoration:none}
.ref:hover,.ref:focus{color:#FFFFFF;background:#1D9BF0;border-color:#1D9BF0}ul{margin:6px 0;padding-left:20px}li+li{margin-top:6px}
button{border:1px solid #E6EBEE;color:#0F1419;background:#FFFFFF;cursor:pointer;font:600 13px/1.3 "Microsoft YaHei UI","Segoe UI",system-ui,sans-serif;border-radius:999px;padding:7px 14px;transition:background .15s,border-color .15s,color .15s}
button:hover{background:#F0F3F4;border-color:#D6DFE5}button[aria-pressed=true]{background:#1D9BF0;border-color:#1D9BF0;color:#FFFFFF}
.plots{grid-template-columns:repeat(2,minmax(0,1fr))}figure{overflow:hidden}.cap{padding:13px 18px;font-weight:700;border-bottom:1px solid #EFF3F4;background:#FFFFFF}
.plots figure:only-child{grid-column:1/-1}.plots figure:only-child img{height:auto;max-height:580px}
.zoom{display:block;width:100%;padding:6px;border:none;border-radius:0;background:#FFFFFF;cursor:zoom-in}.zoom:hover{background:#F7F9F9}.zoom img{width:100%;height:clamp(225px,22vw,335px);object-fit:contain;display:block}
dialog{max-width:96vw;border:1px solid #E6EBEE;padding:0;border-radius:20px;background:#FFFFFF;color:inherit;overflow:hidden;box-shadow:0 20px 56px rgba(15,20,25,.22)}
dialog::backdrop{background:rgba(15,20,25,.70)}
dialog img{display:block;max-height:82vh;max-width:94vw;object-fit:contain;background:#F7F9F9;padding:8px}
dialog button{font-size:18px;line-height:1;padding:5px 11px}
.group{padding:12px 16px;border:1px solid #E6EBEE;border-left:4px solid #8B98A5;background:#F7F9F9;border-radius:14px}
.joint{border-color:rgba(29,155,240,.24);border-left-color:#1D9BF0;background:rgba(29,155,240,.05)}.group+.group{margin-top:10px}.group p,details{margin-top:6px}
summary{cursor:pointer;font-weight:600;color:#1A8CD8}.filters{gap:7px;margin:12px 0}.filters button{font-size:12.5px}.table{overflow:auto;border:1px solid #E6EBEE;border-radius:14px}
table{width:100%;min-width:860px;border-collapse:collapse;table-layout:fixed;text-align:left;font-size:13px;background:#FFFFFF}
th,td{padding:10px 8px;border-bottom:1px solid #EFF3F4}th{background:#F7F9F9;color:#536471;font-weight:700}
th:nth-child(1){width:5.5%}th:nth-child(2){width:9.5%}th:nth-child(3){width:8.5%}th:nth-child(4){width:12%}th:last-child{width:35%}
td:first-child{font-variant-numeric:tabular-nums}td time{font:12px Consolas,monospace;font-variant-numeric:tabular-nums;white-space:nowrap}tr:hover{background:#F7F9F9}
.chips{flex-wrap:nowrap;gap:5px;overflow-x:auto;scrollbar-width:thin}
.chips span{border-radius:999px;background:#F7F9F9;border:1px solid #E6EBEE;color:#536471;font:12px/1.75 Consolas,"Microsoft YaHei UI",monospace;font-variant-numeric:tabular-nums;white-space:nowrap;padding:0 9px}
.chips .file{min-width:70px;max-width:145px;overflow:hidden;text-overflow:ellipsis;direction:rtl;text-align:left}
.flash{animation:focusRow 2.2s ease-out}@keyframes focusRow{0%,45%{background:rgba(245,166,35,.26)}100%{background:transparent}}
@media(max-width:1000px){.kpis{grid-template-columns:1fr 1fr}.card{padding:16px}}
@media(max-width:740px){.plots{grid-template-columns:1fr}.meta{gap:8px}.kpis{gap:8px}.value{font-size:20px}.kpi{padding:12px}.zoom img{height:auto}}
@media print{button:not(.zoom),dialog,.cap small{display:none}.table{overflow:visible}table{min-width:0;font-size:10px}
.chips{flex-wrap:wrap;overflow:visible}figure,tr,.issue{break-inside:avoid}body{background:#FFFFFF;print-color-adjust:exact}}
"""

SCRIPT = """
const box = document.querySelector('dialog');
document.querySelectorAll('.zoom').forEach(btn => btn.onclick = () => {
  box.querySelector('strong').textContent = btn.firstElementChild.alt;
  box.querySelector('img').src = btn.firstElementChild.src;
  box.showModal();
});
box.onclick = e => { if (e.target === box || e.target.closest('button')) box.close(); };
const buttons = document.querySelectorAll('[data-filter]');
const rows = document.querySelectorAll('tbody tr');
function filter(value) {
  buttons.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.filter === value)));
  let total = 0;
  rows.forEach(row => {
    row.hidden = !(value === 'all' || (value === 'alerts' && row.dataset.alert === '1') || row.dataset.source === value);
    if (!row.hidden) total++;
  });
  document.querySelector('#visible').textContent = '显示 ' + total + ' 条';
}
buttons.forEach(b => b.onclick = () => filter(b.dataset.filter));
filter('alerts');
document.querySelectorAll('a.ref').forEach(a => a.onclick = e => {
  e.preventDefault();
  const row = document.getElementById(a.hash.slice(1));
  if (!row) return;
  if (row.hidden) filter('all');
  row.scrollIntoView({behavior:'smooth', block:'center'});
  row.classList.remove('flash'); void row.offsetWidth; row.classList.add('flash');
});
"""


def _esc(value):
    return html.escape(str(value), quote=True)


def _refs(text):
    return CITATION.sub(r'<a class="ref" href="#\1">[\1]</a>', _esc(text))


def _list(items):
    return "<ul>" + "".join(f"<li>{_esc(readable(i))}{_basis(CITATION.findall(i))}</li>" for i in items) + "</ul>" if items else ""


def _badge(value):
    style = value if value in Severity.__members__ else "INFO"
    return f'<span class="badge {_esc(style)}">{_esc(LEVELS.get(value, value))}</span>'


def _guard(guard):
    if guard.passed:
        return ""
    messages = []
    for label, items in (("无效证据编号", guard.invalid_evidence_ids), ("幽灵参考点", guard.ghost_refs),
                         ("校验警告", guard.warnings)):
        if items:
            messages.append(label + " · " + "、".join(items))
    return '<div class="alert CRITICAL"><b>门禁未通过，请先核验以下内容</b>' + _list(messages) + "</div>"


def shield(pack, diagnosis, guard):
    if diagnosis.mode == "api":
        return ("NORMAL", "核验完成") if guard.passed else ("CRITICAL", "结论需复核")
    if any(r["priority"] == "HIGH" for r in pack.followup_recommendations):
        return "WARN", "日志待补充"
    return "NORMAL", "日志判断充足"


def readable(text):
    text = re.sub(r"【?独立专项】?\s*·?\s*", "参考项", CITATION.sub("", text))
    return (text.replace("保护窗", "释放收尾阶段").replace("伴生噪音", "正常报错")
            .replace("噪音", "报错").replace("秒UL", "秒 UL").strip())


def action_text(text):
    return (readable(text).replace("GET_UE_UL_DATA_FAILED", "获取终端上行数据失败")
            .replace("NOT_EXIST_MOD_ID_AND_MSG_ID", "模块和消息标识不匹配"))


def verdict_text(diagnosis):
    text = readable(diagnosis.overall_verdict)
    return DOMAINS.get(text, text)


def _basis(ids):
    if not ids:
        return ""
    links = ", ".join(f'<a href="#{_esc(i)}" class="ref">{_esc(i)}</a>' for i in ids if re.fullmatch(r"E\d+", i))
    return f'<small class="basis">依据：{links}</small>' if links else ""


def finding_rows(diagnosis, evidence):
    logs = {}
    for e in evidence.values():
        if e.category == "log_error_group" and e.severity in (Severity.WARN, Severity.CRITICAL):
            logs.setdefault(e.source.value, []).append(e)
    for f in diagnosis.findings:
        ids = list(dict.fromkeys(f["cited_ids"] + CITATION.findall(f["detail"])))
        linked = [evidence[i] for i in ids if i in evidence]
        if linked and all(e.category in ("log_error_group", "post_release_guard_noise") for e in linked):
            continue
        text = readable(f["detail"]) or readable(f["title"])
        # 单个终端的结论可能同时引用整份 DU 日志的 DTX 合计。
        for e in linked:
            total = e.metrics.get("post_dtx_dl")
            if e.category == "post_release_guard_noise" and total and "合计" not in text:
                text = text.replace(f"{total} 条下行未反馈", f"全程合计 {total} 条下行未反馈")
        # 模型可能把信令统计和 CU 调测混写。同类日志只在下方汇总一次。
        grouped = [e for e in linked if e.category == "log_error_group" and e.source.value in logs]
        if grouped:
            tags = [e.metrics.get("event_tag") for e in grouped if e.metrics.get("event_tag")]
            text = "".join(s for s in re.split(r"(?<=。)", text) if not any(t in s for t in tags))
            ids = [i for i in ids if evidence.get(i) not in grouped]
            if not text.strip():
                continue
        levels = {e.severity for e in linked if e not in grouped}
        if levels & {Severity.WARN, Severity.CRITICAL}:
            style = "urgent" if Severity.CRITICAL in levels else "warning"
        elif linked and (any(e.metrics.get("expected_release") for e in linked)
                         or any(word in text for word in ("正常释放", "释放原因符合预期", "已排除", "非空口掉线"))):
            style = "excluded"
        else:
            style = "neutral"
        yield style, ids, text, ""
    for source, rows in logs.items():
        count = sum(e.event_count for e in rows)
        types = len({e.metrics.get("event_tag") or e.summary for e in rows})
        title = f"{SOURCES[source]}出现 {types} 类告警日志（共 {count} 次）"
        detail = "\n".join(readable(e.summary) for e in rows)
        style = "urgent" if any(e.severity == Severity.CRITICAL for e in rows) else "warning"
        yield style, [e.evidence_id for e in rows], title, detail
    for e in evidence.values():
        if e.category == "post_release_guard_noise":
            yield "excluded", [e.evidence_id], readable(e.summary), ""


def _conclusions(diagnosis, evidence):
    urgent, issues, excluded, other = [], [], [], []
    sections = {"urgent": urgent, "warning": issues, "excluded": excluded, "neutral": other}
    for style, ids, text, detail in finding_rows(diagnosis, evidence):
        note = f'<details><summary>查看日志明细</summary><small>{_esc(detail)}</small></details>' if detail else ""
        sections[style].append(f'<div class="issue {style}">{_esc(text)}{note}{_basis(ids)}</div>')
    cards = "".join(urgent + issues) or "暂无异常结论"
    return (f'<h3>发现的异常问题 · {len(urgent)+len(issues)}</h3><div class="issues">{cards}</div>'
            + '<h3 class="green">已自动排除误报</h3>' + ("".join(excluded) or "暂无排除记录")
            + ("<h3>其他诊断依据</h3>" + "".join(other) if other else ""))


def _followups(pack):
    scenarios = {"access_drop": "接入与掉线定界", "scheduling_traffic": "调度与业务供给分析（无需信令抓包）",
                 "standalone_check": "单模块专项体检", "general": "综合巡检"}
    scene = scenarios.get(pack.inferred_scenario, "综合巡检")
    rows = []
    for item in pack.followup_recommendations:
        priority = item["priority"]
        color, label = {"HIGH": ("WARN", "高优先级"), "MEDIUM": ("INFO", "中优先级"),
                        "OPTIONAL": ("NORMAL", "可选")}[priority]
        target = _esc(LOG_NAMES.get(item["target_source"], item["target_source"]))
        ids = item["trigger_evidence_ids"]
        rows.append(f'<p><span class="badge {color}">{label}</span><span class="badge INFO">{target}</span>'
                    f'{_esc(item["reason"])}{_basis(ids)}</p>')
    body = "".join(rows) or '<p class="green">当前排查维度证据齐备，无需补传</p>'
    return (f'<div class="follow"><div class="bar"><strong>按需补证建议</strong>'
            f'<small>当前场景：{scene}</small></div>{body}</div>')


def _charts(modules):
    for module in modules:
        title = {"DU_DEBUG": "DU 释放前空口指标切片", "PING": "Ping 时延分布与 CDF"}.get(
            module.source.value, SOURCES.get(module.source.value, "专项分析"))
        if module.source.value == "PHY_FREQOFFSET":
            title = f"PHY 频偏分析 ({module.summary_metrics.get('tdd_pattern', '配比未知')})"
        for file in module.chart_paths:
            try:
                data = Path(file).read_bytes()
            except OSError:
                continue
            if data.startswith(b"\x89PNG\r\n\x1a\n"):
                encoded = base64.b64encode(data).decode("ascii")
                yield (f'<figure><figcaption class="cap">{_esc(title)}<small>点击放大 ↗</small></figcaption>'
                       f'<button class="zoom"><img alt="{_esc(title)}" src="data:image/png;base64,{encoded}">'
                       '</button></figure>')


def _group(g, evidence):
    sources = "、".join(SOURCES.get(s, s) for s in g.sources)
    if g.is_joint:
        title = f"联合诊断组（{len(g.sources)} 端联动）"
    else:
        patterns = {evidence[i].metrics.get("tdd_pattern") for i in g.evidence_ids if i in evidence}
        title = f"单独分析：{sources} {' / '.join(sorted(filter(None, patterns)))}（仅供相应时段参考）"
    span = re.sub(r"(T(?=\d\d:))|(?:\.\d+)?\+08:00", lambda m: " " if m[1] else "", g.time_range_local)
    return (f'<div class="group {"joint" if g.is_joint else ""}"><div class="bar"><strong>{_esc(title)}</strong>'
            f'<time>{_esc(span)}</time></div><small>{_esc(sources)} · {len(g.evidence_ids)} 条证据</small>'
            f'{_list(g.rule_preliminary_findings)}</div>')


def anchors(refs, full=False):
    tags = []
    names = {"frames":"帧 #", "rnti":"RNTI ", "lines":"L", "cu_ue_id":"CU UE ", "ue_id":"UE ",
             "sample_range":"采样 ", "peak_sample":"峰值采样 ", "last_line":"末行 ", 
             "du_ue_id":"DU UE ", "ran_ue_ngap_id":"接入网 UE ", "amf_ue_ngap_id":"核心网 UE ",
             "release_seq":"释放序号 ", "release_index":"帧内序号 ", "warn_interval":"警告区间 ", "critical_interval":"严重区间 "}
    for key, prefix in names.items():
        value = refs.get(key)
        if value is not None and (full or len(tags) < 2):
            if isinstance(value, (tuple, list)):
                value = ("~" if key == "sample_range" else ", ").join(map(str, value))
            tags.append(prefix + str(value))
    if full and refs.get("last_file") not in (None, refs.get("file")):
        tags.append(f"末文件 {refs['last_file']}")
    return " · ".join(tags) or "—"


def _anchors(refs):
    chips = []
    if refs.get("file"):
        name = _esc(refs["file"])
        chips.append(f'<span class="file" title="{name}">{name}</span>')
    for part in anchors(refs, True).split(" · "):
        if part != "—":
            chips.append(f'<span>{_esc(part)}</span>')
    return "".join(chips) or "—"


def _row(e, day):
    stamp = e.timestamp_local or (to_local_str(e.timestamp_utc) if e.timestamp_utc else "")
    when = (stamp[11:23].split("+")[0].ljust(12, "0") if "." in stamp else stamp[11:19] + ".000")
    if stamp[:10] != day:
        when = stamp[5:10] + " " + stamp[11:19]
    summary = e.summary
    if e.category == "sdap_inactivity" and e.metrics.get("end_utc"):
        summary = f"SDAP 不活跃指示共 {e.event_count} 次，截至 {to_local_str(e.metrics['end_utc'])[:19]}"
    alert = e.severity in (Severity.CRITICAL, Severity.WARN)
    source = e.source.value
    return (f'<tr id="{_esc(e.evidence_id)}" data-source="{_esc(source)}" data-alert="{int(alert)}"'
            f'{"" if alert else " hidden"}><td><b>{_esc(e.evidence_id)}</b></td>'
            f'<td>{_esc(SOURCES.get(source, source))}</td><td>{_badge(e.severity.value)}</td>'
            f'<td><time>{_esc(when) if stamp else "—"}</time></td><td>{_refs(summary)}</td>'
            f'<td><div class="chips">{_anchors(e.refs)}</div></td></tr>')


def export_html_report(pack: EvidencePack, diagnosis: DiagnosisResult, guard: GuardResult,
                       output_path: str | Path) -> Path:
    d = diagnosis
    items = pack.evidences
    evidence = {e.evidence_id: e for e in items}
    counts = Counter(e.severity for e in items)
    noise = sum(e.metrics.get("count", e.event_count) for e in items if e.category == "post_release_guard_noise")
    joint = sum(g.is_joint for g in pack.groups)
    generated = to_local_str(pack.generated_at)[:19] if pack.generated_at else "—"
    state, status = shield(pack, d, guard)
    label = "GUARD PASS" if guard.passed else "GUARD ALERT"
    mark = "M6 11l3 3 5-6" if state == "NORMAL" else "M10 6v6m0 2v2"
    mode = {"api": "AI 分析", "mock": "离线模式", "prompt_only": "导出脱敏摘要"}.get(d.mode, d.mode)
    charts = "".join(_charts(pack.modules))
    groups = "".join(_group(g, evidence) for g in sorted(pack.groups, key=lambda g: not g.is_joint))
    notes = [f"{SOURCES.get(m.source.value, m.source.value)} · {w}" for m in pack.modules for w in m.warnings]
    filters = "".join(f'<button data-filter="{_esc(s)}">{_esc(SOURCES.get(s,s))}</button>'
                      for s in dict.fromkeys(e.source.value for e in items))
    dates = Counter(to_local_str(e.timestamp_utc)[:10] for e in items if e.timestamp_utc)
    day = dates.most_common(1)[0][0] if dates else ""
    page = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>5G NR 跨源日志诊断报告</title><style>{CSS}</style></head>
<body><main><header><div class="meta"><b>5G NR</b><h1>跨源日志诊断报告</h1>
<span>生成于 {_esc(generated)}</span><span>{_esc(mode)}{(" · " + _esc(d.model)) if d.mode == "api" else ""}</span></div>
<div class="shield {state}" data-check="{label}"><svg width="19" height="21" viewBox="0 0 20 22" aria-hidden="true">
<path d="M10 1L19 5V10Q19 17 10 21Q1 17 1 10V5Z" fill="currentColor"/>
<path d="{mark}" fill="none" stroke="white" stroke-width="2"/></svg>{status}</div></header>
{_guard(guard)}
<div class="kpis">
<div class="kpi" style="--accent:#1D9BF0">优先排查方向<div class="value">{_esc(DOMAINS.get(d.root_cause_domain, d.root_cause_domain))}</div></div>
<div class="kpi" style="--accent:#F91880">异常告警数<div class="value">
<span class="red">{counts[Severity.CRITICAL]}</span><small>严重</small>　<span class="amber">{counts[Severity.WARN]}</span><small>警告</small></div></div>
<div class="kpi" style="--accent:#00BA7C">已忽略的收尾报错<div class="value green">{noise}<small>条 · 释放后</small></div></div>
<div class="kpi" style="--accent:#7856FF">跨时段分组<div class="value">{joint}<small>联合</small>　{len(pack.groups)-joint}<small>单独分析</small></div></div>
</div>
<section class="card"><div class="bar"><h2>诊断结论</h2><small>置信度 {_esc(d.confidence)}</small></div>
<p class="verdict">{_esc(verdict_text(d))}{_basis(CITATION.findall(d.overall_verdict))}</p>{_followups(pack)}{_conclusions(d,evidence)}
<h3>下一步排查建议</h3>{_list([action_text(a) for a in d.next_actions]) or "暂无建议"}</section>
<h2 class="section"><span class="num">01</span>专项可视化图表</h2>
<section class="plots">{charts or '<p>暂无可用图表</p>'}</section>
<dialog aria-label="放大图表"><div class="cap"><strong></strong><button aria-label="关闭">×</button></div><img alt="放大图表"></dialog>
<h2 class="section"><span class="num">02</span>跨源关联分组 <small>UTC+8</small></h2>
<section class="card">{groups}{f'<details><summary>解析提示（{len(notes)}）</summary>{_list(notes)}</details>' if notes else ''}</section>
<h2 class="section"><span class="num">03</span>可溯源证据底账</h2>
<section class="card"><div class="bar"><small>本地时间 · {_esc(day)} UTC+8 · 跨日记录另标日期</small>
<small id="visible" aria-live="polite"></small></div>
<div class="filters"><button data-filter="alerts" aria-pressed="true">仅看异常（严重 / 警告）</button>
<button data-filter="all">全部证据 ({len(items)})</button>{filters}</div>
<div class="table"><table><thead><tr><th>编号</th><th>数据源</th><th>严重度</th><th>时间</th><th>事实摘要</th><th>溯源参考点</th></tr></thead>
<tbody>{''.join(_row(e, day) for e in items)}</tbody></table></div></section>
</main><script>{SCRIPT}</script></body></html>"""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(page, encoding="utf-8")
    return path
