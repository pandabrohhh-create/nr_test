"""主诊断异步流程、单活 409、/api/result/latest 契约与 DU 按需出图并发测试。"""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import json
from pathlib import Path
import threading
import time

import pytest

from ai import qwen_client
import cli
from core.correlator import build_evidence_pack
from core.schemas import EvidenceItem, ModuleResult, Severity, SourceType
from web.launcher import shutdown_server, start_server_thread
from web.server import create_server


def _req(port: int, method: str, path: str, *, headers=None, body=None):
    conn = HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        hdrs = dict(headers or {})
        raw = None
        if body is not None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


def _write_multi_ue_du_log(path: Path) -> None:
    lines = [
        "[2026-04-01T10:00:01.000][DBG] rgSCHLvl1TomCrcInd rnti=101 iMcs=12 sinr=18.0 ucAckNack[1] rbNum[10]",
        "[2026-04-01T10:00:01.200][DBG] rgSCHLvl1TomCrcInd rnti=101 iMcs=6 sinr=-2.0 ucAckNack[0] rbNum[10]",
        "[2026-04-01T10:00:01.400][DBG] rgSCHLvl1TomCrcInd rnti=101 iMcs=4 sinr=-4.0 ucAckNack[0] rbNum[10]",
        "[2026-04-01T10:00:01.500][DBG] send_f1ap_ue_rel_req(101:5001)",
        "[2026-04-01T10:00:01.600][DBG] handle_ue_ctx_rel_cmd ueid[101]",
        "[2026-04-01T10:00:02.000][DBG] rgSCHLvl1TomCrcInd rnti=202 iMcs=18 sinr=22.0 ucAckNack[1] rbNum[16]",
        "[2026-04-01T10:00:02.200][DBG] rgSCHLvl1TomCrcInd rnti=202 iMcs=18 sinr=21.5 ucAckNack[1] rbNum[16]",
        "[2026-04-01T10:00:02.500][DBG] send_f1ap_ue_rel_req(202:5002)",
        "[2026-04-01T10:00:02.600][DBG] handle_ue_ctx_rel_cmd ueid[202]",
        "[2026-04-01T10:00:03.000][DBG] rgSCHLvl1TomCrcInd rnti=303 iMcs=20 sinr=24.0 ucAckNack[1] rbNum[20]",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.fixture()
def diag_server(tmp_path):
    run_idx = {"n": 0}
    opened: list[str] = []

    def out_factory():
        run_idx["n"] += 1
        return tmp_path / f"run_{run_idx['n']}"

    srv = create_server(shell_mode="headless", open_local_fn=opened.append, output_dir_factory=out_factory)
    thread = start_server_thread(srv)
    try:
        yield srv, opened
    finally:
        shutdown_server(srv, thread)


def test_classify_dir_and_cu_sniff(diag_server, tmp_path):
    srv, _ = diag_server
    port = srv.server_port
    auth = {"X-Session-Token": srv.state.session_token, "X-CSRF-Token": srv.state.csrf_token}

    (tmp_path / "gnb_du_1.yzb.log").write_text("du\n", encoding="utf-8")
    (tmp_path / "gnb_cu_1.yzb.log").write_text("cu\n", encoding="utf-8")
    (tmp_path / "gnb_cu_1.log").write_text("STATISTICS\n", encoding="utf-8")
    (tmp_path / "sample.pcap").write_bytes(b"\xd4\xc3\xb2\xa1")
    (tmp_path / "phy_log.log").write_text("[phy1] 1\n", encoding="utf-8")

    st, _, raw = _req(port, "POST", "/api/classify-dir", headers=auth, body={"directory": str(tmp_path)})
    assert st == 200
    slots = json.loads(raw)
    assert len(slots["pcap"]) == 1 and len(slots["du"]) == 1
    assert len(slots["cu_debug"]) == 1 and len(slots["cu_stats"]) == 1 and len(slots["phy"]) == 1

    st, _, _ = _req(port, "POST", "/api/classify-dir", headers=auth, body={"directory": str(tmp_path / "nope")})
    assert st == 400

    # CU 内容嗅探分流
    f_dbg = tmp_path / "custom_a.log"
    f_dbg.write_text("[2026-04-01T10:00:00][ERR] hdlUeCloseEvt ue=1\n", encoding="utf-8")
    f_stat = tmp_path / "custom_b.log"
    f_stat.write_text("==== CU STATISTICS ====\n", encoding="utf-8")
    st, _, raw = _req(port, "POST", "/api/classify-cu", headers=auth, body={
        "paths": [str(f_dbg), str(f_stat)]
    })
    assert st == 200
    split = json.loads(raw)
    assert split["cu_debug"] == [str(f_dbg)]
    assert split["cu_stats"] == [str(f_stat)]


def test_diagnose_async_409_result_latest_and_du_on_demand(diag_server, tmp_path, monkeypatch):
    srv, opened = diag_server
    port = srv.server_port
    auth = {"X-Session-Token": srv.state.session_token, "X-CSRF-Token": srv.state.csrf_token}

    # api 模式无密钥返回 400
    cfg_dir = tmp_path / "empty_cfg"
    cfg_dir.mkdir()
    (cfg_dir / "settings.example.json").write_text(json.dumps({
        "llm": {"base_url": "https://example.invalid/v1", "model": "demo"}
    }), encoding="utf-8")
    monkeypatch.setattr(qwen_client, "CONFIG_DIR", cfg_dir)
    for var in ("QWEN_API_KEY", "QWEN_BASE_URL", "QWEN_MODEL"):
        monkeypatch.delenv(var, raising=False)

    du_log = tmp_path / "gnb_du_multi.yzb.log"
    _write_multi_ue_du_log(du_log)

    st, _, _ = _req(port, "POST", "/api/diagnose", headers=auth, body={"mode": "api", "du": [str(du_log)]})
    assert st == 400

    # 验证单活 409 拦截：利用受控门闩卡住第一次诊断
    gate = threading.Event()
    orig_pipeline = cli.run_pipeline

    def gated_pipeline(*args, **kwargs):
        gate.wait(timeout=5.0)
        return orig_pipeline(*args, **kwargs)

    monkeypatch.setattr(cli, "run_pipeline", gated_pipeline)

    st1, _, raw1 = _req(port, "POST", "/api/diagnose", headers=auth, body={
        "mode": "mock", "mask_ip": True, "du": [str(du_log)]
    })
    assert st1 == 202 and json.loads(raw1)["ok"] is True

    st2, _, _ = _req(port, "POST", "/api/diagnose", headers=auth, body={
        "mode": "mock", "du": [str(du_log)]
    })
    assert st2 == 409

    gate.set()
    for _ in range(100):
        st_s, _, raw_s = _req(port, "GET", "/api/session", headers=auth)
        assert st_s == 200
        snap = json.loads(raw_s)["diagnosis"]
        if not snap["running"] and snap["has_result"]:
            break
        time.sleep(0.05)
    assert snap["has_result"] is True and snap["error"] is None

    # 校验 /api/result/latest 全部契约字段
    st, _, raw = _req(port, "GET", "/api/result/latest", headers=auth)
    assert st == 200
    res = json.loads(raw)
    required = {
        "shield_state", "shield_message", "elapsed", "inferred_scenario",
        "root_cause_domain", "overall_verdict", "verdict_citations", "findings",
        "evidences", "groups", "followup_recommendations", "next_actions",
        "failed_modules", "ai_meta", "charts", "signaling_overview", "output_ready",
    }
    assert required <= set(res.keys())
    assert res["output_ready"] is True
    assert res["ai_meta"] == {"request_id": None, "response_model": None, "usage": {}, "raw_response": ""}
    assert set(res["findings"].keys()) == {"anomalies", "excluded", "other"}
    assert len(res["evidences"]) >= 2
    ev0 = res["evidences"][0]
    assert {"id", "source", "source_label", "severity", "severity_label",
            "timestamp_local", "summary", "anchors_short", "anchors_full", "file"} <= set(ev0.keys())
    assert any(rec.get("slot_key") for rec in res["followup_recommendations"])

    # 校验 DU 动态图元数据与按需出图（含并发同路径锁 + 非法 key 拦截）
    du_chart = next(c for c in res["charts"] if c["is_du_dynamic"])
    du_meta = du_chart["du_meta"]
    assert du_meta["counts"]["all"] == 3
    assert du_meta["counts"]["dropped"] >= 1
    assert du_meta["counts"]["normal"] >= 1
    non_default = next(c["key"] for c in du_meta["candidates"] if c["key"] != du_meta["default_key"])

    st_bad, _, _ = _req(port, "GET", "/api/charts/du?key=unknown_999", headers=auth)
    assert st_bad == 404
    st_trav, _, _ = _req(port, "GET", "/api/charts/du?key=../bad", headers=auth)
    assert st_trav == 400

    def fetch_du(_i):
        return _req(port, "GET", f"/api/charts/du?key={non_default.replace('#', '%23')}", headers=auth)

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(fetch_du, range(4)))
    for status, hdrs, png_data in results:
        assert status == 200
        assert hdrs.get("Content-Type") == "image/png"
        assert png_data.startswith(b"\x89PNG\r\n\x1a\n")

    # 校验 /api/open-local 支持 du_chart（含尚未缓存的候选按需渲染后打开，且拦截非法 key/任意路径）
    unrendered = [c["key"] for c in du_meta["candidates"] if c["key"] not in (du_meta["default_key"], non_default)]
    open_key = unrendered[0] if unrendered else non_default
    st_open, _, raw_open = _req(port, "POST", "/api/open-local", headers=auth, body={
        "target": "du_chart", "key": open_key
    })
    assert st_open == 200 and json.loads(raw_open)["target"] == "du_chart"
    opened_png = Path(opened[-1])
    assert opened_png.is_file() and opened_png.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")

    st_open_def, _, _ = _req(port, "POST", "/api/open-local", headers=auth, body={
        "target": "du_chart", "key": du_meta["default_key"]
    })
    assert st_open_def == 200 and Path(opened[-1]).is_file()

    st_bad_key, _, _ = _req(port, "POST", "/api/open-local", headers=auth, body={
        "target": "du_chart", "key": "../evil"
    })
    assert st_bad_key == 400
    st_miss_key, _, _ = _req(port, "POST", "/api/open-local", headers=auth, body={
        "target": "du_chart", "key": "unknown_999"
    })
    assert st_miss_key == 404
    st_arb, _, _ = _req(port, "POST", "/api/open-local", headers=auth, body={
        "target": "du_chart", "key": open_key, "path": str(du_log)
    })
    assert st_arb == 400


def test_signaling_overview_passthrough_without_raw_imsi(tmp_path):
    from web.serializer import build_result_payload
    from ai.hallucination_guard import verify_diagnosis

    ev = EvidenceItem("", SourceType.SIGNALING, Severity.INFO, "access_summary", None, None, "信令汇总")
    sig_mod = ModuleResult(
        SourceType.SIGNALING, "demo.pcap",
        evidences=[ev],
        summary_metrics={
            "total_frames": 100, "key_frames": 40, "sub_event_count": 120,
            "total_attempts": 10, "success_count": 9, "failure_total": 1,
            "reliable_failure_total": 1, "unclassified_count": 0,
            "pdu_established": 9, "pdu_rejected": 0, "release_count": 2,
            "explicit_reject_count": 0, "rrc_setup_req": 10, "reg_accept": 9,
            "pdu_accept": 9, "deregister_req": 2, "unpacked_ok_frames": 5,
            "unpacked_failed_frames": 0, "reliability_status": "exact",
            "concurrent_packing_detected": False,
            "release_causes": {"Nas=deregister": 2},
            "failure_subtypes": {"timeout": 1},
            "reliable_failure_subtypes": {"timeout": 1},
            "imsi_stats": {"total_unique": 9, "success_unique": 9},
            "attempt_identity_by_crnti": {"123": ["460001234567890"]},
        },
    )
    pack = build_evidence_pack([sig_mod])
    diag = qwen_client.diagnose(pack, mode="mock")
    guard = verify_diagnosis(pack, diag)
    (tmp_path / "report.html").write_text("<html></html>", encoding="utf-8")
    payload, _ = build_result_payload(pack, diag, guard, tmp_path, 0.25, lambda p, o: "c1")
    ov = payload["signaling_overview"]
    assert ov["total_attempts"] == 10 and ov["success_count"] == 9
    assert ov["imsi_stats"]["success_unique"] == 9
    assert "460001234567890" not in json.dumps(payload, ensure_ascii=False)


def test_pipeline_progress_callback_monotonic_and_api_passthrough(diag_server, tmp_path):
    srv, _ = diag_server
    port = srv.server_port
    auth = {"X-Session-Token": srv.state.session_token, "X-CSRF-Token": srv.state.csrf_token}

    du_log = tmp_path / "gnb_du_prog.yzb.log"
    _write_multi_ue_du_log(du_log)

    # 1) 直接测试 cli.run_pipeline 的 4 步 progress_callback 严格单调 0 -> 100
    events = []
    cli.run_pipeline(du=[du_log], mode="mock", out=tmp_path / "direct_out", progress_callback=events.append)
    assert len(events) >= 8
    pcts = [e["pct"] for e in events]
    assert pcts == sorted(pcts) and pcts[0] > 0 and pcts[-1] == 100
    done_steps = {e["step_key"]: e for e in events if e["step_status"] == "done"}
    assert set(done_steps.keys()) == {"parse", "correlate", "reason", "verify"}
    assert all(isinstance(e["step_elapsed"], float) and e["step_elapsed"] >= 0 for e in done_steps.values())

    # 2) 验证经 /api/diagnose -> SSE task_progress -> /api/result/latest & /api/session 透传 pipeline_steps
    before_id = srv.state.sse.publish("marker", {})
    st_d, _, _ = _req(port, "POST", "/api/diagnose", headers=auth, body={"mode": "mock", "du": [str(du_log)]})
    assert st_d == 202
    for _ in range(100):
        _, _, raw_s = _req(port, "GET", "/api/session", headers=auth)
        diag_snap = json.loads(raw_s)["diagnosis"]
        if not diag_snap["running"] and diag_snap["has_result"]:
            break
        time.sleep(0.05)

    assert diag_snap["progress_pct"] == 100
    assert len(diag_snap["pipeline_steps"]) == 4
    assert all(s["status"] == "done" and s["elapsed"] is not None and len(s["items"]) >= 1 for s in diag_snap["pipeline_steps"])

    st_r, _, raw_r = _req(port, "GET", "/api/result/latest", headers=auth)
    assert st_r == 200
    latest = json.loads(raw_r)
    assert [s["key"] for s in latest["pipeline_steps"]] == ["parse", "correlate", "reason", "verify"]
    assert all(s["status"] == "done" for s in latest["pipeline_steps"])

    # 验证 SSE 历史中收到包含 pct 与 steps 的 task_progress 事件
    sub, replay = srv.state.sse.subscribe(before_id)
    srv.state.sse.unsubscribe(sub)
    progress_frames = [f.decode("utf-8") for f in replay if "event: task_progress" in f.decode("utf-8")]
    assert len(progress_frames) >= 4
    assert any('"pct": 100' in f and '"steps":' in f for f in progress_frames)
