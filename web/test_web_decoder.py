"""Web 版 5G 信令解码器 /api/decoder/* 鉴权、合成 Mock 与真机样本回归测试。"""
from __future__ import annotations

from http.client import HTTPConnection
import io
import json
from pathlib import Path
import subprocess
import sys
import time
from types import SimpleNamespace
from urllib.parse import urlencode

import pytest

from web import decoder_service, decoder_workers
from web.launcher import shutdown_server, start_server_thread
from web.server import create_server

REAL_PCAP = Path(r"D:\3.0CHANPIN_CESHI\3.2.2\log\AI\1ue\testgnb.pcap")


def _req(port: int, method: str, path: str, *, headers=None, body=None, timeout: float = 15.0):
    conn = HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        hdrs = dict(headers or {})
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
        if raw is not None:
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


@pytest.fixture()
def decoder_server(tmp_path):
    srv = create_server(shell_mode="headless", heartbeat_interval=0.25, static_dir=tmp_path / "no_dist")
    thread = start_server_thread(srv)
    try:
        port = srv.server_port
        yield srv, port, {"X-Session-Token": srv.state.session_token, "X-CSRF-Token": srv.state.csrf_token, "Origin": f"http://127.0.0.1:{port}"}
    finally:
        shutdown_server(srv, thread)


def _get_status(port: int, hdrs: dict[str, str]) -> dict:
    st, _, raw = _req(port, "GET", "/api/decoder/status", headers=hdrs)
    assert st == 200
    return json.loads(raw)


def _wait_status(port: int, hdrs: dict[str, str], pred, timeout: float = 60.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        st_data = _get_status(port, hdrs)
        if pred(st_data): return st_data
        time.sleep(0.1)
    raise AssertionError("等待后台解码/分析完成超时")


def test_decoder_auth_and_csrf_guards(decoder_server):
    srv, port, auth_hdrs = decoder_server
    for method, ep in (
        ("GET", "/api/decoder/status"), ("GET", "/api/decoder/frames"), ("GET", "/api/decoder/locate?frame=1"),
        ("GET", "/api/decoder/frame-detail?frame=1"), ("GET", "/api/decoder/access-analysis"),
        ("POST", "/api/decoder/decode"), ("POST", "/api/decoder/access-analysis"),
        ("POST", "/api/decoder/preheat"), ("POST", "/api/decoder/export-csv"),
    ):
        assert _req(port, method, ep, body={} if method == "POST" else None)[0] == 401, f"{method} {ep} 应返回 401"
    no_csrf, bad_origin = {"X-Session-Token": srv.state.session_token}, {**auth_hdrs, "Origin": "https://evil.example"}
    for ep in ("/api/decoder/decode", "/api/decoder/access-analysis", "/api/decoder/preheat", "/api/decoder/export-csv"):
        assert _req(port, "POST", ep, headers=no_csrf, body={})[0] == 403
        assert _req(port, "POST", ep, headers=bad_origin, body={})[0] == 403


def _build_fake_kernel(tshark_bin: Path):
    """构造无外部 TShark 依赖的纯内存合成内核用于全链路单元测试。"""
    class FakeCtx:
        def __init__(self, cap: str): self.editcap_path, self.decode_rules, self.pcap_fingerprint, self.cap = "", [("sctp.port==38412", "ngap")], "fp_synth_1", cap
        @classmethod
        def create(cls, _tshark: str, cap: str): return cls(cap)
        def decode_args(self): return ["-d", "sctp.port==38412,ngap"]

    class FakeDetailCache:
        pdml_enabled, pdml_calls = True, 0
        def __init__(self, **_kw): pass
        def get_frame_pdml(self, _cap: str, frame: int):
            type(self).pdml_calls += 1
            return f"<pdml frame='{frame}'/>" if self.pdml_enabled else None
        def get_frame_detail(self, _cap: str, frame: int): return json.dumps([{"_source": {"layers": {"ngap": {"frame": frame}}}}])

    class FakeCaps:
        def __init__(self, _tshark: str): self.is_ready, self.missing_required_fields = True, []

    def fake_extract(_tshark, _cap, **_kw):
        evs = [
            SimpleNamespace(frame=1, sub_index=0, epoch_time=100.0, display_time="10:00:00.001", protocols=("f1ap", "nr-rrc"), message_types=("RRCSetupRequest",), direction="UE → gNB", info="RRCSetupRequest"),
            SimpleNamespace(frame=3, sub_index=0, epoch_time=100.25, display_time="10:00:00.250", protocols=("ngap", "nas-5gs"), message_types=("InitialUEMessage", "Registration request"), direction="gNB → 5GC", info="InitialUEMessage Registration request"),
        ]
        diag = SimpleNamespace(tshark_version="TShark 4.2", tshark_profile_fingerprint="pfp", unpacker_version="v2.2", unpack_degraded=False, candidate_multi_pdu_frames=0, unpacked_ok_frames=0, unpacked_failed_frames=0)
        return SimpleNamespace(events=evs, diagnostics=diag)

    def fake_analyze(events, capture, _cfg):
        st1 = SimpleNamespace(stage_name="rrc_setup", status="complete", display_status="complete", completed=True, evidence_frames=[1], missing_messages=[], waiting_for="", notes="")
        reason = SimpleNamespace(rule_id="R_OK", category="success", title="接入成功", fact="已完成初始注册", probable_causes=("流程正常",), confidence=SimpleNamespace(value="high"), evidence_frames=(1, 3))
        att = SimpleNamespace(
            attempt_id="A001", flow_type=SimpleNamespace(value="initial_registration"), ue_key="crnti:4660", c_rnti="4660", imsi="460001234567890",
            correlation_confidence=SimpleNamespace(value="high"), start_frame=1, end_frame=3, start_time=100.0, end_time=100.25,
            outcome=SimpleNamespace(value="success"), lifecycle_state="succeeded", success_evidence_level="STRICT_NAS_VISIBLE",
            current_or_failed_stage="registration_confirm", result="success", failure_category="", failure_subtype="",
            failure_frame=None, failure_time=None, success_terminal_frame=3, access_terminal_frame=3, evidence_frames=[1, 3],
            post_access_observation_frames=[], primary_reason=reason, alternative_reasons=[], stages=[st1],
            associated_events=events, pdu_session=SimpleNamespace(status=SimpleNamespace(value="established")), pdu_sessions=[],
        )
        return SimpleNamespace(
            capture=capture, access_attempts=[att], radio_recovery_events=[], total_attempts=1, success_count=1,
            explicit_failure_count=0, timeout_failure_count=0, incomplete_count=0, unclassified_count=0, ue_terminated_count=0,
            failure_total=0, success_rate=100.0, pdu_established_count=1, pdu_rejected_count=0, pdu_in_progress_count=0,
            pdu_not_observed_count=0, pdu_ambiguous_count=0, pdu_success_rate=100.0, radio_recovery_count=0, recovery_success_count=0,
            recovery_failure_count=0, recovery_incomplete_count=0, failure_reject_count=0, failure_timeout_count=0,
            failure_terminated_count=0, failure_context_release_count=0, failure_protocol_count=0, failure_capture_incomplete_count=0,
            failure_other_count=0, bridge_unresolved_count=0, bridge_ambiguous_count=0, analysis_time_s=0.12, warnings=[], extraction_diagnostics=None,
        )

    def fake_attempt_to_dict(a):
        return {"attempt_id": a.attempt_id, "flow_type": a.flow_type.value, "ue_key": a.ue_key, "c_rnti": a.c_rnti, "imsi": a.imsi,
                "start_frame": a.start_frame, "end_frame": a.end_frame, "outcome": a.outcome.value, "result": a.result,
                "failure_category": a.failure_category, "current_or_failed_stage": a.current_or_failed_stage, "evidence_frames": a.evidence_frames}

    def fake_backfill(_report):
        item = {"attempt_id": "A001", "attempt_ids": ["A001"], "c_rnti": "4660", "c_rntis": ["4660"], "imsi": "460001234567890", "imsis": ["460001234567890"], "marker": "success_terminal", "text": "成功"}
        return {"version": 1, "frames": {"1": dict(item), "3": dict(item)}, "available_c_rntis": ["4660"], "available_imsis": ["460001234567890"], "total_attempts": 1}

    return SimpleNamespace(
        find_tshark=lambda: str(tshark_bin), find_editcap=lambda: "", DecodeContext=FakeCtx,
        pcap_fingerprint=lambda _p: "fp_synth_1", runtime_root=lambda: tshark_bin.parent,
        FrameDetailCache=FakeDetailCache, TSharkCapabilities=FakeCaps, extract_signaling_events_unified=fake_extract,
        get_tshark_profile_fingerprint=lambda: "pfp", analyze_access=fake_analyze,
        AnalysisConfig=lambda: SimpleNamespace(),
        CaptureMetadata=lambda *a: SimpleNamespace(
            pcap_path=a[0], total_frames=a[1], first_frame_time=a[2], last_frame_time=a[3], capture_duration_s=a[4], pcap_fingerprint=a[5],
        ),
        _attempt_to_dict=fake_attempt_to_dict, _recovery_to_dict=lambda r: {"event_id": r.event_id, "outcome": r.outcome.value},
        make_backfill_cache_key=lambda *_a: "synth_key", build_backfill_payload=fake_backfill,
        save_backfill_cache=lambda *_a: None, load_backfill_cache=lambda _k: None, UNPACKER_VERSION="v2.2",
        clean=lambda s: str(s).strip(), message_name=lambda _p, info: info.split()[0] if info else "Msg",
        direction=lambda _p, _m, src, dst: (src, dst, "UE → gNB" if src == "10.0.0.1" else "5GC → gNB"),
        parse_tshark_pdml_to_tree=lambda _xml, layer_filter=None: (
            ([] if layer_filter is not None else [{"label": "Frame 3", "open": True, "children": []}])
            + [{"label": "NGAP PDU #1", "open": True, "children": [{"label": "RAN-UE-NGAP-ID: 1", "open": False, "children": []}]}],
            {"RAN-UE-NGAP-ID": "1 [bit length 16, 0x0001]", "Procedure Code": "15",
             "Security Key": "0123456789abcdef" * 4, "UE 安全能力": "4 items", "Allowed NSSAI": "1 item", "TAC": "0x000001 [bit length 24]"},
            "InitialUEMessage",
        ),
        parse_tshark_json_to_tree=lambda _layers, layer_filter=None: (
            ([] if layer_filter is not None else [{"label": "Internet Protocol Version 4", "open": True, "children": []}])
            + [{"label": "NGAP (JSON)", "open": True, "children": []}]
        ),
        extract_key_fields=lambda _layers: {"source": "json", "Procedure Code": "15"},
    )


def test_decoder_synthetic_full_flow_and_cleanup(decoder_server, tmp_path, monkeypatch):
    srv, port, hdrs = decoder_server
    fake_tshark = tmp_path / "tshark.exe"
    fake_tshark.write_text("stub", encoding="utf-8")
    fake_pcap = tmp_path / "中文样本_test.pcap"
    fake_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)

    kernel = _build_fake_kernel(fake_tshark)
    srv.state.decoder._kernel = kernel

    tsv = "\n".join([
        "frame.number\tframe.time\tip.src\tipv6.src\tip.dst\tipv6.dst\t_ws.col.Protocol\t_ws.col.Info\tsctp.srcport\tsctp.dstport",
        "1\t10:00:00.001\t10.0.0.1\t\t10.0.0.2\t\tF1AP\tRRCSetupRequest\t38472\t38472",
        "2\t10:00:00.100\t10.0.0.1\t\t10.0.0.2\t\tF1AP\tMeasurementReport\t38472\t38472",
        "3\t10:00:00.250\t10.0.0.1\t\t10.0.0.3\t\tNGAP\tInitialUEMessage Registration\t38412\t38412",
        "4\t10:00:00.400\t10.0.0.3\t\t10.0.0.2\t\tNGAP\tPaging\t38412\t38412",
    ]) + "\n"

    class FakePopen:
        def __init__(self, *_args, **_kw):
            self.stdout, self.stderr, self.returncode = io.StringIO(tsv), io.StringIO(""), 0
        def poll(self): return self.returncode
        def wait(self, timeout=None): return self.returncode

    monkeypatch.setattr(decoder_workers, "_popen", FakePopen)
    monkeypatch.setattr(decoder_service, "get_tshark_version_line", lambda _t: "TShark 4.2")

    # 1. 解码前查接入分析返回 404
    st, _, raw = _req(port, "GET", "/api/decoder/access-analysis", headers=hdrs)
    assert st == 404 and json.loads(raw)["has_report"] is False

    # 2. 启动异步解码 + 等待完成
    st, _, raw = _req(port, "POST", "/api/decoder/decode", headers=hdrs, body={"pcap_path": str(fake_pcap)})
    assert st == 202 and json.loads(raw)["status"] == "started"

    status = _wait_status(port, hdrs, lambda s: not s["decoding"], timeout=10.0)
    assert status["error"] is None, status
    assert status["total_rows"] == 4
    assert set(status["available_protocols"]) == {"F1AP", "NGAP"}

    # 3. 并发互斥 409 校验
    srv.state.decoder._decoding = True
    st, _, _ = _req(port, "POST", "/api/decoder/decode", headers=hdrs, body={"pcap_path": str(fake_pcap)})
    assert st == 409
    srv.state.decoder._decoding = False

    # 4. all=1 全量过滤返回 + 原分页兼容 + src_port/dst_port
    st, _, raw = _req(port, "GET", "/api/decoder/frames?all=1", headers=hdrs)
    all_data = json.loads(raw)
    assert st == 200 and all_data["total_rows"] == 4 and len(all_data["items"]) == 4 and all_data["page"] == 1

    st, _, raw = _req(port, "GET", "/api/decoder/frames?page=1&page_size=2&hide_mr_paging=1", headers=hdrs)
    data = json.loads(raw)
    assert st == 200 and data["total_rows"] == 4 and data["filtered_total"] == 2
    assert [r["frame"] for r in data["items"]] == ["1", "3"]
    assert data["items"][0]["src_port"] == "38472" and data["items"][1]["src_port"] == "38412"

    st, _, raw = _req(port, "GET", "/api/decoder/frames?protocol=NGAP&direction=DL", headers=hdrs)
    assert [r["frame"] for r in json.loads(raw)["items"]] == ["4"]

    # 5. locate：可见帧 vs 被过滤隐藏帧
    st, _, raw = _req(port, "GET", "/api/decoder/locate?frame=3&hide_mr_paging=1&page_size=1", headers=hdrs)
    loc_vis = json.loads(raw)
    assert st == 200 and loc_vis["found"] is True and loc_vis["hidden_by_filter"] is False and loc_vis["page"] == 2

    st, _, raw = _req(port, "GET", "/api/decoder/locate?frame=2&hide_mr_paging=1", headers=hdrs)
    loc_hid = json.loads(raw)
    assert st == 200 and loc_hid["found"] is True and loc_hid["hidden_by_filter"] is True

    # 6. 单帧详情：PDML 5G 层过滤 + 清洗后 key_fields + LRU 内存缓存命中 + preheat + JSON 回退
    srv.state.decoder._parsed_cache.clear_cache_only()
    calls_before = kernel.FrameDetailCache.pdml_calls
    st, _, raw = _req(port, "GET", "/api/decoder/frame-detail?frame=3&include_raw=1", headers=hdrs)
    det_pdml = json.loads(raw)
    assert st == 200 and det_pdml["format"] == "pdml"
    assert det_pdml["tree"][0]["id"] == "n1" and det_pdml["tree"][0]["label"] == "NGAP PDU #1"
    kf = det_pdml["key_fields"]
    assert kf["源 IP"] == "10.0.0.1" and kf["目的 IP"] == "10.0.0.3" and kf["源端口"] == "38412" and kf["目的端口"] == "38412"
    assert kf["RAN-UE-NGAP-ID"] == "1" and kf["TAC"] == "0x000001"
    assert "Procedure Code" not in kf and "Security Key" not in kf and "UE 安全能力" not in kf and "Allowed NSSAI" not in kf
    assert all("[bit length" not in str(v).lower() for v in kf.values()) and "raw_json" in det_pdml
    calls_after_first = kernel.FrameDetailCache.pdml_calls
    assert calls_after_first == calls_before + 1
    # 同帧二次请求必须命中解析内存 LRU 缓存，不再调用底层 get_frame_pdml
    st, _, _ = _req(port, "GET", "/api/decoder/frame-detail?frame=3&include_raw=1", headers=hdrs)
    assert st == 200 and kernel.FrameDetailCache.pdml_calls == calls_after_first

    # POST /api/decoder/preheat 异步预热并在后台写入缓存
    st, _, raw = _req(port, "POST", "/api/decoder/preheat", headers=hdrs, body={"frames": [4, 2]})
    assert st == 202 and json.loads(raw)["ok"] is True
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and srv.state.decoder._parsed_cache.get(str(fake_pcap.resolve()), 4, False) is None:
        time.sleep(0.05)
    assert srv.state.decoder._parsed_cache.get(str(fake_pcap.resolve()), 4, False) is not None

    kernel.FrameDetailCache.pdml_enabled = False
    srv.state.decoder._parsed_cache.clear_cache_only()
    st, _, raw = _req(port, "GET", "/api/decoder/frame-detail?frame=3&include_raw=1", headers=hdrs)
    det_json = json.loads(raw)
    assert st == 200 and det_json["format"] == "json" and det_json["tree"][0]["label"] == "NGAP (JSON)"
    assert "Procedure Code" not in det_json["key_fields"] and det_json["key_fields"]["源端口"] == "38412"

    # 7. 接入流程深度分析 + ue_label 同时呈现 C-RNTI 与 IMSI + 回填与缓存复用
    st, _, raw = _req(port, "POST", "/api/decoder/access-analysis", headers=hdrs, body={})
    assert st == 202
    _wait_status(port, hdrs, lambda s: not s["analyzing"] and s["has_access_report"], timeout=10.0)
    st, _, raw = _req(port, "POST", "/api/decoder/access-analysis", headers=hdrs, body={})
    assert st == 200 and json.loads(raw)["cached"] is True

    st, _, raw = _req(port, "GET", "/api/decoder/access-analysis", headers=hdrs)
    rep = json.loads(raw)
    assert st == 200 and rep["summary"]["total_attempts"] == 1
    att0 = rep["attempts"][0]
    assert att0["attempt_id"] == "A001" and att0["diagnosis"]["title"] == "接入成功"
    assert "C-RNTI 4660" in att0["ue_label"] and "IMSI 460001234567890" in att0["ue_label"]

    st, _, raw = _req(port, "GET", "/api/decoder/frames?crnti=4660&imsi=460001234567890&attempt_id=A001", headers=hdrs)
    assert [r["frame"] for r in json.loads(raw)["items"]] == ["1", "3"]

    # 8. CSV 导出 + 拒绝覆盖源抓包文件
    st, _, _ = _req(port, "POST", "/api/decoder/export-csv", headers=hdrs, body={"target_path": str(fake_pcap)})
    assert st == 400

    out_csv = tmp_path / "exported_sig.csv"
    st, _, raw = _req(port, "POST", "/api/decoder/export-csv", headers=hdrs, body={"target_path": str(out_csv), "filters": {"hide_mr_paging": True}})
    assert st == 200 and json.loads(raw)["exported_rows"] == 2
    raw_bytes = out_csv.read_bytes()
    assert raw_bytes.startswith(b"\xef\xbb\xbf") and "4660" in raw_bytes.decode("utf-8-sig")

    # 9. cleanup 必须可靠终止活跃子进程并清理临时拷贝文件
    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    tmp_copy = tmp_path / "temp_cap_cleanup.pcap"
    tmp_copy.write_bytes(b"temp")
    srv.state.decoder._register_proc(sleeper)
    srv.state.decoder._track_temp_cap(tmp_copy)
    srv.state.decoder.cleanup()
    assert sleeper.poll() is not None and not tmp_copy.exists()


@pytest.mark.skipif(not REAL_PCAP.is_file(), reason="本机不存在真机 1ue 抓包样本")
def test_decoder_real_pcap_end_to_end(decoder_server, tmp_path):
    srv, port, hdrs = decoder_server
    if not _get_status(port, hdrs).get("tshark_ready"):
        pytest.skip("本机未检测到可用 TShark")

    # 1. 真机抓包异步解码 & 2. 全量 all=1 与分页过滤
    assert _req(port, "POST", "/api/decoder/decode", headers=hdrs, body={"pcap_path": str(REAL_PCAP)})[0] == 202
    status = _wait_status(port, hdrs, lambda s: not s["decoding"], timeout=45.0)
    assert status["error"] is None and status["total_rows"] > 0
    st, _, raw = _req(port, "GET", "/api/decoder/frames?all=1", headers=hdrs)
    assert st == 200 and len(json.loads(raw)["items"]) == status["total_rows"]
    st, _, raw = _req(port, "GET", "/api/decoder/frames?page=1&page_size=20&hide_mr_paging=1", headers=hdrs)
    page1 = json.loads(raw)
    assert st == 200 and page1["total_rows"] == status["total_rows"] and len(page1["items"]) > 0
    first_frame = int(page1["items"][0]["frame"])

    # 3. 接入流程深度分析 & 4. 回填后 C-RNTI / IMSI 筛选与跳帧定位
    assert _req(port, "POST", "/api/decoder/access-analysis", headers=hdrs, body={"force": True})[0] == 202
    st_after = _wait_status(port, hdrs, lambda s: not s["analyzing"] and s["has_access_report"], timeout=60.0)
    st, _, raw = _req(port, "GET", "/api/decoder/access-analysis", headers=hdrs)
    report = json.loads(raw)
    assert st == 200 and report["has_report"] is True and report["summary"]["total_attempts"] >= 1
    assert report["summary"]["reliability_status"] in ("exact", "partial_degraded", "untrusted")
    assert "failure_categories" in report["summary"] and "capture" in report["summary"]
    assert isinstance(report["attempts"], list) and len(report["attempts"]) == report["summary"]["total_attempts"]
    assert isinstance(report["recoveries"], list) and "filter_options" in report and st_after["backfill_applied"] is True
    for k_param, k_avail in (("crnti", "available_crntis"), ("imsi", "available_imsis")):
        if st_after[k_avail]:
            st, _, raw = _req(port, "GET", f"/api/decoder/frames?{urlencode({k_param: st_after[k_avail][0]})}", headers=hdrs)
            assert st == 200 and json.loads(raw)["filtered_total"] > 0
    target_frame = int(report["attempts"][0]["start_frame"] or first_frame)
    st, _, raw = _req(port, "GET", f"/api/decoder/locate?frame={target_frame}&page_size=50", headers=hdrs)
    loc = json.loads(raw)
    assert st == 200 and loc["found"] is True and loc["page"] >= 1

    # 5. 单帧 PDML 协议树提取 + 内存 LRU 缓存二次提速 + raw_json
    assert "src_port" in page1["items"][0] and "dst_port" in page1["items"][0]
    for att in report["attempts"]:
        if att.get("c_rnti") and att.get("imsi"):
            assert att["c_rnti"] in att["ue_label"] and att["imsi"] in att["ue_label"]
    srv.state.decoder._parsed_cache.clear_cache_only()
    t0 = time.perf_counter()
    st, _, raw = _req(port, "GET", f"/api/decoder/frame-detail?frame={first_frame}&include_raw=1", headers=hdrs)
    t_cold = time.perf_counter() - t0
    t1 = time.perf_counter()
    st2, _, _ = _req(port, "GET", f"/api/decoder/frame-detail?frame={first_frame}&include_raw=1", headers=hdrs)
    t_warm = time.perf_counter() - t1
    assert st == 200 and st2 == 200 and t_warm < max(0.05, t_cold)
    detail = json.loads(raw)
    assert detail["format"] == "pdml" and isinstance(detail["tree"], list) and len(detail["tree"]) > 0
    assert {"id", "label", "children", "open"}.issubset(detail["tree"][0].keys())
    forbidden_roots = ("general information", "frame ", "linux cooked capture", "internet protocol", "stream control transmission protocol", "ethernet")
    for root in detail["tree"]:
        assert not any(str(root.get("label", "")).lower().startswith(bad) for bad in forbidden_roots), f"不应包含传输层根节点: {root['label']}"
    rkf = detail["key_fields"]
    assert "源 IP" in rkf and "目的 IP" in rkf and "源端口" in rkf and "目的端口" in rkf
    assert "Procedure Code" not in rkf and "Security Key" not in rkf
    assert all("[bit length" not in str(v).lower() for v in rkf.values())
    assert isinstance(detail.get("raw_json"), str)

    # 6. CSV 导出与防覆盖源 pcap
    st, _, _ = _req(port, "POST", "/api/decoder/export-csv", headers=hdrs, body={"target_path": str(REAL_PCAP)})
    assert st == 400
    csv_out = tmp_path / "real_1ue.csv"
    st, _, raw = _req(port, "POST", "/api/decoder/export-csv", headers=hdrs, body={"target_path": str(csv_out)})
    assert st == 200 and json.loads(raw)["exported_rows"] == status["total_rows"]
    assert csv_out.read_bytes().startswith(b"\xef\xbb\xbf")

    # 7. cleanup 后无残留子进程
    srv.state.decoder.cleanup()
    assert len(srv.state.decoder._active_procs) == 0


def test_decoder_p0_01_02_and_p1_02_05_guards(decoder_server, tmp_path):
    """P0-01 行索引导出与端口检索；P0-02 后缀/源文件保护；P1-02 回填与切包版本；P1-05 二次超时与过期注册。"""
    srv, port, hdrs = decoder_server
    dec = srv.state.decoder
    cap_a, cap_b = tmp_path / "a.pcap", tmp_path / "b.pcap"
    cap_a.write_bytes(b"A")
    cap_b.write_bytes(b"B")
    dec._decode_gen = 5
    dec._pcap_path = str(cap_a.resolve())
    dec._rows = [
        {"frame": "1", "time": "10:00", "protocol": "F1AP", "message": "Setup", "direction": "UL", "src": "10.0.0.1", "dst": "10.0.0.2", "src_port": "38472", "dst_port": "38472", "info": "Setup", "attempt_id": "A1", "c_rnti": "100", "imsi": "IMSI_A", "analysis_marker": "", "analysis_text": ""},
        {"frame": "2", "time": "10:01", "protocol": "F1AP", "message": "Setup", "direction": "UL", "src": "10.0.0.1", "dst": "10.0.0.2", "src_port": "38473", "dst_port": "38473", "info": "Setup", "attempt_id": "A2", "c_rnti": "200", "imsi": "IMSI_B", "analysis_marker": "", "analysis_text": ""},
        {"frame": "3", "time": "10:02", "protocol": "NGAP", "message": "Release", "direction": "DL", "src": "10.0.0.3", "dst": "10.0.0.2", "src_port": "38412", "dst_port": "38412", "info": "Release", "attempt_id": "A3", "c_rnti": "300", "imsi": "IMSI_C", "analysis_marker": "", "analysis_text": ""},
    ]
    dec._row_attempts, dec._row_rntis, dec._row_imsis = [{"A1"}, {"A2"}, {"A3"}], [{"100"}, {"200"}, {"300"}], [{"IMSI_A"}, {"IMSI_B"}, {"IMSI_C"}]
    dec._backfill_applied = True
    assert [r["frame"] for r in json.loads(_req(port, "GET", "/api/decoder/frames?q=38473", headers=hdrs)[2])["items"]] == ["2"]
    out_csv = tmp_path / "filtered.csv"
    st, _, raw = _req(port, "POST", "/api/decoder/export-csv", headers=hdrs, body={"target_path": str(out_csv), "decode_gen": 5, "row_indices": [0, 1, 1]})
    assert st == 200 and json.loads(raw)["exported_rows"] == 2
    txt = out_csv.read_text(encoding="utf-8-sig")
    assert "IMSI_A" in txt and "IMSI_B" in txt and "IMSI_C" not in txt
    assert _req(port, "POST", "/api/decoder/export-csv", headers=hdrs, body={"target_path": str(out_csv), "decode_gen": 4, "row_indices": [0]})[0] == 409
    assert _req(port, "POST", "/api/decoder/export-csv", headers=hdrs, body={"target_path": str(out_csv), "decode_gen": 5, "row_indices": []})[0] == 400
    assert _req(port, "POST", "/api/decoder/export-csv", headers=hdrs, body={"target_path": str(cap_b), "decode_gen": 5, "row_indices": [0]})[0] == 400
    assert cap_b.read_bytes() == b"B"
    dec._parsed_cache.reset(5)
    assert dec._parsed_cache.put(str(cap_a), 1, False, {"frame": 1, "v": 0}, gen=5, backfill_ver=0) is True
    dec._parsed_cache.bump_backfill(1)
    assert dec._parsed_cache.put(str(cap_a), 1, False, {"frame": 1, "v": "stale"}, gen=5, backfill_ver=0) is False
    assert dec._parsed_cache.get(str(cap_a), 1, False, gen=5, backfill_ver=1) is None

    class StubProc:
        def __init__(self, stuck: bool): self.stuck, self.killed, self.done = stuck, False, False
        def poll(self): return None if not self.done else 0
        def terminate(self): pass
        def kill(self): self.killed = True; self.done = not self.stuck
        def wait(self, timeout=None):
            if not self.done: raise subprocess.TimeoutExpired("stub", timeout or 2)

    p1, p2, p_stale = StubProc(True), StubProc(False), StubProc(False)
    assert dec._register_proc(p1, 5, kind="decode") is True and dec._register_proc(p2, 5, kind="decode") is True
    assert dec._register_proc(p_stale, 4, kind="decode") is False and p_stale.killed is True
    dec._terminate_all_procs()
    assert p1.killed and p2.killed and p2 not in dec._active_procs and p1 in dec._active_procs
    dec._active_procs.discard(p1)


def test_decoder_batch61_ranges_stale409_backfill_and_timeout(decoder_server, tmp_path, monkeypatch):
    """Batch 6.1：区间压缩导出、重解码空表 409、backfill_ver 并发同步与超时失杀滞留保护。"""
    import threading
    srv, port, hdrs = decoder_server
    dec = srv.state.decoder
    fake_tshark, cap = tmp_path / "ts.exe", tmp_path / "b61.pcap"
    fake_tshark.write_text("x", encoding="utf-8")
    cap.write_bytes(b"PCAP")
    dec._kernel, dec._pcap_path, dec._decode_gen, dec._backfill_ver, dec._backfill_applied = _build_fake_kernel(fake_tshark), str(cap.resolve()), 5, 0, True
    dec._rows = [
        {"frame": str(i + 1), "time": "10:00", "protocol": "F1AP", "message": "Setup", "direction": "UL", "src": "10.0.0.1", "dst": "10.0.0.2",
         "src_port": "38472", "dst_port": "38472", "info": "Setup", "attempt_id": "", "c_rnti": "", "imsi": f"IMSI_{i}", "analysis_marker": "", "analysis_text": ""}
        for i in range(3)
    ]
    dec._frame_to_rows = {1: [0], 2: [1], 3: [2]}
    out_csv = tmp_path / "ranged.csv"
    st, _, raw = _req(port, "POST", "/api/decoder/export-csv", headers=hdrs, body={"target_path": str(out_csv), "decode_gen": 5, "row_ranges": [[0, 1], [1, 1]]})
    assert st == 200 and json.loads(raw)["exported_rows"] == 2
    txt = out_csv.read_text(encoding="utf-8-sig")
    assert "IMSI_0" in txt and "IMSI_1" in txt and "IMSI_2" not in txt
    for bad in ([], [[True, 1]], [[2, 1]], [[0, 9]], "bad"):
        assert _req(port, "POST", "/api/decoder/export-csv", headers=hdrs, body={"target_path": str(out_csv), "decode_gen": 5, "row_ranges": bad})[0] == 400
    assert len(json.dumps({"target_path": str(out_csv), "decode_gen": 5, "row_ranges": [[0, 169999]]})) < 256
    # 重解码清空 _rows 期间，旧 decode_gen 必须返回 409（先检代次，再检空表）
    dec._decode_gen, dec._rows = 6, []
    assert _req(port, "POST", "/api/decoder/export-csv", headers=hdrs, body={"target_path": str(out_csv), "decode_gen": 5, "row_ranges": [[0, 0]]})[0] == 409
    assert _req(port, "POST", "/api/decoder/export-csv", headers=hdrs, body={"target_path": str(out_csv), "decode_gen": 6, "row_ranges": [[0, 0]]})[0] == 400

    # backfill_ver 暴露 + 前台 get_frame_detail 并发回填立刻同步新 C-RNTI/IMSI
    dec._decode_gen, dec._backfill_ver = 7, 0
    dec._parsed_cache.reset(7)
    dec._rows = [{"frame": "1", "time": "10:00", "protocol": "F1AP", "message": "Setup", "direction": "UL", "src": "10.0.0.1", "dst": "10.0.0.2",
                  "src_port": "38472", "dst_port": "38472", "info": "Setup", "attempt_id": "", "c_rnti": "", "imsi": "", "analysis_marker": "", "analysis_text": ""}]
    dec._frame_to_rows = {1: [0]}
    assert _get_status(port, hdrs)["backfill_ver"] == 0

    class MidBackfillCache:
        def get_frame_pdml(self, _cap: str, frame: int):
            with dec._lock:
                dec._rows[0].update(c_rnti="7788", imsi="460009999999999")
                dec._backfill_ver = 1
            dec._parsed_cache.bump_backfill(1)
            return f"<pdml frame='{frame}'/>"

    dec._detail_cache = MidBackfillCache()
    st, _, raw = _req(port, "GET", "/api/decoder/frame-detail?frame=1", headers=hdrs)
    det = json.loads(raw)
    assert st == 200 and det["row_meta"]["c_rnti"] == "7788" and det["key_fields"]["C-RNTI"] == "7788" and det["key_fields"]["IMSI"] == "460009999999999"
    assert _get_status(port, hdrs)["backfill_ver"] == 1
    assert dec._parsed_cache.get(str(cap.resolve()), 1, False, gen=7, backfill_ver=1) is not None

    # 解码超时且 kill_proc 失杀：报错准确报告“进程仍在退出中（已保留待回收）”，且 finally 不注销存活进程
    unblock = threading.Event()
    class BlockingStream:
        def __iter__(self): unblock.wait(timeout=5.0); return iter(())
    class StuckProc:
        def __init__(self, *_a, **_k): self.stdout, self.stderr, self.returncode = BlockingStream(), io.StringIO(""), None
        def poll(self): return None
        def wait(self, timeout=None): raise subprocess.TimeoutExpired("ts", timeout or 1)
    stuck_box: list[StuckProc] = []
    monkeypatch.setattr(decoder_workers, "_TSHARK_DECODE_TIMEOUT", 0.05)
    monkeypatch.setattr(decoder_workers, "kill_proc", lambda _p: False)
    monkeypatch.setattr(decoder_workers, "_popen", lambda *a, **k: (stuck_box.append(StuckProc()), stuck_box[-1])[1])
    dec._decode_gen, dec._decoding, dec._error = 8, True, None
    try:
        decoder_workers.run_tshark_decode_worker(dec, str(cap.resolve()), str(fake_tshark), 8, False)
        assert dec._error and "进程仍在退出中（已保留待回收）" in dec._error and "已终止进程" not in dec._error
        assert stuck_box and stuck_box[0] in dec._active_procs
    finally:
        unblock.set()
        for p in stuck_box: dec._active_procs.discard(p)
