"""Web 后端安全鉴权、静态托管、SSE 断线补发、白名单与脱敏设置测试。"""
import base64
from http.client import HTTPConnection
import json
from pathlib import Path
import secrets
import threading
import time

import pytest

from ai import qwen_client
from web.launcher import shutdown_server, start_server_thread
from web.server import create_server

PNG_BYTES = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)


def _req(port: int, method: str, path: str, *, headers=None, body=None):
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        hdrs = dict(headers or {})
        raw = None
        if body is not None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, dict(resp.getheaders()), data
    finally:
        conn.close()


@pytest.fixture()
def live_server(tmp_path):
    opened: list[str] = []
    srv = create_server(
        shell_mode="headless",
        heartbeat_interval=0.25,
        static_dir=tmp_path / "no_dist",
        open_local_fn=opened.append,
    )
    thread = start_server_thread(srv)
    try:
        yield srv, opened
    finally:
        shutdown_server(srv, thread)


def test_auth_bootstrap_csrf_and_origin(live_server):
    srv, _ = live_server
    port = srv.server_port

    # /api/health 免鉴权且不含敏感配置
    st, _, raw = _req(port, "GET", "/api/health")
    assert st == 200
    health = json.loads(raw)
    assert health == {"ok": True, "mode": "headless", "version": "1.2.0-dev"}

    # 其余 /api/* 缺鉴权一律 401
    for method, ep in (("GET", "/api/session"), ("GET", "/api/settings"), ("POST", "/api/classify-cu")):
        st, _, _ = _req(port, method, ep, body={} if method == "POST" else None)
        assert st == 401

    # 一次性 ticket 换 Cookie + 302 跳转至 /
    ticket = srv.state.peek_ticket()
    st, hdrs, _ = _req(port, "GET", f"/auth/bootstrap?ticket={ticket}")
    assert st == 302
    assert hdrs.get("Location") == "/"
    cookie_hdr = hdrs.get("Set-Cookie", "")
    assert "HttpOnly" in cookie_hdr and "SameSite=Strict" in cookie_hdr and "Path=/" in cookie_hdr
    cookie_pair = cookie_hdr.split(";", 1)[0]

    # 二次复用同一 ticket 立即失效（403）
    st, _, _ = _req(port, "GET", f"/auth/bootstrap?ticket={ticket}")
    assert st == 403

    # 凭 Cookie 获取 session 与 csrf_token
    st, _, raw = _req(port, "GET", "/api/session", headers={"Cookie": cookie_pair})
    assert st == 200
    sess = json.loads(raw)
    csrf = sess["csrf_token"]
    assert csrf and sess["shell_mode"] == "headless"

    # 写接口缺 CSRF / 错误 CSRF / 非法 Origin / 非法 Host -> 403
    st, _, _ = _req(port, "POST", "/api/classify-cu", headers={"Cookie": cookie_pair}, body={"paths": []})
    assert st == 403
    st, _, _ = _req(
        port, "POST", "/api/classify-cu",
        headers={"Cookie": cookie_pair, "X-CSRF-Token": "wrong"},
        body={"paths": []},
    )
    assert st == 403
    st, _, _ = _req(
        port, "POST", "/api/classify-cu",
        headers={"Cookie": cookie_pair, "X-CSRF-Token": csrf, "Origin": "https://evil.example"},
        body={"paths": []},
    )
    assert st == 403
    st, _, _ = _req(
        port, "POST", "/api/classify-cu",
        headers={"Cookie": cookie_pair, "X-CSRF-Token": csrf, "Origin": "null"},
        body={"paths": []},
    )
    assert st == 403

    # 合法本地 Origin + CSRF -> 200
    st, _, _ = _req(
        port, "POST", "/api/classify-cu",
        headers={"Cookie": cookie_pair, "X-CSRF-Token": csrf, "Origin": f"http://127.0.0.1:{port}"},
        body={"paths": []},
    )
    assert st == 200


def test_placeholder_and_spa_static_hosting(tmp_path):
    # 无 frontend/dist/index.html 时返回内置占位页
    srv = create_server(shell_mode="edge", static_dir=tmp_path / "missing_dist")
    thread = start_server_thread(srv)
    try:
        st, hdrs, raw = _req(srv.server_port, "GET", "/")
        assert st == 200 and "text/html" in hdrs.get("Content-Type", "")
        text = raw.decode("utf-8")
        assert "5G智能诊断聚合工作台" in text and "/api/events" in text
    finally:
        shutdown_server(srv, thread)

    # 存在 frontend/dist/index.html 时静态托管 SPA 且拦截穿越
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "index.html").write_text("<html><body>SPA_OK</body></html>", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("NOPE", encoding="utf-8")
    srv2 = create_server(shell_mode="edge", static_dir=dist)
    thread2 = start_server_thread(srv2)
    try:
        st, _, raw = _req(srv2.server_port, "GET", "/dashboard/view")
        assert st == 200 and b"SPA_OK" in raw
        st, _, _ = _req(srv2.server_port, "GET", "/../secret.txt")
        assert st in (403, 404)
    finally:
        shutdown_server(srv2, thread2)


def test_chart_whitelist_and_open_local_guard(live_server, tmp_path):
    srv, opened = live_server
    port = srv.server_port
    auth = {"X-Session-Token": srv.state.session_token, "X-CSRF-Token": srv.state.csrf_token}

    png = tmp_path / "demo.png"
    png.write_bytes(PNG_BYTES)
    cid = srv.state.register_chart(png, "diag")

    # 合法白名单 chart_id 返回有效 PNG
    st, hdrs, raw = _req(port, "GET", f"/api/charts/file?id={cid}", headers=auth)
    assert st == 200 and hdrs.get("Content-Type") == "image/png"
    assert raw.startswith(b"\x89PNG\r\n\x1a\n")

    # 未知 ID -> 404；路径穿越 / 非法字符 -> 400
    st, _, _ = _req(port, "GET", "/api/charts/file?id=diag_999_deadbeef", headers=auth)
    assert st == 404
    for bad in ("../demo.png", "a/b", "..\\secret", ""):
        st, _, _ = _req(port, "GET", f"/api/charts/file?id={bad}", headers=auth)
        assert st == 400

    # /api/open-local 拒绝非法 target 及任意路径字段
    st, _, _ = _req(port, "POST", "/api/open-local", headers=auth, body={"target": "arbitrary"})
    assert st == 400
    st, _, _ = _req(port, "POST", "/api/open-local", headers=auth, body={"target": "chart", "path": str(png)})
    assert st == 400

    # 合法白名单 chart / report / output_dir 可打开
    st, _, _ = _req(port, "POST", "/api/open-local", headers=auth, body={"target": "chart", "chart_id": cid})
    assert st == 200 and opened[-1] == str(png.resolve())

    out_dir = tmp_path / "out_run"
    out_dir.mkdir()
    (out_dir / "report.html").write_text("<html></html>", encoding="utf-8")
    srv.state.finish_diagnosis(out_dir, {"has_result": True}, None, 0.1)
    st, _, _ = _req(port, "POST", "/api/open-local", headers=auth, body={"target": "report"})
    assert st == 200 and opened[-1] == str((out_dir / "report.html").resolve())
    st, _, _ = _req(port, "POST", "/api/open-local", headers=auth, body={"target": "output_dir"})
    assert st == 200 and opened[-1] == str(out_dir.resolve())


def test_sse_monotonic_ids_replay_and_heartbeat(live_server):
    srv, _ = live_server
    port = srv.server_port
    ids = [srv.state.sse.publish("sample", {"seq": i}) for i in range(1, 206)]
    assert ids == list(range(1, 206))

    # 携带 Last-Event-ID=202 连接，验证仅补发 203/204/205 且可收到心跳注释
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", "/api/events", headers={
        "X-Session-Token": srv.state.session_token,
        "Last-Event-ID": "202",
    })
    resp = conn.getresponse()
    assert resp.status == 200
    assert "text/event-stream" in resp.getheader("Content-Type", "")
    assert srv.state.sse.active_count == 1

    chunks = []
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        line = resp.fp.readline().decode("utf-8", errors="replace")
        chunks.append(line)
        joined = "".join(chunks)
        if "id: 205" in joined and ": heartbeat" in joined:
            break
    resp.close()
    conn.close()
    text = "".join(chunks)
    assert "id: 202" not in text
    assert "id: 203" in text and "id: 204" in text and "id: 205" in text
    assert ": heartbeat" in text

    # 断开后活跃连接数迅速归零
    for _ in range(30):
        if srv.state.sse.active_count == 0:
            break
        time.sleep(0.05)
    assert srv.state.sse.active_count == 0


def test_settings_masking_preserve_key_and_env_override(live_server, tmp_path, monkeypatch):
    srv, _ = live_server
    port = srv.server_port
    auth = {"X-Session-Token": srv.state.session_token, "X-CSRF-Token": srv.state.csrf_token}

    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    monkeypatch.setattr(qwen_client, "CONFIG_DIR", cfg_dir)
    for var in ("QWEN_API_KEY", "QWEN_BASE_URL", "QWEN_MODEL"):
        monkeypatch.delenv(var, raising=False)

    real_key = "testkey_" + secrets.token_hex(10)
    (cfg_dir / "settings.example.json").write_text(json.dumps({
        "llm": {"base_url": "https://example.invalid/v1", "model": "demo-m", "temperature": 0.1}
    }), encoding="utf-8")
    local_file = cfg_dir / "settings.local.json"
    local_file.write_text(json.dumps({
        "llm": {"api_key": real_key, "model": "local-m", "base_url": "https://local.invalid/v1"}
    }), encoding="utf-8")

    # GET 仅返回脱敏掩码，绝不泄明文
    st, _, raw = _req(port, "GET", "/api/settings", headers=auth)
    assert st == 200
    data = json.loads(raw)
    assert data["api_key_set"] is True
    assert real_key not in raw.decode("utf-8")
    assert data["api_key_masked"].startswith(real_key[:3]) and data["api_key_masked"].endswith(real_key[-4:])
    assert "*" in data["api_key_masked"]

    # POST 非 HTTPS 或空 model -> 400
    st, _, _ = _req(port, "POST", "/api/settings", headers=auth, body={
        "base_url": "http://insecure.invalid/v1", "model": "m2"
    })
    assert st == 400

    # POST 只改 model 且回传掩码，不得覆盖已有真密钥
    st, _, raw = _req(port, "POST", "/api/settings", headers=auth, body={
        "base_url": "https://local.invalid/v1",
        "model": "updated-m",
        "api_key": data["api_key_masked"],
    })
    assert st == 200
    saved = json.loads(local_file.read_text(encoding="utf-8"))
    assert saved["llm"]["api_key"] == real_key
    assert saved["llm"]["model"] == "updated-m"
    assert json.loads(raw)["overridden"] == []

    # .env 覆盖 model 与密钥时准确报告 overridden，且不泄真密钥
    env_key = "envkey_" + secrets.token_hex(10)
    (tmp_path / ".env").write_text(f"QWEN_MODEL=from-dotenv\nQWEN_API_KEY={env_key}\n", encoding="utf-8")
    st, _, raw = _req(port, "POST", "/api/settings", headers=auth, body={
        "base_url": "https://local.invalid/v1",
        "model": "wanted-m",
    })
    assert st == 200
    resp = json.loads(raw)
    assert resp["model"] == "from-dotenv"
    assert set(resp["overridden"]) == {"model", "api_key"}
    assert env_key not in raw.decode("utf-8") and real_key not in raw.decode("utf-8")


def test_p1_03_chart_no_store_and_p1_06_strict_endpoint_origin_host(live_server, tmp_path):
    """P1-03 图表响应禁止缓存；P1-06 严格校验 Host 端口与 Cookie 写请求 Origin。"""
    srv, _ = live_server
    port = srv.server_port
    auth = {"X-Session-Token": srv.state.session_token, "X-CSRF-Token": srv.state.csrf_token}

    # P1-03: PNG 响应必须携带 no-store
    png = tmp_path / "fresh.png"
    png.write_bytes(PNG_BYTES)
    cid = srv.state.register_chart(png, "diag")
    st, hdrs, _ = _req(port, "GET", f"/api/charts/file?id={cid}", headers=auth)
    assert st == 200 and "no-store" in hdrs.get("Cache-Control", "").lower()

    # 获取浏览器 Cookie 会话
    ticket = srv.state.ensure_ticket()
    st_b, hdrs_b, _ = _req(port, "GET", f"/auth/bootstrap?ticket={ticket}")
    assert st_b == 302
    cookie = hdrs_b["Set-Cookie"].split(";", 1)[0]
    csrf = srv.state.csrf_token

    # P1-06: Cookie POST 缺 Origin / 错误端口 Origin / 错误协议 Origin / 错误 Host 端口 -> 全部 403
    bad_cases = [
        {"Cookie": cookie, "X-CSRF-Token": csrf},
        {"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": "http://127.0.0.1"},
        {"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": f"http://127.0.0.1:{port + 1}"},
        {"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": f"https://127.0.0.1:{port}"},
        {"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": f"http://127.0.0.1:{port}", "Host": f"127.0.0.1:{port + 1}"},
        {"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": f"http://127.0.0.1:{port}", "Host": "127.0.0.1"},
        {"X-Session-Token": srv.state.session_token, "X-CSRF-Token": csrf, "Host": "127.0.0.1:badport"},
    ]
    for hdr in bad_cases:
        st_bad, _, _ = _req(port, "POST", "/api/classify-cu", headers=hdr, body={"paths": []})
        assert st_bad == 403, f"应拒绝非法端点请求：{hdr}"

    # 显式本地 Token 无 Origin 但合法 Host -> 仍允许；合法 Cookie + 同端口 Origin -> 允许
    st_ok1, _, _ = _req(port, "POST", "/api/classify-cu", headers=auth, body={"paths": []})
    st_ok2, _, _ = _req(
        port, "POST", "/api/classify-cu",
        headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": f"http://localhost:{port}"},
        body={"paths": []},
    )
    assert st_ok1 == 200 and st_ok2 == 200


def test_short_5char_secret_scrubbed_in_cli_and_sse(live_server, tmp_path, monkeypatch):
    """P0-05 残余：5 字符短密钥不得被放行，在 CLI 进度回调、/api/diagnose 与 SSE 事件中全链路脱敏。"""
    import cli
    from ai.qwen_client import AIError
    from core.schemas import DiagnosisResult

    srv, _ = live_server
    port = srv.server_port
    auth = {"X-Session-Token": srv.state.session_token, "X-CSRF-Token": srv.state.csrf_token}

    cfg_dir = tmp_path / "cfg_s5"
    cfg_dir.mkdir()
    monkeypatch.setattr(qwen_client, "CONFIG_DIR", cfg_dir)
    for var in ("QWEN_API_KEY", "QWEN_BASE_URL", "QWEN_MODEL"):
        monkeypatch.delenv(var, raising=False)
    s5 = "p4" + "w8q"
    (cfg_dir / "settings.example.json").write_text(json.dumps({
        "llm": {"base_url": "https://ex.invalid/v1", "model": "m-safe", "temperature": 0.1}
    }), encoding="utf-8")
    (cfg_dir / "settings.local.json").write_text(json.dumps({
        "llm": {"api_key": s5, "model": f"m-{s5}", "base_url": "https://ex.invalid/v1"}
    }), encoding="utf-8")

    # 1) CLI progress_callback 脱敏 5 字符短密钥
    du_log = tmp_path / "du_mini.log"
    du_log.write_text("[2026-12-25T10:50:02.000]handle_ue_ctx_rel_cmd ueid[17001]\n", encoding="utf-8")
    cli_events: list[dict] = []
    stub_diag = DiagnosisResult(mode="api", model="m-safe", overall_verdict="ok", root_cause_domain="UNKNOWN", confidence=0.5, findings=[], next_actions=[], bug_draft="")
    monkeypatch.setattr(cli, "diagnose", lambda *_a, **_k: stub_diag)
    cli.run_pipeline(du=[du_log], mode="api", out=tmp_path / "out_cli", progress_callback=cli_events.append)
    cli_dump = json.dumps(cli_events, ensure_ascii=False)
    assert s5 not in cli_dump and "[REDACTED]" in cli_dump

    # 2) /api/diagnose 拦截含 5 字符短密钥的 model / base_url
    st_blk, _, raw_blk = _req(port, "POST", "/api/diagnose", headers=auth, body={"mode": "api", "du": [str(du_log)]})
    blk_txt = raw_blk.decode("utf-8")
    assert st_blk == 400 and "不能包含密钥" in blk_txt and s5 not in blk_txt

    # 3) 合法配置运行时，SSE task_progress 与 task_failed 必须对 5 字符短密钥脱敏
    (cfg_dir / "settings.local.json").write_text(json.dumps({
        "llm": {"api_key": s5, "model": "m-safe", "base_url": "https://ex.invalid/v1"}
    }), encoding="utf-8")

    def fake_pipeline(*_a, progress_callback=None, **_k):
        if progress_callback:
            progress_callback({
                "pct": 75, "step_index": 3, "step_key": "reason", "step_label": "推理",
                "step_verb": f"调用 {s5}", "step_status": "running", "step_elapsed": None,
                "item": {"id": "reason_submit", "icon": "brain", "text": "提交", "value": f"m-{s5}", "status": "running"},
            })
        raise AIError(f"upstream failed with {s5}")

    monkeypatch.setattr(cli, "run_pipeline", fake_pipeline)
    st_go, _, _ = _req(port, "POST", "/api/diagnose", headers=auth, body={"mode": "api", "du": [str(du_log)]})
    assert st_go == 202
    deadline = time.monotonic() + 5.0
    sse_dump = ""
    while time.monotonic() < deadline:
        sub, replay = srv.state.sse.subscribe(last_event_id=0)
        srv.state.sse.unsubscribe(sub)
        sse_dump = b"".join(replay).decode("utf-8")
        if not srv.state.get_diag_snapshot()["running"] and "task_failed" in sse_dump:
            break
        time.sleep(0.05)
    assert "task_progress" in sse_dump and "task_failed" in sse_dump
    assert s5 not in sse_dump and "[REDACTED]" in sse_dump
