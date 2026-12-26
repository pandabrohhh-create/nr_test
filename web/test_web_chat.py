"""Batch 5.0 交互式 AI 诊断助手后端单测：鉴权、脱敏、防泄露、引用核验与生命周期。"""
from __future__ import annotations

from contextlib import contextmanager
from io import BytesIO
import json
from pathlib import Path
import threading
from typing import Any
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from ai import chat_service
from ai.prompt_builder import SYSTEM as DIAG_SYSTEM
from web.server import create_server

_FAKE_TOKEN = "demo_tok_" + "x" * 16


def _sample_payload() -> dict[str, Any]:
    return {
        "has_result": True,
        "mode": "mock",
        "model": "qwen3.5-35b",
        "confidence": 0.85,
        "root_cause_domain": "MAC/DU",
        "root_cause_domain_label": "空口调度/DU侧异常",
        "scenario_label": "接入与掉线定界",
        "overall_verdict": "存在异常空口掉线，优先排查 MAC/DU（RNTI 17044，网元 10.24.8.15）。",
        "findings": {
            "anomalies": [
                {
                    "style": "urgent",
                    "text": "RNTI 17044 释放前 5 秒上行 CRC 连续错误并伴随下行 DTX（对端 192.168.10.22）",
                    "detail": "",
                    "cited_ids": ["E1", "E2"],
                }
            ],
            "excluded": [
                {
                    "style": "excluded",
                    "text": "忽略释放收尾阶段的正常报错",
                    "detail": "",
                    "cited_ids": ["E3"],
                }
            ],
            "other": [],
        },
        "evidences": [
            {
                "id": "E1",
                "source": "DU_DEBUG",
                "source_label": "DU 调测",
                "severity": "CRITICAL",
                "timestamp_local": "18:52:21.304",
                "summary": "RNTI 17044 同 RB 上行功率突降，节点 10.24.8.15",
                "anchors_short": "line 102",
            },
            {
                "id": "E2",
                "source": "SIGNALING",
                "source_label": "信令抓包",
                "severity": "WARN",
                "timestamp_local": "18:52:21.800",
                "summary": "UEContextReleaseRequest radioNetwork=radio-connection-with-ue-lost (127.0.0.1)",
                "anchors_short": "frame 42",
            },
            {
                "id": "E3",
                "source": "CU_DEBUG",
                "source_label": "CU 调测",
                "severity": "INFO",
                "timestamp_local": "18:52:22.010",
                "summary": "释放收尾阶段清理上下文 0.0.0.0",
                "anchors_short": "line 55",
            },
        ],
    }


class _FakeHTTPResponse:
    def __init__(self, body: dict[str, Any]):
        self._raw = json.dumps(body, ensure_ascii=False).encode("utf-8")

    def read(self, *_args: Any) -> bytes:
        return self._raw

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *_args: Any) -> bool:
        return False


@contextmanager
def _running_server(tmp_path: Path):
    server = create_server("headless", heartbeat_interval=60.0, static_dir=tmp_path / "empty_dist")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, f"http://127.0.0.1:{server.server_port}"
    finally:
        server.state.cleanup()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _req(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    session_token: str | None = None,
    csrf_token: str | None = None,
) -> tuple[int, dict[str, Any]]:
    headers: dict[str, str] = {}
    data = None
    if session_token is not None:
        headers["X-Session-Token"] = session_token
    if csrf_token is not None:
        headers["X-CSRF-Token"] = csrf_token
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = Request(base_url + path, data=data, headers=headers, method=method)
    try:
        with urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as exc:
        with exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))


def _fake_cfg(key: str | None = _FAKE_TOKEN, base_url: str = "https://llm.example.test/v1") -> dict[str, Any]:
    return {"api_key": key, "base_url": base_url, "model": "qwen3.5-35b", "temperature": 0.3}


def test_chat_auth_csrf_and_validation(tmp_path: Path):
    with _running_server(tmp_path) as (srv, base), patch("ai.qwen_client.load_config", return_value=_fake_cfg()):
        tok, csrf = srv.state.session_token, srv.state.csrf_token

        code, _ = _req(base, "/api/chat/history")
        assert code == 401

        code, _ = _req(base, "/api/chat", method="POST", body={"question": "hi"}, session_token=tok)
        assert code == 403

        code, _ = _req(base, "/api/chat/reset", method="POST", body={}, session_token=tok)
        assert code == 403

        code, hist = _req(base, "/api/chat/history", session_token=tok)
        assert code == 200
        assert hist["has_diagnosis"] is False
        assert hist["api_key_set"] is True
        assert hist["messages"] == []

        code, err = _req(base, "/api/chat", method="POST", body={"question": "为什么掉线"}, session_token=tok, csrf_token=csrf)
        assert code == 400
        assert "请先执行一次诊断" in err["error"]

        out_dir = tmp_path / "run_1"
        out_dir.mkdir()
        srv.state.finish_diagnosis(out_dir, _sample_payload(), None, 1.2)

        code, _ = _req(base, "/api/chat", method="POST", body={"question": "   "}, session_token=tok, csrf_token=csrf)
        assert code == 400

        code, _ = _req(base, "/api/chat", method="POST", body={"question": "问" * 2001}, session_token=tok, csrf_token=csrf)
        assert code == 400


def test_chat_mock_qwen_citations_ip_masking_and_thinking_retry(tmp_path: Path):
    out_dir = tmp_path / "run_2"
    out_dir.mkdir()
    (out_dir / "prompt_export.txt").write_text(
        DIAG_SYSTEM + "\n\n[E1] DU 节点 10.24.8.15 上行异常，本机 127.0.0.1 忽略，监听 0.0.0.0",
        encoding="utf-8",
    )
    captured_payloads: list[dict[str, Any]] = []

    def fake_urlopen(req: Request, timeout: int = 60):
        body = json.loads(req.data.decode("utf-8"))
        captured_payloads.append(body)
        if len(captured_payloads) == 1:
            err_body = BytesIO(b'{"error":{"message":"extra inputs are not permitted: enable_thinking"}}')
            raise HTTPError(req.full_url, 400, "Bad Request", {}, err_body)
        return _FakeHTTPResponse({
            "model": "qwen3.5-35b-instruct",
            "choices": [{
                "message": {
                    "content": "结合 [E1] 与 [E2]，这是空口上行功率突降引发的链路失步；另参考 [E99] 与重复 [E1]。"
                }
            }],
            "usage": {"prompt_tokens": 320, "completion_tokens": 96, "total_tokens": 416},
        })

    with _running_server(tmp_path) as (srv, base), \
         patch("ai.chat_service.load_config", return_value=_fake_cfg()), \
         patch("ai.qwen_client.load_config", return_value=_fake_cfg()), \
         patch("ai.chat_service.request.urlopen", side_effect=fake_urlopen):
        tok, csrf = srv.state.session_token, srv.state.csrf_token
        srv.state.finish_diagnosis(out_dir, _sample_payload(), None, 1.5)

        code, data = _req(
            base,
            "/api/chat",
            method="POST",
            body={"question": "节点 10.24.8.15 和 127.0.0.1 的跨层因果是什么？", "mask_ip": True},
            session_token=tok,
            csrf_token=csrf,
        )
        assert code == 200
        assert data["ok"] is True
        am = data["assistant_message"]
        assert am["valid_citations"] == ["E1", "E2"]
        assert am["invalid_citations"] == ["E99"]
        assert "[E99]" in am["content"]
        assert data["usage"]["total_tokens"] == 416

        # 首次带 enable_thinking=False，400 不支持时移除并重试；严禁强加 response_format
        assert len(captured_payloads) == 2
        assert captured_payloads[0]["enable_thinking"] is False
        assert "enable_thinking" not in captured_payloads[1]
        assert "response_format" not in captured_payloads[0]

        sys_text = captured_payloads[0]["messages"][0]["content"]
        user_text = captured_payloads[0]["messages"][-1]["content"]
        assert len(sys_text) <= 3200
        assert "10.24.8.15" not in sys_text and "10.x.x.15" in sys_text
        assert "192.168.10.22" not in sys_text and "192.x.x.22" in sys_text
        assert "127.0.0.1" in sys_text and "0.0.0.0" in sys_text
        assert "10.24.8.15" not in user_text and "10.x.x.15" in user_text and "127.0.0.1" in user_text

        code, hist = _req(base, "/api/chat/history", session_token=tok)
        assert code == 200
        assert hist["has_diagnosis"] is True
        assert len(hist["messages"]) == 2


def test_chat_secret_leak_guard_missing_key_and_unmasked_ip(tmp_path: Path):
    payload = _sample_payload()
    with patch("ai.chat_service.load_config", return_value=_fake_cfg(key="")):
        try:
            chat_service.ask_diagnosis_question(payload, "测试")
            assert False, "应因缺少密钥抛 AIError"
        except chat_service.AIError as exc:
            assert "配置密钥" in str(exc)

    seen_user: list[str] = []

    def leak_urlopen(req: Request, timeout: int = 60):
        body = json.loads(req.data.decode("utf-8"))
        seen_user.append(body["messages"][-1]["content"])
        return _FakeHTTPResponse({
            "model": "qwen3.5-35b",
            "choices": [{"message": {"content": f"泄露测试 {_FAKE_TOKEN}"}}],
            "usage": {"total_tokens": 12},
        })

    with patch("ai.chat_service.load_config", return_value=_fake_cfg()), \
         patch("ai.chat_service.request.urlopen", side_effect=leak_urlopen):
        try:
            chat_service.ask_diagnosis_question(payload, "检查 10.24.8.15", mask_ip=False)
            assert False, "应拦截含密钥回复"
        except chat_service.AIError as exc:
            assert "敏感凭据" in str(exc)
            assert _FAKE_TOKEN not in str(exc)
    assert seen_user == ["检查 10.24.8.15"]

    # HTTP 层 usage 元数据泄露拦截返回 502 且不落历史、不回显密钥
    def usage_leak_urlopen(_req: Request, timeout: int = 60):
        return _FakeHTTPResponse({
            "model": "qwen3.5-35b",
            "choices": [{"message": {"content": "正常回复 [E1]"}}],
            "usage": {"total_tokens": 20, "trace": _FAKE_TOKEN},
        })

    out_dir = tmp_path / "run_leak"
    out_dir.mkdir()
    with _running_server(tmp_path) as (srv, base), \
         patch("ai.chat_service.load_config", return_value=_fake_cfg()), \
         patch("ai.qwen_client.load_config", return_value=_fake_cfg()), \
         patch("ai.chat_service.request.urlopen", side_effect=usage_leak_urlopen):
        tok, csrf = srv.state.session_token, srv.state.csrf_token
        srv.state.finish_diagnosis(out_dir, payload, None, 0.8)
        code, body = _req(
            base, "/api/chat", method="POST",
            body={"question": "检查 usage 防泄露"},
            session_token=tok, csrf_token=csrf,
        )
        assert code == 502
        assert "敏感凭据" in body["error"] and _FAKE_TOKEN not in json.dumps(body)
        _, hist = _req(base, "/api/chat/history", session_token=tok)
        assert hist["messages"] == []


def test_chat_reset_busy_guard_and_auto_clear_on_new_diagnosis(tmp_path: Path):
    out_dir = tmp_path / "run_3"
    out_dir.mkdir()
    started = threading.Event()
    release = threading.Event()

    def slow_urlopen(_req: Request, timeout: int = 60):
        started.set()
        release.wait(timeout=3.0)
        return _FakeHTTPResponse({
            "model": "qwen3.5-35b",
            "choices": [{"message": {"content": "根据 [E1]，建议补充复现日志。"}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 30, "total_tokens": 130},
        })

    with _running_server(tmp_path) as (srv, base), \
         patch("ai.chat_service.load_config", return_value=_fake_cfg()), \
         patch("ai.qwen_client.load_config", return_value=_fake_cfg()), \
         patch("ai.chat_service.request.urlopen", side_effect=slow_urlopen):
        tok, csrf = srv.state.session_token, srv.state.csrf_token
        srv.state.finish_diagnosis(out_dir, _sample_payload(), None, 1.0)

        holder: dict[str, Any] = {}

        def first_call():
            holder["res"] = _req(
                base, "/api/chat", method="POST",
                body={"question": "下次复现加开哪些日志？"},
                session_token=tok, csrf_token=csrf,
            )

        t = threading.Thread(target=first_call)
        t.start()
        assert started.wait(timeout=2.0)

        # 并发第二条返回 409
        code_busy, _ = _req(
            base, "/api/chat", method="POST",
            body={"question": "并发追问"},
            session_token=tok, csrf_token=csrf,
        )
        assert code_busy == 409

        release.set()
        t.join(timeout=3.0)
        assert holder["res"][0] == 200

        # 新诊断完成自动清空历史
        srv.state.finish_diagnosis(out_dir, _sample_payload(), None, 0.9)
        code, hist = _req(base, "/api/chat/history", session_token=tok)
        assert code == 200 and hist["messages"] == []

        # 再聊一轮后测试 /api/chat/reset 清空
        code, _ = _req(
            base, "/api/chat", method="POST",
            body={"question": "生成提单"},
            session_token=tok, csrf_token=csrf,
        )
        assert code == 200
        code, rst = _req(base, "/api/chat/reset", method="POST", body={}, session_token=tok, csrf_token=csrf)
        assert code == 200 and rst["ok"] is True
        code, hist2 = _req(base, "/api/chat/history", session_token=tok)
        assert code == 200 and hist2["messages"] == []


def test_p0_04_stale_chat_returns_409_and_p0_05_secret_in_other_fields(tmp_path: Path, monkeypatch):
    """P0-04 并发切换诊断追问返 409 且不污染新历史；P0-05 拦截及清洗误填在 model/base_url 中的密钥。"""
    from ai import qwen_client

    out_a, out_b = tmp_path / "run_a", tmp_path / "run_b"
    out_a.mkdir()
    out_b.mkdir()
    started, release = threading.Event(), threading.Event()

    def blocked_urlopen(_req: Request, timeout: int = 60):
        started.set()
        release.wait(timeout=3.0)
        return _FakeHTTPResponse({
            "model": "qwen3.5-35b",
            "choices": [{"message": {"content": "旧诊断回答 [E1]"}}],
            "usage": {"total_tokens": 50},
        })

    with _running_server(tmp_path) as (srv, base), \
         patch("ai.chat_service.load_config", return_value=_fake_cfg()), \
         patch("ai.qwen_client.load_config", return_value=_fake_cfg()), \
         patch("ai.chat_service.request.urlopen", side_effect=blocked_urlopen):
        tok, csrf = srv.state.session_token, srv.state.csrf_token
        srv.state.finish_diagnosis(out_a, _sample_payload(), None, 1.0)

        box: dict[str, Any] = {}
        t = threading.Thread(target=lambda: box.update(res=_req(
            base, "/api/chat", method="POST", body={"question": "旧问题"}, session_token=tok, csrf_token=csrf,
        )))
        t.start()
        assert started.wait(timeout=2.0)

        # 在旧追问返回前完成新诊断 B
        srv.state.finish_diagnosis(out_b, _sample_payload(), None, 0.8)
        release.set()
        t.join(timeout=3.0)
        assert box["res"][0] == 409
        _, hist = _req(base, "/api/chat/history", session_token=tok)
        assert hist["messages"] == []

    # P0-05: 含 5 字符短密钥在内的任意非空密钥误填到 model/base_url 时保存返 400，读取与追问历史均脱敏
    cfg_dir = tmp_path / "cfg_p05"
    cfg_dir.mkdir()
    monkeypatch.setattr(qwen_client, "CONFIG_DIR", cfg_dir)
    for var in ("QWEN_API_KEY", "QWEN_BASE_URL", "QWEN_MODEL"):
        monkeypatch.delenv(var, raising=False)
    (cfg_dir / "settings.example.json").write_text(json.dumps({
        "llm": {"base_url": "https://ex.invalid/v1", "model": "m1", "temperature": 0.1}
    }), encoding="utf-8")
    for sentinel in ("sec_sentinel_" + "9" * 10, "k9" + "x7z"):
        (cfg_dir / "settings.local.json").write_text(json.dumps({
            "llm": {"api_key": sentinel, "model": f"bad-{sentinel}", "base_url": f"https://ex.invalid/{sentinel}"}
        }), encoding="utf-8")
        with _running_server(tmp_path) as (srv, base):
            tok, csrf = srv.state.session_token, srv.state.csrf_token
            c_set, s_data = _req(base, "/api/settings", session_token=tok)
            assert c_set == 200 and sentinel not in json.dumps(s_data) and "[REDACTED]" in s_data["model"] and "[REDACTED]" in s_data["base_url"]
            c_hist, h_data = _req(base, "/api/chat/history", session_token=tok)
            assert c_hist == 200 and sentinel not in json.dumps(h_data) and "[REDACTED]" in h_data["model"]
            c_bad, err_b = _req(base, "/api/settings", method="POST", session_token=tok, csrf_token=csrf, body={"base_url": "https://ex.invalid/v1", "model": sentinel})
            assert c_bad == 400 and sentinel not in json.dumps(err_b)
            c_bad2, err_b2 = _req(base, "/api/settings", method="POST", session_token=tok, csrf_token=csrf, body={"base_url": f"https://ex.invalid/{sentinel}", "model": "m1"})
            assert c_bad2 == 400 and sentinel not in json.dumps(err_b2)


def test_p1_08_ipv6_masking_and_p1_09_total_budget_and_bounded_history():
    """P1-08 隐藏真实 IP 覆盖冒号前缀/方括号 IPv6 且保留时间戳与回环；P1-09 整包总字符 <= 10000。"""
    payload = _sample_payload()
    payload["overall_verdict"] = "时间 10:52:23 src:fd00::1 dst:2001:db8::42 与 [2001:db8::99]:38412 告警，回环 ::1 与 :: 保留"
    captured: list[dict[str, Any]] = []

    def cap_urlopen(req: Request, timeout: int = 60):
        captured.append(json.loads(req.data.decode("utf-8")))
        return _FakeHTTPResponse({"model": "qwen3.5-35b", "choices": [{"message": {"content": "确认 [E1]"}}], "usage": {"total_tokens": 10}})

    long_hist = []
    for i in range(10):
        long_hist.append({"role": "user", "content": f"U{i}_" + ("问" * 1200)})
        long_hist.append({"role": "assistant", "content": f"A{i}_" + ("答" * 1200)})

    with patch("ai.chat_service.load_config", return_value=_fake_cfg()), \
         patch("ai.chat_service.request.urlopen", side_effect=cap_urlopen):
        chat_service.ask_diagnosis_question(
            payload, "10:52:23 src:fd00::1 dst:2001:db8::42 fe80::1 dead:beef::1 [fd00::1]:38412 ::1",
            history=long_hist, mask_ip=True,
        )
    msgs = captured[0]["messages"]
    assert sum(len(m["content"]) for m in msgs) <= 10000
    assert msgs[0]["role"] == "system" and msgs[-1]["role"] == "user"
    hist_msgs = msgs[1:-1]
    assert len(hist_msgs) % 2 == 0 and len(hist_msgs) >= 2
    assert hist_msgs[-2]["content"].startswith("U9_") and hist_msgs[-1]["content"].startswith("A9_")
    sys_c, usr_c = msgs[0]["content"], msgs[-1]["content"]
    assert "fd00::1" not in sys_c and "src:fd00::xxxx" in sys_c and "dst:2001::xxxx" in sys_c and "[2001::xxxx]:38412" in sys_c
    assert "10:52:23" in sys_c and "::1" in sys_c
    assert all(raw not in usr_c for raw in ("fd00::1", "2001:db8::42", "fe80::1", "dead:beef::1"))
    assert "src:fd00::xxxx" in usr_c and "dst:2001::xxxx" in usr_c and "fe80::xxxx" in usr_c and "dead::xxxx" in usr_c
    assert "[fd00::xxxx]:38412" in usr_c and "10:52:23" in usr_c and "::1" in usr_c
