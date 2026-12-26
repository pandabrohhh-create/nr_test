"""基于标准库 ThreadingHTTPServer 的本地无头 Web 服务、安全鉴权与 SSE 端点。"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
import queue
import select
import socket
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

from . import COOKIE_NAME, ROOT, chat_routes, decoder_routes, routes
from .sse import HEARTBEAT_FRAME
from .state import AppState

_MAX_BODY_BYTES = 1024 * 1024
_ALLOWED_HOSTS = {"127.0.0.1", "localhost"}

PLACEHOLDER_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>5G智能诊断聚合工作台</title>
<style>
  body{margin:0;font:14px/1.6 "Microsoft YaHei UI","Segoe UI",sans-serif;background:#f4f7fb;color:#172d49;display:grid;place-items:center;min-height:100vh}
  .card{background:#fff;border:1px solid #dbe4f0;border-radius:14px;padding:28px 32px;max-width:520px;width:90%;box-shadow:0 8px 24px rgba(18,45,73,.07)}
  .badge{display:inline-block;background:#2563eb;color:#fff;font-weight:700;padding:3px 9px;border-radius:6px;font-size:12px;margin-right:8px}
  h1{margin:0 0 12px;font-size:20px;display:flex;align-items:center}
  .row{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #edf2f7}
  .row:last-child{border-bottom:none}
  .k{color:#526580}.v{font-weight:600;font-family:Consolas,"Microsoft YaHei UI",monospace}
  .ok{color:#057a55}.warn{color:#b45309}
</style>
</head>
<body>
<main class="card">
  <h1><span class="badge">5G NR</span>智能诊断工作台（Web 后端就绪）</h1>
  <div class="row"><span class="k">后端状态</span><span id="status" class="v ok">检测中...</span></div>
  <div class="row"><span class="k">外壳模式</span><span id="mode" class="v">—</span></div>
  <div class="row"><span class="k">服务版本</span><span id="ver" class="v">—</span></div>
  <div class="row"><span class="k">SSE 连接状态</span><span id="sse" class="v warn">连接中...</span></div>
  <div class="row"><span class="k">SSE 心跳计数</span><span id="hb" class="v">0</span></div>
</main>
<script>
(async () => {
  try {
    const h = await fetch('/api/health').then(r => r.json());
    document.getElementById('status').textContent = h.ok ? '已就绪' : '异常';
    document.getElementById('mode').textContent = h.mode || 'unknown';
    document.getElementById('ver').textContent = h.version || '—';
  } catch (_) {
    document.getElementById('status').textContent = '连接失败';
  }
  let hb = 0;
  const sseEl = document.getElementById('sse');
  const hbEl = document.getElementById('hb');
  const es = new EventSource('/api/events');
  es.addEventListener('ready', () => { sseEl.textContent = '已连接'; sseEl.className = 'v ok'; });
  es.addEventListener('heartbeat', () => { hb += 1; hbEl.textContent = String(hb); sseEl.textContent = '已连接'; sseEl.className = 'v ok'; });
  es.onerror = () => { sseEl.textContent = '重连中...'; sseEl.className = 'v warn'; };
})();
</script>
</body>
</html>
"""

_GET_ROUTES = {
    "/api/session": routes.handle_session,
    "/api/result/latest": routes.handle_result_latest,
    "/api/tools/phy/status": routes.handle_phy_status,
    "/api/settings": routes.handle_get_settings,
    "/api/decoder/status": decoder_routes.handle_decoder_status,
    "/api/decoder/access-analysis": decoder_routes.handle_decoder_access_get,
    "/api/chat/history": chat_routes.handle_chat_history,
}
_GET_QUERY_ROUTES = {
    "/api/charts/file": routes.handle_chart_file,
    "/api/charts/du": routes.handle_chart_du,
    "/api/decoder/frames": decoder_routes.handle_decoder_frames,
    "/api/decoder/locate": decoder_routes.handle_decoder_locate,
    "/api/decoder/frame-detail": decoder_routes.handle_decoder_frame_detail,
}
_POST_ROUTES = {
    "/api/dialog/pick": routes.handle_dialog_pick,
    "/api/classify-dir": routes.handle_classify_dir,
    "/api/classify-cu": routes.handle_classify_cu,
    "/api/diagnose": routes.handle_diagnose,
    "/api/tools/phy/run": routes.handle_phy_run,
    "/api/tools/phy/export": routes.handle_phy_export,
    "/api/tools/ping/run": routes.handle_ping_run,
    "/api/tools/ping/save": routes.handle_ping_save,
    "/api/tools/decoder/open": routes.handle_decoder_open,
    "/api/open-local": routes.handle_open_local,
    "/api/settings": routes.handle_post_settings,
    "/api/decoder/decode": decoder_routes.handle_decoder_decode,
    "/api/decoder/access-analysis": decoder_routes.handle_decoder_access_start,
    "/api/decoder/preheat": decoder_routes.handle_decoder_preheat,
    "/api/decoder/export-csv": decoder_routes.handle_decoder_export_csv,
    "/api/chat": chat_routes.handle_chat_ask,
    "/api/chat/reset": chat_routes.handle_chat_reset,
}


class WorkbenchHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, state: AppState, static_dir: Path | None = None):
        self.state = state
        self.static_dir = (static_dir or (ROOT / "frontend" / "dist")).resolve()
        super().__init__(("127.0.0.1", 0), WorkbenchRequestHandler)


class WorkbenchRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        # 禁止打印请求行，避免意外记录任何引导凭据或敏感参数。
        return

    @property
    def state(self) -> AppState:
        return self.server.state  # type: ignore[attr-defined]

    def _host_allowed(self) -> bool:
        raw_host = (self.headers.get("Host") or "").strip()
        if not raw_host:
            return False
        try:
            parsed = urlsplit(f"http://{raw_host}")
            port = parsed.port
        except ValueError:
            return False
        if (parsed.hostname or "").lower() not in _ALLOWED_HOSTS:
            return False
        eff_port = port if port is not None else 80
        return eff_port == self.server.server_port

    def _origin_allowed(self, *, require_origin: bool = False) -> bool:
        origin = self.headers.get("Origin")
        if origin is None:
            return not require_origin
        origin = origin.strip()
        if not origin or origin.lower() == "null":
            return False
        try:
            parsed = urlsplit(origin)
            port = parsed.port
        except ValueError:
            return False
        if parsed.scheme != "http" or (parsed.hostname or "").lower() not in _ALLOWED_HOSTS:
            return False
        eff_port = port if port is not None else 80
        return eff_port == self.server.server_port

    def _check_session(self) -> bool:
        return self.state.verify_session(
            self.headers.get("Cookie"),
            self.headers.get("X-Session-Token"),
        )

    def _send_bytes(
        self,
        status: int,
        data: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if data:
            self.wfile.write(data)

    def _send_json(self, status: int, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        headers = {"Cache-Control": "no-store", **(extra_headers or {})}
        self._send_bytes(status, raw, "application/json; charset=utf-8", headers)

    def _send_route_response(self, resp: routes.RouteResponse) -> None:
        if isinstance(resp.body, (bytes, bytearray)):
            self._send_bytes(resp.status, bytes(resp.body), resp.content_type, resp.headers)
        else:
            self._send_json(resp.status, resp.body, resp.headers)

    def _read_json_body(self) -> tuple[dict[str, Any] | None, str | None]:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return {}, None
        try:
            length = int(raw_len)
        except ValueError:
            return None, "无效的 Content-Length"
        if length < 0 or length > _MAX_BODY_BYTES:
            return None, "请求体超出允许大小限制"
        raw = self.rfile.read(length) if length else b""
        if not raw.strip():
            return {}, None
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None, "请求体必须是合法 UTF-8 JSON"
        if not isinstance(parsed, dict):
            return None, "请求体必须是 JSON 对象"
        return parsed, None

    def _handle_bootstrap(self, query: dict[str, list[str]]) -> None:
        if not self._host_allowed():
            return self._send_json(403, {"error": "非法 Host"})
        ticket = (query.get("ticket") or [""])[0]
        if not self.state.consume_ticket(ticket):
            return self._send_json(403, {"error": "引导凭据无效或已失效"})
        cookie = f"{COOKIE_NAME}={self.state.session_token}; HttpOnly; SameSite=Strict; Path=/"
        self._send_bytes(302, b"", "text/plain; charset=utf-8", {
            "Set-Cookie": cookie,
            "Location": "/",
            "Cache-Control": "no-store",
        })

    def _client_disconnected(self) -> bool:
        sock = getattr(self, "connection", None)
        if sock is None:
            return True
        try:
            readable, _, errored = select.select([sock], [], [sock], 0)
            if errored:
                return True
            if readable:
                peek = sock.recv(1, socket.MSG_PEEK)
                return peek == b""
            return False
        except OSError:
            return True

    def _handle_sse(self, query: dict[str, list[str]]) -> None:
        raw_last = self.headers.get("Last-Event-ID") or (query.get("last_event_id") or [""])[0]
        last_id: int | None = None
        if raw_last:
            try:
                last_id = int(raw_last.strip())
            except ValueError:
                last_id = None

        sub, replay = self.state.sse.subscribe(last_id)
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache, no-transform")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            ready = f': connected\nevent: ready\ndata: {{"active": {self.state.sse.active_count}}}\n\n'.encode("utf-8")
            self.wfile.write(ready)
            for frame in replay:
                self.wfile.write(frame)
            self.wfile.flush()
            interval = max(0.05, float(self.state.sse.heartbeat_interval))
            next_hb = time.monotonic() + interval
            while not self.state.sse.closed:
                if self._client_disconnected():
                    break
                now = time.monotonic()
                if now >= next_hb:
                    self.wfile.write(HEARTBEAT_FRAME)
                    self.wfile.flush()
                    next_hb = now + interval
                wait = min(0.25, max(0.02, next_hb - time.monotonic()))
                try:
                    item = sub.queue.get(timeout=wait)
                except queue.Empty:
                    if self._client_disconnected():
                        break
                    continue
                if item is None:
                    break
                self.wfile.write(item)
                self.wfile.flush()
                next_hb = time.monotonic() + interval
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            self.state.sse.unsubscribe(sub)
            self.close_connection = True

    def _serve_static(self, path: str) -> None:
        static_root: Path = self.server.static_dir  # type: ignore[attr-defined]
        index_file = static_root / "index.html"
        if not index_file.is_file():
            if path in ("/", "/index.html") or not Path(path).suffix:
                return self._send_bytes(
                    200,
                    PLACEHOLDER_HTML.encode("utf-8"),
                    "text/html; charset=utf-8",
                    {"Cache-Control": "no-store"},
                )
            return self._send_json(404, {"error": "未找到静态资源"})
        rel = path.lstrip("/") or "index.html"
        target = (static_root / rel).resolve()
        try:
            target.relative_to(static_root)
        except ValueError:
            return self._send_json(403, {"error": "禁止访问目录外资源"})
        if target.is_file():
            mime, _ = mimetypes.guess_type(str(target))
            return self._send_bytes(200, target.read_bytes(), mime or "application/octet-stream")
        if not Path(rel).suffix:
            return self._send_bytes(
                200,
                index_file.read_bytes(),
                "text/html; charset=utf-8",
                {"Cache-Control": "no-store"},
            )
        self._send_json(404, {"error": "未找到静态资源"})

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        path, query = parsed.path, parse_qs(parsed.query)
        if path == "/auth/bootstrap":
            return self._handle_bootstrap(query)
        if path == "/api/health":
            return self._send_route_response(routes.handle_health(self.state))
        if path.startswith("/api/"):
            if not self._host_allowed():
                return self._send_json(403, {"error": "非法 Host"})
            if not self._check_session():
                return self._send_json(401, {"error": "未授权访问，请重新通过本地工作台启动"})
            if path == "/api/events":
                return self._handle_sse(query)
            if handler := _GET_ROUTES.get(path):
                return self._send_route_response(handler(self.state))
            if qhandler := _GET_QUERY_ROUTES.get(path):
                return self._send_route_response(qhandler(self.state, query))
            return self._send_json(404, {"error": "未知接口"})
        self._serve_static(path)

    def _handle_write(self, method: str) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            return self._send_json(404, {"error": "未知接口"})
        token_hdr = self.headers.get("X-Session-Token")
        token_ok = bool(token_hdr and self.state.verify_session(None, token_hdr))
        cookie_ok = (not token_ok) and self.state.verify_session(self.headers.get("Cookie"), None)
        if not (token_ok or cookie_ok):
            return self._send_json(401, {"error": "未授权访问"})
        if not self._host_allowed() or not self._origin_allowed(require_origin=cookie_ok):
            return self._send_json(403, {"error": "非法来源或 Host 校验未通过"})
        if not self.state.verify_csrf(self.headers.get("X-CSRF-Token")):
            return self._send_json(403, {"error": "CSRF 校验未通过"})
        if method != "POST":
            return self._send_json(405, {"error": f"接口不支持 {method} 方法"})
        handler = _POST_ROUTES.get(path)
        if handler is None:
            return self._send_json(404, {"error": "未知接口"})
        body, err = self._read_json_body()
        if err is not None:
            return self._send_json(400, {"error": err})
        self._send_route_response(handler(self.state, body or {}))

    def do_POST(self) -> None:
        self._handle_write("POST")

    def do_PUT(self) -> None:
        self._handle_write("PUT")

    def do_DELETE(self) -> None:
        self._handle_write("DELETE")


def create_server(
    shell_mode: str = "headless",
    *,
    heartbeat_interval: float = 15.0,
    static_dir: Path | None = None,
    open_local_fn=None,
    output_dir_factory=None,
) -> WorkbenchHTTPServer:
    """创建绑定 127.0.0.1:0 的本地工作台 HTTP 服务实例。"""
    state = AppState(
        shell_mode=shell_mode,
        heartbeat_interval=heartbeat_interval,
        open_local_fn=open_local_fn,
        output_dir_factory=output_dir_factory,
    )
    return WorkbenchHTTPServer(state, static_dir=static_dir)
