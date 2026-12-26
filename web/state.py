"""Web 后端共享应用态：鉴权令牌、图表白名单、DU 路径锁、诊断缓存与浏览器探测。"""
from copy import deepcopy
from http.cookies import SimpleCookie
import hmac
import importlib.util
import os
from pathlib import Path
import re
import secrets
import shutil
import threading
import time
from typing import Any, Callable

from . import COOKIE_NAME
from .decoder_service import DecoderService
from .pipeline_events import apply_pipeline_event, init_pipeline_steps
from .sse import SSEBroker
from .tools_runner import ToolsRunner

_CHART_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_MAX_STORED_CHAT_MESSAGES = 40


def find_edge_binary() -> str | None:
    """按约定顺序探测本机 Microsoft Edge 可执行文件路径。"""
    if found := shutil.which("msedge"):
        return found
    candidates = [
        Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
    ]
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        candidates.append(Path(local_app) / r"Microsoft\Edge\Application\msedge.exe")
    for path in candidates:
        if path.is_file():
            return str(path)
    return None


def find_chrome_binary() -> str | None:
    """在未安装 Edge 时回退探测 Chrome 可执行文件。"""
    if found := shutil.which("chrome"):
        return found
    candidates = [
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
    ]
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        candidates.append(Path(local_app) / r"Google\Chrome\Application\chrome.exe")
    for path in candidates:
        if path.is_file():
            return str(path)
    return None


def detect_capabilities() -> dict[str, bool]:
    """探测外壳能力（不导入 webview，保持零副作用与低耦合）。"""
    return {
        "pywebview": importlib.util.find_spec("webview") is not None,
        "edge": find_edge_binary() is not None,
    }


def _default_open_local(path: str) -> None:
    os.startfile(path)


class AppState:
    """线程安全的 Web 后端状态容器。"""

    def __init__(
        self,
        shell_mode: str = "headless",
        *,
        heartbeat_interval: float = 15.0,
        open_local_fn: Callable[[str], None] | None = None,
        output_dir_factory: Callable[[], Path] | None = None,
    ):
        self._auth_lock = threading.Lock()
        self._ticket: str | None = secrets.token_urlsafe(24)
        self.session_token: str = secrets.token_urlsafe(32)
        self.csrf_token: str = secrets.token_urlsafe(24)
        self.shell_mode: str = shell_mode
        self.capabilities: dict[str, bool] = detect_capabilities()
        self.pywebview_window: Any = None
        self.open_local_fn: Callable[[str], None] = open_local_fn or _default_open_local
        self.output_dir_factory = output_dir_factory

        self.sse = SSEBroker(max_history=256, heartbeat_interval=heartbeat_interval)

        self._chart_lock = threading.Lock()
        self._chart_seq = 0
        self._charts: dict[str, tuple[str, Path]] = {}

        self._du_locks_guard = threading.Lock()
        self._du_locks: dict[str, threading.Lock] = {}

        self._diag_lock = threading.Lock()
        self._diag_running = False
        self._diag_task_id = 0
        self._diag_gen = 0
        self._diag_started_at: float | None = None
        self._diag_error: str | None = None
        self._diag_pct: int = 0
        self._diag_message: str = ""
        self._diag_steps: list[dict[str, Any]] = []
        self._diag_inputs: list[Path] = []
        self._latest_diag: dict[str, Any] | None = None

        self._chat_lock = threading.Lock()
        self._chat_busy = False
        self._chat_gen = 0
        self._chat_seq = 0
        self._chat_history: list[dict[str, Any]] = []

        self._cleaned = False
        self._clean_lock = threading.Lock()
        self.tools = ToolsRunner(self)
        self.decoder = DecoderService(self)

    def peek_ticket(self) -> str | None:
        with self._auth_lock:
            return self._ticket

    def ensure_ticket(self) -> str:
        with self._auth_lock:
            if not self._ticket:
                self._ticket = secrets.token_urlsafe(24)
            return self._ticket

    def consume_ticket(self, candidate: str | None) -> bool:
        if not candidate:
            return False
        with self._auth_lock:
            expected = self._ticket
            if not expected or not hmac.compare_digest(candidate, expected):
                return False
            self._ticket = None
            return True

    def verify_session(self, cookie_header: str | None, token_header: str | None) -> bool:
        if token_header and hmac.compare_digest(token_header.strip(), self.session_token):
            return True
        if not cookie_header:
            return False
        jar = SimpleCookie()
        try:
            jar.load(cookie_header)
        except Exception:
            return False
        morsel = jar.get(COOKIE_NAME)
        if morsel is None:
            return False
        return hmac.compare_digest(morsel.value, self.session_token)

    def verify_csrf(self, token_header: str | None) -> bool:
        if not token_header:
            return False
        return hmac.compare_digest(token_header.strip(), self.csrf_token)

    def register_chart(self, path: str | Path, owner: str = "diag") -> str:
        resolved = Path(path).resolve()
        with self._chart_lock:
            self._chart_seq += 1
            cid = f"{owner}_{self._chart_seq}_{secrets.token_hex(4)}"
            self._charts[cid] = (owner, resolved)
            return cid

    def clear_charts(self, owner: str) -> None:
        with self._chart_lock:
            stale = [cid for cid, (tag, _) in self._charts.items() if tag == owner]
            for cid in stale:
                self._charts.pop(cid, None)

    def is_valid_chart_id(self, chart_id: str | None) -> bool:
        return bool(chart_id and _CHART_ID_RE.fullmatch(chart_id))

    def get_chart_path(self, chart_id: str | None) -> Path | None:
        if not self.is_valid_chart_id(chart_id):
            return None
        with self._chart_lock:
            entry = self._charts.get(chart_id)
        if not entry:
            return None
        path = entry[1]
        return path if path.is_file() else None

    def get_du_lock(self, target_path: Path) -> threading.Lock:
        key = str(target_path.resolve()).lower()
        with self._du_locks_guard:
            lock = self._du_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._du_locks[key] = lock
            return lock

    def try_start_diagnosis(self, mode: str = "mock") -> int | None:
        with self._diag_lock:
            if self._diag_running:
                return None
            self._diag_running = True
            self._diag_task_id += 1
            self._diag_started_at = time.perf_counter()
            self._diag_error = None
            self._diag_pct = 0
            self._diag_message = "正在准备诊断流水线..."
            self._diag_steps = init_pipeline_steps(mode)
            return self._diag_task_id

    def update_diagnosis_progress(self, event: dict[str, Any]) -> dict[str, Any]:
        with self._diag_lock:
            if not self._diag_steps:
                self._diag_steps = init_pipeline_steps("mock")
            pct, msg, step_index, snapshot = apply_pipeline_event(self._diag_steps, event)
            self._diag_pct = pct
            self._diag_message = msg
            return {"pct": pct, "message": msg, "step_index": step_index, "steps": snapshot}

    def get_pipeline_steps(self) -> list[dict[str, Any]]:
        with self._diag_lock:
            return deepcopy(self._diag_steps)

    def set_diag_inputs(self, paths: list[str | Path]) -> None:
        resolved: list[Path] = []
        for raw in paths:
            if not raw or not str(raw).strip():
                continue
            try:
                resolved.append(Path(raw).resolve())
            except OSError:
                continue
        with self._diag_lock:
            self._diag_inputs = resolved

    def get_protected_input_paths(self) -> list[Path]:
        with self._diag_lock:
            return list(self._diag_inputs)

    def finish_diagnosis(
        self,
        output: Path,
        payload: dict[str, Any],
        du_runtime: dict[str, Any] | None,
        elapsed: float,
    ) -> None:
        with self._diag_lock:
            self._diag_running = False
            self._diag_error = None
            self._diag_gen += 1
            self._latest_diag = {
                "output": Path(output).resolve(),
                "payload": payload,
                "du_runtime": du_runtime,
                "elapsed": float(elapsed),
            }
            with self._chat_lock:
                self._chat_gen += 1
                self._chat_history.clear()

    def fail_diagnosis(self, message: str) -> None:
        with self._diag_lock:
            self._diag_running = False
            self._diag_error = message

    def get_latest_payload(self) -> dict[str, Any] | None:
        with self._diag_lock:
            if not self._latest_diag:
                return None
            return self._latest_diag["payload"]

    def get_latest_output(self) -> Path | None:
        with self._diag_lock:
            if not self._latest_diag:
                return None
            return self._latest_diag["output"]

    def get_du_runtime(self) -> dict[str, Any] | None:
        with self._diag_lock:
            if not self._latest_diag:
                return None
            return self._latest_diag["du_runtime"]

    def get_diag_snapshot(self) -> dict[str, Any]:
        with self._diag_lock:
            return {
                "running": self._diag_running,
                "task_id": self._diag_task_id,
                "has_result": self._latest_diag is not None,
                "error": self._diag_error,
                "elapsed": self._latest_diag["elapsed"] if self._latest_diag else None,
                "progress_pct": self._diag_pct,
                "progress_message": self._diag_message,
                "pipeline_steps": deepcopy(self._diag_steps),
            }

    def get_chat_history(self) -> list[dict[str, Any]]:
        with self._chat_lock:
            return deepcopy(self._chat_history)

    def try_begin_chat(self) -> tuple[str, tuple[int, int, dict[str, Any], Path, list[dict[str, Any]]] | None]:
        """同一临界区校验并发与诊断快照，原子取出 (diag_gen, chat_gen, payload, output_dir, history)。"""
        with self._diag_lock:
            diag = self._latest_diag
            if diag is None:
                return "no_diag", None
            dgen = self._diag_gen
            payload_copy = deepcopy(diag["payload"])
            out_dir = Path(diag["output"])
            with self._chat_lock:
                if self._chat_busy:
                    return "busy", None
                self._chat_busy = True
                return "ok", (dgen, self._chat_gen, payload_copy, out_dir, deepcopy(self._chat_history))

    def abort_chat(self) -> None:
        with self._chat_lock:
            self._chat_busy = False

    def finish_chat(
        self, diag_gen: int, chat_gen: int, question: str, result: dict[str, Any],
    ) -> tuple[bool, dict[str, Any] | None, dict[str, Any] | None]:
        """原子释放忙标记并核对代次：若诊断或会话已切换则丢弃过期回复返回 stale=True。"""
        now = time.strftime("%H:%M:%S")
        with self._diag_lock:
            cur_dgen = self._diag_gen
            with self._chat_lock:
                self._chat_busy = False
                if diag_gen != cur_dgen or chat_gen != self._chat_gen:
                    return True, None, None
                self._chat_seq += 1
                u_msg = {"id": f"chat_{self._chat_seq}", "role": "user", "content": question,
                         "valid_citations": [], "invalid_citations": [], "created_at": now}
                self._chat_seq += 1
                a_msg = {"id": f"chat_{self._chat_seq}", "role": "assistant",
                         "content": str(result.get("content") or ""),
                         "valid_citations": list(result.get("valid_citations") or []),
                         "invalid_citations": list(result.get("invalid_citations") or []),
                         "usage": dict(result.get("usage") or {}), "created_at": now}
                self._chat_history.extend((u_msg, a_msg))
                if len(self._chat_history) > _MAX_STORED_CHAT_MESSAGES:
                    self._chat_history = self._chat_history[-_MAX_STORED_CHAT_MESSAGES:]
                return False, deepcopy(u_msg), deepcopy(a_msg)

    def clear_chat_history(self) -> None:
        with self._chat_lock:
            self._chat_gen += 1
            self._chat_history.clear()

    def cleanup(self) -> None:
        with self._clean_lock:
            if self._cleaned:
                return
            self._cleaned = True
        self.sse.close()
        self.tools.cleanup()
        self.decoder.cleanup()
