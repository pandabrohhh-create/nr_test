"""双外壳启动器：优先 pywebview 纯壳，回退 Edge/Chrome --app 与系统浏览器。"""
import argparse
import signal
import subprocess
import sys
import threading
import time
from typing import Any
import webbrowser

from .server import WorkbenchHTTPServer, create_server
from .state import AppState, find_chrome_binary, find_edge_binary

WINDOW_TITLE = "5G智能诊断聚合工作台"
WINDOW_WIDTH = 1280
WINDOW_HEIGHT = 820
MIN_WIDTH = 1020
MIN_HEIGHT = 690


def _safe_print(message: str, *, stderr: bool = False) -> None:
    """兼容 pythonw.exe 无控制台（stdout/stderr 为 None）的安全输出。"""
    stream = sys.stderr if stderr else sys.stdout
    if stream is None:
        return
    try:
        stream.write(message + "\n")
        stream.flush()
    except OSError:
        pass


def build_bootstrap_url(server: WorkbenchHTTPServer) -> str:
    ticket = server.state.ensure_ticket()
    return f"http://127.0.0.1:{server.server_port}/auth/bootstrap?ticket={ticket}"


def start_server_thread(server: WorkbenchHTTPServer) -> threading.Thread:
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.2},
        daemon=True,
    )
    thread.start()
    return thread


def launch_edge_app(url: str) -> tuple[str, subprocess.Popen | None]:
    """按 Edge --app -> Chrome --app -> 默认浏览器顺序打开前端地址。"""
    edge = find_edge_binary()
    if edge:
        proc = subprocess.Popen(
            [edge, f"--app={url}", f"--window-size={WINDOW_WIDTH},{WINDOW_HEIGHT}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return "edge", proc
    chrome = find_chrome_binary()
    if chrome:
        proc = subprocess.Popen(
            [chrome, f"--app={url}", f"--window-size={WINDOW_WIDTH},{WINDOW_HEIGHT}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return "edge", proc
    webbrowser.open(url)
    return "edge", None


def wait_for_edge_shutdown(
    state: AppState,
    *,
    connect_grace: float = 30.0,
    disconnect_grace: float = 8.0,
    poll_interval: float = 0.1,
    stop_event: threading.Event | None = None,
) -> str:
    """监控 SSE 活跃连接数，支持首次连接宽限期与断线刷新宽限期。"""
    started = time.monotonic()
    poll = max(0.02, float(poll_interval))
    while True:
        if stop_event is not None and stop_event.is_set():
            return "stopped"
        now = time.monotonic()
        active = state.sse.active_count
        had_conn = state.sse.had_connection
        last_disc = state.sse.last_disconnect_at
        if not had_conn:
            if now - started >= connect_grace:
                return "connect_timeout"
        elif active == 0 and last_disc is not None:
            if now - last_disc >= disconnect_grace:
                return "disconnect_timeout"
        if stop_event is not None:
            if stop_event.wait(poll):
                return "stopped"
        else:
            time.sleep(poll)


def run_pywebview_shell(server: WorkbenchHTTPServer, bootstrap_url: str) -> None:
    """延迟导入 webview 启动纯壳桌面窗，严禁调用 evaluate_js。"""
    import webview  # 延迟导入，保证无 pywebview 环境也能无错导入本模块

    server.state.shell_mode = "pywebview"
    window = webview.create_window(
        WINDOW_TITLE,
        url=bootstrap_url,
        width=WINDOW_WIDTH,
        height=WINDOW_HEIGHT,
        min_size=(MIN_WIDTH, MIN_HEIGHT),
    )
    server.state.pywebview_window = window

    def on_closed() -> None:
        server.state.pywebview_window = None
        server.state.cleanup()

    if hasattr(window, "events") and hasattr(window.events, "closed"):
        window.events.closed += on_closed
    try:
        webview.start()
    finally:
        server.state.pywebview_window = None


def shutdown_server(server: WorkbenchHTTPServer, thread: threading.Thread | None = None) -> None:
    """统一优雅退出：终止子进程、清理临时目录并关闭 HTTP Server。"""
    server.state.cleanup()
    try:
        server.shutdown()
    except Exception:
        pass
    try:
        server.server_close()
    except Exception:
        pass
    if thread is not None and thread.is_alive():
        thread.join(timeout=3.0)


def run_launcher(
    *,
    shell: str = "auto",
    no_open: bool = False,
    connect_grace: float = 30.0,
    disconnect_grace: float = 8.0,
    heartbeat_interval: float = 15.0,
    stop_event: threading.Event | None = None,
    server: WorkbenchHTTPServer | None = None,
    edge_opener: Any = None,
) -> int:
    """启动本地 Web 服务并按所选外壳模式托管生命周期。"""
    initial_mode = "headless" if (shell == "headless" or no_open) else shell
    srv = server or create_server(shell_mode=initial_mode, heartbeat_interval=heartbeat_interval)
    if server is not None:
        srv.state.shell_mode = initial_mode
    thread = start_server_thread(srv)
    stop = stop_event or threading.Event()
    opener = edge_opener or launch_edge_app

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop.set()

    prev_sigint = None
    if threading.current_thread() is threading.main_thread():
        try:
            prev_sigint = signal.getsignal(signal.SIGINT)
            signal.signal(signal.SIGINT, _on_signal)
        except (ValueError, OSError):
            prev_sigint = None

    try:
        base_url = f"http://127.0.0.1:{srv.server_port}"
        if shell == "headless" or no_open:
            srv.state.shell_mode = "headless"
            _safe_print(f"[nr_log_workbench] Web 后端已就绪：{base_url}/api/health (mode=headless)")
            while not stop.is_set():
                stop.wait(0.25)
            return 0

        if shell == "pywebview":
            url = build_bootstrap_url(srv)
            run_pywebview_shell(srv, url)
            return 0

        if shell == "auto":
            url = build_bootstrap_url(srv)
            try:
                run_pywebview_shell(srv, url)
                return 0
            except Exception as exc:
                _safe_print(
                    f"[nr_log_workbench] pywebview 不可用，自动回退 Edge 模式：{type(exc).__name__}",
                    stderr=True,
                )
                srv.state.pywebview_window = None

        srv.state.shell_mode = "edge"
        url = build_bootstrap_url(srv)
        mode_name, _ = opener(url)
        srv.state.shell_mode = mode_name
        wait_for_edge_shutdown(
            srv.state,
            connect_grace=connect_grace,
            disconnect_grace=disconnect_grace,
            stop_event=stop,
        )
        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        if prev_sigint is not None:
            try:
                signal.signal(signal.SIGINT, prev_sigint)
            except (ValueError, OSError):
                pass
        shutdown_server(srv, thread)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="5G智能诊断聚合工作台 Web 双外壳启动器")
    parser.add_argument(
        "--shell",
        choices=("auto", "pywebview", "edge", "headless"),
        default="auto",
        help="外壳模式：auto（优先 pywebview，失败回退 Edge）、pywebview、edge、headless",
    )
    parser.add_argument("--no-open", action="store_true", help="仅启动本地服务不弹出窗口，便于联调")
    parser.add_argument("--connect-grace", type=float, default=30.0, help="Edge 模式首次连接宽限秒数")
    parser.add_argument("--disconnect-grace", type=float, default=8.0, help="Edge 模式断线回收宽限秒数")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    return run_launcher(
        shell=args.shell,
        no_open=args.no_open,
        connect_grace=args.connect_grace,
        disconnect_grace=args.disconnect_grace,
    )


if __name__ == "__main__":
    raise SystemExit(main())
