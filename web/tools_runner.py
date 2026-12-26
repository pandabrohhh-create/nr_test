"""独立专项工具运行器：PHY 频偏子进程、Ping CDF 分析与无头信令解码启动器。"""
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from typing import Any

from analyzers.ping_cdf_adapter import analyze_ping_log
from core.schemas import _plain
from ui.phy_tool_window import (
    ARTIFACTS,
    STAGES,
    export_results,
    format_metrics,
    run_phy_script,
)

from .export_guard import atomic_copy_file, validate_export_target

DECODER_PATH = Path(__file__).resolve().parents[1] / "tools" / "cpcs_cdl" / "5G信令解码工具.py"
DECODER_BOOT = """
import importlib.util, sys
spec = importlib.util.spec_from_file_location("signal_decoder", sys.argv[1])
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
app = module.Decoder()
if len(sys.argv) > 2:
    app.capture.set(sys.argv[2])
    app.status.set("已从工作台带入抓包文件，点击分析并提取信令")
app.mainloop()
"""


class ToolBusyError(RuntimeError):
    """独立工具已有任务在运行时的互斥异常。"""


def _stop_proc(proc: subprocess.Popen | None) -> bool:
    if not proc or proc.poll() is not None:
        return True
    try:
        proc.terminate()
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=2)
        except (subprocess.TimeoutExpired, OSError):
            pass
    except OSError:
        pass
    try:
        return proc.poll() is not None
    except OSError:
        return True


def _cleanup_dir(temp_dir: tempfile.TemporaryDirectory | None) -> None:
    if temp_dir is None:
        return
    path = Path(temp_dir.name)
    for _ in range(5):
        temp_dir.cleanup()
        if not path.exists():
            return
        threading.Event().wait(0.05)


class ToolsRunner:
    """管理独立 PHY 频偏、独立 Ping 画图与独立信令解码进程生命周期。"""

    def __init__(self, state: Any):
        self._state = state
        self._lock = threading.Lock()
        self._phy_temp = tempfile.TemporaryDirectory(prefix="nr_web_phy_", ignore_cleanup_errors=True)
        self._ping_temp = tempfile.TemporaryDirectory(prefix="nr_web_ping_", ignore_cleanup_errors=True)
        self._closing = False
        self._phy_running = False
        self._phy_task_id = 0
        self._phy_proc: subprocess.Popen | None = None
        self._phy_cancel = threading.Event()
        self._phy_thread: threading.Thread | None = None
        self._phy_source_log: str | None = None
        self._phy_pending_log: str | None = None
        self._phy_result: dict[str, Any] | None = None
        self._phy_error: dict[str, Any] | None = None
        self._phy_charts: dict[str, str] = {}
        self._ping_seq = 0
        self._ping_latest: dict[str, Any] | None = None

    def get_protected_paths(self) -> list[str]:
        with self._lock:
            out: list[str] = []
            for p in (self._phy_source_log, self._phy_pending_log):
                if p:
                    out.append(p)
            if self._ping_latest and self._ping_latest.get("source_log"):
                out.append(str(self._ping_latest["source_log"]))
            return out

    def run_phy(self, log_path: str, *, script_path: str | Path | None = None, timeout: int = 90) -> dict[str, Any]:
        log = Path(log_path).resolve()
        if not log.is_file():
            raise ValueError("未找到所选 PHY 日志文件")
        with self._lock:
            if self._closing:
                raise RuntimeError("服务正在退出，无法启动新任务")
            if self._phy_running:
                raise ToolBusyError("PHY 频偏分析正在运行中，请稍候")
            self._phy_running = True
            self._phy_task_id += 1
            tid = self._phy_task_id
            self._phy_cancel = threading.Event()
            cancel_ev = self._phy_cancel
            self._phy_pending_log = str(log)
            self._phy_error = None
            task_dir = Path(self._phy_temp.name) / f"run_{tid}"

        self._state.sse.publish("phy_started", {"task_id": tid, "file_name": log.name})

        def on_proc(proc: subprocess.Popen) -> None:
            kill = None
            with self._lock:
                if self._closing or cancel_ev.is_set():
                    kill = proc
                else:
                    self._phy_proc = proc
            if kill is not None:
                _stop_proc(kill)

        def worker() -> None:
            try:
                res = run_phy_script(
                    str(log),
                    task_dir,
                    script_path=script_path,
                    timeout=timeout,
                    on_proc=on_proc,
                    cancel_event=cancel_ev,
                )
            except Exception as exc:
                res = {"ok": False, "stage": "launch", "reason": str(exc)[:150] or type(exc).__name__}

            if res.get("ok"):
                self._state.clear_charts("phy")
                files = res["files"]
                cids = {
                    "流1": self._state.register_chart(files["流1_频偏分析图.png"], "phy"),
                    "流2": self._state.register_chart(files["流2_频偏分析图.png"], "phy"),
                }
                with self._lock:
                    self._phy_proc = None
                    self._phy_running = False
                    self._phy_source_log = str(log)
                    self._phy_pending_log = None
                    self._phy_result = res
                    self._phy_error = None
                    self._phy_charts = cids
                    closed = self._closing
                if not closed:
                    self._state.sse.publish("phy_completed", {
                        "task_id": tid,
                        "stream_type": res["stream_type"],
                        "is_single_stream": bool(res["is_single_stream"]),
                        "stream2_all_zero": bool(res["stream2_all_zero"]),
                        "charts": cids,
                    })
            else:
                stage = str(res.get("stage") or "error")
                err = {
                    "stage": stage,
                    "stage_label": STAGES.get(stage, stage),
                    "reason": str(res.get("reason") or "原脚本执行失败"),
                }
                with self._lock:
                    self._phy_proc = None
                    self._phy_running = False
                    self._phy_pending_log = None
                    self._phy_error = err
                    closed = self._closing
                if not closed:
                    self._state.sse.publish("phy_failed", {"task_id": tid, **err})

        thread = threading.Thread(target=worker, daemon=False)
        with self._lock:
            self._phy_thread = thread
        thread.start()
        return {"ok": True, "task_id": tid, "status": "started"}

    def get_phy_status(self) -> dict[str, Any]:
        with self._lock:
            res = self._phy_result
            running = self._phy_running
            source = self._phy_source_log
            pending = self._phy_pending_log
            err = dict(self._phy_error) if self._phy_error else None
            charts = dict(self._phy_charts)
        if not res:
            shown = pending or source
            return {
                "running": running,
                "has_result": False,
                "source_name": Path(shown).name if shown else None,
                "error": err,
                "stream_type": None,
                "is_single_stream": None,
                "stream2_all_zero": None,
                "metrics_text": {},
                "stats": None,
                "charts": {},
            }
        return _plain({
            "running": running,
            "has_result": True,
            "source_name": Path(source).name if source else None,
            "error": err,
            "stream_type": res["stream_type"],
            "is_single_stream": bool(res["is_single_stream"]),
            "stream2_all_zero": bool(res["stream2_all_zero"]),
            "metrics_text": {
                "流1": format_metrics(res, "流1"),
                "流2": format_metrics(res, "流2"),
            },
            "stats": res["stats"],
            "charts": charts,
        })

    def export_phy(
        self,
        mode: str,
        *,
        target_dir: str | None = None,
        target_path: str | None = None,
        stream: str = "流1",
    ) -> dict[str, Any]:
        with self._lock:
            res = self._phy_result
            source_log = self._phy_source_log
        if not res:
            raise ValueError("尚无已完成的 PHY 频偏结果可供导出")
        if mode == "all":
            if not target_dir or not str(target_dir).strip():
                raise ValueError("请指定导出目标目录")
            dest = export_results(res["files"], target_dir, source_log)
            return {"ok": True, "mode": "all", "exported_dir": str(dest), "files": list(ARTIFACTS)}
        if mode == "image":
            if stream not in ("流1", "流2"):
                raise ValueError("stream 必须为 流1 或 流2")
            dst = validate_export_target(
                target_path or "", "png", state=self._state, extra_protected=(source_log,),
            )
            src = Path(res["files"][f"{stream}_频偏分析图.png"]).resolve()
            atomic_copy_file(src, dst)
            return {"ok": True, "mode": "image", "stream": stream, "saved_path": str(dst)}
        raise ValueError("导出模式必须为 all 或 image")

    def run_ping(self, log_path: str) -> dict[str, Any]:
        log = Path(log_path).resolve()
        if not log.is_file():
            raise ValueError("未找到所选 Ping 日志文件")
        with self._lock:
            if self._closing:
                raise RuntimeError("服务正在退出")
            self._ping_seq += 1
            out_dir = Path(self._ping_temp.name) / f"run_{self._ping_seq}"
        out_dir.mkdir(parents=True, exist_ok=True)
        result = analyze_ping_log(str(log), out_dir)
        if result.status != "ok" or not result.chart_paths:
            msg = result.warnings[0] if result.warnings else "未能生成统计图，请检查 Ping 日志"
            raise ValueError(msg)
        chart_path = Path(result.chart_paths[0]).resolve()
        self._state.clear_charts("ping")
        cid = self._state.register_chart(chart_path, "ping")
        metrics = _plain(result.summary_metrics)
        with self._lock:
            self._ping_latest = {
                "source_log": str(log),
                "source_name": log.name,
                "chart_path": str(chart_path),
                "chart_id": cid,
                "summary_metrics": metrics,
                "warnings": list(result.warnings),
            }
        return {
            "ok": True,
            "chart_id": cid,
            "summary_metrics": metrics,
            "warnings": list(result.warnings),
        }

    def save_ping(self, target_path: str) -> dict[str, Any]:
        with self._lock:
            latest = dict(self._ping_latest) if self._ping_latest else None
        if not latest:
            raise ValueError("尚无已生成的 Ping 统计图")
        dst = validate_export_target(
            target_path or "", "png", state=self._state, extra_protected=(latest["source_log"],),
        )
        atomic_copy_file(Path(latest["chart_path"]).resolve(), dst)
        return {"ok": True, "saved_path": str(dst)}

    def get_ping_status(self) -> dict[str, Any]:
        with self._lock:
            latest = dict(self._ping_latest) if self._ping_latest else None
        if not latest:
            return {"has_result": False, "chart_id": None, "summary_metrics": None}
        return {
            "has_result": True,
            "source_name": latest["source_name"],
            "chart_id": latest["chart_id"],
            "summary_metrics": latest["summary_metrics"],
            "warnings": latest["warnings"],
        }

    def open_decoder(self, pcap_path: str | None = None) -> dict[str, Any]:
        if not DECODER_PATH.is_file():
            raise FileNotFoundError("未找到内置信令解码工具，请检查 tools/cpcs_cdl 目录")
        args = [sys.executable, "-B", "-c", DECODER_BOOT, str(DECODER_PATH)]
        if pcap_path and str(pcap_path).strip():
            pcap = Path(pcap_path).resolve()
            if not pcap.is_file():
                raise ValueError("所选抓包文件不存在")
            args.append(str(pcap))
        proc = subprocess.Popen(
            args,
            cwd=str(DECODER_PATH.parent),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return {"ok": True, "pid": proc.pid}

    def cleanup(self) -> None:
        with self._lock:
            self._closing = True
            self._phy_cancel.set()
            proc = self._phy_proc
            thread = self._phy_thread
        _stop_proc(proc)
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)
        _cleanup_dir(self._phy_temp)
        _cleanup_dir(self._ping_temp)
