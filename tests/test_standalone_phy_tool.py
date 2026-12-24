"""独立 PHY 频偏绘图工具验收测试：真机产物、边界夹具、最小窗口几何与生命周期回收。"""
import csv
import ctypes
import json
import os
import subprocess
import sys
import time
import tkinter as tk
from pathlib import Path
from unittest.mock import patch

import pytest
from matplotlib.image import imread

import ui.phy_tool_window as phy_mod
from ui.phy_tool_window import ARTIFACTS, PhyWindow, export_results, format_metrics, run_phy_script
from ui.workbench_app import Workbench

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = Path(r"D:\3.0CHANPIN_CESHI\3.2.2\log\AI")
real = pytest.mark.skipif(not SAMPLES.is_dir(), reason="未挂载真实日志目录")


def _write_log(tmp_path, name, body):
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


def _pump_until(root, predicate, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        root.update()
        if predicate():
            return True
        time.sleep(0.03)
    return predicate()


@real
@pytest.mark.parametrize("name,stream_type,is_single,all_zero", [
    ("phy1_20260422073547_243.ptr.log", "双流", False, False),
    ("phy2_20260422082917_901.ptr.log", "上行单流", True, True),
])
def test_real_phy_samples_and_safe_export(tmp_path, name, stream_type, is_single, all_zero):
    watched = [ROOT / "output", ROOT.parent / "output", Path.cwd() / "output"]
    before = [p.exists() for p in watched]

    res = run_phy_script(SAMPLES / name, tmp_path / f"task_{name}")
    assert res["ok"] is True, res
    assert res["stream_type"] == stream_type
    assert res["is_single_stream"] is is_single
    assert res["stream2_all_zero"] is all_zero
    assert [p.exists() for p in watched] == before

    for artifact in ARTIFACTS:
        path = Path(res["files"][artifact])
        assert path.is_file() and path.stat().st_size > 0
        assert tmp_path.resolve() in path.resolve().parents

    for png_name in ("流1_频偏分析图.png", "流2_频偏分析图.png"):
        png = Path(res["files"][png_name])
        assert png.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
        assert imread(png).std() > 0

    for pdf_name in ("流1_频偏分析图.pdf", "流2_频偏分析图.pdf"):
        assert Path(res["files"][pdf_name]).read_bytes().startswith(b"%PDF")

    with open(res["files"]["频偏数据.csv"], encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))
    assert len(rows) == res["stats"]["流1"]["总样本数"] + 1

    txt = Path(res["files"]["统计信息.txt"]).read_text(encoding="utf-8")
    assert f"流类型: {stream_type}" in txt
    assert f"有效样本数: {res['stats']['流1']['有效样本数']}" in txt
    assert f"最大值: {res['stats']['流1']['最大值']:.2f} Hz" in txt

    # 安全导出：同秒重名追加序号，且拒绝覆盖输入日志本身
    export_root = tmp_path / "exports"
    d1 = export_results(res["files"], export_root, SAMPLES / name, stamp="20261222_150000")
    d2 = export_results(res["files"], export_root, SAMPLES / name, stamp="20261222_150000")
    assert d1 != d2 and d2.name == f"{d1.name}_1"
    for d in (d1, d2):
        assert all((d / a).is_file() and (d / a).stat().st_size > 0 for a in ARTIFACTS)
    with pytest.raises(ValueError):
        export_results(res["files"], SAMPLES / name, SAMPLES / name, stamp="20261222_150000")


@pytest.mark.parametrize("case,body,expect_ok,expect_stage,extra", [
    ("single_nonzero_tail", "PUSCH_FREOFF_LOG 15 0\n" * 30 + "PUSCH_FREOFF_LOG 25 8\n", True, "done",
     {"is_single_stream": True, "stream2_all_zero": False, "s2_tag": "单流判定"}),
    ("short_dual_empty_s2", "PUSCH_FREOFF_LOG 10 0\nPUSCH_FREOFF_LOG 20 0\nPUSCH_FREOFF_LOG 30 0\n", False, "plot",
     {"reason_part": "流 2"}),
    ("single_point_nan_std", "PUSCH_FREOFF_LOG 120 65500\n", True, "done",
     {"std_none": True}),
    ("stream1_all_zero", "PUSCH_FREOFF_LOG 0 10\n" * 5, False, "filter",
     {"reason_part": "流1"}),
])
def test_edge_cases_and_failure_paths(tmp_path, case, body, expect_ok, expect_stage, extra):
    watched = [ROOT / "output", ROOT.parent / "output"]
    before = [p.exists() for p in watched]
    log_path = _write_log(tmp_path, f"{case}.log", body)
    res = run_phy_script(log_path, tmp_path / f"run_{case}")
    assert [p.exists() for p in watched] == before
    assert res["ok"] is expect_ok, res
    assert res["stage"] == expect_stage, res
    if expect_ok:
        assert all(Path(res["files"][a]).stat().st_size > 0 for a in ARTIFACTS)
        if "is_single_stream" in extra:
            assert res["is_single_stream"] is extra["is_single_stream"]
            assert res["stream2_all_zero"] is extra["stream2_all_zero"]
            s2_text = format_metrics(res, "流2")
            assert extra["s2_tag"] in s2_text and "单流全 0" not in s2_text
        if extra.get("std_none"):
            assert res["stats"]["流1"]["标准差"] is None and res["stats"]["流2"]["标准差"] is None
            assert "标准差 —" in format_metrics(res, "流1")
    else:
        assert extra["reason_part"] in res["reason"]


def test_workbench_min_width_and_dynamic_phy_binding(tmp_path):
    assert phy_mod.SCRIPT.resolve() == (ROOT / "tools" / "freqoffset_handle_cpcs_u1632.py").resolve()
    assert phy_mod.SCRIPT.is_file()

    root = tk.Tk()
    try:
        app = Workbench(root)
        root.geometry("1020x690+20+20")
        root.update_idletasks()
        root.update()
        assert root.title() == "5G智能诊断聚合工作台"
        assert app.nav_title.cget("text") == "智能诊断工作台"

        # 4 个日志槽位于左 2/3（列 0、1），且在 1020x690 下零裁切
        assert list(app.cards.keys()) == ["pcap", "du", "cu", "phy"]
        for key, (card, _, _) in app.cards.items():
            assert card.winfo_width() >= card.winfo_reqwidth(), (key, card.winfo_width(), card.winfo_reqwidth())

        # 右 1/3 专项独立工具三按钮：信令解码位于上 1/2，频偏画图/Ping画图位于下 1/2，均零裁切
        assert len(app.tool_buttons) == 3
        assert [b.cget("text") for b in app.tool_buttons] == ["信令解码", "频偏画图", "Ping画图"]
        for btn in app.tool_buttons:
            assert btn in app.locked
            assert btn.winfo_reqwidth() > 0
            assert btn.winfo_width() >= btn.winfo_reqwidth(), (
                btn.cget("text"), btn.winfo_width(), btn.winfo_reqwidth())
        b_dec, b_phy, b_ping = app.tool_buttons
        assert b_dec.winfo_y() + b_dec.winfo_height() <= b_phy.winfo_y() + 2
        assert abs(b_phy.winfo_y() - b_ping.winfo_y()) <= 2
        assert b_dec.winfo_width() > b_phy.winfo_width()

        # CU 调测/统计槽自动分流：yzb / 调试标记 -> cu_debug，STATISTICS / 兜底 -> cu_stats
        f_yzb = _write_log(tmp_path, "gnb_cu_001.yzb.log", "[2026-12-21T02:00:00][DBG] init\n")
        f_dbg = _write_log(tmp_path, "cu_trace_extra.log", "[2026-12-21T02:00:01] hdlUeCloseEvt:ueId=1\n")
        f_stat = _write_log(tmp_path, "gnb_cu_54.log", "UE CONN MGR STATISTICS\nRRC_SETUP_REQ 10\n")
        f_other = _write_log(tmp_path, "cu_plain.log", "plain counter snapshot\n")
        app.assign("cu", [str(f_yzb), str(f_dbg), str(f_stat), str(f_other)])
        assert app.inputs["cu_debug"] == [str(f_yzb), str(f_dbg)]
        assert app.inputs["cu_stats"] == [str(f_stat), str(f_other)]
        assert "4 份" in app.cards["cu"][1].cget("text")
        app.assign("cu", [])
        assert app.inputs["cu_debug"] == [] and app.inputs["cu_stats"] == []

        # 点击时动态读取 self.inputs["phy"][:1]
        app.assign("phy", ["first_phy.log", "second_phy.log"])
        with patch("ui.workbench_app.PhyWindow") as mock_win:
            app.tool_buttons[1].invoke()
            mock_win.assert_called_once_with(root, ["first_phy.log"])
    finally:
        root.destroy()


def test_phy_window_switch_failure_and_close_reap(tmp_path, monkeypatch):
    good_log = _write_log(tmp_path, "single_tail.log", "PUSCH_FREOFF_LOG 15 0\n" * 30 + "PUSCH_FREOFF_LOG 25 8\n")
    bad_log = _write_log(tmp_path, "all_zero.log", "PUSCH_FREOFF_LOG 0 10\n" * 4)
    root = tk.Tk()
    root.withdraw()
    try:
        win = PhyWindow(root, [good_log])
        assert _pump_until(root, lambda: not win._busy, timeout=30)
        assert win._result and win._result["ok"]
        assert win.stream_btns[1].cget("text") == "流 2（单流判定）"
        assert Path(win.preview.path).name == "流1_频偏分析图.png"

        win.switch_stream("流2")
        assert Path(win.preview.path).name == "流2_频偏分析图.png"
        assert "单流判定" in win.metrics.cget("text")

        # 切流后再次加载失败日志：清空旧预览并禁用切流/导出按钮
        win.analyze(str(bad_log))
        assert _pump_until(root, lambda: not win._busy, timeout=30)
        assert win._result is None and win.preview.path is None
        assert "分析失败" in win.metrics.cget("text")
        for btn in win.stream_btns + win.action_btns:
            assert btn.instate(["disabled"])
        temp_dir_1 = win._temp_path
        win.destroy()
        assert not temp_dir_1.exists()

        # 关窗回收运行中子进程，主线程不阻塞且子进程退出后清理临时目录（先断言实际启动了 slow_script.py）
        slow_script = _write_log(tmp_path, "slow_script.py", "import time\ntime.sleep(30)\n")
        monkeypatch.setattr(phy_mod, "SCRIPT", slow_script)
        win2 = PhyWindow(root)
        win2.analyze(str(good_log))
        assert _pump_until(root, lambda: win2._proc is not None, timeout=5)
        proc, temp_dir_2 = win2._proc, win2._temp_path
        assert Path(proc.args[4]).resolve() == slow_script.resolve()
        assert proc.poll() is None

        t0 = time.perf_counter()
        win2.destroy()
        assert time.perf_counter() - t0 < 1.0

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and (proc.poll() is None or temp_dir_2.exists()):
            time.sleep(0.05)
        assert proc.poll() is not None
        assert not temp_dir_2.exists()

        # 关窗与子进程启动并发相撞：destroy 发生在 Popen 返回但 on_proc 注册前
        import threading
        spawned, closed, holder = threading.Event(), threading.Event(), []
        real_popen = subprocess.Popen

        def racing_popen(*args, **kwargs):
            p = real_popen(*args, **kwargs)
            holder.append(p)
            spawned.set()
            closed.wait(timeout=5)
            return p

        monkeypatch.setattr(phy_mod.subprocess, "Popen", racing_popen)
        win3 = PhyWindow(root)
        temp_dir_3 = win3._temp_path
        win3.analyze(str(good_log))
        assert spawned.wait(timeout=5)
        assert Path(holder[0].args[4]).resolve() == slow_script.resolve()
        assert win3._proc is None
        win3.destroy()
        closed.set()

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and (holder[0].poll() is None or temp_dir_3.exists()):
            time.sleep(0.05)
        assert holder[0].poll() is not None
        assert not temp_dir_3.exists()
    finally:
        root.destroy()


def _pid_alive(pid: int) -> bool:
    if sys.platform == "win32":
        k32 = ctypes.windll.kernel32
        handle = k32.OpenProcess(0x1000, False, int(pid))
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            return bool(k32.GetExitCodeProcess(handle, ctypes.byref(code)) and code.value == 259)
        finally:
            k32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def test_parent_root_destroy_exit_reaps_child_and_task_dir(tmp_path):
    """P1-1 回归：独立父进程在 Popen 延迟交还句柄期间调用 root.destroy() 退出后，无存活子进程与任务目录残留。"""
    good_log = _write_log(tmp_path, "synth.log", "PUSCH_FREOFF_LOG 15 0\n" * 30 + "PUSCH_FREOFF_LOG 25 8\n")
    slow_script = _write_log(tmp_path, "slow_parent_exit.py", "import time\ntime.sleep(30)\n")
    state_file = tmp_path / "parent_exit_state.json"
    driver = _write_log(tmp_path, "parent_driver.py", f"""
import json, subprocess, sys, threading, time, tkinter as tk
from pathlib import Path
sys.path.insert(0, {str(ROOT)!r})
import ui.phy_tool_window as phy_mod

phy_mod.SCRIPT = Path({str(slow_script)!r})
root = tk.Tk()
root.withdraw()
win = phy_mod.PhyWindow(root)
spawned = threading.Event()
real_popen = subprocess.Popen

def delayed_popen(*args, **kwargs):
    p = real_popen(*args, **kwargs)
    Path({str(state_file)!r}).write_text(json.dumps({{
        "child_pid": p.pid,
        "script_arg": args[0][4],
        "temp_dir": str(win._temp_path),
        "task_dir": str(win._temp_path / "run_1"),
    }}), encoding="utf-8")
    spawned.set()
    time.sleep(0.8)
    return p

phy_mod.subprocess.Popen = delayed_popen
win.analyze({str(good_log)!r})
assert spawned.wait(timeout=5), "child process did not spawn"
assert win._proc is None
t0 = time.perf_counter()
root.destroy()
elapsed = time.perf_counter() - t0
data = json.loads(Path({str(state_file)!r}).read_text(encoding="utf-8"))
data["destroy_elapsed"] = elapsed
Path({str(state_file)!r}).write_text(json.dumps(data), encoding="utf-8")
""")
    parent = subprocess.run(
        [sys.executable, "-B", str(driver)],
        cwd=str(ROOT), capture_output=True, text=True, timeout=20,
    )
    assert parent.returncode == 0, (parent.stdout, parent.stderr)
    state = json.loads(state_file.read_text(encoding="utf-8"))
    child_pid = int(state["child_pid"])
    try:
        assert Path(state["script_arg"]).resolve() == slow_script.resolve()
        assert state["destroy_elapsed"] < 0.6, f"Tk 主线程阻塞过久: {state['destroy_elapsed']}"
        assert not _pid_alive(child_pid), f"父进程退出后绘图子进程仍存活 (PID={child_pid})"
        assert not Path(state["task_dir"]).exists(), f"残留任务目录: {state['task_dir']}"
        assert not Path(state["temp_dir"]).exists(), f"残留临时根目录: {state['temp_dir']}"
    finally:
        if _pid_alive(child_pid):
            subprocess.run(["taskkill", "/F", "/PID", str(child_pid)], capture_output=True)


def test_task_dir_file_exists_error_recovers_and_allows_retry(tmp_path):
    """P1-2 回归：预放同名普通文件 run_1 触发 FileExistsError 后，窗口不锁死、按钮恢复且可直接重试成功。"""
    good_log = _write_log(tmp_path, "retry.log", "PUSCH_FREOFF_LOG 15 0\n" * 30 + "PUSCH_FREOFF_LOG 25 8\n")
    root = tk.Tk()
    root.withdraw()
    try:
        win = PhyWindow(root)
        blocker = win._temp_path / "run_1"
        blocker.write_text("file_blocks_mkdir", encoding="utf-8")

        win.analyze(str(good_log))
        assert _pump_until(root, lambda: not win._busy, timeout=5)
        assert win._busy is False
        assert win._workers == 0
        assert win._poll_id is None
        assert not win.pick.instate(["disabled"])
        assert win._result is None
        assert "分析失败（启动）" in win.metrics.cget("text")
        assert "FileExistsError" in win.metrics.cget("text")

        # 恢复后直接重试（使用 run_2）应成功出图
        win.analyze(str(good_log))
        assert _pump_until(root, lambda: not win._busy, timeout=30)
        assert win._result is not None and win._result["ok"] is True
        assert Path(win.preview.path).name == "流1_频偏分析图.png"
        temp_dir = win._temp_path
        win.destroy()
        assert not temp_dir.exists()
    finally:
        root.destroy()
