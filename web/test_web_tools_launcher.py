"""独立 PHY/Ping/解码器接口、dialog_helper 协议与 Edge 自动回收测试。"""
import base64
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from web import dialog_helper, launcher, tools_runner
from web.launcher import run_launcher, shutdown_server, start_server_thread
from web.server import create_server

PNG_BYTES = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)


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


@pytest.fixture()
def tool_server():
    srv = create_server(shell_mode="headless", heartbeat_interval=1.0)
    thread = start_server_thread(srv)
    try:
        yield srv
    finally:
        shutdown_server(srv, thread)


def test_ping_tool_run_and_save_guard(tool_server, tmp_path):
    srv = tool_server
    port = srv.server_port
    auth = {"X-Session-Token": srv.state.session_token, "X-CSRF-Token": srv.state.csrf_token}

    ping_log = tmp_path / "ping_demo.log"
    ping_log.write_text(
        "Pinging 10.0.0.1 with 32 bytes:\n"
        "Reply from 10.0.0.1: bytes=32 time=10ms TTL=64\n"
        "Reply from 10.0.0.1: bytes=32 time=14ms TTL=64\n"
        "Reply from 10.0.0.1: bytes=32 time=12ms TTL=64\n",
        encoding="utf-8",
    )
    st, _, raw = _req(port, "POST", "/api/tools/ping/run", headers=auth, body={"log_path": str(ping_log)})
    assert st == 200
    res = json.loads(raw)
    assert res["ok"] is True and res["summary_metrics"]["received"] == 3
    cid = res["chart_id"]

    st_img, _, img = _req(port, "GET", f"/api/charts/file?id={cid}", headers=auth)
    assert st_img == 200 and img.startswith(b"\x89PNG\r\n\x1a\n")

    # 拒绝覆盖输入日志
    st_bad, _, _ = _req(port, "POST", "/api/tools/ping/save", headers=auth, body={"target_path": str(ping_log)})
    assert st_bad == 400

    out_png = tmp_path / "saved_ping.png"
    st_ok, _, _ = _req(port, "POST", "/api/tools/ping/save", headers=auth, body={"target_path": str(out_png)})
    assert st_ok == 200 and out_png.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")

    # 服务退出态下 Ping 运行应捕获 RuntimeError 返回 503
    srv.state.tools._closing = True
    st_503, _, _ = _req(port, "POST", "/api/tools/ping/run", headers=auth, body={"log_path": str(ping_log)})
    assert st_503 == 503


def test_phy_tool_run_409_status_and_export_guards(tool_server, tmp_path, monkeypatch):
    srv = tool_server
    port = srv.server_port
    auth = {"X-Session-Token": srv.state.session_token, "X-CSRF-Token": srv.state.csrf_token}

    phy_log = tmp_path / "phy_sample.log"
    phy_log.write_text("[phy1] 12.5\n", encoding="utf-8")
    gate = threading.Event()

    def fake_run_phy(log_path, task_dir, **kwargs):
        gate.wait(timeout=5.0)
        out = Path(task_dir)
        out.mkdir(parents=True, exist_ok=True)
        files = {}
        for name in tools_runner.ARTIFACTS:
            fp = out / name
            fp.write_bytes(PNG_BYTES if name.endswith(".png") else b"demo")
            files[name] = str(fp)
        stat = {"总样本数": 10, "有效样本数": 10, "剔除0值数": 0, "正样本数": 5, "负样本数": 5,
                "最小值": -5.0, "最大值": 5.0, "平均值": 0.0, "中位数": 0.0, "标准差": 2.5}
        return {
            "ok": True, "stage": "done", "reason": "", "stream_type": "双流",
            "is_single_stream": False, "stream2_all_zero": False,
            "stats": {"流1": stat, "流2": stat}, "output_dir": str(out), "files": files,
        }

    monkeypatch.setattr(tools_runner, "run_phy_script", fake_run_phy)

    st1, _, _ = _req(port, "POST", "/api/tools/phy/run", headers=auth, body={"log_path": str(phy_log)})
    assert st1 == 202
    st2, _, _ = _req(port, "POST", "/api/tools/phy/run", headers=auth, body={"log_path": str(phy_log)})
    assert st2 == 409

    gate.set()
    for _ in range(80):
        st_s, _, raw_s = _req(port, "GET", "/api/tools/phy/status", headers=auth)
        assert st_s == 200
        status = json.loads(raw_s)
        if not status["running"] and status["has_result"]:
            break
        time.sleep(0.05)
    assert status["has_result"] is True and status["stream_type"] == "双流"
    assert "流1" in status["charts"] and "流2" in status["charts"]

    st_img, _, img = _req(port, "GET", f"/api/charts/file?id={status['charts']['流1']}", headers=auth)
    assert st_img == 200 and img.startswith(b"\x89PNG\r\n\x1a\n")

    # 保存图片与导出全部均拒绝覆盖输入日志
    st_ov1, _, _ = _req(port, "POST", "/api/tools/phy/export", headers=auth, body={
        "mode": "image", "stream": "流1", "target_path": str(phy_log)
    })
    assert st_ov1 == 400
    st_ov2, _, _ = _req(port, "POST", "/api/tools/phy/export", headers=auth, body={
        "mode": "all", "target_dir": str(phy_log)
    })
    assert st_ov2 == 400

    # 正常导出 6 件套与单张图片
    export_root = tmp_path / "phy_export"
    st_all, _, raw_all = _req(port, "POST", "/api/tools/phy/export", headers=auth, body={
        "mode": "all", "target_dir": str(export_root)
    })
    assert st_all == 200
    dest_dir = Path(json.loads(raw_all)["exported_dir"])
    assert all((dest_dir / name).is_file() for name in tools_runner.ARTIFACTS)

    img_dst = tmp_path / "stream2.png"
    st_one, _, _ = _req(port, "POST", "/api/tools/phy/export", headers=auth, body={
        "mode": "image", "stream": "流2", "target_path": str(img_dst)
    })
    assert st_one == 200 and img_dst.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")


def test_decoder_open_headless_popen(tool_server, tmp_path, monkeypatch):
    srv = tool_server
    port = srv.server_port
    auth = {"X-Session-Token": srv.state.session_token, "X-CSRF-Token": srv.state.csrf_token}
    captured = {}

    def fake_popen(args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs
        return SimpleNamespace(pid=43210)

    monkeypatch.setattr(tools_runner.subprocess, "Popen", fake_popen)
    pcap = tmp_path / "trace.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    st, _, raw = _req(port, "POST", "/api/tools/decoder/open", headers=auth, body={"pcap_path": str(pcap)})
    assert st == 200 and json.loads(raw)["pid"] == 43210
    assert str(pcap.resolve()) in captured["args"]
    assert captured["kwargs"].get("creationflags") == getattr(subprocess, "CREATE_NO_WINDOW", 0)


def test_dialog_helper_protocols_and_cancel(tool_server, tmp_path, monkeypatch):
    # 1) pick_native 正常选择与取消（mock tk/filedialog 避免弹窗卡住）
    sample = tmp_path / "a.log"
    sample.write_text("ok", encoding="utf-8")

    class FakeRoot:
        def __init__(self):
            self.attrs = []
            self.destroyed = False
        def withdraw(self): pass
        def attributes(self, k, v): self.attrs.append((k, v))
        def update_idletasks(self): pass
        def destroy(self): self.destroyed = True

    root = FakeRoot()
    fake_tk = SimpleNamespace(Tk=lambda: root)
    fake_fd = SimpleNamespace(
        askdirectory=lambda **kw: str(tmp_path),
        askopenfilename=lambda **kw: "",
        askopenfilenames=lambda **kw: (str(sample),),
        asksaveasfilename=lambda **kw: str(tmp_path / "out.png"),
    )
    res_files = dialog_helper.pick_native({"mode": "files", "filters": [["日志", "*.log"]]}, fake_tk, fake_fd)
    assert res_files == {"paths": [str(sample.resolve())], "cancelled": False}
    assert ("-topmost", True) in root.attrs and root.destroyed is True

    res_cancel = dialog_helper.pick_native({"mode": "file"}, fake_tk, fake_fd)
    assert res_cancel == {"paths": [], "cancelled": True}

    # 2) pick_via_pywebview 兼容 FileDialog 枚举与旧常量
    class FakeWin:
        def create_file_dialog(self, dtype, **kw):
            self.last = (dtype, kw)
            return (str(sample),)

    win = FakeWin()
    wv_new = SimpleNamespace(FileDialog=SimpleNamespace(OPEN=10, FOLDER=20, SAVE=30))
    out_wv = dialog_helper.pick_via_pywebview(win, {"mode": "files", "filters": [["日志", "*.log *.pcap"]]}, wv_new)
    assert out_wv == {"paths": [str(sample.resolve())], "cancelled": False}
    assert win.last[0] == 10 and win.last[1]["allow_multiple"] is True
    assert win.last[1]["file_types"] == ("日志 (*.log;*.pcap)",)

    # 3) 子进程 CLI 协议中文输入/中文报错在无 PYTHONUTF8 环境下零 GBK 编码警告
    clean_env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "web.dialog_helper"],
        input=json.dumps({"mode": "非法模式", "title": "选择中文日志目录"}, ensure_ascii=False),
        capture_output=True, text=True, encoding="utf-8", env=clean_env, timeout=15,
    )
    assert proc.returncode != 0 and "不支持的选择模式：非法模式" in proc.stderr

    # 3b) pick_via_subprocess 显式注入 UTF-8 环境变量并正确透传中文路径
    seen_env = {}
    orig_run = dialog_helper.subprocess.run

    def spy_run(cmd, **kw):
        seen_env.update(kw.get("env") or {})
        cn_path = str((tmp_path / "中文日志目录" / "测试.log").resolve())
        return SimpleNamespace(returncode=0, stdout=json.dumps({"paths": [cn_path], "cancelled": False}, ensure_ascii=False), stderr="")

    monkeypatch.setattr(dialog_helper.subprocess, "run", spy_run)
    picked = dialog_helper.pick_via_subprocess({"mode": "file", "title": "选择中文日志", "filters": [["中文日志", "*.log"]]})
    assert seen_env.get("PYTHONUTF8") == "1" and seen_env.get("PYTHONIOENCODING") == "utf-8"
    assert picked["cancelled"] is False and "中文日志目录" in picked["paths"][0]
    monkeypatch.setattr(dialog_helper.subprocess, "run", orig_run)

    # 4) /api/dialog/pick 路由在无 pywebview 窗时走子进程桥接
    srv = tool_server
    auth = {"X-Session-Token": srv.state.session_token, "X-CSRF-Token": srv.state.csrf_token}
    monkeypatch.setattr(dialog_helper, "pick_via_subprocess", lambda req: {"paths": [], "cancelled": True})
    st, _, raw = _req(srv.server_port, "POST", "/api/dialog/pick", headers=auth, body={"mode": "dir"})
    assert st == 200 and json.loads(raw) == {"paths": [], "cancelled": True}


def test_edge_sse_disconnect_auto_reclaim_and_cleanup(tmp_path):
    srv = create_server(shell_mode="edge", heartbeat_interval=0.2)
    phy_temp_path = Path(srv.state.tools._phy_temp.name)
    ping_temp_path = Path(srv.state.tools._ping_temp.name)

    # 挂载一个运行中子进程模拟 PHY 任务，验证退出时被可靠终止
    sleeper = subprocess.Popen(
        [sys.executable, "-B", "-c", "import time; time.sleep(60)"],
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    srv.state.tools._phy_proc = sleeper

    opened_urls: list[str] = []

    def fake_opener(url: str):
        opened_urls.append(url)
        return "edge", None

    done = threading.Event()
    rc_box = {}

    def run_bg():
        rc_box["rc"] = run_launcher(
            shell="edge",
            connect_grace=5.0,
            disconnect_grace=0.35,
            server=srv,
            edge_opener=fake_opener,
        )
        done.set()

    t = threading.Thread(target=run_bg, daemon=True)
    t.start()

    for _ in range(50):
        if opened_urls:
            break
        time.sleep(0.05)
    assert opened_urls

    # 模拟 Edge 页面建立 SSE 后关闭窗口（断开 TCP）
    conn = HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
    conn.request("GET", "/api/events", headers={"X-Session-Token": srv.state.session_token})
    resp = conn.getresponse()
    assert resp.status == 200
    resp.fp.readline()  # 读取首行确认连接已建立
    assert srv.state.sse.active_count == 1
    resp.close()
    conn.close()

    assert done.wait(timeout=5.0), "Edge 模式未在断线宽限期后自动退出"
    assert rc_box.get("rc") == 0
    assert sleeper.poll() is not None, "退出后子进程未回收"
    assert not phy_temp_path.exists() and not ping_temp_path.exists()


def test_auto_shell_falls_back_to_edge_on_pywebview_failure(monkeypatch):
    srv = create_server(shell_mode="auto", heartbeat_interval=0.2)
    monkeypatch.setattr(launcher, "run_pywebview_shell", lambda *a, **kw: (_ for _ in ()).throw(ImportError("no webview")))
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    opened = []
    rc = run_launcher(
        shell="auto",
        connect_grace=0.2,
        disconnect_grace=0.1,
        server=srv,
        edge_opener=lambda url: (opened.append(url), ("edge", None))[1],
    )
    assert rc == 0 and len(opened) == 1

    # headless/--no-open 在 pythonw 无控制台（stdout=None）下也不抛 AttributeError
    srv2 = create_server(shell_mode="headless", heartbeat_interval=0.2)
    stop = threading.Event()
    stop.set()
    assert run_launcher(shell="headless", no_open=True, server=srv2, stop_event=stop) == 0


def test_web_bat_crlf_and_help_launch():
    bat = Path(__file__).resolve().parents[1] / "启动5G日志智能诊断工作台_Web版.bat"
    raw = bat.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf"), "bat 不得含 UTF-8 BOM"
    assert b"\r\n" in raw and b"\n" not in raw.replace(b"\r\n", b""), "bat 必须为标准 Windows CRLF"
    proc = subprocess.run(
        ["cmd", "/c", str(bat), "--help"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
    )
    assert proc.returncode == 0
    assert "'hd'" not in (proc.stdout + proc.stderr)
    assert "--shell" in proc.stdout and "--no-open" in proc.stdout


def test_web_imports_without_pywebview():
    code = (
        "import sys; sys.modules['webview'] = None; "
        "import web, web.sse, web.serializer, web.dialog_helper, web.tools_runner, "
        "web.state, web.routes, web.server, web.launcher, web.export_guard"
    )
    proc = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=20)
    assert proc.returncode == 0, proc.stderr


def test_p1_04_phy_failure_preserves_previous_source_and_p0_02_save_csv_dialog(tool_server, tmp_path, monkeypatch):
    """P1-04 PHY 新任务失败保留上轮 source_name；P0-02 save_csv 独立对话框与后缀拦截。"""
    srv = tool_server
    port = srv.server_port
    auth = {"X-Session-Token": srv.state.session_token, "X-CSRF-Token": srv.state.csrf_token}

    log_a = tmp_path / "phy_ok_A.log"
    log_b = tmp_path / "phy_fail_B.log"
    log_a.write_text("[phy1] 10.0\n", encoding="utf-8")
    log_b.write_text("bad\n", encoding="utf-8")

    def fake_run(log_path, task_dir, **kwargs):
        if Path(log_path).name == "phy_fail_B.log":
            return {"ok": False, "stage": "parse", "reason": "样本 B 解析失败"}
        out = Path(task_dir)
        out.mkdir(parents=True, exist_ok=True)
        files = {}
        for name in tools_runner.ARTIFACTS:
            fp = out / name
            fp.write_bytes(PNG_BYTES if name.endswith(".png") else b"ok")
            files[name] = str(fp)
        stat = {"总样本数": 2, "有效样本数": 2, "剔除0值数": 0, "正样本数": 1, "负样本数": 1,
                "最小值": -1.0, "最大值": 1.0, "平均值": 0.0, "中位数": 0.0, "标准差": 0.5}
        return {"ok": True, "stage": "done", "reason": "", "stream_type": "单流",
                "is_single_stream": True, "stream2_all_zero": True,
                "stats": {"流1": stat, "流2": stat}, "output_dir": str(out), "files": files}

    monkeypatch.setattr(tools_runner, "run_phy_script", fake_run)
    assert _req(port, "POST", "/api/tools/phy/run", headers=auth, body={"log_path": str(log_a)})[0] == 202
    for _ in range(60):
        st_s = json.loads(_req(port, "GET", "/api/tools/phy/status", headers=auth)[2])
        if not st_s["running"] and st_s["has_result"]:
            break
        time.sleep(0.05)
    assert st_s["source_name"] == "phy_ok_A.log"

    # 运行 B 失败后，has_result 仍归属 A，不得把来源标成 B
    assert _req(port, "POST", "/api/tools/phy/run", headers=auth, body={"log_path": str(log_b)})[0] == 202
    for _ in range(60):
        st_after = json.loads(_req(port, "GET", "/api/tools/phy/status", headers=auth)[2])
        if not st_after["running"] and st_after["error"]:
            break
        time.sleep(0.05)
    assert st_after["has_result"] is True
    assert st_after["source_name"] == "phy_ok_A.log"
    assert st_after["error"]["reason"] == "样本 B 解析失败"

    # PNG 导出拒绝非 .png 后缀（如 .log / .pcap）
    bad_ext = tmp_path / "other.pcap"
    bad_ext.write_bytes(b"pcap")
    st_bad, _, _ = _req(port, "POST", "/api/tools/phy/export", headers=auth, body={
        "mode": "image", "stream": "流1", "target_path": str(bad_ext),
    })
    assert st_bad == 400 and bad_ext.read_bytes() == b"pcap"

    # dialog_helper save_csv 独立扩展名 .csv
    seen_kw = {}
    fake_tk = SimpleNamespace(Tk=lambda: SimpleNamespace(
        withdraw=lambda: None, attributes=lambda *a: None, update_idletasks=lambda: None, destroy=lambda: None,
    ))
    fake_fd = SimpleNamespace(asksaveasfilename=lambda **kw: (seen_kw.update(kw), str(tmp_path / "out.csv"))[1])
    res_csv = dialog_helper.pick_native({"mode": "save_csv", "default_name": "sig.csv"}, fake_tk, fake_fd)
    assert seen_kw.get("defaultextension") == ".csv" and res_csv["paths"][0].endswith("out.csv")
