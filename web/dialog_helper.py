"""本地原生文件/目录选择桥接：pywebview 优先，否则隔离子进程弹置顶 Tk 对话框。"""
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

VALID_MODES = ("dir", "file", "files", "save_png", "save_csv")


def normalize_filters(filters: Any, target: str = "tk") -> list[Any]:
    """统一将过滤条件规范为 tkinter tuple 列表或 pywebview 字符串列表。"""
    if not filters:
        return []
    pairs: list[tuple[str, str]] = []
    for item in filters:
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            pairs.append((str(item[0]), str(item[1])))
        elif isinstance(item, str) and "(" in item and item.endswith(")"):
            label, _, rest = item.rpartition("(")
            pairs.append((label.strip() or "文件", rest[:-1].strip()))
    if target == "pywebview":
        out = []
        for label, patterns in pairs:
            semi = ";".join(p for p in patterns.replace(",", " ").replace(";", " ").split() if p)
            out.append(f"{label} ({semi or '*.*'})")
        return out
    return [(label, " ".join(patterns.replace(",", " ").replace(";", " ").split()) or "*.*")
            for label, patterns in pairs]


def _resolve_paths(raw: Any) -> list[str]:
    if not raw:
        return []
    items = [raw] if isinstance(raw, (str, Path)) else list(raw)
    return [str(Path(p).resolve()) for p in items if p and str(p).strip()]


def pick_via_pywebview(window: Any, req: dict[str, Any], webview_mod: Any = None) -> dict[str, Any]:
    """优先通过活跃 pywebview 窗口弹出原生对话框（兼容 6.2.1 枚举及旧常量）。"""
    mode = req.get("mode")
    if mode not in VALID_MODES:
        raise ValueError(f"不支持的选择模式：{mode}")
    wv = webview_mod
    if wv is None:
        import webview as wv  # 延迟导入，避免顶层强依赖 pywebview

    fd = getattr(wv, "FileDialog", None)
    if mode == "dir":
        dtype = getattr(fd, "FOLDER", getattr(wv, "FOLDER_DIALOG", 20))
    elif mode in ("save_png", "save_csv"):
        dtype = getattr(fd, "SAVE", getattr(wv, "SAVE_DIALOG", 30))
    else:
        dtype = getattr(fd, "OPEN", getattr(wv, "OPEN_DIALOG", 10))

    raw_filters = req.get("filters")
    if mode == "save_png" and not raw_filters:
        raw_filters = [["PNG 图片", "*.png"]]
    elif mode == "save_csv" and not raw_filters:
        raw_filters = [["CSV 表格", "*.csv"]]
    file_types = tuple(normalize_filters(raw_filters, target="pywebview"))
    default_save = "chart.png" if mode == "save_png" else ("signaling_export.csv" if mode == "save_csv" else "")
    save_name = str(req.get("default_name") or default_save)

    result = window.create_file_dialog(
        dtype,
        allow_multiple=(mode == "files"),
        save_filename=save_name,
        file_types=file_types,
    )
    paths = _resolve_paths(result)
    return {"paths": paths, "cancelled": len(paths) == 0}


def pick_native(req: dict[str, Any], tk_mod: Any = None, filedialog_mod: Any = None) -> dict[str, Any]:
    """在独立子进程内弹出置顶 Windows 原生文件/目录选择框。"""
    mode = req.get("mode")
    if mode not in VALID_MODES:
        raise ValueError(f"不支持的选择模式：{mode}")
    if tk_mod is None or filedialog_mod is None:
        import tkinter as _tk
        from tkinter import filedialog as _fd
        tk_mod = tk_mod or _tk
        filedialog_mod = filedialog_mod or _fd

    title = str(req.get("title") or "请选择")
    raw_filters = req.get("filters")
    if mode == "save_png" and not raw_filters:
        raw_filters = [["PNG 图片", "*.png"]]
    elif mode == "save_csv" and not raw_filters:
        raw_filters = [["CSV 表格", "*.csv"]]
    filetypes = normalize_filters(raw_filters, target="tk")
    if mode in ("file", "files") and not filetypes:
        filetypes = [("全部文件", "*.*")]

    root = tk_mod.Tk()
    try:
        root.withdraw()
        try:
            root.attributes("-topmost", True)
        except Exception:
            pass
        if hasattr(root, "update_idletasks"):
            root.update_idletasks()
        if mode == "dir":
            chosen = filedialog_mod.askdirectory(parent=root, title=title)
        elif mode == "file":
            chosen = filedialog_mod.askopenfilename(parent=root, title=title, filetypes=filetypes)
        elif mode == "files":
            chosen = filedialog_mod.askopenfilenames(parent=root, title=title, filetypes=filetypes)
        else:
            default_name = str(req.get("default_name") or "")
            default_ext = ".csv" if mode == "save_csv" else ".png"
            chosen = filedialog_mod.asksaveasfilename(
                parent=root,
                title=title,
                defaultextension=default_ext,
                initialfile=default_name,
                filetypes=filetypes,
            )
    finally:
        root.destroy()
    paths = _resolve_paths(chosen)
    return {"paths": paths, "cancelled": len(paths) == 0}


def pick_via_subprocess(req: dict[str, Any], timeout: float = 300.0) -> dict[str, Any]:
    """通过独立子进程调用本模块，确保 HTTP 线程永不导入或接触 tkinter。"""
    mode = req.get("mode")
    if mode not in VALID_MODES:
        raise ValueError(f"不支持的选择模式：{mode}")
    payload = json.dumps(req, ensure_ascii=False)
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "web.dialog_helper"],
        input=payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=timeout,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(msg or f"文件选择子进程异常退出（退出码 {proc.returncode}）")
    try:
        data = json.loads((proc.stdout or "").strip())
    except ValueError as exc:
        raise RuntimeError("文件选择子进程返回无效 JSON") from exc
    if not isinstance(data, dict) or "paths" not in data or "cancelled" not in data:
        raise RuntimeError("文件选择子进程协议字段缺失")
    return {"paths": list(data["paths"]), "cancelled": bool(data["cancelled"])}


def _ensure_utf8_stdio() -> None:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_stdio()
    raw = ""
    if argv and len(argv) >= 2 and argv[0] == "--json":
        raw = argv[1]
    else:
        raw = sys.stdin.read()
    try:
        req = json.loads(raw) if raw.strip() else {}
        if not isinstance(req, dict):
            raise ValueError("请求必须是 JSON 对象")
        result = pick_native(req)
    except Exception as exc:
        print(str(exc) or type(exc).__name__, file=sys.stderr)
        return 1
    sys.stdout.write(json.dumps(result, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
