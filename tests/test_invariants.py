"""仅对项目源码施加门禁，不读取本地配置、日志、输出目录或虚拟环境。"""
import ast
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
HEADLESS = ("core", "analyzers", "ai", "report")
SOURCES = [p for p in ROOT.rglob("*.py")
           if not any(s.startswith(".") or s in {"outputs", "venv", "__pycache__", "node_modules"}
                      for s in p.relative_to(ROOT).parts[:-1])]


def test_headless_layers():
    violations = []
    for path in SOURCES:
        rel = path.relative_to(ROOT)
        if rel.parts[0] not in HEADLESS and rel.name != "cli.py":
            continue
        nodes = list(ast.walk(ast.parse(path.read_text(encoding="utf-8-sig"))))
        pyplot, show = {"plt", "pyplot", "matplotlib.pyplot"}, set()
        for node in nodes:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                module = getattr(node, "module", None) or ""
                for alias in node.names:
                    name = f"{module}.{alias.name}" if module else alias.name
                    if name.split(".")[0] == "tkinter":
                        violations.append((str(rel), node.lineno, "tkinter"))
                    if name == "matplotlib.pyplot":
                        pyplot.add(alias.asname or alias.name)
                    if name == "matplotlib.pyplot.show":
                        show.add(alias.asname or alias.name)
        for node in nodes:
            if isinstance(node, ast.Call):
                fn = ast.unparse(node.func)
                if fn in show or fn in {f"{p}.show" for p in pyplot}:
                    violations.append((str(rel), node.lineno, "show"))
    assert not violations, violations


def test_no_embedded_credentials():
    suspect = re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{12,}|AKIA[A-Z0-9]{16}|AIza[\w-]{30,}|gh[pousr]_\w{30,})"
        r"""|(?i:\b(?:qwen_api_key|api_key|access_token)["']?\s*[:=]\s*["'][a-z0-9_./+=-]{16,}["'])""")
    hits = []
    for path in SOURCES + list(ROOT.glob("*.bat")) + [ROOT / "config/settings.example.json"]:
        for n, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
            if suspect.search(line):
                hits.append((str(path.relative_to(ROOT)), n))
    assert not hits, f"疑似硬编码凭据，仅列出位置 {hits}"


def test_source_size_limit():
    oversized = {}
    for path in SOURCES:
        rel = path.relative_to(ROOT)
        # tools/ 存放内置原脚本与 cpcs_cdl 子项目，豁免工作台单文件行数上限（密钥扫描仍覆盖）。
        if rel.parts[0] in ("tests", "tools"):
            continue
        count = len(path.read_text(encoding="utf-8-sig").splitlines())
        limits = {"ui/workbench_app.py": 450, "ui/standalone_tools.py": 180,
                  "ui/phy_tool_window.py": 220, "ui/chart_panel.py": 210}
        if count > limits.get(rel.as_posix(), 500):
            oversized[str(rel)] = count
    assert not oversized, oversized


def test_ui_import_has_no_side_effects():
    code = """
import socket, subprocess, tkinter as tk
from unittest.mock import patch
with patch.object(tk.Tk, '__init__') as init, patch.object(tk, 'mainloop') as loop, \
     patch.object(socket, 'create_connection') as connect, patch.object(socket.socket, 'connect') as dial, \
     patch.object(socket, 'getaddrinfo') as dns, patch.object(subprocess, 'Popen') as popen:
    import ui.chart_panel
    import ui.phy_tool_window
    import ui.standalone_tools
    import ui.workbench_app
    assert tk._default_root is None
    for operation in (init, loop, connect, dial, dns, popen):
        operation.assert_not_called()
"""
    subprocess.run([sys.executable, "-B", "-c", code], cwd=ROOT, check=True, timeout=30)
