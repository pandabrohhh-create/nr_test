import base64
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

import pytest

import cli
from ai import qwen_client
from core.correlator import build_evidence_pack
from core.schemas import EvidenceItem, GuardResult, ModuleResult, Severity, SourceType
from report.html_exporter import export_html_report

ROOT = Path(r"D:\3.0CHANPIN_CESHI\3.2.2\log\AI")


def test_env_priority_and_no_leaks(tmp_path, monkeypatch, capsys):
    config = tmp_path / "config"
    config.mkdir()
    monkeypatch.setattr(qwen_client, "CONFIG_DIR", config)
    for var in ("QWEN_API_KEY", "QWEN_BASE_URL", "QWEN_MODEL"):
        monkeypatch.delenv(var, raising=False)
    local, file_key, env_key, explicit = [secrets.token_hex(16) for _ in range(4)]
    (config / "settings.example.json").write_text(json.dumps({"llm": {
        "model": "example", "base_url": "https://example.invalid"}}))
    (config / "settings.local.json").write_text(json.dumps({"llm": {"api_key": local, "model": "local"}}))
    env = tmp_path / ".env"
    env.write_text("# local overrides\n\nQWEN_API_KEY=\nQWEN_MODEL='from-file'\n"
                   'QWEN_BASE_URL="https://file.invalid/v1"\n')
    loaded = qwen_client.load_config()
    assert loaded["api_key"] == local and loaded["model"] == "from-file"
    assert loaded["base_url"] == "https://file.invalid/v1"
    env.write_text(env.read_text() + f"QWEN_API_KEY='{file_key}'\n")
    assert qwen_client.load_config()["api_key"] == file_key
    monkeypatch.setenv("QWEN_API_KEY", env_key)
    monkeypatch.setenv("QWEN_MODEL", "process")
    monkeypatch.setenv("QWEN_BASE_URL", " ")
    loaded = qwen_client.load_config()
    assert loaded["api_key"] == env_key and loaded["model"] == "process"
    assert loaded["base_url"] == "https://file.invalid/v1"
    chosen = qwen_client.load_config({"llm": {"api_key": explicit, "model": "override"}})
    assert chosen["api_key"] == explicit and chosen["model"] == "override"
    ping = tmp_path / "ping.log"
    ping.write_text("PING 192.168.28.219\ntime=11 ms\n")
    out = tmp_path / "result"
    assert cli.main(["--ping", str(ping), "--out", str(out), "--mode", "prompt-only", "--mask-ip"]) == 0
    console = capsys.readouterr()
    text = console.out + console.err + "".join(p.read_text(encoding="utf-8") for p in out.iterdir() if p.is_file())
    assert all(k not in text for k in (local, file_key, env_key, explicit))
    assert "192.x.x.219" in (out / "prompt_export.txt").read_text(encoding="utf-8")
    assert "192.168.28.219" not in (out / "prompt_export.txt").read_text(encoding="utf-8")
    assert 'data:image/png;base64,' in (out / "report.html").read_text(encoding="utf-8")
    assert cli.main(["--dir", str(config)]) != 0 and "未匹配" in capsys.readouterr().err


def test_html_escape_alert_and_png(tmp_path):
    attack = '<script>alert(1)</script>'
    png = tmp_path / "plot.png"
    encoded = ("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk"
               "+A8AAQUBAScY42YAAAAASUVORK5CYII=")
    png.write_bytes(base64.b64decode(encoded))
    item = EvidenceItem("", SourceType.PING, Severity.WARN, "ping_latency", None, None,
                        attack, {"file": attack, "lines": [12]})
    module = ModuleResult(SourceType.PING, attack, evidences=[item],
                          chart_paths=[str(png), str(tmp_path / "missing.png")])
    pack = build_evidence_pack([module])
    diagnosis = qwen_client.diagnose(pack)
    diagnosis.model = diagnosis.overall_verdict = diagnosis.bug_draft["title"] = attack
    guard = GuardResult(False, ["E99"], ["Frame #88888"], [attack])
    page = export_html_report(pack, diagnosis, guard, tmp_path / "alert.html").read_text(encoding="utf-8")
    assert attack not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert page.count("data:image/png;base64,") == 1 and encoded in page
    assert all(t in page for t in ("GUARD ALERT", "E99", "Frame #88888", 'href="#E1"'))
    assert all(s not in page for s in ("Bug 单", "<aside", 'id="copy"', "navigator.clipboard", "execCommand"))


def test_scan_one_level(tmp_path):
    names = ["gnb_du_2.yzb.log", "gnb_du_1.yzb.log", "gnb_cu_1.yzb.log", "gnb_cu_1.log",
             "phy1.log", "other.log", "ping.log", "test.pcap", "ping.txt"]
    for name in names:
        (tmp_path / name).touch()
    (tmp_path / "other.log").write_text("\n" * 4 + "[phy2]\n")
    (tmp_path / "128ue").mkdir()
    (tmp_path / "128ue/test.pcapng").touch()
    paths = cli.classify_files(tmp_path)
    assert {k: [p.name for p in v] for k, v in paths.items()} == {
        "pcap": ["test.pcap"], "du": ["gnb_du_1.yzb.log", "gnb_du_2.yzb.log"],
        "cu_debug": ["gnb_cu_1.yzb.log"], "cu_stats": ["gnb_cu_1.log"],
        "phy": ["other.log", "phy1.log"], "ping": []}


@pytest.mark.skipif(not ROOT.is_dir(), reason="未挂载单 UE 真机样本")
def test_real_cli_end_to_end(tmp_path):
    key = secrets.token_hex(24)
    env = dict(os.environ, QWEN_API_KEY=key, PYTHONIOENCODING="utf-8")
    proc = subprocess.run([sys.executable, str(Path(cli.__file__)), "--dir", str(ROOT),
                           "--mode", "mock", "--out", str(tmp_path)], env=env, cwd=tmp_path,
                          capture_output=True, encoding="utf-8", timeout=150)
    assert key not in proc.stdout + proc.stderr
    assert proc.returncode == 0 and "GUARD PASS" in proc.stdout
    files = {name: (tmp_path / name).read_text(encoding="utf-8") for name in
             ("evidence_pack.json", "diagnosis.json", "prompt_export.txt", "report.html")}
    assert not any(key in text or "QWEN_API_KEY" in text for text in files.values())
    pack = json.loads(files["evidence_pack.json"])
    assert len(pack["modules"]) == 6 and all(m["status"] == "ok" for m in pack["modules"])
    assert len(pack["groups"]) == 3 and sum(g["is_joint"] for g in pack["groups"]) == 1
    result = json.loads(files["diagnosis.json"])
    assert result["guard"]["passed"] is True and result["diagnosis"]["mode"] == "mock"
    page = files["report.html"]
    assert "GUARD PASS" in page and page.count("data:image/png;base64,") == 3
    assert sorted(m["source"] for m in pack["modules"] if m["chart_paths"]) == [
        "DU_DEBUG", "PHY_FREQOFFSET", "PHY_FREQOFFSET"]
    assert all(f'id="{e["evidence_id"]}"' in page for e in pack["evidences"])
    assert page.index("专项可视化图表") < page.index("跨源关联分组") < page.index("可溯源证据底账")
    assert "G1_STANDALONE" not in page and "+08:00" not in page
    assert "联合诊断组（4 端联动）" in page and "已自动排除误报" in page
    assert 'data-filter="alerts" aria-pressed="true"' in page and '<dialog' in page
    assert page.count('data-alert="0" hidden') == sum(
        e["severity"] in ("NORMAL", "INFO") for e in pack["evidences"])
    tags = {"aabb", "TEST_CLEAR_TEID", "EGTPU_RX_TUNNEL_ADDED", "GNB_RB_LIST_IS_NOT_EMPTY"}
    cu = [e for e in pack["evidences"] if e["source"] == "CU_DEBUG" and e["category"] == "log_error_group"]
    assert tags <= {e["metrics"]["event_tag"] for e in cu if e["severity"] == "INFO"}
    assert any(e["metrics"]["event_tag"] == "GET_UE_UL_DATA_FAILED" and e["severity"] == "WARN" for e in cu)
    du = next(m for m in pack["modules"] if m["source"] == "DU_DEBUG")
    assert all(g["site"] != "gnb_du_nrup_ue.cpp:295" and g["event_tag"] != "rgSCHLvl1CfgRgrUeDel"
               for g in du["summary_metrics"]["error_groups"])
    assert du["summary_metrics"]["releases"][0]["delete_line"] > 0
    assert all(m["source"] != "PING" for m in pack["modules"])
    assert "60.60.0.74" not in files["prompt_export.txt"] and "60.x.x.74" not in files["prompt_export.txt"]
    assert result["diagnosis"]["bug_draft"] and "Bug 单" not in page
