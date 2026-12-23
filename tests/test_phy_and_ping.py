import ast
import json
from pathlib import Path

import numpy as np
import pytest
from matplotlib.image import imread

from analyzers.phy_freqoffset_adapter import analyze_phy_freqoffset, convert_freq_value
from analyzers.ping_cdf_adapter import analyze_ping_log
from core.schemas import EvidenceItem, EvidencePack, ModuleResult, Severity, SourceType
from core.time_align import cluster_modules_by_time, parse_timestamp, to_local_str, to_utc_iso

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = Path(r"D:\3.0CHANPIN_CESHI\3.2.2\log\AI")
real = pytest.mark.skipif(not SAMPLES.is_dir(), reason="未挂载真实日志目录")


def log(tmp_path, body, encoding="utf-8"):
    path = tmp_path / "test.log"
    path.write_text(body, encoding=encoding)
    return path


def test_schema():
    item = EvidenceItem("E1", SourceType.PING, Severity.INFO, "ping_latency", None, None,
                        "测试", {"file": ROOT}, {"count": np.int64(3), "mean": np.float64(2.1),
                                               "missing": np.nan})
    module = ModuleResult(SourceType.PING, "file", evidences=[item])
    pack = EvidencePack("now", [module], [item], [], "")
    data = json.loads(pack.to_json())
    assert data == pack.to_dict()
    assert data["modules"][0]["source"] == "PING"
    assert data["evidences"][0]["severity"] == "INFO"
    assert data["evidences"][0]["refs"]["file"] == str(ROOT)
    assert data["evidences"][0]["metrics"] == {"count": 3, "mean": 2.1, "missing": None}


def test_time():
    assert to_utc_iso("2026-12-21T10:24:38.581621+0800") == "2026-12-21T02:24:38.581621Z"
    assert to_utc_iso("2026/12/21 10:40:10", "UTC+8") == "2026-12-21T02:40:10Z"
    utc = parse_timestamp("2026-12-21T02:22:09.652")
    assert to_local_str(utc) == "2026-12-21 10:22:09.652000+08:00"


def point(source, stamp):
    return ModuleResult(source, "file", time_start_utc=stamp, time_end_utc=stamp)


def test_cluster():
    missing = point(SourceType.PING, None)
    modules = [point(SourceType.DU_DEBUG, "2026-12-21T02:22:09.652"),
               point(SourceType.SIGNALING, "2026-12-21T10:24:38.581621+0800"),
               point(SourceType.PING, "2026-12-21T02:40:10Z"),
               point(SourceType.PHY_FREQOFFSET, "2026-04-22T07:35:47Z"), missing]
    phy, joint, unknown = cluster_modules_by_time(modules)
    assert not phy.is_joint and phy.sources == ["PHY_FREQOFFSET"]
    assert joint.is_joint and joint.sources == ["DU_DEBUG", "PING", "SIGNALING"]
    assert not unknown.is_joint and missing.warnings


def test_closed_windows_and_same_source():
    a, b, c = [point(SourceType.PING, "2026-12-21T" + t) for t in ("02:00", "02:30", "03:00")]
    groups = cluster_modules_by_time([c, a, b])
    assert len(groups) == 1 and not groups[0].is_joint
    assert len(cluster_modules_by_time([a, b, c], 14)) == 3


@pytest.mark.parametrize("value,expected", [(65516, -20), (4294967276, -20), (32768, -32768),
                                            (2147483648, -2147483648), (32767, 32767)])
def test_convert(value, expected):
    assert convert_freq_value(value) == expected


def test_phy_stats(tmp_path):
    path = log(tmp_path, "build time:2024-01-01T01:01:01\n[phy1]\n"
               "[2026-04-22T15:35:47.749]PUSCH_FREOFF_LOG_TIME 888 999\n"
               "PUSCH_FREOFF_LOG:65516 300\nPUSCH_FREOFF_LOG 500 1\n"
               "PUSCH_FREOFF_LOG 0 1\nPUSCH_FREOFF_LOG 501 2\n"
               "[2026-04-22T15:35:50.000]PUSCH_FREOFF_LOG 4294966696 3\n", "utf-16")
    result = analyze_phy_freqoffset(path)
    assert result.status == "ok" and not result.chart_paths
    assert result.time_start_utc == "2026-04-22T07:35:47.749000Z"
    assert result.time_end_utc == "2026-04-22T07:35:50Z"
    a, b = result.evidences
    assert a.severity == Severity.CRITICAL and b.severity == Severity.NORMAL
    assert a.refs["peak_sample"] == 5
    s = a.metrics
    assert (s["total_count"], s["valid_count"], s["zero_count"]) == (5, 4, 1)
    assert (s["negative_min"], s["positive_max"]) == (-600, 501)
    assert (s["warn_count"], s["critical_count"], s["critical_pct"]) == (3, 2, 50)
    assert s["critical_interval"] == [4, 5] and s["warn_interval"] == [4, 5]
    assert s["std"] == pytest.approx(np.std([-20, 500, 501, -600], ddof=1))
    r = analyze_phy_freqoffset(path, tdd_pattern_override="custom",
                               thresholds={"phy_freqoffset_critical_hz": 600})
    assert r.summary_metrics["severity"] == Severity.WARN
    assert r.summary_metrics["tdd_pattern"] == "custom"


@pytest.mark.parametrize("n,kind", [(29, "双流"), (30, "上行单流")])
def test_zero_run(tmp_path, n, kind):
    path = log(tmp_path, "PUSCH_FREOFF_LOG 1 0\n" * n + "PUSCH_FREOFF_LOG 1 1\n"
               "PUSCH_FREOFF_LOG 1 0\n")
    r = analyze_phy_freqoffset(path)
    assert r.summary_metrics["stream_type"] == kind
    assert r.summary_metrics["tdd_pattern"] == "UNKNOWN"


def test_single_value(tmp_path):
    r = analyze_phy_freqoffset(log(tmp_path, "PUSCH_FREOFF_LOG=65516\n" * 30))
    assert r.summary_metrics["stream_type"] == "上行单流"
    assert r.summary_metrics["stream1"]["mean"] == -20


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16", "gbk"])
def test_windows(tmp_path, encoding):
    r = analyze_ping_log(log(tmp_path, "正在 Ping example.org [1.2.3.4]\n时间=12ms TTL=5\n"
                             "时间<1ms\ntime<1ms\n请求超时。\nRequest timed out.\n", encoding))
    s = r.summary_metrics
    assert s["target"] == "example.org"
    assert (s["sent"], s["received"], s["lost"], s["loss_pct"]) == (5, 3, 2, 40)
    assert s["mean"] == pytest.approx(14 / 3)
    assert r.evidences[0].severity == Severity.CRITICAL


def test_linux_summary_priority(tmp_path):
    path = log(tmp_path, "PING example.org\n64 bytes time=11.9 ms\n"
               "100 packets transmitted, 98 received, 2% packet loss, time 998ms\n")
    r = analyze_ping_log(path)
    s = r.summary_metrics
    assert (s["sent"], s["received"], s["lost"], s["loss_pct"]) == (100, 98, 2, 2)
    assert s["p95"] == 11.9 and s["severity"] == Severity.WARN
    assert analyze_ping_log(path, thresholds={"ping_loss_warn_pct": 2}).evidences[0].severity == Severity.NORMAL


@pytest.mark.parametrize("ms,level", [(50, Severity.NORMAL), (100, Severity.WARN), (101, Severity.CRITICAL)])
def test_latency_threshold(tmp_path, ms, level):
    r = analyze_ping_log(log(tmp_path, f"é time={ms} ms", "latin-1"))
    assert r.evidences[0].severity == level


def test_all_lost(tmp_path):
    r = analyze_ping_log(log(tmp_path, "请求超时\n"))
    assert r.summary_metrics["loss_pct"] == 100 and r.summary_metrics["p95"] is None
    assert r.evidences[0].severity == Severity.CRITICAL


@pytest.mark.parametrize("body", ["", "garbage\nPUSCH_FREOFF_LOG_TIME 999 555"])
@pytest.mark.parametrize("analyze", [analyze_ping_log, analyze_phy_freqoffset])
def test_bad_input(tmp_path, body, analyze):
    r = analyze(log(tmp_path, body))
    assert r.status == "error" and r.warnings and not r.evidences


def test_headless():
    for directory in ("core", "analyzers"):
        for path in (ROOT / directory).rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8-sig"))):
                if isinstance(node, ast.Import):
                    assert all(a.name.split(".")[0] != "tkinter" for a in node.names), path
                if isinstance(node, ast.ImportFrom):
                    assert (node.module or "").split(".")[0] != "tkinter", path
                if isinstance(node, ast.Call):
                    assert ast.unparse(node.func) != "plt.show", path


def check_png(result):
    assert result.status == "ok", result.warnings
    assert len(result.chart_paths) == 1
    path = Path(result.chart_paths[0])
    assert path.suffix == ".png" and imread(path).std() > 0


@real
@pytest.mark.parametrize("name,pattern,kind,limits", [
    ("phy1_20260422073547_243.ptr.log", "1D1S3U", "双流", [(-145, 290), (-128, 81)]),
    ("phy2_20260422082917_901.ptr.log", "7D1S2U", "上行单流", [(-424, 778)]),
])
def test_real_phy(tmp_path, name, pattern, kind, limits):
    r = analyze_phy_freqoffset(SAMPLES / name, tmp_path)
    check_png(r)
    assert r.summary_metrics["tdd_pattern"] == pattern
    assert r.summary_metrics["stream_type"] == kind
    assert [(e.metrics["min"], e.metrics["max"]) for e in r.evidences] == limits


@real
def test_real_ping(tmp_path):
    r = analyze_ping_log(SAMPLES / "ping_28.219_2026-12-21_10_39_38.log", tmp_path)
    check_png(r)
    s = r.summary_metrics
    assert s["target"] == "60.60.0.74"
    assert s["sent"] == s["received"] == 11 and s["loss_pct"] == 0.0
    assert s["p95"] == pytest.approx(16.85)
    assert r.time_start_utc == "2026-12-21T02:40:10Z"
    assert r.time_end_utc == "2026-12-21T02:40:30Z"
