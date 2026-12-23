"""跨文件释放、统计变化和真机解析回归。"""
from pathlib import Path
from time import perf_counter

import pytest
from matplotlib.image import imread

from analyzers.cu_health_analyzer import analyze_cu_debug_logs, analyze_cu_stats_log
from analyzers.du_drop_analyzer import analyze_du_logs
from analyzers.signaling_adapter import analyze_signaling_pcap
from core.schemas import Severity

ROOT = Path(r"D:\3.0CHANPIN_CESHI\3.2.2\log\AI")
LOAD = ROOT / "128ue"
single = pytest.mark.skipif(not ROOT.is_dir(), reason="未挂载单 UE 样本")
multi = pytest.mark.skipif(not LOAD.is_dir(), reason="未挂载 128UE 样本")


def measured(fn, *args):
    start = perf_counter()
    result = fn(*args)
    elapsed = perf_counter() - start
    assert result.status == "ok", result.warnings
    stats = result.summary_metrics
    keys = ("total_frames", "key_frames", "total_attempts", "success_count", "failure_total",
            "pdu_established", "release_count", "release_causes", "guard_noise_count", "close_count",
            "inactivity", "increases", "throughput_peak_mbps")
    print(Path(result.file_path).name, f"{elapsed:.3f}s", len(result.evidences), "evidences",
          {k: stats[k] for k in keys if k in stats}, result.warnings[:2])
    return result


def test_guard_window_and_reused_rnti(tmp_path):
    a, b = tmp_path / "du_1.log", tmp_path / "du_2.log"
    a.write_text(
        "[2026-12-21T02:19:31.000]rgSCHLvl1TomCrcInd: rnti[17028] sinr[25] ucAckNack[1]\n"
        "[2026-12-21T02:19:33.000]handle_ue_ctx_rel_cmd ueid[17028]\n"
        "[2026-12-21T02:19:33.001]EVT_APP_UE_REL_GUARD_TIMER2 ueid[17028]\n")
    b.write_text(
        "[2026-12-21T02:19:33.100]send_f1ap_ue_rel_req(17028:11)\n"
        "[2026-12-21T02:19:33.250][ERR]ul harqFail ue[17028]\n"
        "[2026-12-21T02:20:20.900]rgSCHLvl1TomCrcInd: rnti[17028] sinr[2] ucAckNack[0]\n"
        "[2026-12-21T02:20:21.980]rgSCHLvl1TomCrcInd: rnti[17028] sinr[2] ucAckNack[0]\n"
        "[2026-12-21T02:20:22.000]handle_ue_ctx_rel_cmd ueid[17028]\n"
        "[2026-12-21T02:20:22.010]send_f1ap_ue_rel_req(17028:161)\n"
        "[2026-12-21T02:20:22.251][ERR]ul harqFail ue[17028]\n")
    r = analyze_du_logs([b, a])
    assert r.source_files == [str(a), str(b)]
    first, second = r.summary_metrics["releases"]
    assert (first["release_seq"], first["cu_ue_id"], first["severity"]) == (1, 11, Severity.NORMAL)
    assert first["guard_noise_count"] == 1 and first["timer_line"] == 3
    assert first["mapping_file"] == b.name and first["air"]["ul_bler_pct"] == 0
    assert (second["release_seq"], second["cu_ue_id"], second["severity"]) == (2, 161, Severity.CRITICAL)
    assert second["air"]["ul_bler_pct"] == 100 and second["air"]["min_sinr_db"] == 2
    assert second["guard_noise_count"] == 0
    assert [e["line"] for e in r.summary_metrics["outside_failures"]] == [7]
    noise, = [e for e in r.evidences if e.category == "post_release_guard_noise"]
    assert noise.event_count == 1 and noise.severity == Severity.INFO


def test_stats_counter_deltas(tmp_path):
    path = tmp_path / "stats.log"

    def snapshot(sec, drop, overwrite, loss):
        t = f"[2026-12-21T01:36:{sec}.000]"
        return (f"PDCP TX STATISTICS {t}\nRB-ID DROP-INSUF-DBS LOST-PDUS\n1 {drop} 0\n"
                f"SHARED MEMORY STATISTICS {t}\nNAME OVERWRITE READERR\nDL 0 0\nUL {overwrite} 0\n"
                f"NGP BUFFER STATISTICS {t}\nBuffSize DlLoss UlLoss\n0 {loss} 0\n")

    initial = snapshot(10, 0, 0, 0)
    path.write_text(initial + snapshot(20, 0, 0, 0))
    healthy, = analyze_cu_stats_log(path).evidences
    assert healthy.severity == Severity.NORMAL
    for key, values in [("DROP-INSUF-DBS", (3, 0, 0)), ("OVERWRITE", (0, 3, 0)), ("DlLoss", (0, 0, 3))]:
        path.write_text(initial + snapshot(20, *values))
        r = analyze_cu_stats_log(path)
        assert r.evidences[0].severity in (Severity.WARN, Severity.CRITICAL)
        assert r.summary_metrics["increases"] == {key: 3}
        assert r.summary_metrics["counters"][key]["delta"] == 3


@single
def test_real_access():
    r = measured(analyze_signaling_pcap, ROOT / "testgnb.pcap")
    s = r.summary_metrics
    assert s["total_attempts"] > 0 and 0 < s["key_frames"] < s["total_frames"]
    assert s["total_attempts"] == s["success_count"] + s["failure_total"] + s["unclassified_count"]
    causes = {e.refs["frames"][0]: e.metrics["cause"] for e in r.evidences if e.category == "ue_release"}
    assert causes[29] == "Nas=deregister" and causes[120] == "RadioNetwork=user-inactivity"
    assert r.time_start_utc.endswith("Z") and r.time_end_utc >= r.time_start_utc


@single
def test_real_du(tmp_path):
    r = measured(analyze_du_logs, next(ROOT.glob("gnb_du_*_251.yzb.log")), tmp_path)
    s = r.summary_metrics
    assert s["release_count"] == 4
    assert [(x["rnti"], x["cu_ue_id"]) for x in s["releases"]] == [
        (17018, 1), (17019, 2), (17020, 3), (17021, 4)]
    first = s["releases"][0]
    assert first["timestamp_utc"].startswith("2026-12-21T02:24:03.860")
    assert first["guard_noise_types"]["ul harqFail"] > 0
    assert first["severity"] == Severity.NORMAL and first["air"]["outside_failures"] == 0
    assert [f["rnti"] for f in s["outside_failures"]] == [17019, 17019, 17021]
    assert all(first["air"][k] is not None for k in ("sinr", "snr1", "filter cqi", "dl_bler_pct"))
    assert s["guard_noise_count"] == 45 and s["post_dtx_dl"] == 57
    assert [x["guard_noise_count"] for x in s["releases"]] == [14, 9, 15, 7]
    assert not any(g["site"].startswith("ys_fapi_task.c:") for g in s["error_groups"])
    chart, = r.chart_paths
    assert imread(chart).std() > 0


@single
def test_real_cu():
    debug = measured(analyze_cu_debug_logs, next(ROOT.glob("gnb_cu_*_105.yzb.log")))
    assert [(e["ue_id"], e["close_reason"]) for e in debug.summary_metrics["close_events"]] == [
        (1, "DEREGISTER"), (3, "DEREGISTER")]
    inactive, = [e for e in debug.evidences if e.category == "sdap_inactivity"]
    assert inactive.event_count == 377 and inactive.metrics["start_utc"] < inactive.metrics["end_utc"]
    stats = measured(analyze_cu_stats_log, next(ROOT.glob("gnb_cu_*_54.log")))
    s = stats.summary_metrics
    assert s["snapshots"]["UE CONN MGR"] == 298
    assert s["counters"]["OVERWRITE"]["delta"] == s["counters"]["DlLoss"]["delta"] == 0
    assert s["counters"]["DROP-INSUF-DBS"]["peak"] == 161030
    assert s["increases"]["DROP-INPROC-FULL"] > 0 and stats.evidences[0].severity == Severity.WARN
    assert s["throughput_peak_mbps"]["EGTPU UPPER RX"] >= 153.587
    assert "192.168.28.219" in s["peer_ips"]


@multi
def test_real_rotated_du(tmp_path):
    files = sorted(LOAD.glob("gnb_du_*_58[67].yzb.log"))
    r = measured(analyze_du_logs, files[::-1], tmp_path)
    s = r.summary_metrics
    assert r.source_files == list(map(str, files))
    assert s["release_count"] == len(s["releases"]) == 420
    assert [x["cu_ue_id"] for x in s["releases"] if x["rnti"] == 17028] == [11, 161, 310]
    assert s["guard_noise_count"] == 5 and not s["outside_failures"]
    assert all(x["air"][key] is None for x in s["releases"] for key in ("snr1", "filter cqi", "dl_bler_pct"))
    assert any(e.severity == Severity.CRITICAL and "RgSchLvl1InfStartInd handl timeout" in e.summary
               for e in r.evidences)
    assert any(g["event_tag"] == "APP_UE_MISSING_IE_HNDL" and g["count"] == 2048
               for g in s["error_groups"])
    assert sum(e.event_count for e in r.evidences if e.category == "ue_release") == 420
    assert len(r.evidences) <= 25 and len(r.chart_paths) == len(list(tmp_path.glob("*.png"))) == 1


@multi
def test_real_truncated_capture():
    r = measured(analyze_signaling_pcap, LOAD / "test.pcap")
    s = r.summary_metrics
    assert any("截断" in w and "14" in w for w in r.warnings)
    assert s["total_frames"] >= 36000 and s["total_attempts"] > 0
    assert s["release_causes"]["Nas=deregister"] == 512
    assert [a["ran_ue_ngap_id"] for a in s["releases"] if a["frames"] == [8136]] == [5, 6, 7]
    assert sum(e.event_count for e in r.evidences if e.category == "ue_release") == s["release_count"]
    assert len(r.evidences) <= 13
