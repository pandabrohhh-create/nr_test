import json
from pathlib import Path
from time import perf_counter

import pytest

from core.schemas import (EvidenceItem, ModuleResult, Severity, SourceType,
                          compact_evidences_by_category)
from core.time_align import cluster_modules_by_time, order_rotated_log_files

SAMPLES = Path(r"D:\3.0CHANPIN_CESHI\3.2.2\log\AI\128ue")
DU = SourceType.DU_DEBUG


def test_legacy_contract_and_rotations():
    item = EvidenceItem("E1", DU, Severity.INFO, "release", None, None, "释放",
                        {"file": "a.log"}, {"count": 1})
    old = ModuleResult(DU, "a.log", "ok", None, None, "UTC", [item], {}, [], [])
    data = json.loads(old.to_json())
    assert data["source_files"] == ["a.log"]
    evidence = data["evidences"][0]
    assert evidence["scope"] == "system" and evidence["affected_ue_count"] is None
    assert evidence["event_count"] == 1 and evidence["metrics"] == {"count": 1}
    files = ["a.log", "b.log"]
    for module in (ModuleResult(DU, "", source_files=files), ModuleResult(DU, source_files=files)):
        assert module.file_path == files[0]
        assert json.loads(module.to_json())["source_files"] == files


def detail(i, severity=Severity.NORMAL, **kwargs):
    return EvidenceItem(f"E{i}", DU, severity, "release", None, None, "释放",
                        {"ue_id": i % 128}, scope="single_ue", **kwargs)


def test_128ue_compaction():
    levels = [Severity.NORMAL] * 145 + [Severity.WARN] * 3 + [Severity.CRITICAL] * 2
    items = [detail(i, level) for i, level in enumerate(levels)]
    compact = compact_evidences_by_category(items, max_detail_items=5)
    assert len(compact) == 6
    assert compact[:5] == items[-2:] + items[145:148]
    summary = compact[-1]
    assert summary.scope == "cohort_summary" and summary.event_count == 145
    assert summary.affected_ue_count == 128
    assert summary.severity == Severity.NORMAL
    assert "另有 145 条同类事件已折叠" in summary.summary
    assert len(items) == 150 and compact_evidences_by_category(compact) == compact


def test_group_boundaries_and_weighted_counts():
    system, other_source, other_category = detail(1), detail(2), detail(3)
    system.scope = "system"
    other_source.source = SourceType.SIGNALING
    other_category.category = "access"
    items = [detail(0, event_count=4), detail(128), detail(5, Severity.INFO),
             system, other_source, other_category]
    kept, summary, *rest = compact_evidences_by_category(items, 1)
    assert kept == items[2] and rest == items[3:]
    assert summary.event_count == 5 and summary.affected_ue_count == 1
    assert compact_evidences_by_category(items, 3) == items
    with pytest.raises(ValueError):
        compact_evidences_by_category(items, -1)


def test_missing_identifier_and_reused_rnti():
    items = [detail(i) for i in range(2)]
    for i, item in enumerate(items):
        item.refs = {"rnti": 17028, "release_seq": i}
    assert compact_evidences_by_category(items, 0)[0].affected_ue_count == 2
    items[1].refs = {}
    assert compact_evidences_by_category(items, 0)[0].affected_ue_count is None


def test_rotation_timestamps_and_ties(tmp_path):
    a, b, c = [tmp_path / f"gnb_du_{n}.yzb.log" for n in (586, 587, 588)]
    early = "[1][2026-12-21T02:15:43.227]\n"
    late = "[2][2026-12-21T02:21:05.028]\n"
    a.write_text("[2026-13-01T00:00:00.000]\n" + early + late)
    b.write_text(late)
    c.write_text(late)
    assert order_rotated_log_files([str(c), a, b]) == [a, b, c]
    c.write_text(early)
    assert order_rotated_log_files([b, c, a]) == [a, c, b]


def test_rotation_header_limit_and_fallback(tmp_path):
    a, b, c = [tmp_path / name for name in ("du_2.log", "a_10.log", "b_10.log")]
    a.write_text("\n" * 29 + "[2026-12-21T02:21:05.028]\n")
    b.write_text("\n" * 30 + "[2026-12-21T02:00:00.000]\n")
    c.write_text("")
    assert order_rotated_log_files([c, b, a]) == [a, b, c]
    c.write_text("[2026-12-21T02:15:43.227]\n")
    assert order_rotated_log_files([b, a, c]) == [c, b, a]


@pytest.mark.skipif(not SAMPLES.is_dir(), reason="未挂载 128UE 样本目录")
def test_real_128ue_rotation():
    a = SAMPLES / "gnb_du_20261217T204116_20261221021553_586.yzb.log"
    b = SAMPLES / "gnb_du_20261217T204116_20261221022105_587.yzb.log"
    start = perf_counter()
    ordered = order_rotated_log_files([b, a])
    elapsed_ms = (perf_counter() - start) * 1000
    print(f"128UE rotation: {elapsed_ms:.3f} ms")
    assert ordered == [a, b]
    assert elapsed_ms < 1000


def test_same_source_window_and_joint():
    def module(source, name, start, end):
        return ModuleResult(source, name, time_start_utc="2026-12-21T" + start,
                            time_end_utc="2026-12-21T" + end)

    modules = [module(DU, "586.log", "02:15:43.227", "02:21:05.028"),
               module(DU, "587.log", "02:21:05.028", "02:21:54.378")]
    group, = cluster_modules_by_time(modules, tolerance_minutes=0)
    assert not group.is_joint and group.sources == ["DU_DEBUG"]
    modules.append(module(SourceType.SIGNALING, "test.pcap", "02:21:15", "02:21:30"))
    joint, = cluster_modules_by_time(modules, tolerance_minutes=0)
    assert joint.is_joint and joint.sources == ["DU_DEBUG", "SIGNALING"]


def test_default_thresholds():
    path = Path(__file__).resolve().parents[1] / "config/settings.example.json"
    settings = json.loads(path.read_text(encoding="utf-8-sig"))
    assert {"max_evidence_detail_per_category": 5, "du_guard_window_ms": 250,
            "du_pre_release_window_s": 5.0, "du_ul_bler_warn_pct": 10.0,
            "du_ul_bler_critical_pct": 20.0, "du_sinr_warn_db": 5.0}.items() <= settings["thresholds"].items()
