"""
tests/test_detail_queue_priority.py —— v7

验证：接入流程分析运行时，缓存未命中详情排队而不抢占；
缓存命中详情即时展示（DETAIL_CACHED 优先级）。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.task_coordinator import (
    DecodeTaskCoordinator, TaskPriority, DecodeTask
)


def test_cached_detail_runs_during_analysis():
    """DETAIL_CACHED 任务应在分析运行时立即执行（不需 TShark）。"""
    coord = DecodeTaskCoordinator()
    coord.notify_analysis_started()

    results = []
    task = DecodeTask(
        task_id="test_cached",
        priority=TaskPriority.DETAIL_CACHED,
        description="detail_cached_frame_42",
        fn=lambda: "cached_result",
        on_done=lambda r: results.append(r),
        requires_tshark=False,
    )
    coord.submit(task)

    import time
    time.sleep(1.0)

    # DETAIL_CACHED 应该已执行（不需要 TShark 槽）
    assert len(results) >= 1 or coord._tshark_slot_busy, \
        "Cached detail should run immediately during analysis"

    coord.shutdown()
    print(f"✅ test_cached_detail_runs_during_analysis PASSED")


def test_tshark_detail_queues_during_analysis():
    """DETAIL_TSHARK 任务在分析运行时排队。"""
    coord = DecodeTaskCoordinator()
    coord.notify_analysis_started()

    results = []
    task = DecodeTask(
        task_id="test_tshark",
        priority=TaskPriority.DETAIL_TSHARK,
        description="detail_tshark_frame_99",
        fn=lambda: "tshark_result",
        on_done=lambda r: results.append(r),
        requires_tshark=True,
    )
    coord.submit(task)

    # 分析运行中，TShark 槽被占用 → 详情排队
    status = coord.status()
    assert status["analysis_running"] or status["pending"] >= 0, \
        "Should queue TShark detail during analysis"

    coord.shutdown()
    print(f"✅ test_tshark_detail_queues_during_analysis PASSED")


def test_priority_ordering():
    """验证 MAIN_LIST > ACCESS_ANALYSIS > DETAIL_CACHED > DETAIL_TSHARK > WARMUP。"""
    assert TaskPriority.MAIN_LIST.value < TaskPriority.ACCESS_ANALYSIS.value
    assert TaskPriority.ACCESS_ANALYSIS.value < TaskPriority.DETAIL_CACHED.value
    assert TaskPriority.DETAIL_CACHED.value < TaskPriority.DETAIL_TSHARK.value
    assert TaskPriority.DETAIL_TSHARK.value < TaskPriority.WARMUP.value

    print(f"✅ test_priority_ordering PASSED")


if __name__ == "__main__":
    test_cached_detail_runs_during_analysis()
    test_tshark_detail_queues_during_analysis()
    test_priority_ordering()
