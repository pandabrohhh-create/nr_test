"""
tests/test_decode_task_coordinator.py —— 解码任务调度器测试

验证：
  - 任务排队和优先级
  - 分析运行时详情 TShark 任务排队
  - 缓存详情即时执行
  - 分析完成后队列顺序执行
  - generation 隔离
"""
import sys
import time
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.task_coordinator import (
    DecodeTaskCoordinator, DecodeTask, TaskPriority, TaskState,
)


def test_submit_and_execute():
    """提交任务应被执行。"""
    coord = DecodeTaskCoordinator()
    results = []
    event = threading.Event()

    def task_fn():
        return 42

    def on_done(result):
        results.append(result)
        event.set()

    coord.submit(DecodeTask(
        task_id="test1",
        priority=TaskPriority.DETAIL_CACHED,
        fn=task_fn,
        on_done=on_done,
        requires_tshark=False,
    ))

    # 等待完成
    assert event.wait(timeout=5.0), "Task did not complete in time"
    assert results == [42]

    coord.shutdown()


def test_tshark_tasks_queue_during_analysis():
    """分析运行时，TShark 详情任务应排队。"""
    coord = DecodeTaskCoordinator()
    coord.notify_analysis_started()

    # 提交一个 TShark 任务
    results = []
    event = threading.Event()

    coord.submit(DecodeTask(
        task_id="tshark1",
        priority=TaskPriority.DETAIL_TSHARK,
        fn=lambda: "loaded",
        on_done=lambda r: (results.append(r), event.set()),
        requires_tshark=True,
    ))

    # 因为 tshark 槽被占用，任务应排队
    time.sleep(0.2)
    assert len(results) == 0, "TSHARK task should be queued during analysis"

    # 分析结束
    coord.notify_analysis_finished()

    # 任务应被执行
    assert event.wait(timeout=5.0), "Task did not complete after analysis"
    assert results == ["loaded"]

    coord.shutdown()


def test_cached_detail_runs_immediately():
    """缓存详情（不需要 TShark）应即时执行，不排队。"""
    coord = DecodeTaskCoordinator()
    coord.notify_analysis_started()

    results = []
    event = threading.Event()

    coord.submit(DecodeTask(
        task_id="cached1",
        priority=TaskPriority.DETAIL_CACHED,
        fn=lambda: "from_cache",
        on_done=lambda r: (results.append(r), event.set()),
        requires_tshark=False,
    ))

    # 不需要 TShark，应立即执行
    assert event.wait(timeout=5.0), "Cached task should run immediately"
    assert results == ["from_cache"]

    coord.shutdown()


def test_generation_isolation():
    """新 generation 应取消旧任务。"""
    coord = DecodeTaskCoordinator()

    # 提交旧 generation 任务
    gen1 = coord.generation
    cancelled = []
    coord.submit(DecodeTask(
        task_id="old1",
        priority=TaskPriority.DETAIL_TSHARK,
        fn=lambda: "old",
        requires_tshark=True,
        on_cancel=lambda: cancelled.append("old1"),
    ))

    # 新 generation
    gen2 = coord.new_generation()
    assert gen2 > gen1

    time.sleep(0.1)
    assert "old1" in cancelled, "Old generation task should be cancelled"

    coord.shutdown()


def test_priority_ordering():
    """高优先级任务应先执行。"""
    coord = DecodeTaskCoordinator()
    order = []
    events = []

    for i in range(3):
        evt = threading.Event()
        events.append(evt)

    # 低优先级先提交
    coord.submit(DecodeTask(
        task_id="low",
        priority=TaskPriority.WARMUP,
        fn=lambda: order.append("low"),
        on_done=lambda r: events[0].set(),
        requires_tshark=False,
    ))
    # 高优先级后提交
    coord.submit(DecodeTask(
        task_id="high",
        priority=TaskPriority.DETAIL_CACHED,
        fn=lambda: order.append("high"),
        on_done=lambda r: events[1].set(),
        requires_tshark=False,
    ))
    # 再提交一个
    coord.submit(DecodeTask(
        task_id="mid",
        priority=TaskPriority.DETAIL_TSHARK,
        fn=lambda: order.append("mid"),
        on_done=lambda r: events[2].set(),
        requires_tshark=False,
    ))

    for evt in events:
        evt.wait(timeout=5.0)

    # 高优先级应最先执行
    assert order[0] == "high", f"Expected 'high' first, got {order}"

    coord.shutdown()


if __name__ == "__main__":
    test_submit_and_execute()
    test_tshark_tasks_queue_during_analysis()
    test_cached_detail_runs_immediately()
    test_generation_isolation()
    test_priority_ordering()
    print("All test_decode_task_coordinator tests passed!")
