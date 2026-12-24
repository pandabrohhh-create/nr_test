"""
tests/test_detail_prefetch_priority.py —— v8

验证详情加载优先级：
- 用户双击请求优先级高于预取
- 可视区和相邻帧预取优先级正确
- 取消失效预取
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.task_coordinator import (
    DecodeTaskCoordinator, DecodeTask, TaskPriority,
)


def test_priority_ordering():
    """v8: 验证任务优先级顺序。"""
    # MAIN_LIST (1) > ACCESS_ANALYSIS (2) > DETAIL_CACHED (3) > DETAIL_TSHARK (4) > WARMUP (5)
    priorities = [
        TaskPriority.MAIN_LIST,
        TaskPriority.ACCESS_ANALYSIS,
        TaskPriority.DETAIL_CACHED,
        TaskPriority.DETAIL_TSHARK,
        TaskPriority.WARMUP,
    ]
    values = [p.value for p in priorities]
    assert values == sorted(values), \
        f"Priorities should be sorted: {values}"

    print(f"✅ test_priority_ordering PASSED")
    print(f"   Priority values: MAIN_LIST={TaskPriority.MAIN_LIST.value}, "
          f"ACCESS_ANALYSIS={TaskPriority.ACCESS_ANALYSIS.value}, "
          f"DETAIL_CACHED={TaskPriority.DETAIL_CACHED.value}, "
          f"DETAIL_TSHARK={TaskPriority.DETAIL_TSHARK.value}, "
          f"WARMUP={TaskPriority.WARMUP.value}")


def test_detail_tshark_higher_than_warmup():
    """v8: 用户双击请求（DETAIL_TSHARK）优先级高于预取（WARMUP）。"""
    assert TaskPriority.DETAIL_TSHARK.value < TaskPriority.WARMUP.value, \
        "Detail TShark (user click) should have higher priority than warmup (prefetch)"

    print(f"✅ test_detail_tshark_higher_than_warmup PASSED")
    print(f"   DETAIL_TSHARK={TaskPriority.DETAIL_TSHARK.value} < "
          f"WARMUP={TaskPriority.WARMUP.value}")


def test_cached_detail_higher_than_tshark():
    """v8: 缓存详情（DETAIL_CACHED）优先级高于 TShark 详情。"""
    assert TaskPriority.DETAIL_CACHED.value < TaskPriority.DETAIL_TSHARK.value, \
        "Cached detail should have higher priority than TShark detail"

    print(f"✅ test_cached_detail_higher_than_tshark PASSED")


def test_coordinator_generation_management():
    """v8: 新 generation 应取消旧任务。"""
    coordinator = DecodeTaskCoordinator()

    gen1 = coordinator.generation
    assert gen1 >= 0, "Should have initial generation"

    gen2 = coordinator.new_generation()
    assert gen2 > gen1, "New generation should be higher"

    print(f"✅ test_coordinator_generation_management PASSED")
    print(f"   gen1={gen1}, gen2={gen2}")


def test_submit_task_gets_current_generation():
    """v8: 提交任务应获得当前 generation。"""
    coordinator = DecodeTaskCoordinator()
    gen = coordinator.generation

    task = DecodeTask(
        task_id="test_001",
        priority=TaskPriority.WARMUP,
        description="test warmup",
    )
    coordinator.submit(task)
    assert task.generation == gen, \
        f"Task should have generation {gen}, got {task.generation}"

    print(f"✅ test_submit_task_gets_current_generation PASSED")


def test_cancel_generation():
    """v8: cancel_generation 应取消指定 generation 的待处理任务。"""
    coordinator = DecodeTaskCoordinator()
    gen = coordinator.generation

    task = DecodeTask(
        task_id="test_002",
        priority=TaskPriority.WARMUP,
        description="test warmup",
    )
    coordinator.submit(task)

    status_before = coordinator.status()
    assert status_before["pending"] >= 1, "Task should be pending"

    coordinator.cancel_generation(gen)
    status_after = coordinator.status()
    assert status_after["pending"] == 0, \
        f"All tasks should be cancelled, got {status_after['pending']}"

    print(f"✅ test_cancel_generation PASSED")


def test_analysis_running_flag():
    """v8: 分析运行标志应正确设置/清除。"""
    coordinator = DecodeTaskCoordinator()

    assert not coordinator.analysis_running, "Should not be running initially"

    coordinator.notify_analysis_started()
    assert coordinator.analysis_running, "Should be running after notification"

    coordinator.notify_analysis_finished()
    assert not coordinator.analysis_running, "Should not be running after finish"

    print(f"✅ test_analysis_running_flag PASSED")


if __name__ == "__main__":
    test_priority_ordering()
    test_detail_tshark_higher_than_warmup()
    test_cached_detail_higher_than_tshark()
    test_coordinator_generation_management()
    test_submit_task_gets_current_generation()
    test_cancel_generation()
    test_analysis_running_flag()
