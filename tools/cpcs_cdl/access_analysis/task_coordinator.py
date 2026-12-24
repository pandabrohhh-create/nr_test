"""
access_analysis/task_coordinator.py —— 解码任务调度器（v6）

引入主窗口唯一的 DecodeTaskCoordinator，所有涉及 TShark、JSON 解析或
大对象构建的任务均通过它调度。禁止 DetailWindow 自行创建不受主窗口控制的
TShark 线程。

任务类型和优先级：
  - MAIN_LIST: 最高，独占 TShark 解码槽
  - ACCESS_ANALYSIS: 高，独占 TShark 解码槽，不得被详情抢占
  - DETAIL_CACHED: 高，仅本地解析，可与流程分析并行
  - DETAIL_TSHARK: 普通，流程分析运行时排队
  - WARMUP: 最低，仅空闲时执行，可取消
"""
from __future__ import annotations

import logging
import threading
import time
import queue
import subprocess
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Any

_logger = logging.getLogger(__name__)


class TaskPriority(Enum):
    """任务优先级（数值越小越高）。"""
    MAIN_LIST = 1
    ACCESS_ANALYSIS = 2
    DETAIL_CACHED = 3
    DETAIL_TSHARK = 4
    WARMUP = 5


class TaskState(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


@dataclass
class DecodeTask:
    """单个解码任务。"""
    task_id: str
    priority: TaskPriority
    description: str = ""
    state: TaskState = TaskState.PENDING
    # 回调: fn() -> result
    fn: Callable[[], Any] | None = None
    # 完成回调: fn(result)
    on_done: Callable[[Any], None] | None = None
    # 错误回调: fn(exception)
    on_error: Callable[[Exception], None] | None = None
    # 取消回调: fn()
    on_cancel: Callable[[], None] | None = None
    # 生成号：若与当前 generation 不匹配则丢弃
    generation: int = 0
    # 是否需要 TShark 槽
    requires_tshark: bool = False
    # 结果
    result: Any = None
    error: Exception | None = None
    created_at: float = field(default_factory=time.time)
    started_at: float | None = None
    finished_at: float | None = None

    @property
    def elapsed_ms(self) -> float:
        if self.finished_at and self.started_at:
            return (self.finished_at - self.started_at) * 1000
        return 0


class DecodeTaskCoordinator:
    """主窗口唯一的解码任务调度器。

    执行规则：
    1. TShark subprocess 始终保持单并发
    2. 接入流程分析进行中，详情 TShark 任务排队
    3. 缓存详情可即时渲染，不与流程分析竞争
    4. 分析完成后自动按顺序处理排队详情
    5. generation 管理防止旧任务结果污染
    """

    def __init__(self, max_workers: int = 1):
        self._max_workers = max_workers
        self._lock = threading.Lock()
        self._task_counter = 0
        self._generation = 0

        # 优先队列（按 priority 数值排序）
        self._pending: list[DecodeTask] = []
        self._active: list[DecodeTask] = []
        self._completed: list[DecodeTask] = []

        # 状态
        self._tshark_slot_busy = False
        self._analysis_running = False
        self._shutdown = False

        # P0-4: 使用 Event 唤醒 worker，消除 50ms 轮询
        self._wake_event = threading.Event()

        # 活跃 subprocess handle 跟踪
        self._active_subprocess: subprocess.Popen | None = None

        # worker 线程
        self._worker_thread = threading.Thread(
            target=self._worker_loop, daemon=True, name="decode-coordinator")
        self._worker_thread.start()

    # ── 公开 API ──

    @property
    def generation(self) -> int:
        return self._generation

    @property
    def analysis_running(self) -> bool:
        with self._lock:
            return self._analysis_running

    def new_generation(self) -> int:
        """开始新的分析 generation，取消所有旧任务。"""
        # B4 修复：锁内收集取消回调，锁外执行，防止回调中再次访问协调器导致死锁。
        cancel_callbacks: list[Callable[[], None]] = []
        with self._lock:
            self._generation += 1
            gen = self._generation
            # 取消所有旧 generation 的待处理任务
            for task in list(self._pending):
                if task.generation < gen:
                    task.state = TaskState.CANCELLED
                    self._pending.remove(task)
                    if task.on_cancel:
                        cancel_callbacks.append(task.on_cancel)
        # 锁外执行取消回调
        for cb in cancel_callbacks:
            try:
                cb()
            except Exception:
                pass
        return gen

    def notify_analysis_started(self):
        """通知 coordinator 接入分析已开始。

        取消活跃的 DETAIL_TSHARK 任务并终止其子进程，确保接入分析独占 TShark。
        """
        # B4 修复：锁内收集取消回调，锁外执行。
        cancel_callbacks: list[Callable[[], None]] = []
        with self._lock:
            # 取消活跃的 detail TShark 任务
            for task in list(self._active):
                if task.priority == TaskPriority.DETAIL_TSHARK:
                    task.state = TaskState.CANCELLED
                    if task.on_cancel:
                        cancel_callbacks.append(task.on_cancel)
            self._analysis_running = True
            self._tshark_slot_busy = True
        # 锁外执行取消回调
        for cb in cancel_callbacks:
            try:
                cb()
            except Exception:
                _logger.debug("notify_analysis_started: on_cancel 异常", exc_info=True)
        # 终止活跃子进程（锁外，防止阻塞）
        self.terminate_all_subprocesses()

    def notify_analysis_finished(self):
        """通知 coordinator 接入分析已完成。"""
        with self._lock:
            self._analysis_running = False
            self._tshark_slot_busy = False
        # 唤醒 worker 处理排队任务
        self._wake_worker()

    def submit(self, task: DecodeTask) -> str:
        """提交任务。返回 task_id。"""
        if not task.task_id:
            self._task_counter += 1
            task.task_id = f"decode_{self._task_counter:04d}"
        with self._lock:
            task.generation = self._generation
            self._pending.append(task)
            # 按优先级排序（数值越小越高）
            self._pending.sort(key=lambda t: t.priority.value)
        self._wake_worker()
        return task.task_id

    def submit_detail_cached(self, fn: Callable[[], Any],
                              on_done: Callable[[Any], None],
                              description: str = "") -> str:
        """提交本地缓存的详情任务（不需要 TShark，可立即执行）。"""
        task = DecodeTask(
            task_id="",
            priority=TaskPriority.DETAIL_CACHED,
            description=description or "detail_cached",
            fn=fn,
            on_done=on_done,
            requires_tshark=False,
        )
        return self.submit(task)

    def submit_detail_tshark(self, fn: Callable[[], Any],
                              on_done: Callable[[Any], None],
                              on_error: Callable[[Exception], None] | None = None,
                              description: str = "") -> str:
        """提交需要 TShark 的详情任务（分析运行时排队）。"""
        task = DecodeTask(
            task_id="",
            priority=TaskPriority.DETAIL_TSHARK,
            description=description or "detail_tshark",
            fn=fn,
            on_done=on_done,
            on_error=on_error,
            requires_tshark=True,
        )
        return self.submit(task)

    def cancel_tasks_for_frame(self, frame_num: int):
        """取消指定帧号的所有待处理详情任务。"""
        # B4 修复：锁内收集取消回调，锁外执行。
        cancel_callbacks: list[Callable[[], None]] = []
        with self._lock:
            for task in list(self._pending):
                if str(frame_num) in task.description and \
                        task.priority in (TaskPriority.DETAIL_CACHED,
                                          TaskPriority.DETAIL_TSHARK):
                    task.state = TaskState.CANCELLED
                    self._pending.remove(task)
                    if task.on_cancel:
                        cancel_callbacks.append(task.on_cancel)
        for cb in cancel_callbacks:
            try:
                cb()
            except Exception:
                pass

    def cancel_generation(self, gen: int):
        """取消指定 generation 的所有待处理任务。"""
        # B4 修复：锁内收集取消回调，锁外执行。
        cancel_callbacks: list[Callable[[], None]] = []
        with self._lock:
            for task in list(self._pending):
                if task.generation == gen:
                    task.state = TaskState.CANCELLED
                    self._pending.remove(task)
                    if task.on_cancel:
                        cancel_callbacks.append(task.on_cancel)
        for cb in cancel_callbacks:
            try:
                cb()
            except Exception:
                pass

    def shutdown(self, timeout: float = 5.0):
        """关闭调度器（幂等：重复调用安全）。

        1. 标记关闭，取消所有 pending 任务
        2. 终止活跃子进程
        3. 唤醒 worker 线程并 join
        """
        # B4 修复：锁内收集取消回调，锁外执行。
        cancel_callbacks: list[Callable[[], None]] = []
        with self._lock:
            if self._shutdown:
                return  # 幂等：已经关闭
            self._shutdown = True
            for task in list(self._pending):
                task.state = TaskState.CANCELLED
                if task.on_cancel:
                    cancel_callbacks.append(task.on_cancel)
            self._pending.clear()
        # 锁外执行取消回调
        for cb in cancel_callbacks:
            try:
                cb()
            except Exception:
                _logger.debug("on_cancel 回调异常（已忽略）", exc_info=True)
        # 终止活跃子进程（P0-4：与 _on_close 中的调用兼容，terminate_all_subprocesses 自身幂等）
        self.terminate_all_subprocesses()
        # 唤醒 worker 让其退出循环
        self._wake_worker()
        # 等待 worker 线程退出
        if self._worker_thread is not None and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=timeout)
            if self._worker_thread.is_alive():
                _logger.warning(
                    "worker 线程未在 %.1fs 内退出（daemon 线程，进程退出时将被强制终止）",
                    timeout)

    def status(self) -> dict:
        """返回调度器状态。"""
        with self._lock:
            return {
                "pending": len(self._pending),
                "active": len(self._active),
                "completed": len(self._completed),
                "tshark_busy": self._tshark_slot_busy,
                "analysis_running": self._analysis_running,
                "generation": self._generation,
            }

    # ── 内部方法 ──

    def _wake_worker(self):
        """P0-4: 通过 threading.Event 唤醒 worker 线程，消除 50ms 轮询。"""
        self._wake_event.set()

    def _worker_loop(self):
        """worker 线程主循环（P0-4：Event 驱动，不再轮询）。"""
        while not self._shutdown:
            task = self._get_next_task()
            if task is None:
                # P0-4: 等待 Event 唤醒（最多 5s 超时，以防遗漏信号）
                self._wake_event.wait(timeout=5.0)
                self._wake_event.clear()
                continue

            # P0-4: 检查 generation 是否过期
            if task.generation < self._generation:
                task.state = TaskState.CANCELLED
                self._cleanup_task_subprocess(task)
                if task.on_cancel:
                    try:
                        task.on_cancel()
                    except Exception:
                        pass
                continue

            self._execute_task(task)

    def _get_next_task(self) -> DecodeTask | None:
        """获取下一个可执行的任务。"""
        with self._lock:
            if not self._pending:
                return None

            for i, task in enumerate(self._pending):
                # 检查是否可执行
                if task.requires_tshark and self._tshark_slot_busy:
                    continue  # TShark 槽被占用，跳过
                # 找到可执行任务
                self._pending.pop(i)
                task.state = TaskState.RUNNING
                task.started_at = time.time()
                self._active.append(task)
                if task.requires_tshark:
                    self._tshark_slot_busy = True
                return task

            return None

    def _execute_task(self, task: DecodeTask):
        """执行单个任务。

        P0-4: 执行前后检查 generation，防止旧任务结果污染新分析。
        回调异常记录日志而非静默丢弃。
        """
        try:
            # ── 执行前 generation 检查 ──
            with self._lock:
                gen_valid = (task.generation == self._generation)
            if not gen_valid:
                task.state = TaskState.CANCELLED
                task.finished_at = time.time()
                _logger.debug("任务 %s generation 失效，跳过执行", task.task_id)
                return

            if task.fn:
                task.result = task.fn()

            # ── 完成前 generation 检查 ──
            with self._lock:
                gen_valid = (task.generation == self._generation)
            if not gen_valid:
                task.state = TaskState.CANCELLED
                task.finished_at = time.time()
                _logger.debug("任务 %s 执行完成但 generation 已失效，丢弃结果", task.task_id)
                return

            task.state = TaskState.COMPLETED
            task.finished_at = time.time()
            if task.on_done:
                try:
                    task.on_done(task.result)
                except Exception:
                    _logger.warning(
                        "on_done 回调异常（task=%s）", task.task_id, exc_info=True)
        except Exception as exc:
            # ── 失败前 generation 检查 ──
            with self._lock:
                gen_valid = (task.generation == self._generation)
            task.state = TaskState.FAILED
            task.error = exc
            task.finished_at = time.time()
            if gen_valid and task.on_error:
                try:
                    task.on_error(exc)
                except Exception:
                    _logger.warning(
                        "on_error 回调异常（task=%s）", task.task_id, exc_info=True)
        finally:
            with self._lock:
                if task in self._active:
                    self._active.remove(task)
                self._completed.append(task)
                if task.requires_tshark:
                    self._tshark_slot_busy = False
                # 清理旧完成记录（保留最近 50 个）
                while len(self._completed) > 50:
                    self._completed.pop(0)

    # ── P0-4: 子进程管理 ──

    def register_subprocess(self, proc: subprocess.Popen):
        """注册活跃的子进程句柄，供取消/超时/关闭时清理。"""
        with self._lock:
            self._active_subprocess = proc

    def _cleanup_task_subprocess(self, task: DecodeTask):
        """清理任务的子进程（若存在）。"""
        with self._lock:
            proc = self._active_subprocess
            self._active_subprocess = None
        if proc is not None:
            try:
                proc.terminate()
            except Exception:
                pass
            try:
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass
            # 回收 stdout/stderr
            try:
                if proc.stdout:
                    proc.stdout.close()
            except Exception:
                pass
            try:
                if proc.stderr:
                    proc.stderr.close()
            except Exception:
                pass

    def terminate_all_subprocesses(self):
        """P0-4: 关闭时终止所有活跃子进程。"""
        with self._lock:
            proc = self._active_subprocess
            self._active_subprocess = None
        if proc is not None:
            try:
                proc.terminate()
            except Exception:
                pass
            try:
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass
