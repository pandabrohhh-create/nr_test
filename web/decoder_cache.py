"""单帧 PDML 协议详情内存 LRU 缓存与低优先级后台预热队列。"""
from __future__ import annotations

from collections import OrderedDict, deque
from contextlib import contextmanager
import threading
import time
from typing import Any, Callable


class DetailCacheManager:
    """线程安全的单帧结构化详情 LRU 缓存 + 单工作线程低优先级预热器。"""

    def __init__(self, max_entries: int = 192):
        self._max_entries = max(128, int(max_entries))
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._idle_event = threading.Event()
        self._idle_event.set()

        self._fg_active = 0
        self._gen = 0
        self._backfill_ver = 0
        self._closing = False
        self._cache: OrderedDict[tuple[int, int, str, int, bool], dict[str, Any]] = OrderedDict()
        self._queue: deque[tuple[int, int, int, Callable[[int, int, int], None]]] = deque()
        self._queued_keys: set[tuple[int, int, int]] = set()
        self._worker_started = False

    @contextmanager
    def foreground(self):
        """标记前台用户点击请求活跃，令后台预热线程自动礼让。"""
        with self._lock:
            self._fg_active += 1
            self._idle_event.clear()
        try:
            yield
        finally:
            with self._lock:
                self._fg_active = max(0, self._fg_active - 1)
                if self._fg_active == 0:
                    self._idle_event.set()
                    self._cond.notify_all()

    def get(
        self,
        cap_path: str,
        frame: int,
        include_raw: bool,
        *,
        gen: int | None = None,
        backfill_ver: int | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            eff_gen = self._gen if gen is None else gen
            eff_bf = self._backfill_ver if backfill_ver is None else backfill_ver
            if eff_gen != self._gen or eff_bf != self._backfill_ver:
                return None
            key = (eff_gen, eff_bf, cap_path, frame, include_raw)
            hit = self._cache.get(key)
            if hit is not None:
                self._cache.move_to_end(key)
                return hit
            if not include_raw:
                raw_key = (eff_gen, eff_bf, cap_path, frame, True)
                raw_hit = self._cache.get(raw_key)
                if raw_hit is not None:
                    self._cache.move_to_end(raw_key)
                    return {k: v for k, v in raw_hit.items() if k not in ("raw_json", "raw_pdml")}
        return None

    def put(
        self,
        cap_path: str,
        frame: int,
        include_raw: bool,
        payload: dict[str, Any],
        *,
        gen: int | None = None,
        backfill_ver: int | None = None,
    ) -> bool:
        with self._lock:
            if self._closing:
                return False
            eff_gen = self._gen if gen is None else gen
            eff_bf = self._backfill_ver if backfill_ver is None else backfill_ver
            if eff_gen != self._gen or eff_bf != self._backfill_ver:
                return False
            key = (eff_gen, eff_bf, cap_path, frame, include_raw)
            self._cache[key] = payload
            self._cache.move_to_end(key)
            while len(self._cache) > self._max_entries:
                self._cache.popitem(last=False)
            return True

    def clear_cache_only(self) -> None:
        with self._lock:
            self._cache.clear()

    def bump_backfill(self, new_ver: int) -> None:
        with self._cond:
            self._backfill_ver = new_ver
            self._cache.clear()
            self._queue.clear()
            self._queued_keys.clear()
            self._cond.notify_all()

    def reset(self, new_gen: int) -> None:
        with self._cond:
            self._gen = new_gen
            self._backfill_ver = 0
            self._cache.clear()
            self._queue.clear()
            self._queued_keys.clear()
            self._cond.notify_all()

    def enqueue_preheat(
        self,
        gen: int,
        cap_path: str,
        frames: list[int],
        loader_fn: Callable[[int, int, int], None],
        *,
        backfill_ver: int = 0,
        max_batch: int = 16,
    ) -> list[int]:
        """将未命中缓存的帧送入低优先级预热队列，立即返回不阻塞。"""
        accepted: list[int] = []
        with self._cond:
            if self._closing or gen != self._gen or backfill_ver != self._backfill_ver:
                return accepted
            for fn in frames:
                if len(accepted) >= max_batch:
                    break
                if fn < 1:
                    continue
                if (gen, backfill_ver, cap_path, fn, False) in self._cache or (gen, backfill_ver, cap_path, fn, True) in self._cache:
                    continue
                qkey = (gen, backfill_ver, fn)
                if qkey in self._queued_keys:
                    continue
                self._queued_keys.add(qkey)
                self._queue.append((gen, backfill_ver, fn, loader_fn))
                accepted.append(fn)
            if accepted and not self._worker_started:
                self._worker_started = True
                threading.Thread(target=self._worker_loop, daemon=True, name="decoder-preheat").start()
            if accepted:
                self._cond.notify_all()
        return accepted

    def _worker_loop(self) -> None:
        while True:
            with self._cond:
                while not self._closing and (not self._queue or self._fg_active > 0):
                    self._cond.wait(timeout=0.5)
                if self._closing:
                    return
                if not self._queue or self._fg_active > 0:
                    continue
                gen, bf_ver, fn, loader_fn = self._queue.popleft()
                self._queued_keys.discard((gen, bf_ver, fn))
                if gen != self._gen or bf_ver != self._backfill_ver:
                    continue

            if not self._idle_event.is_set():
                self._idle_event.wait(timeout=0.3)
            with self._lock:
                if self._closing or gen != self._gen or bf_ver != self._backfill_ver:
                    continue
                if self._fg_active > 0:
                    self._queue.appendleft((gen, bf_ver, fn, loader_fn))
                    self._queued_keys.add((gen, bf_ver, fn))
                    time.sleep(0.02)
                    continue
            try:
                loader_fn(gen, bf_ver, fn)
            except Exception:
                pass

    def close(self) -> None:
        with self._cond:
            self._closing = True
            self._gen += 1
            self._cache.clear()
            self._queue.clear()
            self._queued_keys.clear()
            self._idle_event.set()
            self._cond.notify_all()
