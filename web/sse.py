"""线程安全的 SSE 事件代理：递增 ID、环形历史补发、心跳与连接计数。"""
from collections import deque
import json
import queue
import threading
import time
from typing import Any


HEARTBEAT_FRAME = b": heartbeat\nevent: heartbeat\ndata: {}\n\n"


def format_sse_event(event_id: int, event: str, data_json: str) -> bytes:
    """按 SSE 协议编码单条带数字 ID 的事件帧。"""
    lines = [f"id: {event_id}", f"event: {event}"]
    for part in data_json.splitlines() or ["{}"]:
        lines.append(f"data: {part}")
    return ("\n".join(lines) + "\n\n").encode("utf-8")


class Subscription:
    """单个活跃 SSE 客户端订阅句柄。"""

    def __init__(self, max_queue: int = 512):
        self.queue: queue.Queue[bytes | None] = queue.Queue(maxsize=max_queue)

    def push(self, frame: bytes | None) -> None:
        if frame is None:
            while True:
                try:
                    self.queue.put_nowait(None)
                    return
                except queue.Full:
                    try:
                        self.queue.get_nowait()
                    except queue.Empty:
                        return
        try:
            self.queue.put_nowait(frame)
        except queue.Full:
            try:
                self.queue.get_nowait()
            except queue.Empty:
                pass
            try:
                self.queue.put_nowait(frame)
            except queue.Full:
                pass


class SSEBroker:
    """维护单调递增事件流、环形历史缓冲与精确连接计数。"""

    def __init__(self, max_history: int = 256, heartbeat_interval: float = 15.0):
        self._lock = threading.Lock()
        self._next_id = 0
        self._history: deque[tuple[int, str, str]] = deque(maxlen=max(200, int(max_history)))
        self._subs: set[Subscription] = set()
        self._closed = False
        self._had_connection = False
        self._last_disconnect_at: float | None = None
        self.heartbeat_interval = float(heartbeat_interval)

    @property
    def active_count(self) -> int:
        with self._lock:
            return len(self._subs)

    @property
    def had_connection(self) -> bool:
        with self._lock:
            return self._had_connection

    @property
    def last_disconnect_at(self) -> float | None:
        with self._lock:
            return self._last_disconnect_at

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._closed

    def publish(self, event: str, data: dict[str, Any]) -> int:
        payload = json.dumps(data, ensure_ascii=False, allow_nan=False)
        with self._lock:
            self._next_id += 1
            eid = self._next_id
            self._history.append((eid, event, payload))
            frame = format_sse_event(eid, event, payload)
            targets = list(self._subs)
        for sub in targets:
            sub.push(frame)
        return eid

    def subscribe(self, last_event_id: int | None = None) -> tuple[Subscription, list[bytes]]:
        sub = Subscription()
        replay: list[bytes] = []
        with self._lock:
            if self._closed:
                sub.push(None)
                return sub, replay
            self._subs.add(sub)
            self._had_connection = True
            self._last_disconnect_at = None
            if last_event_id is not None:
                for eid, ev, payload in self._history:
                    if eid > last_event_id:
                        replay.append(format_sse_event(eid, ev, payload))
        return sub, replay

    def unsubscribe(self, sub: Subscription) -> None:
        with self._lock:
            if sub in self._subs:
                self._subs.remove(sub)
                if not self._subs:
                    self._last_disconnect_at = time.monotonic()

    def close(self) -> None:
        with self._lock:
            self._closed = True
            targets = list(self._subs)
        for sub in targets:
            sub.push(None)
