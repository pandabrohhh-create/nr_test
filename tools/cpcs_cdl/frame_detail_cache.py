"""
帧详情按需缓存 —— 基于文件系统的 LRU 缓存 v2
==============================================
解决"全量 JSON 一次性加载"的内存瓶颈：
- 先做轻量信令列表扫描（仅获取 frame.number + 协议摘要）
- 详情按需通过 editcap + tshark 单帧提取 + 缓存
- LRU 淘汰，默认保留 200 帧或 50 MiB（可配置）

v2 变更：
- 构造函数接受 runtime_root、tshark_path、editcap_path 和 decode-as 参数
- pcap_hash 使用规范化路径、纳秒 mtime、文件大小和首尾块哈希
- 不再根据 __file__ 推断 tshark\ 位置
"""
import sys
import os
import json
import time
import struct
import shutil
import tempfile
import subprocess
import argparse
import hashlib
import threading
import logging
from pathlib import Path
from collections import OrderedDict


DEFAULT_MAX_FRAMES = 200
DEFAULT_MAX_SIZE_MB = 50
META_FILE = 'cache_meta.json'
EXTRACT_TIMEOUT = 30


# ---------------------------------------------------------------------------
# PCAP 指纹（稳定的哈希，不只使用大小和秒级 mtime）
# ---------------------------------------------------------------------------

def pcap_fingerprint(pcap_path: str) -> str:
    """生成 PCAP 文件的稳定指纹。

    包含规范化绝对路径、文件大小、纳秒 mtime 和首尾块哈希。
    """
    abs_path = os.path.abspath(pcap_path)
    try:
        stat = os.stat(abs_path)
        size = stat.st_size
        mtime_ns = stat.st_mtime_ns
    except OSError:
        return hashlib.sha256(abs_path.lower().encode()).hexdigest()[:16]

    head = b""
    tail = b""
    try:
        with open(abs_path, "rb") as f:
            head = f.read(4096)
            if size > 8192:
                f.seek(size - 4096)
            tail = f.read(4096)
    except OSError:
        pass

    raw = f"{abs_path.lower()}|{size}|{mtime_ns}".encode()
    return hashlib.sha256(raw + head + tail).hexdigest()[:24]


# ---------------------------------------------------------------------------
# single-flight 去重的共享状态对象
# ---------------------------------------------------------------------------

class _InflightRequest:
    """一次进行中的帧提取请求的共享状态。

    owner 和所有 waiter 持有同一对象的引用。owner 执行解码并发布结果；
    waiter 等待并读取结果，绝不修改共享状态。消除 P0-5 中的发布竞态。
    """
    __slots__ = ('event', 'result', 'error', 'finished')

    def __init__(self):
        self.event = threading.Event()
        self.result: str | None = None
        self.error: bool = False
        self.finished: bool = False


# ---------------------------------------------------------------------------
# 缓存核心
# ---------------------------------------------------------------------------

class FrameDetailCache:
    """文件系统 LRU 缓存，存放单帧的 JSON 详情。

    v2 变更：
    - 接受 runtime_root、tshark_path、editcap_path 和 decode-as 参数
    - pcap_hash 使用 pcap_fingerprint() 确保不同文件命中不同缓存
    """

    def __init__(
        self,
        runtime_root: str = None,
        tshark_path: str = None,
        editcap_path: str = None,
        decode_rules: list[str] = None,
        cache_dir: str = None,
        max_frames: int = None,
        max_size_mb: int = None,
    ):
        if runtime_root is None:
            runtime_root = os.path.dirname(os.path.abspath(__file__))
        self.runtime_root = runtime_root
        self._tshark_path = tshark_path
        self._editcap_path = editcap_path
        self._decode_rules = decode_rules or []

        if cache_dir is None:
            cache_dir = os.path.join(runtime_root, '.frame_cache')
        self.cache_dir = cache_dir
        self.max_frames = max_frames or DEFAULT_MAX_FRAMES
        self.max_size_bytes = (max_size_mb or DEFAULT_MAX_SIZE_MB) * 1024 * 1024

        self._access_log = OrderedDict()
        os.makedirs(self.cache_dir, exist_ok=True)
        self._load_meta()

        # v7: 内存 LRU 缓存（加速重复访问，避免磁盘 I/O）
        self._memory_cache: OrderedDict[str, str] = OrderedDict()
        self._memory_cache_max = min(self.max_frames, 100)

        # v7: inflight 请求去重（同一帧并发请求只启动一次解码）
        self._lock = threading.Lock()
        self._inflight: dict[str, _InflightRequest] = {}

        # v7: 摘要缓存（轻量级，立即显示）
        self._summary_cache: dict[str, dict] = {}

        # v8: 结构化缓存（layers dict 直接存储，避免反复 list->packet->layers 解包）
        self._layers_cache: OrderedDict[str, dict] = OrderedDict()
        self._layers_cache_max = min(self.max_frames, 50)

        # v11: PDML 独立三层缓存（与 JSON 缓存完全隔离，不冲突）
        self._pdml_memory_cache: OrderedDict[str, str] = OrderedDict()
        self._pdml_inflight: dict[str, _InflightRequest] = {}
        self._pdml_access_log: OrderedDict[str, float] = OrderedDict()

        # v7: 性能度量
        self._metrics: dict[str, int] = {
            "hits_memory": 0, "hits_disk": 0, "misses": 0,
            "total_requests": 0, "tshark_calls": 0,
            "dedup_hits": 0,
        }
        # v8: 计时统计（累积，毫秒）
        self._timing: dict[str, list[float]] = {
            "queue_wait_ms": [],
            "extract_ms": [],
            "decode_ms": [],
            "cache_parse_ms": [],
        }

        # v6: 缓存 TShark 版本信息用于缓存键
        self._tshark_version = self._detect_tshark_version()
        self._decode_ports_hash = self._make_decode_ports_hash()

    # ---- 工具查找 ----

    def _find_tshark(self):
        """查找 tshark 可执行文件。"""
        if self._tshark_path and os.path.isfile(self._tshark_path):
            return self._tshark_path
        # fallback: 从 runtime_root/tshark 找
        candidates = [
            os.path.join(self.runtime_root, 'tshark', 'tshark.exe'),
            os.path.join(self.runtime_root, 'tshark', 'tshark_real.exe'),
        ]
        for c in candidates:
            if os.path.isfile(c):
                return c
        import shutil as _shutil
        return _shutil.which('tshark')

    def _find_editcap(self):
        """查找 editcap 可执行文件。"""
        if self._editcap_path and os.path.isfile(self._editcap_path):
            return self._editcap_path
        candidates = [
            os.path.join(self.runtime_root, 'tshark', 'editcap.exe'),
        ]
        for c in candidates:
            if os.path.isfile(c):
                return c
        import shutil as _shutil
        return _shutil.which('editcap')

    # ---- TShark 版本检测 ----

    def _detect_tshark_version(self) -> str:
        """检测 TShark 版本号。"""
        tshark = self._find_tshark()
        if not tshark:
            return "unknown"
        try:
            result = subprocess.run(
                [tshark, "--version"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=10,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            version_line = result.stdout.decode("utf-8", errors="replace").splitlines()
            return version_line[0].strip() if version_line else "unknown"
        except Exception:
            return "unknown"

    def _make_decode_ports_hash(self) -> str:
        """生成 decode-as 端口配置的短哈希。"""
        if not self._decode_rules:
            return "no_ports"
        raw = "|".join(
            str(r) for r in sorted(self._decode_rules)
            if isinstance(r, (str, list, tuple))
        )
        if not raw:
            return "no_ports"
        return hashlib.sha256(raw.encode()).hexdigest()[:12]

    # ---- 公开 API ----

    def get_frame_detail(self, pcap_path: str, frame_num: int) -> str:
        """获取单帧的 JSON 详情。

        v7 三层缓存：
        1. 内存 LRU → 零 I/O，最快
        2. 磁盘缓存 → 单次文件读取
        3. TShark 解码 → 最慢，有 inflight 去重
        """
        with self._lock:
            self._metrics["total_requests"] += 1
        pcap_hash = pcap_fingerprint(pcap_path)
        cache_key = f"{pcap_hash}/{frame_num:06d}"
        disk_cache_file = self._cache_path(pcap_hash, frame_num)

        # Layer 1: 内存 LRU（加锁保护）
        with self._lock:
            if cache_key in self._memory_cache:
                self._metrics["hits_memory"] += 1
                self._memory_cache.move_to_end(cache_key)
                return self._memory_cache[cache_key]

        # Layer 2: 磁盘缓存
        if os.path.isfile(disk_cache_file):
            with self._lock:
                self._metrics["hits_disk"] += 1
            self._touch(pcap_hash, frame_num)
            with open(disk_cache_file, 'r', encoding='utf-8') as f:
                json_str = f.read()
            # 提升到内存缓存
            self._add_to_memory_cache(cache_key, json_str)
            return json_str

        # Layer 3: TShark 解码（带 inflight 去重）
        with self._lock:
            self._metrics["misses"] += 1
        return self._get_or_start_tshark(pcap_path, frame_num, pcap_hash, cache_key)

    def _get_or_start_tshark(self, pcap_path: str, frame_num: int,
                              pcap_hash: str, cache_key: str) -> str:
        """P0-5 修复: 使用共享 _InflightRequest 消除发布竞态。

        - 在锁内确定 is_owner。只有 owner 执行 TShark。
        - owner 和 waiter 持有同一个 _InflightRequest 对象引用。
        - waiter 直接读取 state.result，不经过 dict 查找（消除 pop 竞态）。
        - owner 在所有路径（成功、超时、异常、取消）发布结果并唤醒全部 waiter。
        - waiter 只等待和读取，不修改、不删除共享状态。
        """
        is_owner = False
        state: _InflightRequest | None = None

        with self._lock:
            if cache_key in self._inflight:
                # 已有进行中的解码，共享状态
                self._metrics["dedup_hits"] += 1
                state = self._inflight[cache_key]
            else:
                is_owner = True
                state = _InflightRequest()
                self._inflight[cache_key] = state

        # ── waiter 路径：等待 owner 完成 ──
        if not is_owner:
            if not state.event.wait(timeout=EXTRACT_TIMEOUT):
                # 超时：owner 可能卡死，返回空（不修改共享状态）
                return ""
            # 直接读取 state.result（持有对象引用，不受 dict pop 影响）
            return state.result or ""

        # ── owner 路径：执行实际解码 ──
        json_str = None
        try:
            json_str = self._extract_frame_json(pcap_path, frame_num)
        except Exception:
            json_str = None   # 异常时发布 None 结果
        finally:
            # ── owner 发布结果（所有路径）──
            with self._lock:
                state.result = json_str
                state.error = (json_str is None)
                state.finished = True
                state.event.set()

        # ── 缓存写入（锁外，防止阻塞 waiter）──
        # B1 修复：不再持有 self._lock 调用 _add_to_memory_cache，
        # 该方法内部自行加锁（threading.Lock 不可重入，外层持锁会导致死锁）。
        if json_str:
            self._save_to_cache(pcap_hash, frame_num, json_str)
            self._add_to_memory_cache(cache_key, json_str)
            self._evict_if_needed()

        # ── owner 延迟清理：确认 waiter 已读取后删除 inflight 条目 ──
        with self._lock:
            if self._inflight.get(cache_key) is state:
                self._inflight.pop(cache_key, None)

        return json_str or ""

    def _add_to_memory_cache(self, cache_key: str, json_str: str):
        """添加到内存 LRU 缓存（P0-5：加锁保护 OrderedDict）。"""
        with self._lock:
            self._memory_cache[cache_key] = json_str
            self._memory_cache.move_to_end(cache_key)
            while len(self._memory_cache) > self._memory_cache_max:
                self._memory_cache.popitem(last=False)

    # ---- v11: PDML 原生详情三层缓存（独立于 JSON 缓存）----

    def has_frame_pdml_in_memory(self, pcap_path: str, frame_num: int) -> bool:
        """O(1) 检查 PDML 内存 LRU 是否已命中（供主线程无阻塞预热检查）。"""
        cache_key = f"{pcap_fingerprint(pcap_path)}/{frame_num:06d}"
        with self._lock:
            return cache_key in self._pdml_memory_cache

    def get_frame_pdml(self, pcap_path: str, frame_num: int) -> str:
        """获取单帧的原生 Wireshark PDML XML 详情（内存 LRU + .pdml 磁盘缓存 + inflight 去重）。"""
        pcap_hash = pcap_fingerprint(pcap_path)
        cache_key = f"{pcap_hash}/{frame_num:06d}"
        disk_file = self._pdml_cache_path(pcap_hash, frame_num)

        with self._lock:
            if cache_key in self._pdml_memory_cache:
                self._pdml_memory_cache.move_to_end(cache_key)
                return self._pdml_memory_cache[cache_key]

        if os.path.isfile(disk_file):
            try:
                with open(disk_file, 'r', encoding='utf-8') as f:
                    pdml_str = f.read()
                if pdml_str:
                    self._touch_pdml(disk_file)
                    self._add_to_pdml_memory_cache(cache_key, pdml_str)
                    return pdml_str
            except OSError:
                pass

        return self._get_or_start_tshark_pdml(pcap_path, frame_num, pcap_hash, cache_key)

    def _get_or_start_tshark_pdml(self, pcap_path: str, frame_num: int,
                                   pcap_hash: str, cache_key: str) -> str:
        """单帧 PDML 提取（single-flight 去重，与 JSON inflight 隔离）。"""
        is_owner = False
        state: _InflightRequest | None = None
        with self._lock:
            if cache_key in self._pdml_inflight:
                state = self._pdml_inflight[cache_key]
            else:
                is_owner = True
                state = _InflightRequest()
                self._pdml_inflight[cache_key] = state

        if not is_owner:
            if not state.event.wait(timeout=EXTRACT_TIMEOUT):
                return ""
            return state.result or ""

        pdml_str = None
        try:
            pdml_str = self._extract_frame_pdml(pcap_path, frame_num)
        except Exception:
            pdml_str = None
        finally:
            with self._lock:
                state.result = pdml_str
                state.error = (pdml_str is None)
                state.finished = True
                state.event.set()

        if pdml_str:
            self._save_pdml_to_cache(pcap_hash, frame_num, pdml_str)
            self._add_to_pdml_memory_cache(cache_key, pdml_str)

        with self._lock:
            if self._pdml_inflight.get(cache_key) is state:
                self._pdml_inflight.pop(cache_key, None)

        return pdml_str or ""

    def _add_to_pdml_memory_cache(self, cache_key: str, pdml_str: str):
        with self._lock:
            self._pdml_memory_cache[cache_key] = pdml_str
            self._pdml_memory_cache.move_to_end(cache_key)
            while len(self._pdml_memory_cache) > self._memory_cache_max:
                self._pdml_memory_cache.popitem(last=False)

    def _pdml_cache_path(self, pcap_hash: str, frame_num: int) -> str:
        key_components = [pcap_hash, self._tshark_version, self._decode_ports_hash]
        combined = hashlib.sha256("|".join(key_components).encode()).hexdigest()[:24]
        pcap_dir = os.path.join(self.cache_dir, combined)
        os.makedirs(pcap_dir, exist_ok=True)
        return os.path.join(pcap_dir, f"{frame_num:06d}.pdml")

    def _touch_pdml(self, disk_file: str):
        evict_files: list[str] = []
        with self._lock:
            self._pdml_access_log.pop(disk_file, None)
            self._pdml_access_log[disk_file] = time.time()
            while len(self._pdml_access_log) > self.max_frames:
                oldest, _ = self._pdml_access_log.popitem(last=False)
                evict_files.append(oldest)
        for path in evict_files:
            try:
                if os.path.isfile(path):
                    os.unlink(path)
            except OSError:
                pass

    def _save_pdml_to_cache(self, pcap_hash: str, frame_num: int, pdml_str: str):
        cache_file = self._pdml_cache_path(pcap_hash, frame_num)
        tmp_file = cache_file + ".tmp"
        try:
            with open(tmp_file, 'w', encoding='utf-8') as f:
                f.write(pdml_str)
            os.replace(tmp_file, cache_file)
        except OSError:
            try:
                if os.path.isfile(tmp_file):
                    os.unlink(tmp_file)
            except OSError:
                pass
            with open(cache_file, 'w', encoding='utf-8') as f:
                f.write(pdml_str)
        self._touch_pdml(cache_file)

    def _extract_frame_pdml(self, pcap_path: str, frame_num: int) -> str | None:
        """用 editcap 抽单帧，再用 tshark -T pdml 提取原生 Wireshark 协议树 XML。"""
        editcap = self._find_editcap()
        tshark = self._find_tshark()
        if not tshark:
            return None
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        temp_files: list[str] = []
        try:
            if editcap:
                fd, single_pcap = tempfile.mkstemp(
                    suffix='.pcap', prefix=f'frame_pdml_{frame_num}_')
                os.close(fd)
                temp_files.append(single_pcap)
                ec = subprocess.run(
                    [editcap, '-r', pcap_path, single_pcap, str(frame_num)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    timeout=EXTRACT_TIMEOUT, creationflags=flags,
                )
                if ec.returncode != 0 or not os.path.isfile(single_pcap) or os.path.getsize(single_pcap) < 24:
                    temp_files.remove(single_pcap)
                    if os.path.isfile(single_pcap):
                        os.unlink(single_pcap)
                    target_pcap = pcap_path
                    target_filter = f'frame.number=={frame_num}'
                else:
                    target_pcap = single_pcap
                    target_filter = None
            else:
                target_pcap = pcap_path
                target_filter = f'frame.number=={frame_num}'

            cmd = [tshark, '-n', '-r', target_pcap]
            for rule in self._decode_rules:
                cmd.extend(rule) if isinstance(rule, (list, tuple)) else cmd.append(rule)
            if target_filter:
                cmd.extend(['-Y', target_filter])
            cmd.extend(['-T', 'pdml'])

            result = subprocess.run(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=EXTRACT_TIMEOUT, creationflags=flags,
            )
            if result.returncode != 0 or not result.stdout:
                return None
            return result.stdout.decode('utf-8', errors='replace')
        except (subprocess.TimeoutExpired, OSError):
            return None
        finally:
            for tf in temp_files:
                try:
                    if os.path.isfile(tf):
                        os.unlink(tf)
                except OSError:
                    pass

    def set_summary(self, pcap_path: str, frame_num: int, summary: dict):
        """从主列表提取时写入轻量摘要缓存（v7）。"""
        pcap_hash = pcap_fingerprint(pcap_path)
        cache_key = f"{pcap_hash}/{frame_num:06d}"
        with self._lock:
            self._summary_cache[cache_key] = summary

    def get_summary(self, pcap_path: str, frame_num: int) -> dict | None:
        """获取轻量摘要（v7）。"""
        pcap_hash = pcap_fingerprint(pcap_path)
        cache_key = f"{pcap_hash}/{frame_num:06d}"
        with self._lock:
            return self._summary_cache.get(cache_key)

    # ---- v8: 结构化缓存 API ----

    def set_frame_layers(self, pcap_path: str, frame_num: int, layers: dict):
        """存储归一化后的 layers dict（v8）。

        与 get_frame_detail 不同，这里直接存储 {"layers": layers} 格式，
        避免每次缓存命中都重复 list->packet->layers 解包。
        """
        pcap_hash = pcap_fingerprint(pcap_path)
        cache_key = f"{pcap_hash}/{frame_num:06d}"
        with self._lock:
            self._layers_cache[cache_key] = layers
            self._layers_cache.move_to_end(cache_key)
            while len(self._layers_cache) > self._layers_cache_max:
                self._layers_cache.popitem(last=False)

    def get_frame_layers(self, pcap_path: str, frame_num: int) -> dict | None:
        """获取归一化后的 layers dict（v8）。"""
        pcap_hash = pcap_fingerprint(pcap_path)
        cache_key = f"{pcap_hash}/{frame_num:06d}"
        with self._lock:
            return self._layers_cache.get(cache_key)

    def get_frame_detail_structured(self, pcap_path: str, frame_num: int) -> dict | None:
        """获取结构化详情（v8）：返回 {layers, key_fields, msg_types} 或 None。

        优先从结构化 layers 缓存读取，其次从磁盘 JSON 缓存读取并归一化。
        """
        with self._lock:
            self._metrics["total_requests"] += 1
        layers = self.get_frame_layers(pcap_path, frame_num)
        if layers is not None:
            with self._lock:
                self._metrics["hits_memory"] += 1
            return {"layers": layers, "source": "memory"}

        # 尝试磁盘缓存
        pcap_hash = pcap_fingerprint(pcap_path)
        disk_cache_file = self._cache_path(pcap_hash, frame_num)
        if os.path.isfile(disk_cache_file):
            with self._lock:
                self._metrics["hits_disk"] += 1
            self._touch(pcap_hash, frame_num)
            try:
                with open(disk_cache_file, 'r', encoding='utf-8') as f:
                    json_str = f.read()
                import json as _json
                data = _json.loads(json_str)
                if isinstance(data, list) and len(data) > 0:
                    layers = data[0].get("_source", {}).get("layers", {})
                else:
                    layers = data
                # 提升到结构化缓存
                self.set_frame_layers(pcap_path, frame_num, layers)
                return {"layers": layers, "source": "disk"}
            except Exception:
                pass

        with self._lock:
            self._metrics["misses"] += 1
        return None

    def record_timing(self, metric: str, ms: float):
        """记录单次耗时（v8）。"""
        if metric in self._timing:
            with self._lock:
                self._timing[metric].append(ms)
                # 保留最近 500 个数据点
                if len(self._timing[metric]) > 500:
                    self._timing[metric] = self._timing[metric][-500:]

    def get_timing_stats(self) -> dict:
        """返回计时统计：P50/P95/avg/count（v8）。"""
        with self._lock:
            values_snapshot = {k: list(v) for k, v in self._timing.items()}
        result = {}
        for key, values in values_snapshot.items():
            if not values:
                result[key] = {"p50": None, "p95": None, "avg": None, "count": 0}
                continue
            sorted_vals = sorted(values)
            n = len(sorted_vals)
            result[key] = {
                "p50": round(sorted_vals[n // 2], 1),
                "p95": round(sorted_vals[int(n * 0.95)], 1),
                "avg": round(sum(sorted_vals) / n, 1),
                "count": n,
            }
        return result

    def get_metrics(self) -> dict:
        """返回缓存性能度量（v8）。"""
        with self._lock:
            metrics_snapshot = dict(self._metrics)
            mem_size = len(self._memory_cache)
            layers_size = len(self._layers_cache)
            inflight_count = len(self._inflight)
        total = max(metrics_snapshot["total_requests"], 1)
        hits = metrics_snapshot["hits_memory"] + metrics_snapshot["hits_disk"]
        return {
            **metrics_snapshot,
            "hit_rate": round(hits / total, 4),
            "memory_cache_size": mem_size,
            "layers_cache_size": layers_size,
            "inflight_count": inflight_count,
            "timing": self.get_timing_stats(),
        }

    def get_frame_details_batch(self, pcap_path: str,
                                 frame_numbers: list) -> dict:
        """批量获取多帧详情。返回 {frame_num: json_str}。"""
        results = {}
        for fn in frame_numbers:
            results[fn] = self.get_frame_detail(pcap_path, fn)
        return results

    def clear(self):
        """清除所有缓存。

        B2 修复：锁内获取一致性快照并阻止新写入，锁外清理磁盘，最后释放状态。
        """
        # 锁内：获取快照，清空所有内存状态
        with self._lock:
            cache_dir = self.cache_dir
            self._access_log.clear()
            self._memory_cache.clear()
            self._layers_cache.clear()
            self._summary_cache.clear()
            self._inflight.clear()
            self._pdml_memory_cache.clear()
            self._pdml_inflight.clear()
            self._pdml_access_log.clear()
            for key in self._metrics:
                self._metrics[key] = 0
            self._metrics["total_requests"] = 0
            self._metrics["hits_memory"] = 0
            self._metrics["hits_disk"] = 0
            self._metrics["misses"] = 0
            self._metrics["tshark_calls"] = 0
            self._metrics["dedup_hits"] = 0
            for key in self._timing:
                self._timing[key].clear()
        # 锁外：清理磁盘
        if os.path.isdir(cache_dir):
            shutil.rmtree(cache_dir)
            os.makedirs(cache_dir, exist_ok=True)
        # 锁外保存空元数据
        self._save_meta()

    def status(self) -> dict:
        """返回缓存状态摘要。

        B2 修复：锁内复制状态快照，锁外执行目录遍历和文件大小计算；
        返回新 dict 不暴露内部可变容器。
        """
        # 锁内：获取一致性快照
        with self._lock:
            cache_dir = self.cache_dir
            max_frames = self.max_frames
            max_size_bytes = self.max_size_bytes
            access_keys = list(self._access_log.keys())
        # 锁外：遍历目录、计算大小
        total_size = 0
        total_frames = 0
        pcap_dirs = []

        try:
            for name in os.listdir(cache_dir):
                if name == META_FILE:
                    continue
                path = os.path.join(cache_dir, name)
                if os.path.isdir(path):
                    frames = [f for f in os.listdir(path) if f.endswith('.json')]
                    dir_size = sum(
                        os.path.getsize(os.path.join(path, f)) for f in frames
                    )
                    total_size += dir_size
                    total_frames += len(frames)
                    pcap_dirs.append({
                        'hash': name,
                        'frames': len(frames),
                        'size_bytes': dir_size,
                    })
        except OSError:
            pass

        return {
            'cache_dir': cache_dir,
            'total_frames': total_frames,
            'total_size_mb': round(total_size / (1024 * 1024), 2),
            'max_frames': max_frames,
            'max_size_mb': round(max_size_bytes / (1024 * 1024), 2),
            'pcap_dirs': pcap_dirs,
            'access_order': access_keys,
        }

    # ---- 内部方法 ----

    def _cache_path(self, pcap_hash: str, frame_num: int) -> str:
        # v6: 缓存键包含版本和端口配置，避免解码配置变化后显示旧 IE
        key_components = [pcap_hash, self._tshark_version, self._decode_ports_hash]
        combined = hashlib.sha256("|".join(key_components).encode()).hexdigest()[:24]
        pcap_dir = os.path.join(self.cache_dir, combined)
        os.makedirs(pcap_dir, exist_ok=True)
        return os.path.join(pcap_dir, f"{frame_num:06d}.json")

    def _touch(self, pcap_hash: str, frame_num: int):
        """P0-5: 加锁保护 _access_log。"""
        key = f"{pcap_hash}/{frame_num:06d}"
        with self._lock:
            self._access_log.pop(key, None)
            self._access_log[key] = time.time()
            should_save = (len(self._access_log) % 50 == 0)
        if should_save:
            self._save_meta()

    def _save_to_cache(self, pcap_hash: str, frame_num: int, json_str: str):
        """原子写入：先写临时文件，再 rename。"""
        cache_file = self._cache_path(pcap_hash, frame_num)
        tmp_file = cache_file + ".tmp"
        try:
            with open(tmp_file, 'w', encoding='utf-8') as f:
                f.write(json_str)
            os.replace(tmp_file, cache_file)  # 原子替换
        except OSError:
            # 回退：直接写入
            try:
                if os.path.isfile(tmp_file):
                    os.unlink(tmp_file)
            except OSError:
                pass
            with open(cache_file, 'w', encoding='utf-8') as f:
                f.write(json_str)
        self._touch(pcap_hash, frame_num)

    def _evict_if_needed(self):
        """P0-5: 加锁保护访问日志操作。"""
        keys_to_evict: list[str] = []
        with self._lock:
            total_size = self._total_cache_size()
            total_count = len(self._access_log)

            while (
                total_count > self.max_frames
                or total_size > self.max_size_bytes
            ):
                if not self._access_log:
                    break
                oldest_key, _ = self._access_log.popitem(last=False)
                keys_to_evict.append(oldest_key)
                total_count -= 1

        # 在锁外删除磁盘文件（I/O 操作不持锁）
        for oldest_key in keys_to_evict:
            pcap_hash, frame_name = oldest_key.split('/')
            cache_file = os.path.join(self.cache_dir, pcap_hash, frame_name)
            try:
                if os.path.isfile(cache_file):
                    os.unlink(cache_file)
                pcap_dir = os.path.join(self.cache_dir, pcap_hash)
                if os.path.isdir(pcap_dir) and not os.listdir(pcap_dir):
                    os.rmdir(pcap_dir)
            except OSError:
                pass

        if keys_to_evict:
            self._save_meta()

    def _total_cache_size(self) -> int:
        total = 0
        for key in self._access_log:
            pcap_hash, frame_name = key.split('/')
            cache_file = os.path.join(self.cache_dir, pcap_hash, frame_name)
            try:
                total += os.path.getsize(cache_file)
            except OSError:
                pass
        return total

    def _extract_frame_json(self, pcap_path: str, frame_num: int) -> str:
        """用 editcap 提取单帧，再用 tshark 输出 JSON。"""
        t_start = time.time()
        editcap = self._find_editcap()
        tshark = self._find_tshark()
        if not tshark:
            return None

        temp_files = []

        try:
            if editcap:
                fd, single_pcap = tempfile.mkstemp(
                    suffix='.pcap', prefix=f'frame_{frame_num}_')
                os.close(fd)
                temp_files.append(single_pcap)

                ec = subprocess.run(
                    [editcap, '-r', pcap_path, single_pcap, str(frame_num)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    timeout=EXTRACT_TIMEOUT,
                )
                if ec.returncode != 0 or not os.path.isfile(single_pcap):
                    temp_files.remove(single_pcap)
                    if os.path.isfile(single_pcap):
                        os.unlink(single_pcap)
                    target_pcap = pcap_path
                    target_filter = f'frame.number=={frame_num}'
                else:
                    target_pcap = single_pcap
                    target_filter = None
            else:
                target_pcap = pcap_path
                target_filter = f'frame.number=={frame_num}'

            cmd = [tshark, '-n', '-r', target_pcap, '-T', 'json']
            # 追加 decode-as 规则
            for rule in self._decode_rules:
                cmd.extend(rule) if isinstance(rule, (list, tuple)) else cmd.append(rule)

            if target_filter:
                cmd.extend(['-Y', target_filter])

            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=EXTRACT_TIMEOUT,
            )

            if result.returncode != 0:
                return None

            json_bytes = result.stdout

            if editcap and frame_num != 1:
                import re
                json_bytes = json_bytes.replace(
                    b'"frame.number": "1"',
                    f'"frame.number": "{frame_num}"'.encode()
                )
                json_bytes = re.sub(
                    rb'"frame\.number": 1\b',
                    f'"frame.number": {frame_num}'.encode(),
                    json_bytes
                )

            return json_bytes.decode('utf-8', errors='replace')

        except (subprocess.TimeoutExpired, OSError):
            return None
        finally:
            elapsed_ms = (time.time() - t_start) * 1000
            if elapsed_ms > 100:
                import logging
                logging.getLogger("frame_detail_cache").debug(
                    "TShark 单帧提取完成: frame=%d, elapsed=%.0fms", frame_num, elapsed_ms)
            for tf in temp_files:
                try:
                    if os.path.isfile(tf):
                        os.unlink(tf)
                except OSError:
                    pass

    # ---- 元数据持久化 ----

    def _meta_path(self) -> str:
        return os.path.join(self.cache_dir, META_FILE)

    def _save_meta(self):
        meta = {
            'max_frames': self.max_frames,
            'max_size_mb': round(self.max_size_bytes / (1024 * 1024), 2),
            'access_log': list(self._access_log.items())[-500:],
        }
        try:
            with open(self._meta_path(), 'w', encoding='utf-8') as f:
                json.dump(meta, f, ensure_ascii=False, indent=2)
        except OSError:
            pass

    def _load_meta(self):
        meta_path = self._meta_path()
        if not os.path.isfile(meta_path):
            return
        try:
            with open(meta_path, 'r', encoding='utf-8') as f:
                meta = json.load(f)
            self.max_frames = meta.get('max_frames', self.max_frames)
            max_mb = meta.get('max_size_mb', DEFAULT_MAX_SIZE_MB)
            self.max_size_bytes = max_mb * 1024 * 1024
            for key, ts in meta.get('access_log', []):
                pcap_hash, frame_name = key.split('/')
                cache_file = os.path.join(self.cache_dir, pcap_hash, frame_name)
                if os.path.isfile(cache_file):
                    self._access_log[key] = ts
        except (json.JSONDecodeError, OSError, ValueError):
            pass


# ---------------------------------------------------------------------------
# CLI 入口（保持向后兼容）
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description='帧详情按需缓存 —— 5G 信令分析辅助工具',
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest='command', help='子命令')

    p_extract = sub.add_parser('extract', help='提取单帧 JSON 详情')
    p_extract.add_argument('pcap', help='pcap 文件路径')
    p_extract.add_argument('frame', type=int, help='帧号')

    p_batch = sub.add_parser('extract-batch', help='批量提取')
    p_batch.add_argument('pcap', help='pcap 文件路径')
    p_batch.add_argument('frames', nargs='+', type=int, help='帧号列表')

    sub.add_parser('status', help='查看缓存状态')
    sub.add_parser('clear', help='清除所有缓存')

    p_config = sub.add_parser('config', help='设置缓存上限')
    p_config.add_argument('--max-frames', type=int, help='最大帧数')
    p_config.add_argument('--max-size-mb', type=int, help='最大大小 (MiB)')

    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        sys.exit(1)

    cache = FrameDetailCache()

    if args.command == 'extract':
        if not os.path.exists(args.pcap):
            print(f"错误: 文件不存在 - {args.pcap}", file=sys.stderr)
            sys.exit(1)
        json_str = cache.get_frame_detail(args.pcap, args.frame)
        if json_str:
            print(json_str)
        else:
            print(f"错误: 无法提取帧 {args.frame} 的详情", file=sys.stderr)
            sys.exit(1)

    elif args.command == 'extract-batch':
        if not os.path.exists(args.pcap):
            print(f"错误: 文件不存在 - {args.pcap}", file=sys.stderr)
            sys.exit(1)
        for i, fn in enumerate(args.frames):
            json_str = cache.get_frame_detail(args.pcap, fn)
            if json_str:
                if i > 0:
                    print()
                print(json_str)
            else:
                print(f"// 帧 {fn} 提取失败", file=sys.stderr)

    elif args.command == 'status':
        info = cache.status()
        print(json.dumps(info, ensure_ascii=False, indent=2))

    elif args.command == 'clear':
        cache.clear()
        print("缓存已清除。")

    elif args.command == 'config':
        if args.max_frames:
            cache.max_frames = args.max_frames
        if args.max_size_mb:
            cache.max_size_bytes = args.max_size_mb * 1024 * 1024
        cache._save_meta()
        print(f"配置已更新: max_frames={cache.max_frames}, "
              f"max_size={cache.max_size_bytes // (1024*1024)} MiB")


if __name__ == '__main__':
    main()
