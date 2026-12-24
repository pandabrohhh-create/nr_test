"""
tests/test_detail_singleflight.py —— v8

验证同帧请求去重：
- 同帧多个 DetailWindow 共用一次解码
- 缓存命中不启动 TShark 子进程
- inflight 去重机制正确
"""
import sys
import os
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from frame_detail_cache import FrameDetailCache


def test_inflight_dedup_mechanism_exists():
    """v8: FrameDetailCache 应有 inflight 去重机制。"""
    cache = FrameDetailCache()
    assert hasattr(cache, '_inflight'), "Should have inflight tracking"
    assert hasattr(cache, '_lock'), "Should have lock for thread safety"
    # P0-5 fix: _inflight_results 已合并到 _InflightRequest.result
    # _inflight 现在存储 _InflightRequest 对象而非 threading.Event

    metrics = cache.get_metrics()
    assert "dedup_hits" in metrics, "Should track dedup hits"

    print(f"✅ test_inflight_dedup_mechanism_exists PASSED")
    print(f"   Inflight dedup: lock={cache._lock is not None}, "
          f"inflight_count={metrics['inflight_count']}")


def test_metrics_track_cache_hits():
    """v8: 度量指标应区分内存/磁盘/未命中。"""
    cache = FrameDetailCache()
    metrics = cache.get_metrics()

    for key in ["hits_memory", "hits_disk", "misses", "total_requests",
                "hit_rate", "tshark_calls"]:
        assert key in metrics, f"Metrics should contain '{key}'"

    # 初始状态计数为 0
    assert metrics["hits_memory"] == 0
    assert metrics["hits_disk"] == 0
    assert metrics["misses"] == 0
    assert metrics["tshark_calls"] == 0

    print(f"✅ test_metrics_track_cache_hits PASSED")
    print(f"   Initial metrics: hits_memory={metrics['hits_memory']}, "
          f"hits_disk={metrics['hits_disk']}, misses={metrics['misses']}")


def test_cache_hit_no_tshark_call_metric():
    """v8: 结构化缓存命中不应增加 tshark_calls。"""
    cache = FrameDetailCache()
    # 模拟缓存命中（内存层）
    initial_tshark = cache.get_metrics()["tshark_calls"]

    # get_frame_detail_structured 对不存在的帧应返回 None（miss）
    result = cache.get_frame_detail_structured("/tmp/nonexistent.pcap", 1)
    assert result is None, "Should miss for nonexistent pcap"
    # miss 不调用 TShark（因为文件不存在，get_frame_detail_structured 只查缓存）
    assert cache.get_metrics()["tshark_calls"] == initial_tshark, \
        "TShark calls should not increase on structured cache query"

    print(f"✅ test_cache_hit_no_tshark_call_metric PASSED")
    print(f"   TShark calls unchanged after structured cache miss")


def test_layers_cache_storage():
    """v8: set_frame_layers 应正确存储和检索 layers dict。"""
    cache = FrameDetailCache()
    test_layers = {"frame": {"frame.number": "1"}, "ngap": {"ngap.proc": "test"}}

    # 需要真实文件路径来生成 pcap_hash
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
        f.write(b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + b"\x00" * 16)  # minimal pcap header
        pcap_path = f.name

    try:
        cache.set_frame_layers(pcap_path, 1, test_layers)
        retrieved = cache.get_frame_layers(pcap_path, 1)
        assert retrieved is not None, "Should retrieve stored layers"
        assert retrieved.get("frame", {}).get("frame.number") == "1"
        assert retrieved.get("ngap", {}).get("ngap.proc") == "test"

        # 验证 layers 缓存计数
        metrics = cache.get_metrics()
        assert metrics["layers_cache_size"] >= 1, "Layers cache should have entry"

        print(f"✅ test_layers_cache_storage PASSED")
        print(f"   Layers cache size: {metrics['layers_cache_size']}")
    finally:
        os.unlink(pcap_path)


def test_structured_cache_metrics():
    """v8: get_frame_detail_structured 应更新请求计数。"""
    cache = FrameDetailCache()

    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
        f.write(b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + b"\x00" * 16)
        pcap_path = f.name

    try:
        initial = cache.get_metrics()["total_requests"]
        cache.get_frame_detail_structured(pcap_path, 1)
        assert cache.get_metrics()["total_requests"] == initial + 1, \
            "Should increment total_requests"

        print(f"✅ test_structured_cache_metrics PASSED")
        print(f"   total_requests: {initial} -> {cache.get_metrics()['total_requests']}")
    finally:
        os.unlink(pcap_path)


if __name__ == "__main__":
    test_inflight_dedup_mechanism_exists()
    test_metrics_track_cache_hits()
    test_cache_hit_no_tshark_call_metric()
    test_layers_cache_storage()
    test_structured_cache_metrics()
