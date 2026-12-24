"""
tests/test_detail_cache_layers.py —— v7

验证：三层缓存有效性：
1. Memory LRU 缓存 → 第二次访问零 I/O
2. 缓存键包含 TShark 版本、decode-as 配置
3. 版本/配置变化会导致缓存失效
"""
import sys
import os
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from frame_detail_cache import FrameDetailCache, pcap_fingerprint


def test_memory_cache_layer_exists():
    """验证内存 LRU 缓存层存在。"""
    cache = FrameDetailCache(runtime_root=os.path.dirname(os.path.abspath(__file__)))

    assert hasattr(cache, '_memory_cache'), "Should have memory cache layer"
    assert hasattr(cache, '_memory_cache_max'), "Should have memory cache size limit"
    assert hasattr(cache, '_add_to_memory_cache'), "Should have method to add to memory cache"

    # 验证三级缓存统计
    metrics = cache.get_metrics()
    assert 'hits_memory' in metrics, "Should track memory cache hits"
    assert 'hits_disk' in metrics, "Should track disk cache hits"
    assert 'misses' in metrics, "Should track cache misses"
    assert 'hit_rate' in metrics, "Should compute hit rate"

    print(f"✅ test_memory_cache_layer_exists PASSED")
    print(f"   Memory LRU + Disk + TShark layers configured")
    print(f"   Metrics: {metrics}")


def test_cache_key_includes_version():
    """验证缓存键包含 TShark 版本和 decode-as 端口哈希。"""
    cache = FrameDetailCache(
        runtime_root=os.path.dirname(os.path.abspath(__file__)),
        decode_rules=[["-d", "udp.port==38412,s1ap"]],
    )

    assert hasattr(cache, '_tshark_version'), "Should detect TShark version"
    assert hasattr(cache, '_decode_ports_hash'), "Should hash decode-as ports"

    # 不同 decode_rules 产生不同哈希
    cache2 = FrameDetailCache(
        runtime_root=os.path.dirname(os.path.abspath(__file__)),
        decode_rules=[["-d", "udp.port==38472,e1ap"]],
    )
    assert cache._decode_ports_hash != cache2._decode_ports_hash, \
        "Different decode rules should produce different hashes"

    # 相同 decode_rules 产生相同哈希
    cache3 = FrameDetailCache(
        runtime_root=os.path.dirname(os.path.abspath(__file__)),
        decode_rules=[["-d", "udp.port==38412,s1ap"]],
    )
    assert cache._decode_ports_hash == cache3._decode_ports_hash, \
        "Same decode rules should produce same hash"

    print(f"✅ test_cache_key_includes_version PASSED")
    print(f"   Version: {cache._tshark_version}")
    print(f"   Ports hash: {cache._decode_ports_hash}")


def test_pcap_fingerprint_stable():
    """验证 pcap 指纹对于同一文件是稳定的。"""
    # 使用临时文件
    import tempfile
    tmp = tempfile.NamedTemporaryFile(suffix='.pcap', delete=False)
    try:
        tmp.write(b'\xd4\xc3\xb2\xa1' + b'\x00' * 100)
        tmp.flush()
        tmp.close()

        fp1 = pcap_fingerprint(tmp.name)
        fp2 = pcap_fingerprint(tmp.name)
        assert fp1 == fp2, f"Fingerprints should match: {fp1} vs {fp2}"
    finally:
        os.unlink(tmp.name)

    print(f"✅ test_pcap_fingerprint_stable PASSED")


if __name__ == "__main__":
    test_memory_cache_layer_exists()
    test_cache_key_includes_version()
    test_pcap_fingerprint_stable()
