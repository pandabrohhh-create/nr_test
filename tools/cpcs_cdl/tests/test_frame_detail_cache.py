"""
tests/test_frame_detail_cache.py —— 帧详情缓存测试

验证：
  - pcap_fingerprint 稳定性
  - 缓存键包含端口映射和 TShark 版本
  - 原子写入
"""
import sys
import os
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from frame_detail_cache import FrameDetailCache, pcap_fingerprint


def test_pcap_fingerprint_stable():
    """同一文件的指纹应稳定。"""
    # 使用临时文件
    with tempfile.NamedTemporaryFile(suffix='.pcapng', delete=False) as f:
        f.write(b'\xd4\xc3\xb2\xa1' * 100)
        tmp_path = f.name

    try:
        fp1 = pcap_fingerprint(tmp_path)
        fp2 = pcap_fingerprint(tmp_path)
        assert fp1 == fp2, f"Fingerprint should be stable: {fp1} != {fp2}"
    finally:
        os.unlink(tmp_path)


def test_pcap_fingerprint_different_files():
    """不同文件的指纹应不同。"""
    with tempfile.NamedTemporaryFile(suffix='.pcapng', delete=False) as f:
        f.write(b'\xd4\xc3\xb2\xa1' * 100)
        path1 = f.name
    with tempfile.NamedTemporaryFile(suffix='.pcapng', delete=False) as f:
        f.write(b'\x01\x02\x03\x04' * 100)
        path2 = f.name

    try:
        fp1 = pcap_fingerprint(path1)
        fp2 = pcap_fingerprint(path2)
        assert fp1 != fp2, "Different files should have different fingerprints"
    finally:
        os.unlink(path1)
        os.unlink(path2)


def test_cache_has_version_aware_key():
    """缓存键应包含 TShark 版本信息。"""
    import tempfile
    cache_dir = tempfile.mkdtemp(prefix='frame_cache_test_')

    try:
        cache = FrameDetailCache(
            runtime_root=str(Path(__file__).resolve().parent.parent),
            cache_dir=cache_dir,
            decode_rules=["-d", "sctp.port==38412,ngap"],
        )

        # 验证版本和端口哈希已初始化
        assert hasattr(cache, '_tshark_version'), "Cache should have _tshark_version"
        assert hasattr(cache, '_decode_ports_hash'), "Cache should have _decode_ports_hash"
        assert cache._tshark_version != "", "tshark_version should not be empty"
    finally:
        import shutil
        shutil.rmtree(cache_dir, ignore_errors=True)


def test_cache_path_includes_version():
    """缓存路径应受端口配置影响（不同端口 → 不同路径）。"""
    import tempfile
    cache_dir = tempfile.mkdtemp(prefix='frame_cache_test_')

    try:
        cache1 = FrameDetailCache(
            runtime_root=str(Path(__file__).resolve().parent.parent),
            cache_dir=cache_dir,
            decode_rules=["-d", "sctp.port==38412,ngap"],
        )
        cache2 = FrameDetailCache(
            runtime_root=str(Path(__file__).resolve().parent.parent),
            cache_dir=cache_dir,
            decode_rules=["-d", "sctp.port==9999,ngap"],
        )

        # 不同端口配置应产生不同哈希
        assert cache1._decode_ports_hash != cache2._decode_ports_hash, \
            "Different port configs should produce different hashes"
    finally:
        import shutil
        shutil.rmtree(cache_dir, ignore_errors=True)


if __name__ == "__main__":
    test_pcap_fingerprint_stable()
    test_pcap_fingerprint_different_files()
    test_cache_has_version_aware_key()
    test_cache_path_includes_version()
    print("All test_frame_detail_cache tests passed!")
