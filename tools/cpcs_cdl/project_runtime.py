"""
project_runtime.py —— 统一的运行根目录、资源路径和 TShark 参数提供者。

职责：
  - runtime_root()：冻结模式返回 EXE 所在目录；源码模式返回项目根目录
  - DecodeContext：不可变的 tshark 路径、editcap 路径、decode-as 参数和 PCAP 指纹
  - 规则文件和缓存目录路径

所有路径只允许使用发布目录内资源，不得访问项目根目录以外的开发机路径。
"""
from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path
from dataclasses import dataclass, field


def runtime_root() -> Path:
    """返回唯一的运行时根目录。

    冻结模式（PyInstaller）：Path(sys.executable).parent
    源码模式：Path(__file__).resolve().parent（即 cpcs_cdl 自身目录，避免输出散落到上层 tools/）
    """
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def config_dir() -> Path:
    """返回配置文件目录。"""
    return runtime_root() / "config"


def cache_dir() -> Path:
    """返回缓存目录（frame_detail_cache 使用的 .frame_cache）。"""
    return runtime_root() / ".frame_cache"


def tshark_dir() -> Path:
    """返回便携 TShark 所在目录。"""
    return runtime_root() / "tshark"


def find_tshark() -> str | None:
    """查找 TShark 可执行文件路径。"""
    import shutil

    root = runtime_root()
    # 优先便携版 tshark wrapper
    candidates = [
        str(root / "tshark" / "tshark.exe"),
        str(root / "tshark" / "tshark_real.exe"),
    ]
    for c in candidates:
        if Path(c).is_file():
            return c
    # 系统 PATH
    found = shutil.which("tshark")
    if found:
        return found
    # 常见安装路径
    for p in [
        r"C:\Program Files\Wireshark\tshark.exe",
        r"D:\Program Files\Wireshark\tshark.exe",
    ]:
        if Path(p).is_file():
            return p
    return None


def find_editcap() -> str | None:
    """查找 editcap 可执行文件路径。"""
    candidates = [
        str(runtime_root() / "tshark" / "editcap.exe"),
    ]
    for c in candidates:
        if Path(c).is_file():
            return c
    import shutil
    return shutil.which("editcap")


def find_capinfos() -> str | None:
    """查找 capinfos 可执行文件路径（用于快速帧数统计）。"""
    candidates = [
        str(runtime_root() / "tshark" / "capinfos.exe"),
    ]
    for c in candidates:
        if Path(c).is_file():
            return c
    import shutil
    return shutil.which("capinfos")


def pcap_fingerprint(pcap_path: str | Path) -> str:
    """生成 PCAP 文件的稳定指纹。

    包含规范化绝对路径、文件大小、纳秒 mtime 和首尾块哈希，
    避免不同 PCAP 命中同一缓存。
    """
    p = Path(pcap_path).resolve()
    if not p.is_file():
        return ""

    try:
        stat = p.stat()
        size = stat.st_size
        mtime_ns = stat.st_mtime_ns
    except OSError:
        return ""

    # 读取首尾各 4096 字节
    try:
        with open(p, "rb") as f:
            head = f.read(4096)
            if size > 8192:
                f.seek(size - 4096)
            tail = f.read(4096)
    except OSError:
        head = b""
        tail = b""

    raw = f"{str(p).lower()}|{size}|{mtime_ns}".encode()
    h = hashlib.sha256(raw + head + tail).hexdigest()[:24]
    return h


@dataclass(frozen=True)
class DecodeContext:
    """不可变的解码上下文 —— 主列表、DetailWindow、FrameDetailCache 和接入分析共用。"""

    tshark_path: str
    editcap_path: str
    decode_rules: tuple[str, ...]  # e.g. ("-d", "sctp.port==38412,ngap", ...)
    pcap_path: str
    pcap_fingerprint: str
    # 端口检测是否仅为推测（未经用户确认）
    port_detection_confirmed: bool = True

    def decode_args(self) -> list[str]:
        """返回可拼接在 tshark 命令后的完整 decode-as 参数列表。"""
        return list(self.decode_rules)

    @classmethod
    def create(
        cls,
        tshark_path: str,
        pcap_path: str,
        decode_rules: list[str] | None = None,
        port_detection_confirmed: bool = True,
    ) -> "DecodeContext":
        """工厂方法：创建 DecodeContext。"""
        if decode_rules is None:
            decode_rules = [
                "-d", "sctp.port==38412,ngap",
                "-d", "sctp.port==38472,f1ap",
                "-d", "sctp.port==38473,f1ap",
                "-d", "sctp.port==38482,xnap",
            ]
        editcap = find_editcap()
        return cls(
            tshark_path=tshark_path,
            editcap_path=editcap or "",
            decode_rules=tuple(decode_rules),
            pcap_path=pcap_path,
            pcap_fingerprint=pcap_fingerprint(pcap_path),
            port_detection_confirmed=port_detection_confirmed,
        )
