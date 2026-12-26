"""导出目标后缀白名单、输入源文件保护（含 samefile）与原子写出工具。"""
from __future__ import annotations

import csv
import os
from pathlib import Path
import shutil
import tempfile
from typing import Any, Iterable

_ALLOWED_SUFFIXES: dict[str, tuple[str, ...]] = {
    "csv": (".csv",),
    "png": (".png",),
}


def collect_protected_paths(
    state: Any = None,
    extra: Iterable[str | Path | None] = (),
) -> list[Path]:
    """收集当前活跃输入源文件（抓包、主诊断日志、PHY/Ping 输入日志）供覆盖拦截。"""
    raw_items: list[str | Path] = [p for p in extra if p]
    if state is not None:
        if hasattr(state, "get_protected_input_paths"):
            raw_items.extend(state.get_protected_input_paths() or ())
        decoder = getattr(state, "decoder", None)
        if decoder is not None and hasattr(decoder, "get_active_pcap_path"):
            cap = decoder.get_active_pcap_path()
            if cap:
                raw_items.append(cap)
        tools = getattr(state, "tools", None)
        if tools is not None and hasattr(tools, "get_protected_paths"):
            raw_items.extend(tools.get_protected_paths() or ())

    out: list[Path] = []
    seen: set[str] = set()
    for item in raw_items:
        text = str(item).strip()
        if not text:
            continue
        try:
            resolved = Path(text).resolve()
        except OSError:
            continue
        key = str(resolved).lower()
        if key not in seen:
            seen.add(key)
            out.append(resolved)
    return out


def validate_export_target(
    target_path: str,
    kind: str,
    *,
    state: Any = None,
    extra_protected: Iterable[str | Path | None] = (),
) -> Path:
    """校验导出路径后缀白名单，并拒绝覆盖任何已知输入源文件或同实体文件。"""
    if kind not in _ALLOWED_SUFFIXES:
        raise ValueError(f"不支持的导出类型：{kind}")
    if not target_path or not isinstance(target_path, str) or not target_path.strip():
        raise ValueError("请指定有效的导出路径")

    dst = Path(target_path.strip()).resolve()
    allowed = _ALLOWED_SUFFIXES[kind]
    if dst.suffix.lower() not in allowed:
        ext_txt = " / ".join(allowed)
        raise ValueError(f"导出文件路径必须以 {ext_txt} 结尾，禁止写入其他格式文件")
    if dst.exists() and dst.is_dir():
        raise ValueError("导出路径不能是目录")

    dst_exists = dst.exists()
    for src in collect_protected_paths(state, extra_protected):
        if dst == src:
            raise ValueError("拒绝覆盖输入源文件，请另选导出文件名")
        if dst_exists and src.exists():
            try:
                if os.path.samefile(dst, src):
                    raise ValueError("拒绝覆盖同一实体的输入源文件，请另选导出路径")
            except OSError:
                pass
    return dst


def atomic_copy_file(src: Path, dst: Path) -> Path:
    """通过同目录临时文件 + os.replace 原子复制，防止半写损坏目标文件。"""
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".nr_exp_", suffix=dst.suffix or ".tmp", dir=str(dst.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        shutil.copyfile(src, tmp_path)
        os.replace(tmp_path, dst)
        return dst
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def write_rows_csv_atomic(
    dst: Path,
    export_rows: list[dict[str, str]],
    *,
    has_analysis: bool,
) -> dict[str, Any]:
    """将筛选后的信令行以 UTF-8-SIG 原子写入 CSV（兼容 Excel 中文显示）。"""
    base_fields = ["frame", "time", "protocol", "message", "direction", "src", "dst", "info"]
    extra_fields = ["attempt_id", "c_rnti", "imsi", "analysis_marker", "analysis_text"]
    fieldnames = base_fields + (extra_fields if has_analysis else [])
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".nr_csv_", suffix=".csv", dir=str(dst.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(export_rows)
        os.replace(tmp_path, dst)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return {"ok": True, "saved_path": str(dst), "exported_rows": len(export_rows)}


def select_export_rows(rows: list[dict[str, str]], row_indices: list[Any]) -> list[dict[str, str]]:
    """按前端筛选后的行号列表去重保序切片，拦截越界/非法索引与空结果。"""
    total = len(rows)
    unique: list[int] = []
    seen: set[int] = set()
    for raw_idx in row_indices:
        if isinstance(raw_idx, bool) or not isinstance(raw_idx, int) or not (0 <= raw_idx < total):
            raise ValueError("包含越界或非法的行索引")
        if raw_idx not in seen:
            seen.add(raw_idx)
            unique.append(raw_idx)
    if not unique:
        raise ValueError("当前筛选结果为空，无可导出信令")
    return [dict(rows[i]) for i in unique]


def select_export_rows_by_ranges(rows: list[dict[str, str]], row_ranges: list[Any]) -> list[dict[str, str]]:
    """按闭区间数组 [[start, end], ...] 展开去重保序切片，适配十万级大表远低于 1 MiB 载荷。"""
    total = len(rows)
    parsed: list[tuple[int, int]] = []
    for item in row_ranges:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError("row_ranges 每项必须为 [start, end] 闭区间")
        start, end = item[0], item[1]
        if (isinstance(start, bool) or isinstance(end, bool)
                or not isinstance(start, int) or not isinstance(end, int)
                or not (0 <= start <= end < total)):
            raise ValueError("row_ranges 包含越界或非法的行区间")
        parsed.append((start, end))
    if not parsed:
        raise ValueError("当前筛选结果为空，无可导出信令")
    # 绝大多数场景为严格递增互不重叠区间，快速路径免建大集合
    strictly_disjoint = all(parsed[i][1] < parsed[i + 1][0] for i in range(len(parsed) - 1))
    if strictly_disjoint:
        return [dict(rows[idx]) for s, e in parsed for idx in range(s, e + 1)]
    out: list[dict[str, str]] = []
    seen: set[int] = set()
    for s, e in parsed:
        for idx in range(s, e + 1):
            if idx not in seen:
                seen.add(idx)
                out.append(dict(rows[idx]))
    return out
