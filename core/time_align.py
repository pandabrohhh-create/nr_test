import re
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from itertools import islice
from pathlib import Path

from .schemas import CorrelationGroup, ModuleResult

LOCAL = timezone(timedelta(hours=8))
ZONES = {"UTC": timezone.utc, "UTC+8": LOCAL}
_LOG_TIME = re.compile(rb"\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?)\]")
_ROTATION = re.compile(r"_(\d+)(?:\.yzb)?\.log$", re.I)


def _first_log_time(path: Path) -> datetime | None:
    with path.open("rb") as stream:
        for line in islice(stream, 30):
            for match in _LOG_TIME.finditer(line):
                try:
                    return datetime.fromisoformat(match[1].decode("ascii"))
                except ValueError:
                    continue
    return None


def _rotation_key(path: Path):
    match = _ROTATION.search(path.name)
    return (int(match[1]) if match else float("inf"), path.name, str(path))


def order_rotated_log_files(paths: Sequence[str | Path]) -> list[Path]:
    """缺时间的文件保留序号排序位置，其余按首个有效时间稳定排序。"""
    ordered = sorted(map(Path, paths), key=_rotation_key)
    timed = []
    positions = []
    for index, path in enumerate(ordered):
        stamp = _first_log_time(path)
        if stamp is not None:
            positions.append(index)
            timed.append((stamp, path))
    timed.sort(key=lambda pair: pair[0])
    for index, (_, path) in zip(positions, timed):
        ordered[index] = path
    return ordered


def parse_timestamp(value: str | datetime, assumed_tz="UTC") -> datetime:
    if isinstance(value, str):
        value = datetime.fromisoformat(value.strip().replace("/", "-").replace("Z", "+00:00"))
    if value.tzinfo is None:
        if assumed_tz not in ZONES:
            raise ValueError(f"不支持的时区 {assumed_tz}")
        value = value.replace(tzinfo=ZONES[assumed_tz])
    return value.astimezone(timezone.utc)


def to_utc_iso(value, assumed_tz="UTC"):
    return parse_timestamp(value, assumed_tz).isoformat().replace("+00:00", "Z")


def to_local_str(value, assumed_tz="UTC"):
    return parse_timestamp(value, assumed_tz).astimezone(LOCAL).isoformat(sep=" ")


def cluster_modules_by_time(modules: list[ModuleResult], tolerance_minutes=15) -> list[CorrelationGroup]:
    """按扩展后的闭区间求连通分量，展示范围保留原始时间。"""
    if tolerance_minutes < 0:
        raise ValueError("容忍窗口不能为负")
    tol = timedelta(minutes=tolerance_minutes)
    timed, unknown = [], []
    for module in modules:
        try:
            if not module.time_start_utc or not module.time_end_utc:
                raise ValueError
            start = parse_timestamp(module.time_start_utc)
            end = parse_timestamp(module.time_end_utc)
            if end < start:
                raise ValueError
        except ValueError:
            warning = "时间戳缺失或时间区间无效，已独立分组"
            if warning not in module.warnings:
                module.warnings.append(warning)
            unknown.append((None, None, [module]))
        else:
            timed.append((start, end, module))

    windows = []
    for start, end, module in sorted(timed, key=lambda row: row[0]):
        if windows and start - tol <= windows[-1][1] + tol:
            first, last, members = windows[-1]
            members.append(module)
            windows[-1] = (first, max(last, end), members)
        else:
            windows.append((start, end, [module]))

    groups = []
    for index, (start, end, members) in enumerate(windows + unknown, 1):
        sources = sorted({m.source.value for m in members})
        joint = len(sources) > 1
        label = "JOINT" if joint else "STANDALONE_" + sources[0]
        span = f"{to_local_str(start)} 至 {to_local_str(end)}" if start else "时间未知"
        ids = [e.evidence_id for m in members for e in m.evidences if e.evidence_id]
        groups.append(CorrelationGroup(f"G{index}_{label}", joint, sources, span, ids))
    return groups
