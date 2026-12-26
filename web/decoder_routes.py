"""Web 版 5G 信令解码器 /api/decoder/* HTTP 路由处理函数。"""
from __future__ import annotations

from typing import Any

from .decoder_service import DecoderBusyError, DecoderStaleError
from .routes import RouteResponse
from .state import AppState


def _json(status: int, payload: dict[str, Any]) -> RouteResponse:
    return RouteResponse(status=status, body=payload)


def _err(status: int, message: str) -> RouteResponse:
    return _json(status, {"error": message})


def _parse_bool(raw: str | None) -> bool:
    return str(raw or "").strip().lower() in ("1", "true", "yes", "on")


def _extract_filter_params(query: dict[str, list[str]]) -> dict[str, Any]:
    def _one(key: str, default: str = "") -> str:
        vals = query.get(key)
        return vals[0] if vals else default

    try:
        page = int(_one("page", "1"))
    except ValueError:
        page = 1
    try:
        page_size = int(_one("page_size", "100"))
    except ValueError:
        page_size = 100
    return {
        "page": page,
        "page_size": page_size,
        "all": _parse_bool(_one("all", "0")),
        "mode": _one("mode", "").strip().lower(),
        "hide_mr_paging": _parse_bool(_one("hide_mr_paging", "0")),
        "protocol": _one("protocol", "ALL"),
        "direction": _one("direction", "ALL"),
        "crnti": _one("crnti", ""),
        "imsi": _one("imsi", ""),
        "attempt_id": _one("attempt_id", ""),
        "q": _one("q", ""),
    }


def handle_decoder_status(state: AppState) -> RouteResponse:
    try:
        return _json(200, state.decoder.get_status())
    except Exception as exc:
        return _err(500, str(exc) or "获取信令解码器状态失败")


def handle_decoder_decode(state: AppState, body: dict[str, Any]) -> RouteResponse:
    pcap_path = body.get("pcap_path")
    if not isinstance(pcap_path, str) or not pcap_path.strip():
        return _err(400, "请提供有效的抓包文件路径 pcap_path")
    auto_access = bool(body.get("auto_access", False))
    force_restart = bool(body.get("force_restart", False))
    try:
        res = state.decoder.start_decode(
            pcap_path.strip(),
            auto_access=auto_access,
            force_restart=force_restart,
        )
    except DecoderBusyError as exc:
        return _err(409, str(exc))
    except ValueError as exc:
        return _err(400, str(exc))
    except RuntimeError as exc:
        return _err(503, str(exc))
    return _json(202, res)


def handle_decoder_frames(state: AppState, query: dict[str, list[str]]) -> RouteResponse:
    params = _extract_filter_params(query)
    return _json(200, state.decoder.get_frames(params))


def handle_decoder_locate(state: AppState, query: dict[str, list[str]]) -> RouteResponse:
    raw_frame = (query.get("frame") or [""])[0].strip()
    if not raw_frame.isdigit() or int(raw_frame) < 1:
        return _err(400, "frame 必须为正整数")
    params = _extract_filter_params(query)
    return _json(200, state.decoder.locate_frame(int(raw_frame), params))


def handle_decoder_frame_detail(state: AppState, query: dict[str, list[str]]) -> RouteResponse:
    raw_frame = (query.get("frame") or [""])[0].strip()
    if not raw_frame.isdigit() or int(raw_frame) < 1:
        return _err(400, "frame 必须为正整数")
    include_raw = _parse_bool((query.get("include_raw") or ["0"])[0])
    try:
        res = state.decoder.get_frame_detail(int(raw_frame), include_raw=include_raw)
    except DecoderStaleError as exc:
        return _err(409, str(exc))
    except ValueError as exc:
        return _err(400, str(exc))
    except LookupError as exc:
        return _err(404, str(exc))
    except Exception as exc:
        return _err(500, str(exc) or "提取单帧协议详情失败")
    return _json(200, res)


def handle_decoder_access_start(state: AppState, body: dict[str, Any]) -> RouteResponse:
    force = bool(body.get("force", False))
    try:
        res = state.decoder.start_access_analysis(force=force)
    except DecoderBusyError as exc:
        return _err(409, str(exc))
    except ValueError as exc:
        return _err(400, str(exc))
    except RuntimeError as exc:
        return _err(503, str(exc))
    return _json(200 if res.get("cached") else 202, res)


def handle_decoder_access_get(state: AppState) -> RouteResponse:
    report = state.decoder.get_access_analysis()
    if report is None:
        return _json(404, {"has_report": False, "error": "尚未执行接入流程深度分析"})
    return _json(200, report)


def handle_decoder_preheat(state: AppState, body: dict[str, Any]) -> RouteResponse:
    frames = body.get("frames")
    if not isinstance(frames, list):
        return _err(400, "frames 必须是帧号列表")
    res = state.decoder.preheat_frames(frames)
    return _json(202, res)


def handle_decoder_export_csv(state: AppState, body: dict[str, Any]) -> RouteResponse:
    target_path = body.get("target_path")
    if not isinstance(target_path, str) or not target_path.strip():
        return _err(400, "请提供有效的 CSV 导出路径 target_path")
    filters = body.get("filters")
    if filters is not None and not isinstance(filters, dict):
        return _err(400, "filters 必须是对象")
    decode_gen = body.get("decode_gen")
    if decode_gen is not None and (isinstance(decode_gen, bool) or not isinstance(decode_gen, int)):
        return _err(400, "decode_gen 必须是整数")
    row_indices = body.get("row_indices")
    if row_indices is not None and not isinstance(row_indices, list):
        return _err(400, "row_indices 必须是整数数组")
    row_ranges = body.get("row_ranges")
    if row_ranges is not None and not isinstance(row_ranges, list):
        return _err(400, "row_ranges 必须是区间数组")
    try:
        res = state.decoder.export_csv(
            target_path.strip(),
            filters=filters,
            decode_gen=decode_gen,
            row_indices=row_indices,
            row_ranges=row_ranges,
        )
    except DecoderStaleError as exc:
        return _err(409, str(exc))
    except ValueError as exc:
        return _err(400, str(exc))
    except OSError:
        return _err(500, "导出 CSV 失败，请检查目标目录与写入权限")
    return _json(200, res)
