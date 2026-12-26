"""HTTP API 路由处理函数（纯无头，禁止导入 tkinter 或 webview）。"""
from dataclasses import dataclass
import json
from pathlib import Path
import threading
import time
from typing import Any

from ai import qwen_client
from ai.qwen_client import AIError
from analyzers.du_drop_analyzer import render_du_release_chart
import cli

from . import VERSION
from . import dialog_helper
from .serializer import (
    build_result_payload,
    classify_cu_paths,
    contains_secret,
    is_masked_key,
    mask_api_key,
    scrub_secret,
)
from .state import AppState
from .tools_runner import ToolBusyError

_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_DIAG_SLOTS = ("pcap", "du", "cu_debug", "cu_stats", "phy")


@dataclass
class RouteResponse:
    status: int
    body: Any
    content_type: str = "application/json; charset=utf-8"
    headers: dict[str, str] | None = None


def _json(status: int, payload: dict[str, Any]) -> RouteResponse:
    return RouteResponse(status=status, body=payload)


def _err(status: int, message: str) -> RouteResponse:
    return _json(status, {"error": message})


def _png_response(path: Path) -> RouteResponse:
    try:
        data = path.read_bytes()
    except OSError:
        return _err(404, "图表文件不可读")
    if not data.startswith(_PNG_MAGIC):
        return _err(404, "图表文件不是有效的 PNG")
    return RouteResponse(
        status=200,
        body=data,
        content_type="image/png",
        headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
    )


def handle_health(state: AppState) -> RouteResponse:
    return _json(200, {"ok": True, "mode": state.shell_mode, "version": VERSION})


def handle_session(state: AppState) -> RouteResponse:
    return _json(200, {
        "csrf_token": state.csrf_token,
        "shell_mode": state.shell_mode,
        "capabilities": dict(state.capabilities),
        "diagnosis": state.get_diag_snapshot(),
        "tools": {
            "phy": state.tools.get_phy_status(),
            "ping": state.tools.get_ping_status(),
        },
    })


def handle_dialog_pick(state: AppState, body: dict[str, Any]) -> RouteResponse:
    mode = body.get("mode")
    if mode not in dialog_helper.VALID_MODES:
        return _err(400, "mode 必须为 dir / file / files / save_png / save_csv")
    req = {
        "mode": mode,
        "title": body.get("title") or "",
        "filters": body.get("filters") or [],
        "default_name": body.get("default_name") or "",
    }
    try:
        if state.pywebview_window is not None:
            result = dialog_helper.pick_via_pywebview(state.pywebview_window, req)
        else:
            result = dialog_helper.pick_via_subprocess(req)
    except ValueError as exc:
        return _err(400, str(exc))
    except Exception as exc:
        return _err(500, str(exc) or "文件选择对话框调用失败")
    return _json(200, result)


def handle_classify_dir(_state: AppState, body: dict[str, Any]) -> RouteResponse:
    raw_dir = body.get("directory")
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        return _err(400, "请提供有效的目录路径")
    folder = Path(raw_dir.strip())
    if not folder.is_dir():
        return _err(400, "指定目录不存在或不可访问")
    try:
        classified = cli.classify_files(folder)
    except OSError:
        return _err(400, "读取目录失败，请检查访问权限")
    return _json(200, {
        slot: [str(p.resolve()) for p in classified.get(slot, [])]
        for slot in _DIAG_SLOTS
    })


def handle_classify_cu(_state: AppState, body: dict[str, Any]) -> RouteResponse:
    paths = body.get("paths")
    if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
        return _err(400, "paths 必须是路径字符串列表")
    return _json(200, classify_cu_paths(paths))


def _normalize_slot_paths(body: dict[str, Any]) -> dict[str, list[str]]:
    slots: dict[str, list[str]] = {}
    for key in _DIAG_SLOTS:
        val = body.get(key)
        if val is None:
            slots[key] = []
        elif isinstance(val, list) and all(isinstance(x, str) for x in val):
            slots[key] = [x.strip() for x in val if x.strip()]
        else:
            raise ValueError(f"{key} 必须是字符串路径列表")
    return slots


def handle_diagnose(state: AppState, body: dict[str, Any]) -> RouteResponse:
    mode = str(body.get("mode") or "mock").strip()
    if mode not in ("mock", "api"):
        return _err(400, "mode 必须为 mock 或 api")
    mask_ip = bool(body.get("mask_ip", True))
    model = str(body.get("model") or "").strip() or None
    base_url = str(body.get("base_url") or "").strip() or None
    try:
        slots = _normalize_slot_paths(body)
    except ValueError as exc:
        return _err(400, str(exc))
    if not any(slots.values()):
        return _err(400, "请至少选择一类 5G 日志文件")

    cfg = qwen_client.load_config({"model": model, "base_url": base_url})
    secret = str(cfg.get("api_key") or "").strip()
    if mode == "api":
        if not secret:
            return _err(400, "请先在 AI 接口设置中保存有效密钥")
        if contains_secret(base_url, secret) or contains_secret(model, secret) or contains_secret(cfg.get("base_url"), secret) or contains_secret(cfg.get("model"), secret):
            return _err(400, "接口地址或模型 ID 不能包含密钥，请核对配置")
        if not str(cfg.get("base_url") or "").startswith("https://"):
            return _err(400, "AI 接口地址必须以 https:// 开头")
        if not str(cfg.get("model") or "").strip():
            return _err(400, "请先填写有效的模型 ID")

    task_id = state.try_start_diagnosis(mode)
    if task_id is None:
        return _err(409, "已有诊断任务正在运行中，请等待完成后重试")
    state.set_diag_inputs([p for items in slots.values() for p in items])

    started = time.perf_counter()
    state.sse.publish("task_started", {
        "task_id": task_id,
        "mode": mode,
        "pct": 0,
        "steps": scrub_secret(state.get_pipeline_steps(), secret),
    })

    def worker() -> None:
        def on_progress(event: dict[str, Any]) -> None:
            safe_ev = scrub_secret(event, secret)
            snap = state.update_diagnosis_progress(safe_ev)
            state.sse.publish("task_progress", {
                "task_id": task_id,
                "pct": snap["pct"],
                "message": scrub_secret(snap["message"], secret),
                "step_index": snap["step_index"],
                "steps": scrub_secret(snap["steps"], secret),
            })

        try:
            out_target = state.output_dir_factory() if state.output_dir_factory else None
            pack, diagnosis, guard, output = cli.run_pipeline(
                pcap=slots["pcap"] or None,
                du=slots["du"] or None,
                cu_debug=slots["cu_debug"] or None,
                cu_stats=slots["cu_stats"] or None,
                phy=slots["phy"] or None,
                mode=mode,
                out=out_target,
                mask_ip=mask_ip,
                model=model,
                base_url=base_url,
                progress_callback=on_progress,
            )
            elapsed = time.perf_counter() - started
            state.clear_charts("diag")
            payload, du_runtime = build_result_payload(
                pack, diagnosis, guard, output, elapsed, state.register_chart,
                pipeline_steps=scrub_secret(state.get_pipeline_steps(), secret),
            )
            payload = scrub_secret(payload, secret)
            state.finish_diagnosis(output, payload, du_runtime, elapsed)
            state.sse.publish("task_completed", {
                "task_id": task_id,
                "elapsed": payload["elapsed"],
                "shield_state": payload["shield_state"],
                "shield_message": payload["shield_message"],
                "evidence_count": len(payload["evidences"]),
                "chart_count": len(payload["charts"]),
                "steps": payload["pipeline_steps"],
            })
        except AIError as exc:
            msg = scrub_secret(str(exc), secret)
            state.fail_diagnosis(msg)
            state.sse.publish("task_failed", {"task_id": task_id, "error": msg})
        except OSError:
            msg = "无法读写文件，请检查路径和权限"
            state.fail_diagnosis(msg)
            state.sse.publish("task_failed", {"task_id": task_id, "error": msg})
        except ValueError:
            msg = "未能解析日志，请核对文件内容和接口配置"
            state.fail_diagnosis(msg)
            state.sse.publish("task_failed", {"task_id": task_id, "error": msg})
        except Exception:
            msg = "分析失败，请检查日志格式和解码工具"
            state.fail_diagnosis(msg)
            state.sse.publish("task_failed", {"task_id": task_id, "error": msg})

    threading.Thread(target=worker, daemon=True).start()
    return _json(202, {"ok": True, "task_id": task_id, "status": "started"})


def handle_result_latest(state: AppState) -> RouteResponse:
    payload = state.get_latest_payload()
    if payload is None:
        return _json(404, {"has_result": False, "error": "尚无诊断结果"})
    return _json(200, payload)


def handle_chart_file(state: AppState, query: dict[str, list[str]]) -> RouteResponse:
    chart_id = (query.get("id") or [""])[0]
    if not state.is_valid_chart_id(chart_id):
        return _err(400, "无效的图表标识")
    path = state.get_chart_path(chart_id)
    if path is None:
        return _err(404, "未找到对应图表")
    return _png_response(path)


def _resolve_du_chart_png(state: AppState, key: str) -> tuple[Path | None, RouteResponse | None]:
    if not key or any(bad in key for bad in ("/", "\\", "..", "\x00")):
        return None, _err(400, "无效的 DU 终端标识")
    du_rt = state.get_du_runtime()
    if not du_rt:
        return None, _err(404, "当前诊断结果不包含 DU 动态图表")
    cand = du_rt["candidates_by_key"].get(key)
    if cand is None:
        return None, _err(404, "未找到白名单内的 DU 终端标识")
    if key == du_rt["default_key"]:
        default_path = Path(du_rt["default_path"])
        if default_path.is_file():
            return default_path, None
    fname = (
        f"du_rnti_{cand['rnti']}_online.png"
        if cand.get("kind") == "online"
        else f"du_rnti_{cand['rnti']}_seq{cand['release_seq']}.png"
    )
    du_dir = (Path(du_rt["output_dir"]) / "du_charts").resolve()
    target = (du_dir / fname).resolve()
    if target.parent != du_dir:
        return None, _err(400, "非法 DU 图表目标路径")
    lock = state.get_du_lock(target)
    try:
        with lock:
            rendered = Path(render_du_release_chart(du_rt["series_file"], key, target))
    except (OSError, ValueError):
        return None, _err(500, "DU 终端空口图按需渲染失败")
    if not rendered.is_file():
        return None, _err(404, "DU 终端图表文件不存在")
    return rendered, None


def handle_chart_du(state: AppState, query: dict[str, list[str]]) -> RouteResponse:
    key = (query.get("key") or [""])[0]
    rendered, err = _resolve_du_chart_png(state, key)
    if err is not None:
        return err
    return _png_response(rendered)


def handle_phy_run(state: AppState, body: dict[str, Any]) -> RouteResponse:
    log_path = body.get("log_path")
    if not isinstance(log_path, str) or not log_path.strip():
        return _err(400, "请提供 PHY 日志路径")
    try:
        res = state.tools.run_phy(log_path.strip())
    except ToolBusyError as exc:
        return _err(409, str(exc))
    except ValueError as exc:
        return _err(400, str(exc))
    except RuntimeError as exc:
        return _err(503, str(exc))
    return _json(202, res)


def handle_phy_status(state: AppState) -> RouteResponse:
    return _json(200, state.tools.get_phy_status())


def handle_phy_export(state: AppState, body: dict[str, Any]) -> RouteResponse:
    mode = str(body.get("mode") or "").strip()
    try:
        res = state.tools.export_phy(
            mode,
            target_dir=body.get("target_dir"),
            target_path=body.get("target_path"),
            stream=str(body.get("stream") or "流1"),
        )
    except ValueError as exc:
        return _err(400, str(exc))
    except OSError:
        return _err(500, "导出 PHY 结果失败，请检查目标目录与写入权限")
    return _json(200, res)


def handle_ping_run(state: AppState, body: dict[str, Any]) -> RouteResponse:
    log_path = body.get("log_path")
    if not isinstance(log_path, str) or not log_path.strip():
        return _err(400, "请提供 Ping 日志路径")
    try:
        res = state.tools.run_ping(log_path.strip())
    except ValueError as exc:
        return _err(400, str(exc))
    except RuntimeError as exc:
        return _err(503, str(exc))
    except OSError:
        return _err(500, "读取 Ping 日志失败")
    return _json(200, res)


def handle_ping_save(state: AppState, body: dict[str, Any]) -> RouteResponse:
    target_path = body.get("target_path")
    if not isinstance(target_path, str) or not target_path.strip():
        return _err(400, "请提供保存图片路径")
    try:
        res = state.tools.save_ping(target_path.strip())
    except ValueError as exc:
        return _err(400, str(exc))
    except OSError:
        return _err(500, "保存 Ping 图片失败，请检查写入权限")
    return _json(200, res)


def handle_decoder_open(state: AppState, body: dict[str, Any]) -> RouteResponse:
    pcap_path = body.get("pcap_path")
    if pcap_path is not None and not isinstance(pcap_path, str):
        return _err(400, "pcap_path 必须为字符串")
    try:
        res = state.tools.open_decoder(pcap_path)
    except FileNotFoundError as exc:
        return _err(404, str(exc))
    except ValueError as exc:
        return _err(400, str(exc))
    except OSError:
        return _err(500, "启动信令解码器失败")
    return _json(200, res)


def handle_open_local(state: AppState, body: dict[str, Any]) -> RouteResponse:
    if "path" in body or "file_path" in body:
        return _err(400, "禁止传入任意本地文件路径，仅支持白名单 target")
    target = body.get("target")
    if target not in ("report", "output_dir", "chart", "du_chart"):
        return _err(400, "target 必须为 report / output_dir / chart / du_chart")
    resolved: Path | None = None
    if target in ("report", "output_dir"):
        out_dir = state.get_latest_output()
        if out_dir is None or not out_dir.is_dir():
            return _err(404, "尚无已生成的诊断产物目录")
        resolved = (out_dir / "report.html") if target == "report" else out_dir
        if not resolved.exists():
            return _err(404, "诊断产物不存在")
    elif target == "chart":
        chart_id = body.get("chart_id")
        if not isinstance(chart_id, str) or not state.is_valid_chart_id(chart_id):
            return _err(400, "请提供有效的图表白名单 chart_id")
        resolved = state.get_chart_path(chart_id)
        if resolved is None:
            return _err(404, "未找到白名单内对应图表")
    else:
        key = body.get("key")
        if not isinstance(key, str):
            return _err(400, "请提供有效的 DU 终端标识 key")
        resolved, err = _resolve_du_chart_png(state, key)
        if err is not None:
            return err
    try:
        state.open_local_fn(str(resolved))
    except OSError:
        return _err(500, "无法打开本地文件，请检查系统默认程序")
    return _json(200, {"ok": True, "target": target})


def handle_get_settings(_state: AppState) -> RouteResponse:
    cfg = qwen_client.load_config()
    key = str(cfg.get("api_key") or "").strip()
    return _json(200, {
        "base_url": scrub_secret(str(cfg.get("base_url") or ""), key),
        "model": scrub_secret(str(cfg.get("model") or ""), key),
        "api_key_set": bool(key),
        "api_key_masked": mask_api_key(key),
    })


def handle_post_settings(_state: AppState, body: dict[str, Any]) -> RouteResponse:
    base_url = str(body.get("base_url") or "").strip()
    model = str(body.get("model") or "").strip()
    if not base_url.startswith("https://") or not model:
        return _err(400, "请填写以 https:// 开头的接口地址和非空模型 ID")

    before = qwen_client.load_config()
    before_key = str(before.get("api_key") or "").strip()
    raw_key = str(body.get("api_key") or "").strip()
    key_submitted = bool(raw_key) and not is_masked_key(raw_key, before_key)
    check_new = raw_key if key_submitted else ""
    if contains_secret(base_url, before_key, check_new) or contains_secret(model, before_key, check_new):
        return _err(400, "接口地址或模型 ID 不能包含密钥，请核对是否误粘贴")

    path = qwen_client.CONFIG_DIR / "settings.local.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig")) if path.is_file() else {}
        if not isinstance(data, dict):
            data = {}
        llm = data.setdefault("llm", {})
        if not isinstance(llm, dict):
            llm = {}
            data["llm"] = llm
        llm["base_url"] = base_url
        llm["model"] = model
        if key_submitted:
            llm["api_key"] = raw_key
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_suffix(".tmp")
        try:
            temp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)
        effective = qwen_client.load_config()
    except (OSError, ValueError, TypeError):
        return _err(500, "保存本地配置失败，请检查配置格式与目录写入权限")

    overridden: list[str] = []
    if str(effective.get("base_url") or "") != base_url:
        overridden.append("base_url")
    if str(effective.get("model") or "") != model:
        overridden.append("model")
    eff_key = str(effective.get("api_key") or "").strip()
    saved_key = str(llm.get("api_key") or "").strip()
    if (key_submitted and eff_key != raw_key) or (not key_submitted and eff_key != saved_key):
        overridden.append("api_key")

    return _json(200, {
        "base_url": scrub_secret(str(effective.get("base_url") or ""), eff_key),
        "model": scrub_secret(str(effective.get("model") or ""), eff_key),
        "api_key_set": bool(eff_key),
        "api_key_masked": mask_api_key(eff_key),
        "overridden": overridden,
    })
