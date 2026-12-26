"""Web 端交互式 AI 诊断追问助手 /api/chat* 路由处理函数。"""
from __future__ import annotations

from typing import Any

from ai import chat_service, qwen_client
from ai.qwen_client import AIError

from .routes import RouteResponse
from .serializer import scrub_secret
from .state import AppState

_MAX_QUESTION_LEN = 2000
_CLIENT_ERROR_PREFIXES = (
    "请先",
    "追问内容",
    "模型接口必须使用 HTTPS",
    "输入内容含敏感凭据",
)


def _json(status: int, payload: dict[str, Any]) -> RouteResponse:
    return RouteResponse(status=status, body=payload)


def _err(status: int, message: str) -> RouteResponse:
    return _json(status, {"error": message})


def handle_chat_history(state: AppState) -> RouteResponse:
    payload = state.get_latest_payload()
    cfg = qwen_client.load_config()
    secret = str(cfg.get("api_key") or "").strip()
    return _json(200, {
        "has_diagnosis": payload is not None,
        "api_key_set": bool(secret),
        "model": scrub_secret(str(cfg.get("model") or ""), secret),
        "messages": state.get_chat_history(),
    })


def handle_chat_ask(state: AppState, body: dict[str, Any]) -> RouteResponse:
    raw_question = body.get("question")
    if not isinstance(raw_question, str) or not raw_question.strip():
        return _err(400, "请输入追问内容")
    question = raw_question.strip()
    if len(question) > _MAX_QUESTION_LEN:
        return _err(400, f"追问内容不能超过 {_MAX_QUESTION_LEN} 字")

    mask_ip = bool(body.get("mask_ip", True))
    status_code, ctx = state.try_begin_chat()
    if status_code == "no_diag" or ctx is None:
        if status_code == "busy":
            return _err(409, "AI 助手正在处理上一条追问，请稍候重试")
        return _err(400, "请先执行一次诊断后再发起 AI 追问")

    diag_gen, chat_gen, payload, output_dir, history = ctx
    try:
        result = chat_service.ask_diagnosis_question(
            payload,
            question,
            history=history,
            output_dir=output_dir,
            mask_ip=mask_ip,
        )
    except AIError as exc:
        state.abort_chat()
        msg = str(exc) or "AI 追问请求失败"
        code = 400 if msg.startswith(_CLIENT_ERROR_PREFIXES) else 502
        return _err(code, msg)
    except Exception:
        state.abort_chat()
        return _err(502, "AI 助手服务暂时不可用，请稍后重试")

    stale, user_msg, assistant_msg = state.finish_chat(diag_gen, chat_gen, question, result)
    if stale or user_msg is None or assistant_msg is None:
        return _err(409, "诊断结果或会话已更新，本次追问已失效")

    secret = str(qwen_client.load_config().get("api_key") or "").strip()
    return _json(200, {
        "ok": True,
        "user_message": user_msg,
        "assistant_message": assistant_msg,
        "model": scrub_secret(result["model"], secret),
        "usage": result["usage"],
    })


def handle_chat_reset(state: AppState, _body: dict[str, Any]) -> RouteResponse:
    state.clear_chat_history()
    return _json(200, {"ok": True})
