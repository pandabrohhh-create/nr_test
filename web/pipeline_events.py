"""诊断 4 步结构化流水线状态追踪与事件快照构造（无头纯逻辑）。"""
from copy import deepcopy
from typing import Any


def init_pipeline_steps(mode: str = "mock") -> list[dict[str, Any]]:
    """初始化 4 个真实流水线阶段（解析 -> 归因 -> 推理 -> 核验）。"""
    is_ai = mode.replace("-", "_") == "api"
    return [
        {
            "index": 1,
            "key": "parse",
            "label": "解析",
            "verb": "正在解析多源日志",
            "status": "pending",
            "elapsed": None,
            "items": [],
        },
        {
            "index": 2,
            "key": "correlate",
            "label": "归因",
            "verb": "正在对齐跨网元证据",
            "status": "pending",
            "elapsed": None,
            "items": [],
        },
        {
            "index": 3,
            "key": "reason",
            "label": "推理",
            "verb": "AI 模型推理分析" if is_ai else "本地规则引擎推理",
            "status": "pending",
            "elapsed": None,
            "items": [],
        },
        {
            "index": 4,
            "key": "verify",
            "label": "核验",
            "verb": "正在核验门禁并生成报告",
            "status": "pending",
            "elapsed": None,
            "items": [],
        },
    ]


def apply_pipeline_event(
    steps: list[dict[str, Any]],
    event: dict[str, Any],
) -> tuple[int, str, int, list[dict[str, Any]]]:
    """将 cli.run_pipeline 的单条进度事件合入 4 步状态并返回深拷贝快照。"""
    pct = max(0, min(100, int(event.get("pct", 0))))
    step_index = max(1, min(4, int(event.get("step_index", 1))))
    target = steps[step_index - 1]
    if event.get("step_verb"):
        target["verb"] = str(event["step_verb"])
    if event.get("step_label"):
        target["label"] = str(event["step_label"])
    if event.get("step_status") in ("running", "done"):
        target["status"] = str(event["step_status"])
    if event.get("step_elapsed") is not None:
        target["elapsed"] = round(float(event["step_elapsed"]), 2)

    item = event.get("item")
    msg = str(target["verb"])
    if isinstance(item, dict) and item.get("id"):
        clean = {
            "id": str(item["id"]),
            "icon": str(item.get("icon") or "check"),
            "text": str(item.get("text") or ""),
            "value": str(item.get("value") or ""),
            "status": str(item.get("status") or "done"),
        }
        items = target["items"]
        for idx, existing in enumerate(items):
            if existing["id"] == clean["id"]:
                items[idx] = clean
                break
        else:
            items.append(clean)
        if clean["text"]:
            msg = f"{target['verb']} · {clean['text']}"

    return pct, msg, step_index, deepcopy(steps)
