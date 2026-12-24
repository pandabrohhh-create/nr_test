"""
ui/access_analysis_window.py —— 接入流程分析独立结果窗口（v8）

v8 重设计：
- 顶部三段概览栏（无横滚 Canvas）：接入概览 / 失败构成 / 业务面
- 主内容：垂直分栏（56% 主表 + 44% 详情），移除双层 Notebook
- 筛选芯片：全部 / 失败 / 成功 / 未分类 / 重建立
- 行级颜色：只给"结果"单元格着色，不全行变色
- 重建立事件：通过筛选切换主表内容，不占独立 Tab
- 响应式：窗口 < 1050px 概览栏自动折行
"""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Callable

try:
    from access_analysis.models import (
        AnalysisReport, AccessAttempt, RadioRecoveryEvent,
        AttemptOutcome, RecoveryOutcome, FlowType,
        Diagnosis, StageResult, PduSessionStatus,
    )
except ImportError:
    from ..access_analysis.models import (
        AnalysisReport, AccessAttempt, RadioRecoveryEvent,
        AttemptOutcome, RecoveryOutcome, FlowType,
        Diagnosis, StageResult, PduSessionStatus,
    )


# ═══════════════════════════════════════════════════════════════════
# v8 配色方案
# ═══════════════════════════════════════════════════════════════════

CLR = {
    "bg": "#F6F7F9",
    "surface": "#ffffff",
    "text": "#1e293b",
    "text_sec": "#64748b",
    "text_light": "#94a3b8",
    "border": "#D9DEE7",
    "entry_bg": "#f8fafc",
    "success": "#10b981",
    "success_light": "#d1fae5",
    "fail": "#ef4444",
    "fail_light": "#fee2e2",
    "warn": "#f59e0b",
    "warn_light": "#fef3c7",
    "info": "#3b82f6",
    "info_light": "#dbeafe",
    "terminated": "#8B5CF6",
    "terminated_light": "#EDE9FE",
    "unknown_light": "#f3f4f6",
    # v8: 深青色作为分析主色，替换原有的紫蓝色
    "accent": "#0F766E",
    "accent_hover": "#115E59",
    "accent_light": "#CCFBF1",
    "accent_focus": "#99F6E4",
    "accent_disabled_bg": "#CCFBF1",
    "accent_disabled_fg": "#64748B",
    # 阶段状态色
    "stage_complete": "#10b981",
    "stage_complete_light": "#d1fae5",
    "stage_in_progress": "#3b82f6",
    "stage_in_progress_light": "#dbeafe",
    "stage_not_reached": "#9ca3af",
    "stage_not_reached_light": "#f3f4f6",
    "stage_failed": "#ef4444",
    "stage_failed_light": "#fee2e2",
    "stage_not_observable": "#d97706",
    "stage_not_observable_light": "#fef3c7",
}


# ═══════════════════════════════════════════════════════════════════
# v11: 列筛选状态
# ═══════════════════════════════════════════════════════════════════

from dataclasses import dataclass


@dataclass(frozen=True)
class ColumnFilterState:
    """不可变列筛选状态 —— None 表示该列不筛选，frozenset 为空表示筛掉一切。"""
    failure_categories: frozenset | None = None
    stages: frozenset | None = None
    pdu_statuses: frozenset | None = None


# ═══════════════════════════════════════════════════════════════════
# 标签
# ═══════════════════════════════════════════════════════════════════

_FLOW_TYPE_LABELS: dict[str, str] = {
    "initial_registration": "初始注册",
    "service_request": "Service Request",
    "unclassified_access": "未分类接入",
    "rrc_establishment": "RRC 建链",
}

_OUTCOME_LABELS: dict[str, str] = {
    "success": "成功",
    "explicit_failure": "失败",
    "timeout_failure": "超时",
    "incomplete_capture": "不完整",
    "unknown": "未知",
    "ue_terminated": "终端主动终止",
}

_RESULT_LABELS: dict[str, str] = {
    "success": "成功",
    "failure": "失败",
    "unclassified": "未分类",
}

_FAILURE_CATEGORY_LABELS: dict[str, str] = {
    "reject": "拒绝",
    "timeout": "超时",
    "ue_terminated": "终端中止",
    "protocol": "协议失败",
    "capture_incomplete": "抓包不完整",
    "other": "其他",
}

_STAGE_STATUS_LABELS: dict[str, str] = {
    "complete": "✓ 已完成",
    "in_progress": "进行中",
    "not_reached": "未到达",
    "not_appeared": "未出现",
    "failed": "失败",
    "not_observable": "不可观测",
}

_RECOVERY_OUTCOME_LABELS: dict[str, str] = {
    "success": "重建立成功",
    "explicit_failure": "重建立失败",
    "incomplete": "重建立未完成",
}

_PDU_STATUS_LABELS: dict[str, str] = {
    "not_observed": "未建立 PDU",
    "in_progress": "PDU 未完成",
    "established": "PDU 已建立",
    "rejected": "PDU 被拒绝",
}

# v13: 资源状态标签
_PDU_RESOURCE_LABELS: dict[str, str] = {
    "confirmed": "承载资源已确认",
    "in_progress": "承载资源未完成",
    "not_observed": "",
}

_STAGE_CN: dict[str, str] = {
    "rrc_setup": "RRC 建链",
    "registration_upload": "注册请求上送",
    "identity_identification": "身份识别",
    "authentication": "鉴权",
    "security_mode": "安全模式保护",
    "context_setup": "接入上下文建立",
    "registration_confirm": "注册确认",
    "service_request_upload": "Service Request 上送",
    "context_recovery": "上下文恢复",
    "radio_config_complete": "无线配置完成",
    "rrc_reestablishment": "RRC 重建",
}

# 筛选选项
_FILTER_OPTIONS = ["全部", "失败", "成功", "未分类", "重建立"]


class AccessAnalysisWindow(tk.Toplevel):
    """接入流程分析独立结果窗口（v8 重设计）。"""

    def __init__(self, master, report: AnalysisReport,
                 on_jump_to_frame: Callable[[int], None] | None = None,
                 on_filter_attempt: Callable[[str], None] | None = None,
                 on_filter_crnti: Callable[[str], None] | None = None,
                 on_filter_imsi: Callable[[str], None] | None = None):
        super().__init__(master)
        self.report = report
        self._on_jump = on_jump_to_frame
        self._on_filter_attempt = on_filter_attempt
        self._on_filter_crnti = on_filter_crnti
        self._on_filter_imsi = on_filter_imsi
        self._active_filter = "全部"  # v8: 当前筛选状态
        self._column_filter = ColumnFilterState()  # v11: 列筛选状态

        self.title("接入流程分析")
        self.geometry("1200x900")
        self.minsize(900, 700)

        # 背景色
        self.configure(bg=CLR["bg"])

        self._build_ui()
        self._populate()

        # v11: 默认最大化（只执行一次）
        self.after_idle(self._maximize_window)

    def _maximize_window(self):
        """最大化窗口，保留标题栏和控制按钮。"""
        try:
            self.state("zoomed")
        except Exception:
            # 回退：设为屏幕工作区大小
            try:
                w = self.winfo_screenwidth()
                h = self.winfo_screenheight()
                self.geometry(f"{int(w*0.9)}x{int(h*0.9)}+{int(w*0.05)}+{int(h*0.05)}")
            except Exception:
                pass

    # ── v8: 构建 UI ──────────────────────────────────────────

    def _build_ui(self):
        """v9 新布局：高对比指标带 → 主表 + 筛选 → 详情分栏。"""
        # ── 顶部指标带（v9: 单条高对比、固定高度，白底单框）──
        self._overview_frame = tk.Frame(self, bg="#ffffff",
                                        highlightbackground="#D7DCE5",
                                        highlightthickness=1)
        self._overview_frame.pack(fill="x", padx=12, pady=(10, 6))

        # 内边距容器
        inner = tk.Frame(self._overview_frame, bg="#ffffff")
        inner.pack(fill="x", padx=14, pady=10)

        # ── 行 1：核心四指标 ──
        self._ov_row1 = tk.Frame(inner, bg="#ffffff")
        self._ov_row1.pack(fill="x")

        # KPI 辅助方法
        def _make_kpi(parent, title, value_color="#1e293b"):
            """创建单个 KPI 单元格：标题在上，大数值在下。"""
            cell = tk.Frame(parent, bg="#ffffff")
            lbl_title = tk.Label(cell, text=title,
                                font=("Microsoft YaHei UI", 9),
                                fg="#64748b", bg="#ffffff", anchor="w")
            lbl_title.pack(fill="x")
            lbl_val = tk.Label(cell, text="—",
                              font=("Microsoft YaHei UI", 22, "bold"),
                              fg=value_color, bg="#ffffff", anchor="w")
            lbl_val.pack(fill="x")
            return cell, lbl_title, lbl_val

        # 接入总数
        self._kpi_total_cell, _, self._kpi_total_val = _make_kpi(
            self._ov_row1, "接入总数", "#1e40af")
        self._kpi_total_cell.pack(side="left", padx=(0, 0))

        # 分隔
        self._ov_sep1 = tk.Frame(self._ov_row1, bg="#E5E7EB", width=1)
        self._ov_sep1.pack(side="left", fill="y", padx=14)

        # 成功
        self._kpi_success_cell, _, self._kpi_success_val = _make_kpi(
            self._ov_row1, "成功", "#16a34a")
        self._kpi_success_cell.pack(side="left")

        # 分隔
        self._ov_sep2 = tk.Frame(self._ov_row1, bg="#E5E7EB", width=1)
        self._ov_sep2.pack(side="left", fill="y", padx=14)

        # 失败
        self._kpi_fail_cell, _, self._kpi_fail_val = _make_kpi(
            self._ov_row1, "失败", "#dc2626")
        self._kpi_fail_cell.pack(side="left")

        # 分隔
        self._ov_sep3 = tk.Frame(self._ov_row1, bg="#E5E7EB", width=1)
        self._ov_sep3.pack(side="left", fill="y", padx=14)

        # 接入成功率（宽度 1.35x，字号不超 30px）
        rate_cell = tk.Frame(self._ov_row1, bg="#ffffff")
        tk.Label(rate_cell, text="接入成功率",
                font=("Microsoft YaHei UI", 9),
                fg="#64748b", bg="#ffffff", anchor="w").pack(fill="x")
        self._kpi_rate_val = tk.Label(rate_cell, text="—",
                                       font=("Microsoft YaHei UI", 26, "bold"),
                                       fg="#16a34a", bg="#ffffff", anchor="w")
        self._kpi_rate_val.pack(fill="x")
        rate_cell.pack(side="left")

        # 分隔
        self._ov_sep4 = tk.Frame(self._ov_row1, bg="#E5E7EB", width=1)
        self._ov_sep4.pack(side="left", fill="y", padx=14)

        # ── 失败构成（紧凑横排）──
        self._ov_failure_cell = tk.Frame(self._ov_row1, bg="#ffffff")
        tk.Label(self._ov_failure_cell, text="失败构成",
                font=("Microsoft YaHei UI", 9),
                fg="#64748b", bg="#ffffff", anchor="w").pack(fill="x")
        self._ov_failure_strip = tk.Frame(self._ov_failure_cell, bg="#ffffff")
        self._ov_failure_strip.pack(fill="x")
        # 为每个失败类别创建标签槽位
        self._failure_labels: dict[str, tk.Label] = {}
        failure_cats = [
            ("reject", "拒绝", "#dc2626"),
            ("timeout", "超时", "#b45309"),
            ("ue_terminated", "终端中止", "#7c3aed"),
            ("protocol", "协议失败", "#dc2626"),
            ("other", "其他", "#374151"),
            ("unclassified", "未分类", "#374151"),
        ]
        for cat_key, cat_label, cat_color in failure_cats:
            lbl = tk.Label(self._ov_failure_strip, text=f"{cat_label} 0",
                          font=("Microsoft YaHei UI", 10, "bold"),
                          fg="#9ca3af", bg="#ffffff")
            lbl.pack(side="left", padx=(0, 12))
            self._failure_labels[cat_key] = lbl
        self._ov_failure_cell.pack(side="left")

        # 分隔
        self._ov_sep5 = tk.Frame(self._ov_row1, bg="#E5E7EB", width=1)
        self._ov_sep5.pack(side="left", fill="y", padx=14)

        # ── 业务面 ──
        self._ov_biz_cell = tk.Frame(self._ov_row1, bg="#ffffff")
        tk.Label(self._ov_biz_cell, text="业务面",
                font=("Microsoft YaHei UI", 9),
                fg="#64748b", bg="#ffffff", anchor="w").pack(fill="x")
        self._ov_pdu_rate_val = tk.Label(self._ov_biz_cell, text="PDU 成功率 —",
                                    font=("Microsoft YaHei UI", 11, "bold"),
                                    fg="#1e293b", bg="#ffffff", anchor="w")
        self._ov_pdu_rate_val.pack(fill="x")
        self._ov_recovery_val = tk.Label(self._ov_biz_cell, text="重建立失败 —（不计入接入统计）",
                                    font=("Microsoft YaHei UI", 10),
                                    fg="#1e293b", bg="#ffffff", anchor="w")
        self._ov_recovery_val.pack(fill="x")
        self._ov_biz_cell.pack(side="left")

        # ── v9: 行 2（窄窗口换行用）──
        self._ov_row2 = tk.Frame(inner, bg="#ffffff")

        # 响应式断点
        self.bind("<Configure>", self._on_resize, add="+")

        # ── 分隔线 ──
        ttk.Separator(self, orient="horizontal").pack(fill="x", padx=10, pady=2)

        # ── 筛选栏 ──
        filter_bar = ttk.Frame(self)
        filter_bar.pack(fill="x", padx=12, pady=(4, 0))

        ttk.Label(filter_bar, text="筛选：",
                 font=("Microsoft YaHei UI", 10),
                 foreground=CLR["text_sec"]).pack(side="left", padx=(0, 6))

        self._filter_var = tk.StringVar(value="全部")
        self._filter_buttons: dict[str, ttk.Button] = {}
        for label in _FILTER_OPTIONS:
            btn = ttk.Button(filter_bar, text=label,
                            command=lambda l=label: self._on_filter_change(l))
            btn.pack(side="left", padx=1)
            self._filter_buttons[label] = btn
        self._update_filter_button_styles()
        if self._on_filter_attempt is not None:
            self._filter_attempt_btn = ttk.Button(
                filter_bar, text="只看此尝试关联帧", command=self._on_filter_selected_attempt)
            self._filter_attempt_btn.pack(side="left", padx=(10, 0))
        if self._on_filter_crnti is not None:
            self._filter_crnti_btn = ttk.Button(
                filter_bar, text="只看此 C-RNTI", command=self._on_filter_selected_crnti)
            self._filter_crnti_btn.pack(side="left", padx=(4, 0))
        if self._on_filter_imsi is not None:
            self._filter_imsi_btn = ttk.Button(
                filter_bar, text="只看此 IMSI", command=self._on_filter_selected_imsi)
            self._filter_imsi_btn.pack(side="left", padx=(4, 0))

        # ── v11: 列筛选清除按钮（右侧）──
        self._col_filter_info_frame = tk.Frame(filter_bar, bg=CLR["bg"])
        self._col_filter_info_frame.pack(side="right", padx=(8, 0))
        self._col_filter_count_var = tk.StringVar(value="")
        self._col_filter_count_lbl = tk.Label(
            self._col_filter_info_frame,
            textvariable=self._col_filter_count_var,
            font=("Microsoft YaHei UI", 9),
            fg=CLR["accent"], bg=CLR["bg"], anchor="e")
        self._clear_col_filter_btn = tk.Button(
            self._col_filter_info_frame,
            text="✕ 清除列筛选",
            font=("Microsoft YaHei UI", 8),
            fg="#64748b", bg=CLR["bg"],
            bd=0, cursor="hand2",
            activeforeground=CLR["accent"],
            activebackground=CLR["accent_light"],
            command=self._clear_all_column_filters)
        # 初始隐藏，有列筛选时显示
        self._col_filter_count_lbl.pack_forget()
        self._clear_col_filter_btn.pack_forget()

        # ── 垂直分栏容器 ──
        paned = ttk.PanedWindow(self, orient="vertical")
        paned.pack(fill="both", expand=True, padx=10, pady=(4, 10))

        # ── 上半区：主表（默认 ~56%）──
        self._table_frame = ttk.Frame(paned)
        paned.add(self._table_frame, weight=56)

        # 接入尝试表
        self._build_access_tree(self._table_frame)
        # 重建立表（初始隐藏）
        self._build_recovery_tree(self._table_frame)

        # ── 下半区：详情分栏（默认 ~44%）──
        detail_frame = ttk.Frame(paned)
        paned.add(detail_frame, weight=44)

        # 左右分栏
        detail_paned = ttk.PanedWindow(detail_frame, orient="horizontal")
        detail_paned.pack(fill="both", expand=True)

        # 左：阶段检查
        stage_frame = ttk.Frame(detail_paned)
        detail_paned.add(stage_frame, weight=50)
        self._build_stage_tree(stage_frame)

        # 右：诊断依据
        diag_frame = ttk.Frame(detail_paned)
        detail_paned.add(diag_frame, weight=50)
        self._build_diag_text(diag_frame)

        # ── 底部状态栏 ──
        self._status_var = tk.StringVar(value="")
        status_bar = ttk.Label(self, textvariable=self._status_var,
                               font=("Microsoft YaHei UI", 9),
                               foreground=CLR["text_sec"],
                               anchor="w", padding=(10, 2),
                               background=CLR["bg"])
        status_bar.pack(fill="x", side="bottom")

    # ── v9: 响应式指标带 ─────────────────────────────────────

    def _on_resize(self, event):
        """窗口宽度 < 1000px 时，失败构成和业务面折行到第二行。"""
        if event.widget is not self:
            return
        width = event.width
        if width < 1000:
            self._apply_narrow_layout()
        else:
            self._apply_wide_layout()

    def _apply_narrow_layout(self):
        """窄屏：核心四指标在行 1，失败构成+业务面在行 2。"""
        # 隐藏行 1 中的失败构成和业务面
        self._ov_sep4.pack_forget()
        self._ov_sep5.pack_forget()
        if hasattr(self, '_ov_failure_cell'):
            self._ov_failure_cell.pack_forget()
        if hasattr(self, '_ov_biz_cell'):
            self._ov_biz_cell.pack_forget()
        if not self._ov_row2.winfo_ismapped():
            self._ov_row2.pack(fill="x", pady=(8, 0))
        self._rebuild_row2()

    def _apply_wide_layout(self):
        """宽屏：所有信息在行 1。"""
        if self._ov_row2.winfo_ismapped():
            self._ov_row2.pack_forget()
        # 恢复行 1 中的失败构成和业务面
        if hasattr(self, '_ov_sep4') and not self._ov_sep4.winfo_ismapped():
            self._ov_sep4.pack(side="left", fill="y", padx=14,
                              before=self._kpi_rate_val.master)
        if hasattr(self, '_ov_failure_cell') and not self._ov_failure_cell.winfo_ismapped():
            self._ov_failure_cell.pack(side="left", after=self._ov_sep4)
        if hasattr(self, '_ov_sep5') and not self._ov_sep5.winfo_ismapped():
            self._ov_sep5.pack(side="left", fill="y", padx=14,
                              after=self._ov_failure_cell)
        if hasattr(self, '_ov_biz_cell') and not self._ov_biz_cell.winfo_ismapped():
            self._ov_biz_cell.pack(side="left", after=self._ov_sep5)
        # 恢复分隔线
        children = list(self._ov_row1.winfo_children())
        # sep4: 在 kpi_rate_cell 之后
        try:
            rate_idx = children.index(self._kpi_rate_val.master)
            sep4_idx = children.index(self._ov_sep4)
            if sep4_idx != rate_idx + 1:
                self._ov_sep4.pack_forget()
                self._ov_sep4.pack(side="left", fill="y", padx=14,
                                  before=children[rate_idx + 1])
        except (ValueError, IndexError):
            pass

    def _rebuild_row2(self):
        """在 row2 中构建窄屏版本的失败构成和业务面。"""
        for w in self._ov_row2.winfo_children():
            w.destroy()
        r = self.report
        failure_items = [
            ("拒绝", r.failure_reject_count, "#dc2626"),
            ("超时", r.failure_timeout_count, "#b45309"),
            ("终端中止", r.failure_terminated_count, "#7c3aed"),
            ("协议失败", r.failure_protocol_count, "#dc2626"),
            ("其他", r.failure_other_count, "#374151"),
            ("未分类", r.unclassified_count, "#374151"),
        ]
        fc_frame = tk.Frame(self._ov_row2, bg="#ffffff")
        fc_frame.pack(side="left")
        tk.Label(fc_frame, text="失败构成",
                font=("Microsoft YaHei UI", 9),
                fg="#64748b", bg="#ffffff").pack(anchor="w")
        fc_strip = tk.Frame(fc_frame, bg="#ffffff")
        fc_strip.pack(fill="x")
        for cat_label, count, color in failure_items:
            fg = color if count > 0 else "#9ca3af"
            tk.Label(fc_strip, text=f"{cat_label} {count}",
                    font=("Microsoft YaHei UI", 10, "bold"),
                    fg=fg, bg="#ffffff").pack(side="left", padx=(0, 10))

        biz_frame = tk.Frame(self._ov_row2, bg="#ffffff")
        biz_frame.pack(side="left", padx=(20, 0))
        tk.Label(biz_frame, text="业务面",
                font=("Microsoft YaHei UI", 9),
                fg="#64748b", bg="#ffffff").pack(anchor="w")
        pdu_text = self._ov_pdu_rate_val.cget("text")
        recovery_text = self._ov_recovery_val.cget("text")
        tk.Label(biz_frame, text=pdu_text,
                font=("Microsoft YaHei UI", 10, "bold"),
                fg="#1e293b", bg="#ffffff").pack(anchor="w")
        tk.Label(biz_frame, text=recovery_text,
                font=("Microsoft YaHei UI", 9),
                fg="#1e293b", bg="#ffffff").pack(anchor="w")

    # ── 构建各组件 ──────────────────────────────────────────

    def _build_access_tree(self, parent):
        """构建接入尝试 Treeview（v11: 列筛选入口在表头）。"""
        list_frame = ttk.Frame(parent, padding=2)
        list_frame.pack(fill="both", expand=True)

        columns = ("attempt_id", "c_rnti", "imsi", "flow_type", "start_frame", "end_frame",
                   "result", "failure_category", "failed_stage", "pdu_status", "reason")
        self._access_tree = ttk.Treeview(list_frame, columns=columns,
                                          show="headings", selectmode="extended")

        # v11: 可筛选列的索引映射
        self._filterable_columns = {
            "failure_category": {"col_id": f"#{columns.index('failure_category') + 1}", "label": "失败类别 ▾", "cn": "失败类别"},
            "failed_stage": {"col_id": f"#{columns.index('failed_stage') + 1}", "label": "阶段 ▾", "cn": "阶段"},
            "pdu_status": {"col_id": f"#{columns.index('pdu_status') + 1}", "label": "PDU 状态 ▾", "cn": "PDU 状态"},
        }

        col_labels = {
            "attempt_id": "尝试", "c_rnti": "C-RNTI", "imsi": "IMSI",
            "flow_type": "类型", "start_frame": "起始帧",
            "end_frame": "结束帧", "result": "结果", "failure_category": "失败类别 ▾",
            "failed_stage": "阶段 ▾", "pdu_status": "PDU 状态 ▾",
            "reason": "主要原因",
        }
        col_widths = {
            "attempt_id": 55, "c_rnti": 70, "imsi": 135,
            "flow_type": 80, "start_frame": 65, "end_frame": 65,
            "result": 50, "failure_category": 95, "failed_stage": 110, "pdu_status": 100,
            "reason": 220,
        }
        for col in columns:
            self._access_tree.heading(col, text=col_labels.get(col, col))
            self._access_tree.column(col, width=col_widths.get(col, 80),
                                      minwidth=45, anchor="w")

        ys = ttk.Scrollbar(list_frame, orient="vertical",
                           command=self._access_tree.yview)
        xs = ttk.Scrollbar(list_frame, orient="horizontal",
                           command=self._access_tree.xview)
        self._access_tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        self._access_tree.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        xs.grid(row=1, column=0, sticky="ew")
        list_frame.grid_rowconfigure(0, weight=1)
        list_frame.grid_columnconfigure(0, weight=1)

        self._access_tree.bind("<<TreeviewSelect>>", self._on_access_select)
        self._access_tree.bind("<Double-1>", self._on_access_double_click)
        # v11: 表头点击 → 列筛选菜单
        self._access_tree.bind("<Button-1>", self._on_access_header_click, add="+")
        self._bind_treeview_menu(self._access_tree, has_frame=True)
        self._bind_shift_scroll(self._access_tree)

    # ── v11: 列筛选菜单 ─────────────────────────────────────

    def _on_access_header_click(self, event):
        """检测表头点击：若命中可筛选列则弹出筛选菜单。"""
        region = self._access_tree.identify_region(event.x, event.y)
        if region != "heading":
            return
        col_id = self._access_tree.identify_column(event.x)
        # 查找是否为可筛选列
        col_key = None
        for key, info in self._filterable_columns.items():
            if info["col_id"] == col_id:
                col_key = key
                break
        if col_key is None:
            return
        self._show_column_filter_menu(col_key, event)

    def _get_column_filter_values(self, col_key: str) -> list[tuple[str, str, int]]:
        """获取某列的所有可能值及其在全量数据中的计数。
        返回 [(value, display_label, count), ...]，按计数降序排列。
        """
        counts: dict[str, int] = {}
        for a in self.report.access_attempts:
            if col_key == "failure_category":
                val = a.failure_category or "__none__"
            elif col_key == "failed_stage":
                val = a.current_or_failed_stage or "__none__"
            elif col_key == "pdu_status":
                if a.pdu_session:
                    val = a.pdu_session.status.value
                else:
                    val = "__none__"
            else:
                continue
            counts[val] = counts.get(val, 0) + 1

        # 转换为 (value, display_label, count)
        result: list[tuple[str, str, int]] = []
        for val, count in sorted(counts.items(), key=lambda x: -x[1]):
            if val == "__none__":
                display = "—"
            elif col_key == "failure_category":
                display = _FAILURE_CATEGORY_LABELS.get(val, val)
            elif col_key == "failed_stage":
                display = _STAGE_CN.get(val, val)
            elif col_key == "pdu_status":
                display = _PDU_STATUS_LABELS.get(val, val)
            else:
                display = val
            result.append((val, display, count))
        return result

    def _get_column_filter_current(self, col_key: str) -> frozenset | None:
        """获取某列当前的筛选值集合。"""
        cf = self._column_filter
        if col_key == "failure_category":
            return cf.failure_categories
        elif col_key == "failed_stage":
            return cf.stages
        elif col_key == "pdu_status":
            return cf.pdu_statuses
        return None

    def _show_column_filter_menu(self, col_key: str, event):
        """构建并弹出列筛选菜单（锚定在表头）。

        使用 BooleanVar 正确驱动 checkbutton 勾选状态，
        避免依赖 label 前缀模拟勾选。
        """
        values = self._get_column_filter_values(col_key)
        current = self._get_column_filter_current(col_key)
        info = self._filterable_columns[col_key]

        menu = tk.Menu(self, tearoff=0)

        # 保存变量引用防止被 GC
        self._menu_check_vars: dict[str, tk.BooleanVar] = {}

        # ── "全选" ──
        all_vals = frozenset(v for v, _, _ in values)
        all_selected = (current is None or current == all_vals)
        all_var = tk.BooleanVar(value=all_selected)
        self._menu_check_vars["__all__"] = all_var
        menu.add_checkbutton(
            label="全选",
            variable=all_var,
            command=lambda: self._set_column_filter_all(
                col_key, all_vals, all_var.get()),
        )

        menu.add_separator()

        # ── 各值 ──
        for val, display, count in values:
            is_checked = (current is None) or (val in current)
            var = tk.BooleanVar(value=is_checked)
            self._menu_check_vars[val] = var
            menu.add_checkbutton(
                label=f"{display} ({count})",
                variable=var,
                command=lambda v=val: self._toggle_column_filter_value(col_key, v),
            )

        menu.add_separator()
        menu.add_command(
            label="清除此列筛选",
            command=lambda: self._clear_column_filter(col_key),
        )

        # 在表头下方弹出
        menu.post(event.x_root, event.y_root)

    def _set_column_filter_all(self, col_key: str, all_vals: frozenset, select_all: bool):
        """全选/取消全选某一列。"""
        cf = self._column_filter
        if select_all:
            # 全选 = 清除筛选（设为 None）
            new_val = None
        else:
            # 取消全选 = 空集（不显示任何行）
            new_val = frozenset()
        self._update_column_filter(col_key, new_val)

    def _toggle_column_filter_value(self, col_key: str, value: str):
        """切换某列中单个值的选中状态。"""
        current = self._get_column_filter_current(col_key)
        all_vals = frozenset(v for v, _, _ in self._get_column_filter_values(col_key))

        if current is None:
            # 当前全选 → 只保留当前值
            new_set = frozenset([value])
        else:
            if value in current:
                new_set = current - {value}
            else:
                new_set = current | {value}
            # 如果全选了，转为 None
            if new_set == all_vals:
                new_set = None  # type: ignore[assignment]

        self._update_column_filter(col_key, new_set)

    def _update_column_filter(self, col_key: str, new_val: frozenset | None):
        """更新列筛选状态并刷新显示。"""
        cf = self._column_filter
        if col_key == "failure_category":
            self._column_filter = ColumnFilterState(
                failure_categories=new_val,
                stages=cf.stages,
                pdu_statuses=cf.pdu_statuses,
            )
        elif col_key == "failed_stage":
            self._column_filter = ColumnFilterState(
                failure_categories=cf.failure_categories,
                stages=new_val,
                pdu_statuses=cf.pdu_statuses,
            )
        elif col_key == "pdu_status":
            self._column_filter = ColumnFilterState(
                failure_categories=cf.failure_categories,
                stages=cf.stages,
                pdu_statuses=new_val,
            )
        self._update_column_filter_indicators()
        self._apply_filter()

    def _clear_column_filter(self, col_key: str):
        """清除某一列的筛选（设为 None）。"""
        self._update_column_filter(col_key, None)

    def _clear_all_column_filters(self):
        """清除所有列筛选。"""
        self._column_filter = ColumnFilterState()
        self._update_column_filter_indicators()
        self._apply_filter()

    def _has_active_column_filter(self) -> bool:
        """是否有任何列筛选处于激活状态。"""
        cf = self._column_filter
        return (cf.failure_categories is not None or
                cf.stages is not None or
                cf.pdu_statuses is not None)

    def _update_column_filter_indicators(self):
        """更新表头筛选指示器和清除按钮：▾（无筛选）/ ▾•（有筛选）。"""
        cf = self._column_filter
        col_states = {
            "failure_category": cf.failure_categories,
            "failed_stage": cf.stages,
            "pdu_status": cf.pdu_statuses,
        }
        for col_key, info in self._filterable_columns.items():
            active = col_states.get(col_key) is not None
            suffix = " ▾•" if active else " ▾"
            self._access_tree.heading(
                col_key,
                text=info["cn"] + suffix,
            )

        # ── v11: 更新清除按钮与计数 ──
        if self._has_active_column_filter():
            # 计算激活的筛选列数
            active_count = sum(1 for v in col_states.values() if v is not None)
            self._col_filter_count_var.set(f"已筛选 {active_count} 列")
            if not self._col_filter_count_lbl.winfo_ismapped():
                self._col_filter_count_lbl.pack(side="left", padx=(0, 4))
            if not self._clear_col_filter_btn.winfo_ismapped():
                self._clear_col_filter_btn.pack(side="left")
        else:
            self._col_filter_count_var.set("")
            self._col_filter_count_lbl.pack_forget()
            self._clear_col_filter_btn.pack_forget()

    def _hide_column_filter_indicators(self):
        """隐藏列筛选指示器（重建立模式使用）。"""
        self._col_filter_count_lbl.pack_forget()
        self._clear_col_filter_btn.pack_forget()

    def _build_recovery_tree(self, parent):
        """构建重建立事件 Treeview（初始隐藏）。"""
        list_frame = ttk.Frame(parent, padding=2)

        columns = ("event_id", "start_frame", "end_frame", "outcome", "description")
        self._recovery_tree = ttk.Treeview(list_frame, columns=columns,
                                            show="headings", selectmode="extended")

        col_labels = {
            "event_id": "事件", "start_frame": "起始帧", "end_frame": "结束帧",
            "outcome": "结果", "description": "描述",
        }
        col_widths = {
            "event_id": 55, "start_frame": 70, "end_frame": 70,
            "outcome": 80, "description": 400,
        }
        for col in columns:
            self._recovery_tree.heading(col, text=col_labels.get(col, col))
            self._recovery_tree.column(col, width=col_widths.get(col, 80),
                                        minwidth=45, anchor="w")

        ys = ttk.Scrollbar(list_frame, orient="vertical",
                           command=self._recovery_tree.yview)
        xs = ttk.Scrollbar(list_frame, orient="horizontal",
                           command=self._recovery_tree.xview)
        self._recovery_tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        self._recovery_tree.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        xs.grid(row=1, column=0, sticky="ew")
        list_frame.grid_rowconfigure(0, weight=1)
        list_frame.grid_columnconfigure(0, weight=1)

        self._recovery_tree.bind("<<TreeviewSelect>>", self._on_recovery_select)
        self._recovery_tree.bind("<Double-1>", self._on_recovery_double_click)
        self._bind_treeview_menu(self._recovery_tree, has_frame=True)
        self._bind_shift_scroll(self._recovery_tree)

    def _build_stage_tree(self, parent):
        """构建阶段检查 Treeview。"""
        stage_grid = ttk.Frame(parent)
        stage_grid.pack(fill="both", expand=True)

        # 标题（使用 grid 而非 pack，避免与 tree 的 grid 冲突）
        ttk.Label(stage_grid, text="阶段检查",
                 font=("Microsoft YaHei UI", 10, "bold"),
                 foreground=CLR["text"],
                 background=CLR["surface"]).grid(
                 row=0, column=0, columnspan=2, sticky="w", padx=4, pady=(2, 4))

        self._stage_tree = ttk.Treeview(stage_grid,
                                         columns=("stage", "status", "evidence",
                                                  "waiting", "notes"),
                                         show="headings", selectmode="extended")
        self._stage_tree.heading("stage", text="阶段")
        self._stage_tree.heading("status", text="状态")
        self._stage_tree.heading("evidence", text="证据帧")
        self._stage_tree.heading("waiting", text="当前等待/缺失消息")
        self._stage_tree.heading("notes", text="说明")
        self._stage_tree.column("stage", width=130, stretch=False)
        self._stage_tree.column("status", width=100, stretch=False)
        self._stage_tree.column("evidence", width=120, stretch=False)
        self._stage_tree.column("waiting", width=180, stretch=False)
        self._stage_tree.column("notes", width=180, stretch=False)

        ys = ttk.Scrollbar(stage_grid, orient="vertical",
                           command=self._stage_tree.yview)
        xs = ttk.Scrollbar(stage_grid, orient="horizontal",
                           command=self._stage_tree.xview)
        self._stage_tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        self._stage_tree.grid(row=1, column=0, sticky="nsew")
        ys.grid(row=1, column=1, sticky="ns")
        xs.grid(row=2, column=0, sticky="ew")
        stage_grid.grid_rowconfigure(1, weight=1)
        stage_grid.grid_columnconfigure(0, weight=1)

        self._bind_treeview_menu(self._stage_tree, has_frame=False)
        self._bind_shift_scroll(self._stage_tree)

    def _build_diag_text(self, parent):
        """构建诊断依据 Text（只读可选）。"""
        diag_frame = ttk.Frame(parent)
        diag_frame.pack(fill="both", expand=True)

        # 标题
        ttk.Label(diag_frame, text="诊断依据",
                 font=("Microsoft YaHei UI", 10, "bold"),
                 foreground=CLR["text"],
                 background=CLR["surface"]).pack(anchor="w", padx=4, pady=(2, 4))

        text_frame = ttk.Frame(diag_frame)
        text_frame.pack(fill="both", expand=True)

        self._diag_text = tk.Text(text_frame, wrap="word",
                                   font=("Microsoft YaHei UI", 10),
                                   bg=CLR["surface"], fg=CLR["text"],
                                   borderwidth=1, padx=10, pady=8,
                                   cursor="xterm",
                                   state="disabled",
                                   takefocus=True,
                                   relief="solid")
        scroll = ttk.Scrollbar(text_frame, orient="vertical",
                               command=self._diag_text.yview)
        self._diag_text.configure(yscrollcommand=scroll.set)
        self._diag_text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        # 右键菜单
        self._diag_menu = tk.Menu(self._diag_text, tearoff=0)
        self._diag_menu.add_command(label="复制选中内容",
                                     command=self._copy_diag_selection,
                                     accelerator="Ctrl+C")
        self._diag_menu.add_command(label="全选",
                                     command=self._select_all_diag,
                                     accelerator="Ctrl+A")
        self._diag_menu.add_command(label="复制全部诊断内容",
                                     command=self._copy_all_diag)
        self._diag_text.bind("<Button-3>", self._on_diag_right_click)
        self._diag_text.bind("<Control-c>", lambda e: self._copy_diag_selection())
        self._diag_text.bind("<Control-a>", lambda e: self._select_all_diag())

    # ── v8: 筛选 ─────────────────────────────────────────────

    def _on_filter_change(self, label: str):
        """切换筛选状态并刷新主表内容。"""
        self._active_filter = label
        self._filter_var.set(label)
        self._update_filter_button_styles()
        self._apply_filter()

    def _update_filter_button_styles(self):
        """更新筛选按钮样式：激活项用深青色。"""
        for lbl, btn in self._filter_buttons.items():
            if lbl == self._active_filter:
                btn.configure(state="disabled")
            else:
                btn.configure(state="normal")

    def _apply_filter(self):
        """根据当前筛选刷新主表显示。"""
        filt = self._active_filter

        if filt == "重建立":
            # 隐藏接入表，显示重建立表；隐藏列筛选入口并清空详情
            self._hide_column_filter_indicators()
            self._access_tree.master.pack_forget()
            self._recovery_tree.master.pack(fill="both", expand=True)
            # 清空详情区域
            self._stage_tree.delete(*self._stage_tree.get_children())
            self._diag_text.configure(state="normal")
            self._diag_text.delete("1.0", tk.END)
            self._diag_text.configure(state="disabled")
            # 选中第一个重建立事件
            children = self._recovery_tree.get_children()
            if children:
                self._recovery_tree.selection_set(children[0])
            self._update_filter_status()
            return

        # 显示接入表，隐藏重建立表；恢复列筛选入口
        self._recovery_tree.master.pack_forget()
        self._access_tree.master.pack(fill="both", expand=True)
        self._update_column_filter_indicators()  # v11: 恢复列筛选 UI

        # 清除并重新填充接入表
        self._access_tree.delete(*self._access_tree.get_children())

        # 统计数据异常
        data_anomalies = 0
        total = len(self.report.access_attempts)

        for a in self.report.access_attempts:
            # 根据筛选决定是否显示（精确匹配，禁止补集逻辑）
            if filt == "全部":
                pass
            elif filt == "失败":
                if a.result != "failure":
                    continue
            elif filt == "成功":
                if a.result != "success":
                    continue
            elif filt == "未分类":
                if a.result == "unclassified":
                    pass
                elif a.result in (None, ""):
                    data_anomalies += 1
                    continue
                else:
                    continue
            # else: 未知筛选值，显示全部

            # 应用列筛选（AND 关系）
            if not self._passes_column_filters(a):
                continue

            self._insert_access_row(a)

        # 按失败优先排序
        self._sort_access_tree()

        # 默认选中第一行
        children = self._access_tree.get_children()
        if children:
            self._access_tree.selection_set(children[0])
            self._access_tree.focus(children[0])
            # 手动触发选择事件以更新详情
            self._on_access_select(None)
        else:
            # 无匹配行：清空详情区域
            self._stage_tree.delete(*self._stage_tree.get_children())
            self._diag_text.configure(state="normal")
            self._diag_text.delete("1.0", tk.END)
            self._diag_text.configure(state="disabled")

        # 更新状态栏
        self._update_filter_status(data_anomalies, total)

    def _passes_column_filters(self, a: AccessAttempt) -> bool:
        """检查 AccessAttempt 是否通过所有列筛选（AND 关系）。"""
        cf = getattr(self, '_column_filter', None)
        if cf is None:
            return True

        # 失败类别筛选
        if cf.failure_categories is not None:
            val = a.failure_category or "__none__"
            if val not in cf.failure_categories:
                return False

        # 阶段筛选
        if cf.stages is not None:
            val = a.current_or_failed_stage or "__none__"
            if val not in cf.stages:
                return False

        # PDU 状态筛选
        if cf.pdu_statuses is not None:
            if a.pdu_session:
                val = a.pdu_session.status.value
            else:
                val = "__none__"
            if val not in cf.pdu_statuses:
                return False

        return True

    def _sort_access_tree(self):
        """对树中已插入的行按失败优先排序（失败在前，然后成功，最后未分类）。"""
        tree = self._access_tree
        children = list(tree.get_children())
        if not children:
            return

        # 收集每行的排序键
        rows = []
        for item in children:
            values = tree.item(item)["values"]
            # values[4] = result label (成功/失败/未分类)
            result_label = str(values[4]) if len(values) > 4 else ""
            if result_label == "失败":
                sort_key = 0
            elif result_label == "成功":
                sort_key = 1
            else:
                sort_key = 2
            rows.append((sort_key, item, values))

        rows.sort(key=lambda x: x[0])

        # 重新排列
        for i, (_, item, _) in enumerate(rows):
            tree.move(item, "", i)

    def _update_filter_status(self, data_anomalies: int = 0, total: int = 0):
        """更新状态栏：显示可见数/总数。"""
        if self._active_filter == "重建立":
            visible = len(self._recovery_tree.get_children())
            total_r = len(self.report.radio_recovery_events)
            self._status_var.set(f"显示 {visible} / 总计 {total_r}")
            return

        visible = len(self._access_tree.get_children())
        if total == 0:
            total = len(self.report.access_attempts)

        parts = [f"显示 {visible} / 总计 {total}"]
        if data_anomalies > 0:
            parts.append(f"（数据异常 {data_anomalies} 条）")
        if self._has_active_column_filter():
            parts.append(" | 列筛选已启用")
        self._status_var.set("".join(parts))

    def _insert_access_row(self, a: AccessAttempt):
        """插入单行接入尝试到主表。"""
        flow_label = _FLOW_TYPE_LABELS.get(a.flow_type.value, a.flow_type.value)
        result_label = _RESULT_LABELS.get(a.result, a.result or "—")
        failure_cat_label = _FAILURE_CATEGORY_LABELS.get(
            a.failure_category, a.failure_category) if a.failure_category else "—"
        failed_stage = _STAGE_CN.get(a.current_or_failed_stage,
                                      a.current_or_failed_stage)
        reason = a.primary_reason.title if a.primary_reason else "—"

        pdu_label = "—"
        if a.pdu_session:
            base_label = _PDU_STATUS_LABELS.get(
                a.pdu_session.status.value,
                a.pdu_session.status.value)
            # v13: 附加资源状态
            res_status = getattr(a.pdu_session, 'resource_status', '')
            res_label = _PDU_RESOURCE_LABELS.get(res_status, '')
            if res_label:
                pdu_label = f"{base_label}，{res_label}"
            else:
                pdu_label = base_label

        item_id = self._access_tree.insert("", "end", values=(
            a.attempt_id, a.c_rnti or "—", a.imsi or "—", flow_label,
            str(a.start_frame),
            str(a.access_terminal_frame or a.success_terminal_frame
                or a.failure_frame or a.end_frame),
            result_label, failure_cat_label,
            failed_stage, pdu_label, reason,
        ))

        # v11: 深色文字 + 浅色行背景区分状态，禁止 foreground 染色
        if a.result == "success":
            self._access_tree.item(item_id, tags=("row_success",))
        elif a.result == "failure":
            cat = a.failure_category
            if cat in ("reject", "protocol", "context_release"):
                self._access_tree.item(item_id, tags=("row_reject",))
            elif cat == "timeout":
                self._access_tree.item(item_id, tags=("row_timeout",))
            elif cat == "ue_terminated":
                self._access_tree.item(item_id, tags=("row_terminated",))
            else:
                self._access_tree.item(item_id, tags=("row_uncertain",))
        else:
            self._access_tree.item(item_id, tags=("row_uncertain",))

    # ── Shift+滚轮横向滚动 ──

    @staticmethod
    def _bind_shift_scroll(tree: ttk.Treeview):
        """为 Treeview 绑定 Shift+鼠标滚轮 横向滚动。"""
        def _on_mousewheel(event):
            if event.state & 0x1:
                if event.delta:
                    tree.xview_scroll(int(-event.delta / 60), "units")
                return "break"
        tree.bind("<MouseWheel>", _on_mousewheel, add="+")
        tree.bind("<Button-4>", lambda e: tree.xview_scroll(-1, "units") if e.state & 0x1 else None, add="+")
        tree.bind("<Button-5>", lambda e: tree.xview_scroll(1, "units") if e.state & 0x1 else None, add="+")

    # ── 右键菜单：Treeview 通用 ──

    def _bind_treeview_menu(self, tree: ttk.Treeview, has_frame: bool = False):
        """为 Treeview 绑定右键菜单。"""
        menu = tk.Menu(tree, tearoff=0)
        menu.add_command(label="复制整行",
                          command=lambda: self._copy_tree_row(tree))
        menu.add_command(label="复制选中行",
                          command=lambda: self._copy_tree_selected(tree))
        menu.add_command(label="全选",
                          command=lambda: self._select_all_tree(tree))
        menu.add_command(label="复制全部",
                          command=lambda: self._copy_all_tree(tree))
        menu.add_command(label="复制当前单元格",
                          command=lambda: self._copy_tree_cell(tree))
        if has_frame:
            menu.add_separator()
            menu.add_command(label="跳转到帧",
                              command=lambda: self._jump_tree_frame(tree))
            if tree is self._access_tree and self._on_filter_attempt is not None:
                menu.add_command(label="只看此尝试关联帧",
                                  command=self._on_filter_selected_attempt)
            if tree is self._access_tree and self._on_filter_crnti is not None:
                menu.add_command(label="只看此 C-RNTI",
                                  command=self._on_filter_selected_crnti)
            if tree is self._access_tree and self._on_filter_imsi is not None:
                menu.add_command(label="只看此 IMSI",
                                  command=self._on_filter_selected_imsi)

        tree.bind("<Button-3>", lambda e: self._on_tree_right_click(e, tree, menu))

    def _on_tree_right_click(self, event, tree: ttk.Treeview, menu: tk.Menu):
        """右键时先选中行，再弹出菜单。"""
        row = tree.identify_row(event.y)
        if row:
            tree.selection_set(row)
        if tree is self._access_tree:
            att = self._get_selected_attempt()
            for lbl, enabled in (("只看此 C-RNTI", bool(att and att.c_rnti)),
                                 ("只看此 IMSI", bool(att and att.imsi))):
                try:
                    menu.entryconfigure(lbl, state="normal" if enabled else "disabled")
                except tk.TclError:
                    pass
        menu.post(event.x_root, event.y_root)

    # ── Treeview 复制操作 ──

    def _get_tree_columns(self, tree: ttk.Treeview) -> list[str]:
        return list(tree["columns"])

    def _get_tree_headers(self, tree: ttk.Treeview) -> list[str]:
        return [tree.heading(col)["text"] for col in self._get_tree_columns(tree)]

    def _copy_tree_row(self, tree: ttk.Treeview):
        sel = tree.selection()
        if not sel:
            self._set_status("未选中任何行")
            return
        item = sel[0]
        values = tree.item(item)["values"]
        headers = self._get_tree_headers(tree)
        text = "\t".join(str(v) for v in values)
        full = "\t".join(headers) + "\n" + text
        self._copy_to_clipboard(full)
        self._set_status("已复制 1 行")

    def _copy_tree_selected(self, tree: ttk.Treeview):
        sel = tree.selection()
        if not sel:
            self._set_status("未选中任何行")
            return
        headers = self._get_tree_headers(tree)
        lines = ["\t".join(headers)]
        for item in sel:
            values = tree.item(item)["values"]
            lines.append("\t".join(str(v) for v in values))
        self._copy_to_clipboard("\n".join(lines))
        self._set_status(f"已复制 {len(sel)} 行")

    def _select_all_tree(self, tree: ttk.Treeview):
        all_items = tree.get_children()
        tree.selection_set(all_items)
        self._set_status(f"已全选 {len(all_items)} 行")

    def _copy_all_tree(self, tree: ttk.Treeview):
        all_items = tree.get_children()
        headers = self._get_tree_headers(tree)
        lines = ["\t".join(headers)]
        for item in all_items:
            values = tree.item(item)["values"]
            lines.append("\t".join(str(v) for v in values))
        self._copy_to_clipboard("\n".join(lines))
        self._set_status(f"已复制全部 {len(all_items)} 行")

    def _copy_tree_cell(self, tree: ttk.Treeview):
        sel = tree.selection()
        if not sel:
            self._set_status("未选中任何行")
            return
        item = sel[0]
        values = tree.item(item)["values"]
        if values:
            self._copy_to_clipboard(str(values[0]))
            self._set_status("已复制单元格")

    def _jump_tree_frame(self, tree: ttk.Treeview):
        sel = tree.selection()
        if not sel or not self._on_jump:
            return
        item = sel[0]
        values = tree.item(item)["values"]
        cols = self._get_tree_columns(tree)
        for i, col in enumerate(cols):
            if col in ("frame", "start_frame") and i < len(values):
                try:
                    fn = int(values[i])
                    self._on_jump(fn)
                except (ValueError, TypeError):
                    pass
                return

    # ── 诊断 Text 操作 ──

    def _on_diag_right_click(self, event):
        try:
            has_sel = bool(self._diag_text.tag_ranges("sel"))
        except Exception:
            has_sel = False
        self._diag_menu.entryconfigure(0, state="normal" if has_sel else "disabled")
        self._diag_menu.post(event.x_root, event.y_root)

    def _copy_diag_selection(self):
        try:
            sel = self._diag_text.get("sel.first", "sel.last")
            if sel:
                self._copy_to_clipboard(sel)
                self._set_status("已复制诊断文本")
        except Exception:
            self._set_status("无选中内容")

    def _select_all_diag(self):
        self._diag_text.configure(state="normal")
        self._diag_text.tag_add("sel", "1.0", "end")
        self._diag_text.configure(state="disabled")
        self._set_status("已全选诊断内容")

    def _copy_all_diag(self):
        self._diag_text.configure(state="normal")
        all_text = self._diag_text.get("1.0", "end-1c")
        self._diag_text.configure(state="disabled")
        if all_text.strip():
            self._copy_to_clipboard(all_text)
            self._set_status("已复制全部诊断内容")
        else:
            self._set_status("诊断内容为空")

    # ── 剪贴板与状态栏 ──

    def _copy_to_clipboard(self, text: str):
        self.clipboard_clear()
        self.clipboard_append(text)

    def _set_status(self, msg: str):
        self._status_var.set(msg)
        self.after(3000, lambda: self._status_var.set(""))

    # ── v8: 填充数据 ─────────────────────────────────────────

    def _populate(self):
        """v9: 填充高对比指标带 + 主表 + 重建立表。"""
        r = self.report

        S = r.success_count
        F = r.failure_total
        X = r.unclassified_count
        N = r.total_attempts
        RR = r.failure_reject_count
        TT = r.failure_timeout_count
        UU = r.failure_terminated_count
        PP = r.failure_protocol_count
        OO = r.failure_other_count

        # ── v9: 核心四指标 ──
        self._kpi_total_val.configure(text=str(N))
        self._kpi_success_val.configure(text=str(S))
        self._kpi_fail_val.configure(text=str(F))

        # 接入成功率
        denom = S + F
        if denom > 0:
            rate = S / denom
            rate_str = f"{rate:.0%} ({S}/{denom})"
        else:
            rate_str = "N/A"

        # v9: 成功率颜色 --- 低于门限红色，中间琥珀，达标绿色
        if denom > 0:
            if rate >= 0.95:
                rate_color = "#16a34a"  # 达标绿
            elif rate >= 0.80:
                rate_color = "#b45309"  # 中间琥珀
            else:
                rate_color = "#dc2626"  # 低于门限红
        else:
            rate_color = "#9ca3af"  # N/A 中灰
        self._kpi_rate_val.configure(text=rate_str, fg=rate_color)

        # ── v9: 失败构成（紧凑横排，零值用中灰）──
        failure_data = [
            ("reject", "拒绝", RR, "#dc2626", "#b91c1c"),
            ("timeout", "超时", TT, "#b45309", "#92400e"),
            ("ue_terminated", "终端中止", UU, "#7c3aed", "#6d28d9"),
            ("protocol", "协议失败", PP, "#dc2626", "#b91c1c"),
            ("other", "其他", OO, "#374151", "#1f2937"),
        ]
        for cat_key, cat_label, count, non_zero_color, _zero_color in failure_data:
            lbl = self._failure_labels.get(cat_key)
            if lbl is not None:
                if count > 0:
                    lbl.configure(text=f"{cat_label} {count}", fg=non_zero_color)
                else:
                    lbl.configure(text=f"{cat_label} 0", fg="#9ca3af")

        # 未分类
        if "unclassified" in self._failure_labels:
            ucl = self._failure_labels["unclassified"]
            if X > 0:
                ucl.configure(text=f"未分类 {X}", fg="#374151")
            else:
                ucl.configure(text=f"未分类 0", fg="#9ca3af")

        # v9: 窄屏 row2 刷新
        if self._ov_row2.winfo_ismapped():
            self._rebuild_row2()

        # ── v18: 业务面 ──
        # PDU 成功率 = PDU 已建立 / 接入成功总数
        # 所有成功接入均计入分母（含 not_observed/in_progress/rejected/ambiguous）
        E = r.pdu_established_count
        D_pdu = r.success_count  # v18: 分母 = 接入成功尝试数
        if D_pdu > 0:
            pdu_rate = E / D_pdu
            pdu_rate_str = f"PDU 业务面成功率 {pdu_rate:.0%} ({E}/{D_pdu})"
        else:
            pdu_rate_str = "PDU 业务面成功率 N/A"
        # v18: 不再显示 [未判定:...] 和 [孤儿:...]
        # 详细构成可通过行详情或筛选项查看
        if D_pdu > 0:
            if pdu_rate >= 0.95:
                pdu_rate_color = "#16a34a"
            elif pdu_rate >= 0.80:
                pdu_rate_color = "#b45309"
            else:
                pdu_rate_color = "#dc2626"
        else:
            pdu_rate_color = "#9ca3af"
        self._ov_pdu_rate_val.configure(text=pdu_rate_str, fg=pdu_rate_color)

        # 重建立失败
        Q = r.recovery_failure_count
        self._ov_recovery_val.configure(
            text=f"重建立失败 {Q}（不计入接入统计）",
            fg="#dc2626" if Q > 0 else "#1e293b")

        # ── 填充接入尝试表 ──
        # v8: 失败优先排序
        sorted_attempts = sorted(r.access_attempts,
            key=lambda a: (0 if a.result == "failure" else
                          1 if a.result == "success" else 2))
        for a in sorted_attempts:
            self._insert_access_row(a)

        # v11: 行颜色 tags —— 深色文字 + 浅色背景区分状态
        TEXT_COLOR = "#1E293B"
        self._access_tree.tag_configure("row_success",
            background="#DCFCE7", foreground=TEXT_COLOR)
        self._access_tree.tag_configure("row_reject",
            background="#FEE2E2", foreground=TEXT_COLOR)
        self._access_tree.tag_configure("row_timeout",
            background="#FEF3C7", foreground=TEXT_COLOR)
        self._access_tree.tag_configure("row_terminated",
            background="#F3E8FF", foreground=TEXT_COLOR)
        self._access_tree.tag_configure("row_uncertain",
            background="#F1F5F9", foreground=TEXT_COLOR)

        # ── 填充重建立事件表 ──
        for rev in r.radio_recovery_events:
            outcome_label = _RECOVERY_OUTCOME_LABELS.get(
                rev.outcome.value if hasattr(rev.outcome, 'value') else rev.outcome,
                str(rev.outcome))

            item_id = self._recovery_tree.insert("", "end", values=(
                rev.event_id,
                str(rev.start_frame),
                str(rev.end_frame),
                outcome_label,
                rev.description or (rev.primary_reason.title if rev.primary_reason else "—"),
            ))

            if hasattr(rev.outcome, 'value') and rev.outcome.value == "explicit_failure":
                self._recovery_tree.item(item_id, tags=("recov_fail",))
            elif hasattr(rev.outcome, 'value') and rev.outcome.value == "incomplete":
                self._recovery_tree.item(item_id, tags=("recov_inc",))
            else:
                self._recovery_tree.item(item_id, tags=("recov_ok",))

        TEXT_COLOR = "#1E293B"
        self._recovery_tree.tag_configure("recov_fail",
            background="#FEE2E2", foreground=TEXT_COLOR)
        self._recovery_tree.tag_configure("recov_inc",
            background="#FEF3C7", foreground=TEXT_COLOR)
        self._recovery_tree.tag_configure("recov_ok",
            background="#DCFCE7", foreground=TEXT_COLOR)

        # 默认选中第一行
        if r.access_attempts:
            children = self._access_tree.get_children()
            if children:
                self._access_tree.selection_set(children[0])

    # ── v8: 事件处理 ─────────────────────────────────────────

    def _get_selected_attempt(self) -> AccessAttempt | None:
        """从接入表当前选中行获取对应的 AccessAttempt。"""
        if self._active_filter == "重建立":
            return None
        sel = self._access_tree.selection()
        if not sel:
            return None
        # 通过 attempt_id 匹配（因为筛选后顺序可能变）
        item = sel[0]
        values = self._access_tree.item(item)["values"]
        if not values:
            return None
        aid = values[0]  # attempt_id
        for a in self.report.access_attempts:
            if a.attempt_id == aid:
                return a
        return None

    def _get_selected_recovery(self) -> RadioRecoveryEvent | None:
        """从重建立表当前选中行获取对应的 RadioRecoveryEvent。"""
        if self._active_filter != "重建立":
            return None
        sel = self._recovery_tree.selection()
        if not sel:
            return None
        item = sel[0]
        values = self._recovery_tree.item(item)["values"]
        if not values:
            return None
        eid = values[0]
        for rev in self.report.radio_recovery_events:
            if rev.event_id == eid:
                return rev
        return None

    def _on_access_select(self, event):
        """选中接入尝试 → 更新详情分栏。"""
        attempt = self._get_selected_attempt()
        if attempt:
            self._show_attempt_detail(attempt)

    def _on_access_double_click(self, event):
        """双击接入尝试 → 跳转到起始帧。"""
        attempt = self._get_selected_attempt()
        if attempt and self._on_jump and attempt.start_frame:
            self._on_jump(attempt.start_frame)

    def _on_filter_selected_attempt(self):
        """回调主表仅显示当前选中尝试的关联帧。"""
        attempt = self._get_selected_attempt()
        if attempt and self._on_filter_attempt:
            self._on_filter_attempt(attempt.attempt_id)
            self._set_status(f"主表已过滤为 {attempt.attempt_id} 关联帧")

    def _on_filter_selected_crnti(self):
        """回调主表仅显示当前选中尝试的 C-RNTI 关联帧。"""
        attempt = self._get_selected_attempt()
        if attempt and attempt.c_rnti and self._on_filter_crnti:
            self._on_filter_crnti(attempt.c_rnti)
            self._set_status(f"主表已过滤为 C-RNTI {attempt.c_rnti} 关联帧")
        else:
            self._set_status("当前尝试无 C-RNTI")

    def _on_filter_selected_imsi(self):
        """回调主表仅显示当前选中尝试的 IMSI 关联帧。"""
        attempt = self._get_selected_attempt()
        if attempt and attempt.imsi and self._on_filter_imsi:
            self._on_filter_imsi(attempt.imsi)
            self._set_status(f"主表已过滤为 IMSI {attempt.imsi} 关联帧")
        else:
            self._set_status("当前尝试无 IMSI")

    def _on_recovery_select(self, event):
        """选中重建立事件 → 更新详情分栏。"""
        rev = self._get_selected_recovery()
        if rev:
            self._show_recovery_detail(rev)

    def _on_recovery_double_click(self, event):
        """双击重建立事件 → 跳转到起始帧。"""
        rev = self._get_selected_recovery()
        if rev and self._on_jump and rev.start_frame:
            self._on_jump(rev.start_frame)

    def _show_attempt_detail(self, attempt: AccessAttempt):
        """v8: 更新左侧阶段检查 + 右侧诊断依据。"""
        # 左侧：阶段检查
        self._stage_tree.delete(*self._stage_tree.get_children())
        for stage in attempt.stages:
            display_status = getattr(stage, 'display_status', '')
            if display_status:
                status_label = _STAGE_STATUS_LABELS.get(display_status, display_status)
            else:
                status_label = _STAGE_STATUS_LABELS.get(stage.status, stage.status)
            evidence = ", ".join(str(f) for f in stage.evidence_frames[:5]) or "—"
            waiting = stage.waiting_for or ", ".join(stage.missing_messages) or "—"
            notes = stage.notes or ""
            stage_cn = _STAGE_CN.get(stage.stage_name, stage.stage_name)

            item_id = self._stage_tree.insert("", "end",
                values=(stage_cn, status_label, evidence, waiting, notes))

            effective_status = display_status or stage.status
            if effective_status == "complete":
                self._stage_tree.item(item_id, tags=("stage_complete",))
            elif effective_status == "failed":
                self._stage_tree.item(item_id, tags=("stage_failed",))
            elif effective_status == "in_progress":
                self._stage_tree.item(item_id, tags=("stage_in_progress",))
            elif effective_status == "not_observable":
                self._stage_tree.item(item_id, tags=("stage_not_observable",))
            else:
                self._stage_tree.item(item_id, tags=("stage_not_reached",))

        # v11: 阶段表统一深色文字 + 浅色背景，禁止状态色染文字
        STAGE_TEXT_COLOR = "#1E293B"
        self._stage_tree.tag_configure("stage_complete",
            background=CLR["stage_complete_light"], foreground=STAGE_TEXT_COLOR)
        self._stage_tree.tag_configure("stage_in_progress",
            background=CLR["stage_in_progress_light"], foreground=STAGE_TEXT_COLOR)
        self._stage_tree.tag_configure("stage_failed",
            background=CLR["stage_failed_light"], foreground=STAGE_TEXT_COLOR)
        self._stage_tree.tag_configure("stage_not_observable",
            background=CLR["stage_not_observable_light"], foreground=STAGE_TEXT_COLOR)
        self._stage_tree.tag_configure("stage_not_reached",
            background=CLR["stage_not_reached_light"], foreground=STAGE_TEXT_COLOR)

        # 右侧：诊断依据
        self._diag_text.configure(state="normal")
        self._diag_text.delete("1.0", tk.END)
        id_lines = [
            f"C-RNTI: {attempt.c_rnti or '—'}",
            f"IMSI: {attempt.imsi or '—'}",
        ]
        diag = attempt.primary_reason
        if diag:
            lines = id_lines + [
                "",
                f"规则 ID: {diag.rule_id}",
                f"分类: {diag.category}",
                f"置信度: {diag.confidence.value}",
                "",
                f"【事实】",
                f"{diag.fact}",
                "",
            ]
            if diag.probable_causes:
                lines.append("【可能原因（不是定论）】")
                for c in diag.probable_causes:
                    lines.append(f"  • {c}")
                lines.append("")
            if diag.evidence_frames:
                lines.append(f"证据帧: {', '.join(str(f) for f in diag.evidence_frames)}")
            if attempt.success_terminal_frame:
                lines.append(f"成功终点帧: {attempt.success_terminal_frame}")
            if attempt.access_terminal_frame:
                lines.append(f"接入终点帧: {attempt.access_terminal_frame}")
            self._diag_text.insert("1.0", "\n".join(lines))
        else:
            self._diag_text.insert("1.0", "\n".join(id_lines))

        if attempt.failure_category:
            self._diag_text.insert(tk.END, "\n\n【失败信息】\n")
            cat_label = _FAILURE_CATEGORY_LABELS.get(attempt.failure_category,
                                                      attempt.failure_category)
            self._diag_text.insert(tk.END, f"失败类别: {cat_label}\n")
            if attempt.failure_subtype:
                self._diag_text.insert(tk.END, f"失败子类型: {attempt.failure_subtype}\n")

        # PDU 会话结果（v13: 增强诊断展示）
        if attempt.pdu_session and attempt.pdu_session.status != PduSessionStatus.NOT_OBSERVED:
            pdu = attempt.pdu_session
            self._diag_text.insert(tk.END, "\n\n【PDU 会话结果】\n")
            self._diag_text.insert(tk.END,
                f"状态: {_PDU_STATUS_LABELS.get(pdu.status.value, pdu.status.value)}\n")
            # v13: 资源状态
            if getattr(pdu, 'resource_status', ''):
                res_label = _PDU_RESOURCE_LABELS.get(pdu.resource_status, pdu.resource_status)
                self._diag_text.insert(tk.END, f"承载资源: {res_label}\n")
            if pdu.request_frame:
                self._diag_text.insert(tk.END, f"PDU Request 帧: {pdu.request_frame}\n")
            if pdu.completion_frame:
                self._diag_text.insert(tk.END, f"PDU 完成帧: {pdu.completion_frame}\n")
            if pdu.cause:
                self._diag_text.insert(tk.END, f"PDU 原因: {pdu.cause}\n")
            # v13: 重传统计
            if getattr(pdu, 'retransmission_count', 0) > 0:
                self._diag_text.insert(tk.END,
                    f"重传帧数: {pdu.retransmission_count}\n")
            # v12: 匹配摘要
            if pdu.match_summary:
                self._diag_text.insert(tk.END, f"匹配摘要: {pdu.match_summary}\n")
            # v13: 歧义原因
            if getattr(pdu, 'ambiguity_reason', ''):
                self._diag_text.insert(tk.END, f"歧义原因: {pdu.ambiguity_reason}\n")
            # v12: 多会话详情
            if pdu.sessions:
                self._diag_text.insert(tk.END, "\n--- 会话详情 ---\n")
                for i, s in enumerate(pdu.sessions):
                    self._diag_text.insert(tk.END,
                        f"\n会话 {i + 1}: Session ID={s.session_id or '未标识'}\n")
                    self._diag_text.insert(tk.END,
                        f"  状态: {_PDU_STATUS_LABELS.get(s.status.value, s.status.value)}\n")
                    if s.request_evidence:
                        self._diag_text.insert(tk.END,
                            f"  Request: 帧{s.request_evidence.frame}"
                            f"（UE key: {s.ue_key_summary}）\n")
                    # v13: 重传帧
                    if getattr(s, 'duplicate_request_frames', []):
                        self._diag_text.insert(tk.END,
                            f"    Request 重传: {s.duplicate_request_frames}\n")
                    if s.accept_evidence:
                        self._diag_text.insert(tk.END,
                            f"  Accept: 帧{s.accept_evidence.frame}\n")
                    if getattr(s, 'duplicate_accept_frames', []):
                        self._diag_text.insert(tk.END,
                            f"    Accept 重传: {s.duplicate_accept_frames}\n")
                    if s.reject_evidence:
                        self._diag_text.insert(tk.END,
                            f"  Reject: 帧{s.reject_evidence.frame}\n")
                    if getattr(s, 'duplicate_reject_frames', []):
                        self._diag_text.insert(tk.END,
                            f"    Reject 重传: {s.duplicate_reject_frames}\n")
                    # v13: 资源状态
                    if getattr(s, 'resource_status', ''):
                        self._diag_text.insert(tk.END,
                            f"  资源状态: {_PDU_RESOURCE_LABELS.get(s.resource_status, s.resource_status)}\n")
                    if getattr(s, 'match_details', ''):
                        self._diag_text.insert(tk.END,
                            f"  依据: {s.match_details}\n")
            # v20: 不再显示"关联信息不足帧"（已投影为 PDU 已建立）
            if pdu.orphan_frames:
                self._diag_text.insert(tk.END,
                    f"未关联到当前接入的 PDU 帧: {pdu.orphan_frames}\n")
        elif attempt.result == "success":
            self._diag_text.insert(tk.END, "\n\n【PDU 会话结果】\n")
            self._diag_text.insert(tk.END, "状态: 未建立 PDU\n")
            self._diag_text.insert(tk.END, "接入成功（未建立 PDU）\n")

        self._diag_text.configure(state="disabled")

    def _show_recovery_detail(self, rev: RadioRecoveryEvent):
        """v8: 更新左侧阶段检查 + 右侧诊断依据（重建立事件）。"""
        self._stage_tree.delete(*self._stage_tree.get_children())
        outcome_label = _RECOVERY_OUTCOME_LABELS.get(
            rev.outcome.value if hasattr(rev.outcome, 'value') else rev.outcome,
            str(rev.outcome))
        self._stage_tree.insert("", "end", values=(
            "RRC 重建", outcome_label, str(rev.start_frame),
            f"帧 {rev.start_frame} → 帧 {rev.end_frame}"))

        self._diag_text.configure(state="normal")
        self._diag_text.delete("1.0", tk.END)
        diag = rev.primary_reason
        if diag:
            lines = [
                f"事件 ID: {rev.event_id}",
                f"规则 ID: {diag.rule_id}",
                f"分类: {diag.category}",
                f"置信度: {diag.confidence.value}",
                f"结果: {outcome_label}",
                "",
                f"【事实】",
                f"{diag.fact}",
                "",
            ]
            if diag.probable_causes:
                lines.append("【可能原因（不是定论）】")
                for c in diag.probable_causes:
                    lines.append(f"  • {c}")
                lines.append("")
            if diag.evidence_frames:
                lines.append(f"证据帧: {', '.join(str(f) for f in diag.evidence_frames)}")
            self._diag_text.insert("1.0", "\n".join(lines))
        else:
            note = ""
            if hasattr(rev.outcome, 'value'):
                if rev.outcome.value == "success":
                    note = "（重建立成功，不计入接入统计）"
                elif rev.outcome.value == "incomplete":
                    note = "（重建立未完成，不计入接入统计）"
                else:
                    note = "（重建立失败，不计入接入统计）"
            self._diag_text.insert("1.0",
                f"事件 ID: {rev.event_id}\n\n{rev.description}\n\n{note}")
        self._diag_text.configure(state="disabled")
