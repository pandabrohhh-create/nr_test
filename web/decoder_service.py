"""Web 版 5G 信令解码器与接入流程深度分析无头服务（完全复用 tools/cpcs_cdl 内核）。"""
from __future__ import annotations

from pathlib import Path
import subprocess
import threading
from typing import Any

from .decoder_cache import DetailCacheManager
from .decoder_helpers import filter_row_indices, load_cpcs_kernel
from .decoder_workers import (
    extract_frame_detail_payload,
    get_tshark_version_line,
    kill_proc,
    refresh_detail_row_meta,
    run_access_analysis_worker,
    run_tshark_decode_worker,
)
from .export_guard import (
    select_export_rows,
    select_export_rows_by_ranges,
    validate_export_target,
    write_rows_csv_atomic,
)


class DecoderBusyError(RuntimeError):
    """解码或接入分析任务运行中时的互斥异常。"""


class DecoderStaleError(RuntimeError):
    """抓包已切换或代次过期导致当前操作失效的冲突异常。"""


class DecoderService:
    """线程安全的无头信令解码与接入流程深度分析服务。"""

    def __init__(self, state: Any):
        self._state = state
        self._lock = threading.Lock()
        self._closing, self._kernel = False, None
        self._decode_gen = self._access_gen = self._backfill_ver = 0
        self._decoding = self._analyzing = False
        self._pcap_path = self._pcap_name = self._tshark_path = ""
        self._tshark_ready = False
        self._decode_ctx = self._detail_cache = None
        self._rows: list[dict[str, str]] = []
        self._row_attempts: list[set[str]] = []
        self._row_rntis: list[set[str]] = []
        self._row_imsis: list[set[str]] = []
        self._frame_to_rows: dict[int, list[int]] = {}
        self._available_protocols: list[str] = []
        self._available_crntis: list[str] = []
        self._available_imsis: list[str] = []
        self._elapsed, self._truncation_warning, self._backfill_applied = 0.0, "", False
        self._error: str | None = None
        self._access_error: str | None = None
        self._access_report: dict[str, Any] | None = None
        self._active_procs: set[subprocess.Popen] = set()
        self._temp_caps: set[Path] = set()
        self._parsed_cache = DetailCacheManager(max_entries=192)

    def _ensure_kernel(self):
        if self._kernel is None:
            self._kernel = load_cpcs_kernel()
        return self._kernel

    def _detect_tshark(self) -> tuple[str, bool]:
        k = self._ensure_kernel()
        path = k.find_tshark() or ""
        ready = bool(path and Path(path).is_file())
        with self._lock:
            self._tshark_path = path
            self._tshark_ready = ready
        return path, ready

    def _is_decode_gen_active(self, gen: int) -> bool:
        with self._lock:
            return gen == self._decode_gen and not self._closing

    def _track_temp_cap(self, path: Path) -> None:
        with self._lock:
            self._temp_caps.add(path)

    def _remove_temp_cap(self, path: Path | None) -> None:
        if path is None:
            return
        with self._lock:
            self._temp_caps.discard(path)
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass

    def get_active_pcap_path(self) -> str:
        with self._lock:
            return self._pcap_path

    def _register_proc(self, proc: subprocess.Popen | None, gen: int | None = None, *, kind: str = "decode") -> bool:
        if proc is None:
            return False
        stale = False
        with self._lock:
            if self._closing:
                stale = True
            elif gen is not None:
                stale = (gen != self._decode_gen) if kind == "decode" else (gen != self._access_gen)
            if not stale:
                self._active_procs.add(proc)
        if stale:
            kill_proc(proc)
            return False
        return True

    def _unregister_proc(self, proc: subprocess.Popen | None) -> None:
        if proc is not None:
            with self._lock:
                self._active_procs.discard(proc)

    def _terminate_all_procs(self) -> None:
        with self._lock:
            procs = list(self._active_procs)
        for p in procs:
            exited = False
            try:
                exited = kill_proc(p)
            except Exception:
                exited = False
            finally:
                if exited:
                    with self._lock:
                        self._active_procs.discard(p)

    def _make_backfill_key(self, cap_path: str, tshark: str, ctx: Any) -> str:
        k = self._ensure_kernel()
        ver = get_tshark_version_line(tshark)
        pfp = k.get_tshark_profile_fingerprint()
        return k.make_backfill_cache_key(cap_path, ver, pfp, k.UNPACKER_VERSION, ctx.decode_rules)

    def _apply_backfill_locked(self, payload: dict[str, Any]) -> None:
        for row in self._rows:
            row["attempt_id"] = row["c_rnti"] = row["imsi"] = ""
            row["analysis_marker"] = row["analysis_text"] = ""
        self._row_attempts = [set() for _ in self._rows]
        self._row_rntis = [set() for _ in self._rows]
        self._row_imsis = [set() for _ in self._rows]

        for fn_key, info in (payload.get("frames") or {}).items():
            try:
                fn = int(fn_key)
            except (ValueError, TypeError):
                continue
            indices = self._frame_to_rows.get(fn)
            if not indices:
                continue
            aid_set = set(info.get("attempt_ids") or ())
            rnti_set = set(info.get("c_rntis") or ())
            imsi_set = set(info.get("imsis") or ())
            for r_idx in indices:
                row = self._rows[r_idx]
                row["attempt_id"] = info.get("attempt_id", "")
                row["c_rnti"] = info.get("c_rnti", "")
                row["imsi"] = info.get("imsi", "")
                row["analysis_marker"] = info.get("marker", "")
                row["analysis_text"] = info.get("text", "")
                self._row_attempts[r_idx] = set(aid_set)
                self._row_rntis[r_idx] = set(rnti_set)
                self._row_imsis[r_idx] = set(imsi_set)

        self._available_crntis = list(payload.get("available_c_rntis") or ())
        self._available_imsis = list(payload.get("available_imsis") or ())
        self._backfill_applied = True
        self._backfill_ver += 1

    def _commit_decode_result(
        self, *, gen: int, rows: list[dict[str, str]], frame_map: dict[int, list[int]],
        protos_seen: list[str], elapsed: float, trunc_warn: str, ctx: Any, detail_cache: Any,
        cached_backfill: dict[str, Any] | None, auto_access: bool,
    ) -> None:
        with self._lock:
            if gen != self._decode_gen or self._closing:
                return
            self._rows = rows
            self._row_attempts = [set() for _ in rows]
            self._row_rntis = [set() for _ in rows]
            self._row_imsis = [set() for _ in rows]
            self._frame_to_rows, self._available_protocols = frame_map, protos_seen
            self._elapsed, self._truncation_warning = elapsed, trunc_warn
            self._decode_ctx, self._detail_cache = ctx, detail_cache
            if cached_backfill is not None:
                self._apply_backfill_locked(cached_backfill)
            self._decoding = False
            backfill_ok, bf_ver, cap_str = self._backfill_applied, self._backfill_ver, self._pcap_path
            should_auto_access = bool(auto_access and rows and not backfill_ok)
            preheat_head = [int(r["frame"]) for r in rows[:12] if r.get("frame", "").isdigit()]

        if bf_ver > 0:
            self._parsed_cache.bump_backfill(bf_ver)
        self._state.sse.publish("decoder_completed", {
            "decode_gen": gen, "total_rows": len(rows), "elapsed": round(elapsed, 3),
            "backfill_applied": backfill_ok, "truncation_warning": trunc_warn,
        })
        if preheat_head and cap_str:
            self._parsed_cache.enqueue_preheat(
                gen, cap_str, preheat_head, self._preheat_one_frame, backfill_ver=bf_ver, max_batch=12,
            )
        if should_auto_access:
            try:
                self.start_access_analysis(force=False)
            except (DecoderBusyError, ValueError, RuntimeError):
                pass

    def _commit_decode_error(self, gen: int, message: str) -> None:
        with self._lock:
            if gen != self._decode_gen or self._closing:
                return
            self._decoding, self._error = False, message
        self._state.sse.publish("decoder_failed", {"decode_gen": gen, "error": message})

    def _commit_access_result(
        self, *, agen: int, dgen: int, bf_payload: dict[str, Any], serialized: dict[str, Any],
    ) -> None:
        with self._lock:
            if agen != self._access_gen or dgen != self._decode_gen or self._closing:
                return
            self._apply_backfill_locked(bf_payload)
            bf_ver, self._access_report, self._analyzing = self._backfill_ver, serialized, False
        self._parsed_cache.bump_backfill(bf_ver)
        self._state.sse.publish("decoder_access_completed", {
            "access_gen": agen,
            "total_attempts": serialized["summary"]["total_attempts"],
            "success_count": serialized["summary"]["success_count"],
            "failure_total": serialized["summary"]["failure_total"],
        })

    def _commit_access_error(self, agen: int, message: str) -> None:
        with self._lock:
            if agen != self._access_gen or self._closing:
                return
            self._analyzing = False
            self._access_error = message
        self._state.sse.publish("decoder_access_failed", {"access_gen": agen, "error": message})

    def get_status(self) -> dict[str, Any]:
        if not self._tshark_path:
            self._detect_tshark()
        with self._lock:
            return {
                "decode_gen": self._decode_gen, "backfill_ver": self._backfill_ver,
                "decoding": self._decoding, "analyzing": self._analyzing,
                "pcap_path": self._pcap_path, "pcap_name": self._pcap_name,
                "tshark_path": self._tshark_path, "tshark_ready": self._tshark_ready,
                "total_rows": len(self._rows), "elapsed": round(self._elapsed, 3),
                "truncation_warning": self._truncation_warning, "backfill_applied": self._backfill_applied,
                "has_access_report": self._access_report is not None,
                "available_protocols": list(self._available_protocols),
                "available_crntis": list(self._available_crntis),
                "available_imsis": list(self._available_imsis),
                "error": self._error, "access_error": self._access_error,
            }

    def start_decode(
        self,
        pcap_path: str,
        *,
        auto_access: bool = False,
        force_restart: bool = False,
    ) -> dict[str, Any]:
        cap = Path(pcap_path).resolve()
        if not cap.is_file():
            raise ValueError("未找到指定的抓包文件")
        tshark, ready = self._detect_tshark()
        if not ready:
            raise RuntimeError("未找到可用的 TShark，请检查 tools/cpcs_cdl/tshark 或系统 Wireshark")

        with self._lock:
            if self._closing:
                raise RuntimeError("服务正在退出")
            if self._decoding and not force_restart:
                raise DecoderBusyError("信令解码正在进行中，请稍候或设置 force_restart")
            self._decode_gen += 1
            self._access_gen += 1
            self._backfill_ver = 0
            gen = self._decode_gen
            self._decoding, self._analyzing = True, False
            self._pcap_path, self._pcap_name = str(cap), cap.name
            self._rows, self._row_attempts, self._row_rntis, self._row_imsis = [], [], [], []
            self._frame_to_rows = {}
            self._available_protocols, self._available_crntis, self._available_imsis = [], [], []
            self._elapsed, self._truncation_warning, self._backfill_applied = 0.0, "", False
            self._error = self._access_error = self._access_report = None
            self._decode_ctx = self._detail_cache = None

        self._parsed_cache.reset(gen)
        self._terminate_all_procs()
        self._state.sse.publish("decoder_started", {"decode_gen": gen, "pcap_name": cap.name})
        threading.Thread(
            target=run_tshark_decode_worker,
            args=(self, str(cap), tshark, gen, auto_access),
            daemon=True,
        ).start()
        return {"ok": True, "decode_gen": gen, "pcap_name": cap.name, "status": "started"}

    def get_frames(self, params: dict[str, Any]) -> dict[str, Any]:
        raw_ps = int(params.get("page_size", 100))
        fetch_all = bool(params.get("all")) or str(params.get("mode") or "").lower() == "all" or raw_ps == 0
        page = 1 if fetch_all else max(1, int(params.get("page", 1)))
        page_size = 0 if fetch_all else max(1, min(500, raw_ps))
        with self._lock:
            rows = self._rows
            matched = filter_row_indices(rows, self._row_attempts, self._row_rntis, self._row_imsis, params)
            total_rows, filtered_total = len(rows), len(matched)
            if fetch_all:
                items = [{**rows[i], "row_index": i} for i in matched]
                eff_size = filtered_total
            else:
                start = (page - 1) * page_size
                items = [{**rows[i], "row_index": i} for i in matched[start:start + page_size]]
                eff_size = page_size
        return {
            "total_rows": total_rows,
            "filtered_total": filtered_total,
            "page": page,
            "page_size": eff_size,
            "items": items,
        }

    def locate_frame(self, frame: int, params: dict[str, Any]) -> dict[str, Any]:
        page_size = max(1, min(500, int(params.get("page_size", 100))))
        with self._lock:
            rows = self._rows
            raw_indices = self._frame_to_rows.get(frame) or []
            if not raw_indices:
                return {"found": False, "hidden_by_filter": False, "frame": frame}
            matched = filter_row_indices(rows, self._row_attempts, self._row_rntis, self._row_imsis, params)
            target_set = set(raw_indices)
            for pos, r_idx in enumerate(matched):
                if r_idx in target_set:
                    return {
                        "found": True, "hidden_by_filter": False, "frame": frame,
                        "page": pos // page_size + 1, "index_in_page": pos % page_size,
                        "row_index": r_idx, "row": {**rows[r_idx], "row_index": r_idx},
                    }
            r_idx = raw_indices[0]
            return {
                "found": True, "hidden_by_filter": True, "frame": frame,
                "page": r_idx // page_size + 1, "index_in_page": r_idx % page_size,
                "row_index": r_idx, "row": {**rows[r_idx], "row_index": r_idx},
            }

    def _preheat_one_frame(self, gen: int, bf_ver: int, frame: int) -> None:
        with self._lock:
            if (self._closing or gen != self._decode_gen or bf_ver != self._backfill_ver
                    or not self._pcap_path or self._detail_cache is None):
                return
            cap_path, cache = self._pcap_path, self._detail_cache
            r_indices = self._frame_to_rows.get(frame) or []
            row_meta = dict(self._rows[r_indices[0]]) if r_indices else None
        if self._parsed_cache.get(cap_path, frame, False, gen=gen, backfill_ver=bf_ver) is not None:
            return
        payload = extract_frame_detail_payload(
            self._ensure_kernel(), cache, cap_path, frame, row_meta, include_raw=False,
        )
        with self._lock:
            if self._closing or gen != self._decode_gen or bf_ver != self._backfill_ver:
                return
        self._parsed_cache.put(cap_path, frame, False, payload, gen=gen, backfill_ver=bf_ver)

    def preheat_frames(self, frames: list[int]) -> dict[str, Any]:
        with self._lock:
            if self._closing or not self._pcap_path or self._detail_cache is None:
                return {"ok": True, "queued": 0, "frames": []}
            gen, bf_ver, cap_path = self._decode_gen, self._backfill_ver, self._pcap_path
        clean: list[int] = []
        seen: set[int] = set()
        for raw in frames:
            if isinstance(raw, bool):
                continue
            try:
                fn = int(raw)
            except (TypeError, ValueError):
                continue
            if fn >= 1 and fn not in seen:
                seen.add(fn)
                clean.append(fn)
            if len(clean) >= 16:
                break
        accepted = self._parsed_cache.enqueue_preheat(
            gen, cap_path, clean, self._preheat_one_frame, backfill_ver=bf_ver, max_batch=16,
        )
        return {"ok": True, "queued": len(accepted), "frames": accepted}

    def get_frame_detail(self, frame: int, *, include_raw: bool = False) -> dict[str, Any]:
        if frame < 1:
            raise ValueError("帧号必须为正整数")
        with self._lock:
            cap_path, cache = self._pcap_path, self._detail_cache
            gen, bf_ver = self._decode_gen, self._backfill_ver
            r_indices = self._frame_to_rows.get(frame) or []
            row_meta = dict(self._rows[r_indices[0]]) if r_indices else None
        if not cap_path or cache is None:
            raise ValueError("尚未加载抓包文件，请先执行信令解码")
        cached = self._parsed_cache.get(cap_path, frame, include_raw, gen=gen, backfill_ver=bf_ver)
        if cached is not None:
            return cached
        with self._parsed_cache.foreground():
            payload = extract_frame_detail_payload(
                self._ensure_kernel(), cache, cap_path, frame, row_meta, include_raw=include_raw,
            )
        with self._lock:
            if self._closing or gen != self._decode_gen:
                raise DecoderStaleError("抓包已切换，当前帧详情已过期")
            cur_bf = self._backfill_ver
            fresh_meta = None
            if cur_bf != bf_ver:
                r_idx = self._frame_to_rows.get(frame) or []
                fresh_meta = dict(self._rows[r_idx[0]]) if r_idx else None
        if fresh_meta is not None:
            refresh_detail_row_meta(payload, fresh_meta)
        self._parsed_cache.put(cap_path, frame, include_raw, payload, gen=gen, backfill_ver=cur_bf)
        return payload

    def start_access_analysis(self, *, force: bool = False) -> dict[str, Any]:
        with self._lock:
            if self._closing:
                raise RuntimeError("服务正在退出")
            if self._decoding:
                raise DecoderBusyError("信令解码进行中，请等待解码完成后再运行接入流程深度分析")
            if not self._pcap_path or not self._rows or self._decode_ctx is None:
                raise ValueError("请先完成抓包解码后再运行接入流程深度分析")
            if self._analyzing:
                raise DecoderBusyError("接入流程深度分析正在进行中")
            if self._access_report is not None and not force:
                return {"ok": True, "cached": True, "status": "completed"}
            self._access_gen += 1
            agen, dgen = self._access_gen, self._decode_gen
            cap_path, tshark, ctx = self._pcap_path, self._tshark_path, self._decode_ctx
            self._analyzing = True
            self._access_error = None

        self._state.sse.publish("decoder_access_started", {"access_gen": agen, "pcap_name": Path(cap_path).name})
        threading.Thread(
            target=run_access_analysis_worker,
            args=(self, cap_path, tshark, ctx, agen, dgen),
            daemon=True,
        ).start()
        return {"ok": True, "cached": False, "access_gen": agen, "status": "started"}

    def get_access_analysis(self) -> dict[str, Any] | None:
        with self._lock:
            return self._access_report

    def export_csv(
        self, target_path: str, filters: dict[str, Any] | None = None, *,
        decode_gen: int | None = None, row_indices: list[int] | None = None,
        row_ranges: list[Any] | None = None,
    ) -> dict[str, Any]:
        dst = validate_export_target(target_path, "csv", state=self._state, extra_protected=(self._pcap_path,))
        with self._lock:
            if decode_gen is not None and decode_gen != self._decode_gen:
                raise DecoderStaleError("当前抓包已切换，请刷新后重新导出")
            if not self._rows:
                raise ValueError("尚无可导出的信令数据")
            if row_ranges is not None or row_indices is not None:
                if decode_gen is None:
                    raise ValueError("按行索引或区间导出必须提供当前 decode_gen")
                export_rows = (
                    select_export_rows_by_ranges(self._rows, row_ranges)
                    if row_ranges is not None else select_export_rows(self._rows, row_indices or [])
                )
            else:
                matched = filter_row_indices(
                    self._rows, self._row_attempts, self._row_rntis, self._row_imsis, filters or {},
                )
                export_rows = [dict(self._rows[i]) for i in matched]
            has_analysis = (self._access_report is not None) or self._backfill_applied
        return write_rows_csv_atomic(dst, export_rows, has_analysis=has_analysis)

    def cleanup(self) -> None:
        with self._lock:
            self._closing = True
            self._decode_gen += 1
            self._access_gen += 1
            temps = list(self._temp_caps)
            self._temp_caps.clear()
        self._parsed_cache.close()
        self._terminate_all_procs()
        for p in temps:
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
