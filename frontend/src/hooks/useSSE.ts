import { useEffect, useRef, useState } from "react";
import type { PipelineStep } from "../api/types";

export type SSEStatus = "connecting" | "connected" | "reconnecting";

export interface SSEHandlers {
  onTaskStarted?: (data: { task_id: number; mode: string; pct?: number; steps?: PipelineStep[] }) => void;
  onTaskProgress?: (data: {
    task_id: number;
    pct?: number;
    message?: string;
    step_index?: number;
    steps?: PipelineStep[];
  }) => void;
  onTaskCompleted?: (data: {
    task_id: number;
    elapsed: number;
    shield_state: string;
    shield_message: string;
    evidence_count: number;
    chart_count: number;
    steps?: PipelineStep[];
  }) => void;
  onTaskFailed?: (data: { task_id: number; error: string }) => void;
  onPhyStarted?: (data: { task_id: number; file_name: string }) => void;
  onPhyCompleted?: (data: {
    task_id: number;
    stream_type: string;
    is_single_stream: boolean;
    stream2_all_zero: boolean;
    charts: Record<string, string>;
  }) => void;
  onPhyFailed?: (data: { task_id: number; stage: string; stage_label: string; reason: string }) => void;
  onDecoderStarted?: (data: { decode_gen: number; pcap_name: string }) => void;
  onDecoderProgress?: (data: {
    decode_gen: number;
    parsed?: number;
    frame?: number;
    parsed_count?: number;
    current_frame?: number;
  }) => void;
  onDecoderCompleted?: (data: {
    decode_gen: number;
    total_rows: number;
    elapsed: number;
    backfill_applied: boolean;
    truncation_warning: string;
  }) => void;
  onDecoderFailed?: (data: { decode_gen: number; error: string }) => void;
  onDecoderAccessStarted?: (data: { access_gen: number; pcap_name: string }) => void;
  onDecoderAccessCompleted?: (data: {
    access_gen: number;
    total_attempts: number;
    success_count: number;
    failure_total: number;
  }) => void;
  onDecoderAccessFailed?: (data: { access_gen: number; error: string }) => void;
}

function safeParse<T>(raw: string): T | null {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export function useSSE(enabled: boolean, handlers: SSEHandlers) {
  const [status, setStatus] = useState<SSEStatus>("connecting");
  const [heartbeatCount, setHeartbeatCount] = useState(0);
  const handlersRef = useRef(handlers);
  handlersRef.current = handlers;

  useEffect(() => {
    if (!enabled) return;
    const es = new EventSource("/api/events");

    const markConnected = () => setStatus("connected");
    const onReady = () => markConnected();
    const onHeartbeat = () => {
      markConnected();
      setHeartbeatCount((n) => n + 1);
    };

    const bind = <T,>(event: string, getter: (h: SSEHandlers) => ((d: T) => void) | undefined) => {
      const listener = (ev: Event) => {
        markConnected();
        const data = safeParse<T>((ev as MessageEvent<string>).data);
        if (data !== null) {
          getter(handlersRef.current)?.(data);
        }
      };
      es.addEventListener(event, listener);
      return () => es.removeEventListener(event, listener);
    };

    es.onopen = markConnected;
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED) {
        setStatus("reconnecting");
      } else {
        setStatus("reconnecting");
      }
    };

    es.addEventListener("ready", onReady);
    es.addEventListener("heartbeat", onHeartbeat);

    const cleanups = [
      bind("task_started", (h) => h.onTaskStarted),
      bind("task_progress", (h) => h.onTaskProgress),
      bind("task_completed", (h) => h.onTaskCompleted),
      bind("task_failed", (h) => h.onTaskFailed),
      bind("phy_started", (h) => h.onPhyStarted),
      bind("phy_completed", (h) => h.onPhyCompleted),
      bind("phy_failed", (h) => h.onPhyFailed),
      bind("decoder_started", (h) => h.onDecoderStarted),
      bind("decoder_progress", (h) => h.onDecoderProgress),
      bind("decoder_completed", (h) => h.onDecoderCompleted),
      bind("decoder_failed", (h) => h.onDecoderFailed),
      bind("decoder_access_started", (h) => h.onDecoderAccessStarted),
      bind("decoder_access_completed", (h) => h.onDecoderAccessCompleted),
      bind("decoder_access_failed", (h) => h.onDecoderAccessFailed),
    ];

    return () => {
      es.removeEventListener("ready", onReady);
      es.removeEventListener("heartbeat", onHeartbeat);
      cleanups.forEach((fn) => fn());
      es.close();
    };
  }, [enabled]);

  return { status, heartbeatCount };
}
