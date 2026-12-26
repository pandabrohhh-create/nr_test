export type FloatingWindowKind = "single" | "compare";

export interface WindowRect {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface DropPoint {
  x: number;
  y: number;
}

export interface FrameWindowMeta {
  protocol?: string;
  message?: string;
  direction?: string;
  c_rnti?: string;
  imsi?: string;
  time?: string;
}

export interface FrameWindowItem {
  frame: number;
  meta?: FrameWindowMeta;
}

export interface FloatingWindowRecord {
  id: string;
  kind: FloatingWindowKind;
  frames: FrameWindowItem[];
  rect: WindowRect;
  zIndex: number;
  maximized: boolean;
  restoreRect: WindowRect | null;
  flashSeq: number;
  rejectSeq: number;
}

export type ResizeDirection = "n" | "s" | "e" | "w" | "ne" | "nw" | "se" | "sw";

export type DragEndResult = "merged" | "rejected" | "none";

export interface MagnetPreviewState {
  sourceId: string;
  targetId: string;
  rejectFull: boolean;
  tiltDeg: number;
}

export interface FloatingDragCallbacks {
  onDragMove?: (winId: string, rect: WindowRect) => void;
  onDragEnd?: (winId: string, liveRect: WindowRect, startRect: WindowRect) => DragEndResult | void;
}

export const MAX_SINGLE_WINDOWS = 8;
export const MAX_COMPARE_FRAMES = 4;
export const MIN_WINDOW_WIDTH = 420;
export const MIN_WINDOW_HEIGHT = 300;
export const MIN_COMPARE_WIDTH = 640;
export const MIN_COMPARE_HEIGHT = 340;
export const MIN_COMPARE_COL_WIDTH = 220;
export const DETACH_OUTSIDE_PX = 80;
export const CASCADE_STEP = 28;
export const EDGE_SNAP_PX = 12;
export const MAXIMIZE_MARGIN = 16;
export const BASE_Z_INDEX = 1;
export const MIN_VISIBLE_X = 80;
export const MAGNET_DISTANCE_PX = 64;
export const MAGNET_OVERLAP_RATIO = 0.15;
export const MAX_TILT_DEG = 1.2;
