import { api } from "../../../api/client";
import type { DecoderFrameDetailResponse } from "../../../api/types";

let activeNamespace = "";
let cacheEpoch = 0;
const detailCache = new Map<number, DecoderFrameDetailResponse>();

function normalizePcapKey(pcapKey: string): string {
  return pcapKey.trim().replace(/\//g, "\\").toLowerCase();
}

/** 切包、重解码或回填版本（pcap|gN|bM）变化时同步命名空间并递增代次，彻底拦截迟到回写 */
export function syncFrameDetailCachePcap(pcapKey: string, versionKey = ""): void {
  const norm = `${normalizePcapKey(pcapKey)}|${versionKey}`;
  if (norm !== activeNamespace) {
    activeNamespace = norm;
    cacheEpoch += 1;
    detailCache.clear();
  }
}

export function getFrameDetailCacheEpoch(): number {
  return cacheEpoch;
}

export function clearFrameDetailCache(): void {
  cacheEpoch += 1;
  detailCache.clear();
}

export function getCachedFrameDetail(
  frame: number,
  requireRaw = false,
): DecoderFrameDetailResponse | null {
  const hit = detailCache.get(frame) ?? null;
  if (!hit) return null;
  if (requireRaw && hit.raw_json === undefined && hit.raw_pdml === undefined) {
    return null;
  }
  return hit;
}

export function setCachedFrameDetail(frame: number, data: DecoderFrameDetailResponse): void {
  const prev = detailCache.get(frame);
  if (prev && data.raw_json === undefined && data.raw_pdml === undefined) {
    detailCache.set(frame, {
      ...data,
      ...(prev.raw_json !== undefined ? { raw_json: prev.raw_json } : {}),
      ...(prev.raw_pdml !== undefined ? { raw_pdml: prev.raw_pdml } : {}),
    });
    return;
  }
  detailCache.set(frame, data);
}

/** 优先 0ms 命中内存缓存，缺失时拉取后端；返回后校验代次与取消态，过期结果直接丢弃 */
export async function fetchFrameDetailCached(
  frame: number,
  includeRaw = false,
  signal?: AbortSignal,
): Promise<DecoderFrameDetailResponse> {
  const hit = getCachedFrameDetail(frame, includeRaw);
  if (hit) return hit;
  const startEpoch = cacheEpoch;
  const res = await api.getDecoderFrameDetail(frame, includeRaw, signal);
  if (signal?.aborted || startEpoch !== cacheEpoch) {
    throw new DOMException("帧详情缓存代次已切换", "AbortError");
  }
  setCachedFrameDetail(frame, res);
  return getCachedFrameDetail(frame, includeRaw) ?? res;
}
