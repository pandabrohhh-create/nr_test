import test from "node:test";
import assert from "node:assert/strict";
import type { FloatingWindowRecord, WindowRect } from "./types.ts";
import { evaluateMagnetTarget } from "./useDragMagnet.ts";

function makeWin(
  id: string,
  kind: "single" | "compare",
  frameNums: number[],
  rect: WindowRect,
  zIndex = 40,
): FloatingWindowRecord {
  return {
    id,
    kind,
    frames: frameNums.map((frame) => ({ frame })),
    rect,
    zIndex,
    maximized: false,
    restoreRect: null,
    flashSeq: 0,
    rejectSeq: 0,
  };
}

test("64px edge distance threshold triggers below 64px and misses at >= 64px", () => {
  const target = makeWin("w-tgt", "single", [10], { x: 100, y: 100, w: 500, h: 330 }, 40);
  const srcHit = makeWin("w-src", "single", [20], { x: 663, y: 100, w: 500, h: 330 }, 41); // dx = 63
  const hit = evaluateMagnetTarget("w-src", srcHit.rect, [target, srcHit]);
  assert.ok(hit);
  assert.equal(hit.targetId, "w-tgt");
  assert.equal(hit.rejectFull, false);
  assert.ok(Math.abs(hit.tiltDeg) <= 1.2);
  assert.ok(hit.tiltDeg > 0); // 源窗在目标右侧 -> 正倾角

  const srcMiss = makeWin("w-src", "single", [20], { x: 664, y: 100, w: 500, h: 330 }, 41); // dx = 64
  assert.equal(evaluateMagnetTarget("w-src", srcMiss.rect, [target, srcMiss]), null);
});

test("15% overlap ratio hits and multi-candidate prefers largest overlapArea then smallest dist", () => {
  const srcRect: WindowRect = { x: 400, y: 100, w: 400, h: 300 }; // area = 120000
  const src = makeWin("w-src", "single", [1], srcRect, 45);
  // 候选 A 重叠 200x300 = 60000 (50%)
  const candA = makeWin("w-a", "single", [2], { x: 200, y: 100, w: 400, h: 300 }, 40);
  // 候选 B 重叠 100x300 = 30000 (25%)，即使 zIndex 更高也不应超过重叠面积更大的 A
  const candB = makeWin("w-b", "single", [3], { x: 700, y: 100, w: 400, h: 300 }, 44);

  const bestOverlap = evaluateMagnetTarget("w-src", srcRect, [candA, candB, src]);
  assert.ok(bestOverlap);
  assert.equal(bestOverlap.targetId, "w-a");
  assert.equal(bestOverlap.rejectFull, false);

  // 零重叠双候选：优先选边缘距离更小者
  const near = makeWin("w-near", "single", [4], { x: 820, y: 100, w: 400, h: 300 }, 40); // dx = 20
  const far = makeWin("w-far", "single", [5], { x: 850, y: 100, w: 400, h: 300 }, 44); // dx = 50
  const bestDist = evaluateMagnetTarget("w-src", srcRect, [near, far, src]);
  assert.ok(bestDist);
  assert.equal(bestDist.targetId, "w-near");
});

test("2-column and 3-column compare windows are eligible merge targets (rejectFull=false)", () => {
  const srcRect: WindowRect = { x: 600, y: 120, w: 500, h: 330 };
  const src = makeWin("w-src", "single", [30], srcRect, 42);

  const cmp2 = makeWin("cmp-2", "compare", [10, 20], { x: 80, y: 100, w: 800, h: 420 }, 40);
  const hit2 = evaluateMagnetTarget("w-src", srcRect, [cmp2, src]);
  assert.ok(hit2);
  assert.equal(hit2.targetId, "cmp-2");
  assert.equal(hit2.rejectFull, false);

  const cmp3 = makeWin("cmp-3", "compare", [10, 20, 25], { x: 80, y: 100, w: 900, h: 420 }, 40);
  const hit3 = evaluateMagnetTarget("w-src", srcRect, [cmp3, src]);
  assert.ok(hit3);
  assert.equal(hit3.targetId, "cmp-3");
  assert.equal(hit3.rejectFull, false);
});

test("4-column compare window sets rejectFull=true", () => {
  const srcRect: WindowRect = { x: 200, y: 120, w: 500, h: 330 };
  const src = makeWin("w-src", "single", [50], srcRect, 42);
  const cmp4 = makeWin("cmp-4", "compare", [10, 20, 30, 40], { x: 80, y: 100, w: 960, h: 460 }, 40);

  const hit4 = evaluateMagnetTarget("w-src", srcRect, [cmp4, src]);
  assert.ok(hit4);
  assert.equal(hit4.targetId, "cmp-4");
  assert.equal(hit4.rejectFull, true);
});

test("tiltDeg is clamped within [-1.2, 1.2] and compare window cannot initiate drag-merge", () => {
  const target = makeWin("w-tgt", "single", [1], { x: 500, y: 100, w: 420, h: 300 }, 40);
  const srcLeft = makeWin("w-src", "single", [2], { x: 40, y: 100, w: 420, h: 300 }, 41); // dx = 40, left of target
  const hitLeft = evaluateMagnetTarget("w-src", srcLeft.rect, [target, srcLeft]);
  assert.ok(hitLeft);
  assert.ok(hitLeft.tiltDeg < 0 && hitLeft.tiltDeg >= -1.2);

  const cmpSrc = makeWin("cmp-src", "compare", [3, 4], { x: 450, y: 100, w: 700, h: 400 }, 42);
  assert.equal(evaluateMagnetTarget("cmp-src", cmpSrc.rect, [target, cmpSrc]), null);
});
