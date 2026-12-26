import type { DecoderTreeNode } from "../../../api/types.ts";

export type DiffRowStatus = "same" | "diff" | "missing";

export interface AlignedDiffCell {
  present: boolean;
  label: string;
  value: string;
}

export interface AlignedDiffRow {
  rowKey: string;
  parentKeys: string[];
  depth: number;
  fieldKey: string;
  fullPath: string;
  hasChildren: boolean;
  cells: AlignedDiffCell[];
  status: DiffRowStatus;
}

export interface AlignTreesResult {
  rows: AlignedDiffRow[];
  totalDiffCount: number;
  valueDiffCount: number;
  missingCount: number;
  defaultOpenKeys: string[];
}

const PURE_TIME_RE = /^\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/;
const ISO_TIME_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/;
const COLON_ADDR_RE = /^[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,}$/i;

/** 将 PDML/JSON 树节点标签拆解为字段名与取值 */
export function splitTreeLabel(label: string): { key: string; value: string } {
  const text = label.trim();
  if (!text) return { key: "", value: "" };

  const spacedIdx = text.indexOf(": ");
  if (spacedIdx > 0) {
    return {
      key: text.slice(0, spacedIdx).trim(),
      value: text.slice(spacedIdx + 2).trim(),
    };
  }

  const colonIdx = text.indexOf(":");
  if (
    colonIdx > 0 &&
    !PURE_TIME_RE.test(text) &&
    !ISO_TIME_RE.test(text) &&
    !COLON_ADDR_RE.test(text)
  ) {
    return {
      key: text.slice(0, colonIdx).trim(),
      value: text.slice(colonIdx + 1).trim(),
    };
  }

  return { key: text, value: "" };
}

/** 保序并集：沿用首列顺序，用 Map 维护 O(1) 索引并将独有路径插到最邻近相对位置 */
function mergeOrderedKeys(columnOrders: string[][]): string[] {
  if (columnOrders.length === 0) return [];
  const merged: string[] = [...columnOrders[0]];
  let posMap: Map<string, number> | null = null;

  const ensurePosMap = (): Map<string, number> => {
    if (!posMap) {
      posMap = new Map<string, number>();
      for (let i = 0; i < merged.length; i += 1) {
        posMap.set(merged[i], i);
      }
    }
    return posMap;
  };

  for (let c = 1; c < columnOrders.length; c += 1) {
    const order = columnOrders[c];
    // 绝大多数同类型信令兄弟列表完全一致，O(N) 快速跳过避免构造 Map
    if (order.length === merged.length) {
      let same = true;
      for (let i = 0; i < order.length; i += 1) {
        if (order[i] !== merged[i]) {
          same = false;
          break;
        }
      }
      if (same) continue;
    }

    const indexByKey = ensurePosMap();
    let lastPos = -1;
    for (let i = 0; i < order.length; i += 1) {
      const key = order[i];
      const existing = indexByKey.get(key);
      if (existing !== undefined) {
        lastPos = existing;
        continue;
      }
      let insertAt: number;
      if (lastPos >= 0) {
        insertAt = lastPos + 1;
      } else {
        // 向前无公共项时，寻找其后首个已存在项并插在其前
        let nextPos = -1;
        for (let j = i + 1; j < order.length; j += 1) {
          const found = indexByKey.get(order[j]);
          if (found !== undefined) {
            nextPos = found;
            break;
          }
        }
        insertAt = nextPos >= 0 ? nextPos : merged.length;
      }
      if (insertAt === merged.length) {
        merged.push(key);
        indexByKey.set(key, insertAt);
      } else {
        merged.splice(insertAt, 0, key);
        for (let k = insertAt; k < merged.length; k += 1) {
          indexByKey.set(merged[k], k);
        }
      }
      lastPos = insertAt;
    }
  }
  return merged;
}

interface ColumnNodeEntry {
  node: DecoderTreeNode;
  fieldKey: string;
  value: string;
}

/** 对 2~4 列 IE 树按稳定路径 `${parentKey}/${fieldKey}#${occurrence}` 递归对齐并计算差异 */
export function alignTrees(columnTrees: DecoderTreeNode[][]): AlignTreesResult {
  const colCount = columnTrees.length;
  const rows: AlignedDiffRow[] = [];
  const defaultOpenSet = new Set<string>();
  let valueDiffCount = 0;
  let missingCount = 0;

  const walk = (
    parentKey: string,
    parentKeys: string[],
    parentPathParts: string[],
    depth: number,
    colLists: DecoderTreeNode[][],
  ) => {
    const colMaps: Map<string, ColumnNodeEntry>[] = [];
    const colOrders: string[][] = [];

    for (let c = 0; c < colCount; c += 1) {
      const list = colLists[c] ?? [];
      const occMap = new Map<string, number>();
      const entryMap = new Map<string, ColumnNodeEntry>();
      const order: string[] = [];

      for (const node of list) {
        const { key: fieldKey, value } = splitTreeLabel(node.label);
        const occ = occMap.get(fieldKey) ?? 0;
        occMap.set(fieldKey, occ + 1);
        const rowKey = `${parentKey}/${fieldKey}#${occ}`;
        entryMap.set(rowKey, { node, fieldKey, value });
        order.push(rowKey);
      }

      colMaps.push(entryMap);
      colOrders.push(order);
    }

    const mergedKeys = mergeOrderedKeys(colOrders);

    for (const rowKey of mergedKeys) {
      const cells: AlignedDiffCell[] = [];
      let fieldKey = "";
      let hasChildren = false;
      let anyMissing = false;
      let anyOpen = false;
      const presentValues: string[] = [];

      for (let c = 0; c < colCount; c += 1) {
        const entry = colMaps[c].get(rowKey);
        if (entry) {
          if (!fieldKey) fieldKey = entry.fieldKey;
          if (entry.node.children.length > 0) hasChildren = true;
          if (entry.node.open) anyOpen = true;
          cells.push({
            present: true,
            label: entry.node.label,
            value: entry.value,
          });
          presentValues.push(entry.value.trim());
        } else {
          anyMissing = true;
          cells.push({ present: false, label: "", value: "" });
        }
      }

      let status: DiffRowStatus = "same";
      if (anyMissing) {
        status = "missing";
        missingCount += 1;
      } else {
        const firstVal = presentValues[0] ?? "";
        const hasDiffVal = presentValues.some((v) => v !== firstVal);
        if (hasDiffVal) {
          status = "diff";
          valueDiffCount += 1;
        }
      }

      const pathParts = [...parentPathParts, fieldKey];
      const row: AlignedDiffRow = {
        rowKey,
        parentKeys,
        depth,
        fieldKey,
        fullPath: pathParts.join(" > "),
        hasChildren,
        cells,
        status,
      };
      rows.push(row);

      if (status !== "same") {
        for (const pk of parentKeys) defaultOpenSet.add(pk);
      }

      if (hasChildren) {
        if (depth < 1 || anyOpen) {
          defaultOpenSet.add(rowKey);
        }
        const childLists = colMaps.map((m) => m.get(rowKey)?.node.children ?? []);
        walk(rowKey, [...parentKeys, rowKey], pathParts, depth + 1, childLists);
      }
    }
  };

  if (colCount > 0) {
    walk("", [], [], 0, columnTrees);
  }

  return {
    rows,
    totalDiffCount: valueDiffCount + missingCount,
    valueDiffCount,
    missingCount,
    defaultOpenKeys: Array.from(defaultOpenSet),
  };
}

/** 按展开状态与「只看差异」（自动保留差异项祖先路径）过滤出供虚拟滚动渲染的可见行 */
export function filterVisibleAlignedRows(
  rows: AlignedDiffRow[],
  openKeys: ReadonlySet<string>,
  onlyDiff: boolean,
): AlignedDiffRow[] {
  let keepSet: Set<string> | null = null;
  if (onlyDiff) {
    keepSet = new Set<string>();
    for (const row of rows) {
      if (row.status !== "same") {
        keepSet.add(row.rowKey);
        for (const pk of row.parentKeys) {
          keepSet.add(pk);
        }
      }
    }
  }

  const visible: AlignedDiffRow[] = [];
  for (const row of rows) {
    if (keepSet && !keepSet.has(row.rowKey)) continue;
    let allOpen = true;
    for (let i = 0; i < row.parentKeys.length; i += 1) {
      if (!openKeys.has(row.parentKeys[i])) {
        allOpen = false;
        break;
      }
    }
    if (allOpen) visible.push(row);
  }
  return visible;
}
