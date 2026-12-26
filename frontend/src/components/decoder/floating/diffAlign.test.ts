import test from "node:test";
import assert from "node:assert/strict";
import type { DecoderTreeNode } from "../../../api/types.ts";
import { alignTrees, filterVisibleAlignedRows, splitTreeLabel } from "./diffAlign.ts";

function node(id: string, label: string, children: DecoderTreeNode[] = [], open = false): DecoderTreeNode {
  return { id, label, open, children };
}

test("splitTreeLabel handles ': ', bare ':', pure containers, and timestamps/IPs", () => {
  assert.deepEqual(splitTreeLabel("RAN-UE-NGAP-ID: 12"), { key: "RAN-UE-NGAP-ID", value: "12" });
  assert.deepEqual(splitTreeLabel("protocolIEs: 5 items"), { key: "protocolIEs", value: "5 items" });
  assert.deepEqual(splitTreeLabel("rnti:17044"), { key: "rnti", value: "17044" });
  assert.deepEqual(splitTreeLabel("NG Application Protocol"), { key: "NG Application Protocol", value: "" });
  assert.deepEqual(splitTreeLabel("18:52:21.304"), { key: "18:52:21.304", value: "" });
  assert.deepEqual(splitTreeLabel("fe80::1"), { key: "fe80::1", value: "" });
});

test("identical trees produce zero diffs and containers do not inflate diff count", () => {
  const treeA = [
    node("1", "NGAP", [
      node("2", "RAN-UE-NGAP-ID: 100"),
      node("3", "AMF-UE-NGAP-ID: 200"),
    ]),
  ];
  const treeB = [
    node("1b", "NGAP", [
      node("2b", "RAN-UE-NGAP-ID: 100"),
      node("3b", "AMF-UE-NGAP-ID: 200"),
    ]),
  ];
  const res = alignTrees([treeA, treeB]);
  assert.equal(res.totalDiffCount, 0);
  assert.equal(res.valueDiffCount, 0);
  assert.equal(res.missingCount, 0);
  assert.equal(res.rows.length, 3);
  assert.ok(res.rows.every((r) => r.status === "same"));
});

test("same path with different values produces status='diff'", () => {
  const treeA = [node("1", "NR-RRC", [node("2", "c-RNTI: 17042"), node("3", "establishmentCause: mo-Signalling")])];
  const treeB = [node("1b", "NR-RRC", [node("2b", "c-RNTI: 17044"), node("3b", "establishmentCause: mo-Signalling")])];
  const res = alignTrees([treeA, treeB]);
  assert.equal(res.totalDiffCount, 1);
  assert.equal(res.valueDiffCount, 1);
  assert.equal(res.missingCount, 0);
  const diffRow = res.rows.find((r) => r.fieldKey === "c-RNTI");
  assert.ok(diffRow);
  assert.equal(diffRow.status, "diff");
  assert.equal(diffRow.cells[0].value, "17042");
  assert.equal(diffRow.cells[1].value, "17044");
});

test("single-column missing IE produces status='missing' with preserve-order insertion", () => {
  const treeA = [
    node("1", "NGAP", [
      node("2", "RAN-UE-NGAP-ID: 1"),
      node("3", "Cause: user-inactivity"),
    ]),
  ];
  const treeB = [
    node("1b", "NGAP", [
      node("2b", "RAN-UE-NGAP-ID: 1"),
      node("2c", "AMF-UE-NGAP-ID: 99"),
      node("3b", "Cause: user-inactivity"),
    ]),
  ];
  const res = alignTrees([treeA, treeB]);
  assert.equal(res.totalDiffCount, 1);
  assert.equal(res.missingCount, 1);
  assert.equal(res.valueDiffCount, 0);
  assert.deepEqual(
    res.rows.map((r) => r.fieldKey),
    ["NGAP", "RAN-UE-NGAP-ID", "AMF-UE-NGAP-ID", "Cause"],
  );
  const missingRow = res.rows[2];
  assert.equal(missingRow.status, "missing");
  assert.equal(missingRow.cells[0].present, false);
  assert.equal(missingRow.cells[1].present, true);
  assert.equal(missingRow.cells[1].value, "99");
});

test("duplicate sibling field names align by occurrence index (e.g. multiple protocolIEs Items)", () => {
  const treeA = [
    node("1", "protocolIEs", [
      node("2", "Item: id-AMF-UE-NGAP-ID", [node("3", "value: 10")]),
      node("4", "Item: id-RAN-UE-NGAP-ID", [node("5", "value: 20")]),
      node("6", "Item: id-Cause", [node("7", "value: normal")]),
    ]),
  ];
  const treeB = [
    node("1b", "protocolIEs", [
      node("2b", "Item: id-AMF-UE-NGAP-ID", [node("3b", "value: 10")]),
      node("4b", "Item: id-RAN-UE-NGAP-ID", [node("5b", "value: 99")]),
    ]),
  ];
  const res = alignTrees([treeA, treeB]);
  const itemKeys = res.rows.filter((r) => r.fieldKey === "Item").map((r) => r.rowKey);
  assert.deepEqual(itemKeys, ["/protocolIEs#0/Item#0", "/protocolIEs#0/Item#1", "/protocolIEs#0/Item#2"]);

  const secondVal = res.rows.find((r) => r.rowKey === "/protocolIEs#0/Item#1/value#0");
  assert.ok(secondVal);
  assert.equal(secondVal.status, "diff");
  assert.equal(secondVal.cells[0].value, "20");
  assert.equal(secondVal.cells[1].value, "99");

  const thirdItem = res.rows.find((r) => r.rowKey === "/protocolIEs#0/Item#2");
  assert.ok(thirdItem);
  assert.equal(thirdItem.status, "missing");
  assert.equal(thirdItem.cells[1].present, false);
});

test("supports 3 and 4 columns alignment cleanly", () => {
  const c1 = [node("1", "NAS-5GS", [node("2", "5GMM Cause: 3"), node("3", "PDU Session ID: 1")])];
  const c2 = [node("1", "NAS-5GS", [node("2", "5GMM Cause: 3"), node("3", "PDU Session ID: 1")])];
  const c3 = [node("1", "NAS-5GS", [node("2", "5GMM Cause: 7"), node("3", "PDU Session ID: 1")])];
  const c4 = [node("1", "NAS-5GS", [node("3", "PDU Session ID: 1")])];

  const res3 = alignTrees([c1, c2, c3]);
  assert.equal(res3.totalDiffCount, 1);
  assert.equal(res3.valueDiffCount, 1);
  assert.equal(res3.rows[1].cells.length, 3);

  const res4 = alignTrees([c1, c2, c3, c4]);
  assert.equal(res4.totalDiffCount, 1);
  assert.equal(res4.missingCount, 1);
  assert.equal(res4.rows[1].status, "missing");
  assert.equal(res4.rows[1].cells[3].present, false);
  assert.equal(res4.rows[2].status, "same");
});

test("filterVisibleAlignedRows with onlyDiff preserves ancestor path of differing leaves", () => {
  const treeA = [
    node("r", "NGAP", [
      node("g1", "SameGroup", [node("s1", "FieldA: 1")]),
      node("g2", "DiffGroup", [
        node("d1", "Inner", [node("leaf", "TargetIE: old")]),
        node("s2", "Unchanged: ok"),
      ]),
    ]),
  ];
  const treeB = [
    node("rb", "NGAP", [
      node("g1b", "SameGroup", [node("s1b", "FieldA: 1")]),
      node("g2b", "DiffGroup", [
        node("d1b", "Inner", [node("leafb", "TargetIE: new")]),
        node("s2b", "Unchanged: ok"),
      ]),
    ]),
  ];
  const res = alignTrees([treeA, treeB]);
  const openKeys = new Set(res.defaultOpenKeys);
  const onlyDiffRows = filterVisibleAlignedRows(res.rows, openKeys, true);
  assert.deepEqual(
    onlyDiffRows.map((r) => r.fieldKey),
    ["NGAP", "DiffGroup", "Inner", "TargetIE"],
  );
  assert.deepEqual(
    onlyDiffRows.map((r) => r.fullPath),
    [
      "NGAP",
      "NGAP > DiffGroup",
      "NGAP > DiffGroup > Inner",
      "NGAP > DiffGroup > Inner > TargetIE",
    ],
  );
  // 折叠 DiffGroup 后，子项应被隐藏而父路径保留
  openKeys.delete("/NGAP#0/DiffGroup#0");
  const collapsedRows = filterVisibleAlignedRows(res.rows, openKeys, true);
  assert.deepEqual(
    collapsedRows.map((r) => r.fieldKey),
    ["NGAP", "DiffGroup"],
  );
});
