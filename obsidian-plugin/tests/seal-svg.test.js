"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { buildDoctorSealSvg, extractCenterVerdict } = require("../src/seal-svg");

function createMockSvgDoc() {
  function makeNode(tag) {
    return {
      tagName: tag,
      attrs: Object.create(null),
      children: [],
      listeners: Object.create(null),
      textContent: "",
      setAttribute(k, v) {
        this.attrs[k] = String(v);
      },
      appendChild(child) {
        this.children.push(child);
        return child;
      },
      addEventListener(type, fn) {
        if (!this.listeners[type]) this.listeners[type] = [];
        this.listeners[type].push(fn);
      },
      trigger(type, ev) {
        for (const fn of this.listeners[type] || []) fn(ev || {});
      },
    };
  }
  return {
    createElementNS(_ns, tag) {
      return makeNode(tag);
    },
  };
}

function walk(node, visit) {
  visit(node);
  for (const child of node.children || []) walk(child, visit);
}

test("buildDoctorSealSvg builds pure SVG DOM with zero style attributes and clickable stage rings", () => {
  const report = {
    url: "https://api.internal.corp/health",
    ok: true,
    stages: [
      { name: "URL", ok: true, summary: "https://api.internal.corp/health", elapsedMs: 1 },
      { name: "Proxy", ok: true, summary: "Direct", elapsedMs: 4 },
      { name: "DNS", ok: true, summary: "10.0.0.5", elapsedMs: 12 },
      { name: "TCP", ok: true, summary: "443 connected", elapsedMs: 18 },
      { name: "TLS", ok: true, summary: "TLS 1.3", elapsedMs: 44 },
      { name: "HTTP", ok: true, summary: "200 OK", elapsedMs: 25 },
    ],
  };

  let clicked = null;
  const doc = createMockSvgDoc();
  const svg = buildDoctorSealSvg(doc, report, {
    size: 240,
    lightTheme: false,
    onSelectStage: (stage, idx) => {
      clicked = { name: stage.name, idx };
    },
  });

  assert.equal(svg.tagName, "svg");
  assert.equal(svg.attrs.viewBox, "0 0 280 280");
  assert.equal(svg.attrs.role, "group", "Interactive seal SVG must use role='group' so nested ring buttons stay accessible");

  const ringGroups = [];
  let subTextNode = null;
  walk(svg, (node) => {
    assert.notEqual(node.tagName, "style", "Seal SVG must never inject <style> tags");
    assert.equal(node.attrs.style, undefined, "Seal SVG must never set inline style attributes");
    if (node.tagName === "g" && node.attrs.class === "certapi-seal-ring") {
      ringGroups.push(node);
    }
    if (node.tagName === "text" && node.textContent === "ALL OK") {
      subTextNode = node;
    }
  });

  assert.equal(ringGroups.length, 6);
  assert.ok(subTextNode && Number(subTextNode.attrs["font-size"]) >= 9, "Seal subtitle text must be at least 9px");
  ringGroups[4].trigger("click");
  assert.deepEqual(clicked, { name: "TLS", idx: 4 });

  const verdict = extractCenterVerdict(report);
  assert.equal(verdict.code, "200");
  assert.equal(verdict.ok, true);
});

test("extractCenterVerdict reports failed stage cleanly on TLS fault", () => {
  const faultReport = {
    ok: false,
    stages: [
      { name: "URL", ok: true, summary: "ok" },
      { name: "TLS", ok: false, summary: "Handshake rejected client cert" },
    ],
  };
  const v = extractCenterVerdict(faultReport);
  assert.equal(v.ok, false);
  assert.equal(v.code, "FAIL");
  assert.equal(v.label, "TLS");
});
