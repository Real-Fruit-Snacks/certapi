"use strict";

/**
 * Interactive native-SVG Cyclorama Dawn Concentric Diagnostic Seal renderer.
 * Built strictly via document.createElementNS (zero innerHTML, zero <style> tags,
 * zero inline style="" attributes) to mirror DoctorSealSvg geometry & palette tokens
 * safely inside Obsidian Desktop.
 */

const SVG_NS = "http://www.w3.org/2000/svg";

const PALETTE = {
  dark: {
    bg: "#050507",
    ringTrack: "#1B222C",
    rim: "#2A3644",
    steel: "#74B8E8",
    steelDeep: "#1F547A",
    orange: "#F06E2B",
    orangeInk: "#FF9254",
    ok: "#3DDC97",
    warn: "#FFC247",
    fail: "#FF5C6C",
    ink: "#E9EEF4",
    muted: "#96A3B3",
  },
  light: {
    bg: "#F5F7F9",
    ringTrack: "#DCE4EC",
    rim: "#B8C6D4",
    steel: "#164669",
    steelDeep: "#1F547A",
    orange: "#AD3D0A",
    orangeInk: "#F06E2B",
    ok: "#127247",
    warn: "#885800",
    fail: "#B91C2E",
    ink: "#10161E",
    muted: "#4F5D6B",
  },
};

function svgEl(doc, tag, attrs) {
  const el = doc.createElementNS(SVG_NS, tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v !== undefined && v !== null) el.setAttribute(k, String(v));
    }
  }
  return el;
}

function stageToneInfo(stage, idx, palette) {
  if (!stage.ok) return { color: palette.fail, cls: "is-fail" };
  const summary = String(stage.summary || "").toLowerCase();
  if (summary.includes("warn") || summary.includes("expir") || summary.includes("fallback")) {
    return { color: palette.warn, cls: "is-warn" };
  }
  // Alternate Glacial Steel & Maritime Beacon Orange across healthy diagnostic rings
  return idx % 2 === 0
    ? { color: palette.steel, cls: "is-steel" }
    : { color: palette.orange, cls: "is-orange" };
}

function extractCenterVerdict(report) {
  if (!report) return { code: "---", label: "IDLE", ok: true };
  const stages = Array.isArray(report.stages) ? report.stages : [];
  const httpStage = stages.find((s) => String(s.name || "").toLowerCase() === "http");
  if (httpStage && httpStage.summary) {
    const statusMatch = String(httpStage.summary).match(/\b([1-5]\d\d)\b/);
    if (statusMatch) {
      return {
        code: statusMatch[1],
        label: report.ok ? "ALL OK" : "FAULT",
        ok: Boolean(report.ok),
      };
    }
  }
  const failed = stages.find((s) => !s.ok);
  if (failed) {
    return {
      code: "FAIL",
      label: String(failed.name || "FAULT").toUpperCase(),
      ok: false,
    };
  }
  return {
    code: report.ok ? "OK" : "FAIL",
    label: report.ok ? "READY" : "FAULT",
    ok: Boolean(report.ok),
  };
}

function describeArc(cx, cy, radius, startDeg, endDeg) {
  const rad = (deg) => ((deg - 90) * Math.PI) / 180;
  const x1 = cx + radius * Math.cos(rad(startDeg));
  const y1 = cy + radius * Math.sin(rad(startDeg));
  const x2 = cx + radius * Math.cos(rad(endDeg));
  const y2 = cy + radius * Math.sin(rad(endDeg));
  const largeArc = Math.abs(endDeg - startDeg) > 180 ? 1 : 0;
  return `M ${x1.toFixed(2)} ${y1.toFixed(2)} A ${radius.toFixed(2)} ${radius.toFixed(2)} 0 ${largeArc} 1 ${x2.toFixed(2)} ${y2.toFixed(2)}`;
}

/**
 * Builds an interactive native SVG concentric seal element for a `certapi doctor --json` report.
 */
function buildDoctorSealSvg(doc, report, options) {
  const opts = options || {};
  const size = opts.size || 248;
  const lightTheme = Boolean(opts.lightTheme);
  const palette = lightTheme ? PALETTE.light : PALETTE.dark;
  const stages = Array.isArray(report && report.stages) ? report.stages.slice(0, 7) : [];
  const cx = 140;
  const cy = 140;

  const svg = svgEl(doc, "svg", {
    viewBox: "0 0 280 280",
    width: size,
    height: size,
    role: "group",
    "aria-label": `Certapi Doctor concentric seal: ${report && report.ok ? "ok" : "fault"}`,
    class: "certapi-seal-svg",
  });

  // Matte circular instrument plate
  svg.appendChild(
    svgEl(doc, "circle", {
      class: "certapi-seal-plate",
      cx,
      cy,
      r: 134,
      fill: palette.bg,
      stroke: palette.rim,
      "stroke-width": 1.5,
    })
  );

  // Subtle calibration tick marks around the outer bezel
  for (let deg = 0; deg < 360; deg += 30) {
    const rad = ((deg - 90) * Math.PI) / 180;
    const x1 = cx + 125 * Math.cos(rad);
    const y1 = cy + 125 * Math.sin(rad);
    const x2 = cx + 131 * Math.cos(rad);
    const y2 = cy + 131 * Math.sin(rad);
    svg.appendChild(
      svgEl(doc, "line", {
        class: "certapi-seal-tick",
        x1: x1.toFixed(2),
        y1: y1.toFixed(2),
        x2: x2.toFixed(2),
        y2: y2.toFixed(2),
        stroke: palette.rim,
        "stroke-width": deg % 90 === 0 ? 1.5 : 1,
      })
    );
  }

  // Concentric stage rings from outermost (first stage) to innermost (last stage)
  const outerRadius = 114;
  const ringStep = stages.length > 0 ? Math.min(13, Math.floor(66 / Math.max(stages.length, 1))) : 12;

  stages.forEach((stage, idx) => {
    const r = outerRadius - idx * ringStep;
    const tone = stageToneInfo(stage, idx, palette);
    const group = svgEl(doc, "g", {
      class: "certapi-seal-ring",
      "data-stage-index": idx,
      "data-stage-name": stage.name || `stage-${idx}`,
      tabindex: "0",
      role: "button",
    });

    const titleEl = svgEl(doc, "title");
    titleEl.textContent = `${stage.name}: ${stage.ok ? "[ok]" : "[x]"} ${stage.summary || ""} (${stage.elapsedMs ?? 0} ms)`;
    group.appendChild(titleEl);

    // Wide invisible stroke-only hit target so clicking any thin ring rim is effortless
    group.appendChild(
      svgEl(doc, "circle", {
        class: "certapi-seal-hit",
        cx,
        cy,
        r,
        fill: "none",
        stroke: "transparent",
        "stroke-width": Math.max(10, ringStep - 1),
        "pointer-events": "stroke",
      })
    );

    // Background track
    group.appendChild(
      svgEl(doc, "circle", {
        class: "certapi-seal-track",
        cx,
        cy,
        r,
        fill: "none",
        stroke: palette.ringTrack,
        "stroke-width": 7,
        "pointer-events": "stroke",
      })
    );

    // Active segmented arc (full sweep on pass, interrupted sweep on fail)
    const sweepEnd = stage.ok ? 344 : 210;
    group.appendChild(
      svgEl(doc, "path", {
        class: `certapi-seal-arc ${tone.cls}`,
        d: describeArc(cx, cy, r, 16, sweepEnd),
        fill: "none",
        stroke: tone.color,
        "stroke-width": 6.5,
        "stroke-linecap": "butt",
        "stroke-dasharray": stage.ok ? "5 2.5" : "8 3",
        "pointer-events": "stroke",
      })
    );

    if (typeof opts.onSelectStage === "function") {
      group.addEventListener("click", () => opts.onSelectStage(stage, idx));
      group.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          opts.onSelectStage(stage, idx);
        }
      });
    }
    svg.appendChild(group);
  });

  // Inner core plate & verdict readout
  const verdict = extractCenterVerdict(report);
  const verdictColor = verdict.ok ? palette.ok : palette.fail;
  const verdictCls = verdict.ok ? "is-ok" : "is-fail";
  svg.appendChild(
    svgEl(doc, "circle", {
      class: `certapi-seal-core ${verdictCls}`,
      cx,
      cy,
      r: 38,
      fill: palette.bg,
      stroke: verdictColor,
      "stroke-width": 1.5,
    })
  );

  const codeText = svgEl(doc, "text", {
    class: `certapi-seal-code ${verdictCls}`,
    x: cx,
    y: cy + 3,
    "text-anchor": "middle",
    fill: verdictColor,
    "font-size": verdict.code.length > 3 ? "17" : "23",
    "font-weight": "800",
    "font-family": "monospace",
  });
  codeText.textContent = verdict.code;
  svg.appendChild(codeText);

  const subText = svgEl(doc, "text", {
    class: "certapi-seal-sub",
    x: cx,
    y: cy + 19,
    "text-anchor": "middle",
    fill: palette.muted,
    "font-size": "9",
    "font-weight": "700",
    "letter-spacing": "0.05em",
    "font-family": "monospace",
  });
  subText.textContent = verdict.label.slice(0, 10);
  svg.appendChild(subText);

  return svg;
}

module.exports = {
  PALETTE,
  extractCenterVerdict,
  buildDoctorSealSvg,
};
