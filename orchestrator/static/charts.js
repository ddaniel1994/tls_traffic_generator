/**
 * Zero-dependency HTML5 Canvas rolling time-series chart renderer (Light Theme, ES2022).
 */

export class RollingLineChart {
  constructor(canvas, seriesDefs, options = {}) {
    this.canvas = canvas;
    this.seriesDefs = seriesDefs; // [{ key, label, color }]
    this.maxPoints = options.maxPoints || 120;
    this.unit = options.unit || "";
    this.fixedMax = options.fixedMax ?? null;
    this.points = [];
  }

  clear() {
    this.points = [];
    this.draw();
  }

  push(sample) {
    this.points.push(sample);
    if (this.points.length > this.maxPoints) {
      this.points.shift();
    }
    this.draw();
  }

  setHistory(samples) {
    this.points = samples.slice(-this.maxPoints);
    this.draw();
  }

  draw() {
    const canvas = this.canvas;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    // Skip sizing to 0 when tab is hidden; will redraw on tab switch
    const cssW = Math.floor(rect.width || 0);
    const cssH = Math.floor(rect.height || 0);
    if (cssW === 0 || cssH === 0) return;

    const dpr = window.devicePixelRatio || 1;
    const width = Math.max(240, cssW);
    const height = Math.max(120, cssH);

    if (canvas.width !== width * dpr || canvas.height !== height * dpr) {
      canvas.width = width * dpr;
      canvas.height = height * dpr;
    }

    const ctx = canvas.getContext("2d");
    ctx.save();
    ctx.scale(dpr, dpr);

    // Light operational background
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, width, height);

    const pad = { top: 22, right: 10, bottom: 20, left: 50 };
    const plotW = Math.max(40, width - pad.left - pad.right);
    const plotH = Math.max(40, height - pad.top - pad.bottom);

    // Subtle plot area tint
    ctx.fillStyle = "#f8fafc";
    ctx.fillRect(pad.left, pad.top, plotW, plotH);

    // Determine Y range
    let maxVal = this.fixedMax !== null ? this.fixedMax : 1;
    if (this.fixedMax === null) {
      for (const pt of this.points) {
        for (const s of this.seriesDefs) {
          const v = Number(pt[s.key] ?? 0);
          if (v > maxVal) maxVal = v;
        }
      }
      maxVal = maxVal * 1.15;
    }

    // Horizontal gridlines & axis labels
    ctx.strokeStyle = "#e2e8f0";
    ctx.lineWidth = 1;
    ctx.fillStyle = "#64748b";
    ctx.font = "10px ui-monospace, SFMono-Regular, Menlo, monospace";
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";

    const ticks = 4;
    for (let i = 0; i <= ticks; i++) {
      const frac = i / ticks;
      const y = Math.round(pad.top + plotH - frac * plotH) + 0.5;
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(pad.left + plotW, y);
      ctx.stroke();

      const val = frac * maxVal;
      ctx.fillText(this._formatAxis(val), pad.left - 6, y);
    }

    // Legend at top
    let legX = pad.left;
    ctx.textAlign = "left";
    ctx.textBaseline = "middle";
    for (const s of this.seriesDefs) {
      ctx.fillStyle = s.color;
      ctx.fillRect(legX, 7, 10, 4);
      ctx.fillStyle = "#334155";
      const lastVal = this.points.length
        ? Number(this.points[this.points.length - 1][s.key] ?? 0)
        : 0;
      const text = `${s.label}: ${this._formatAxis(lastVal)}${this.unit}`;
      ctx.fillText(text, legX + 14, 9);
      legX += ctx.measureText(text).width + 22;
    }

    if (this.points.length === 0) {
      ctx.fillStyle = "#64748b";
      ctx.textAlign = "center";
      ctx.fillText("Waiting for telemetry...", pad.left + plotW / 2, pad.top + plotH / 2);
      ctx.restore();
      return;
    }

    // Plot series
    const n = this.points.length;
    const stepX = n > 1 ? plotW / (n - 1) : plotW;

    for (const s of this.seriesDefs) {
      ctx.strokeStyle = s.color;
      ctx.fillStyle = s.color;
      ctx.lineWidth = 2;
      ctx.lineJoin = "round";
      if (n === 1) {
        const val = Math.max(0, Number(this.points[0][s.key] ?? 0));
        const x = pad.left + plotW * 0.5;
        const y = pad.top + plotH - Math.min(1, val / maxVal) * plotH;
        ctx.beginPath();
        ctx.arc(x, y, 3, 0, Math.PI * 2);
        ctx.fill();
      } else {
        ctx.beginPath();
        for (let i = 0; i < n; i++) {
          const val = Math.max(0, Number(this.points[i][s.key] ?? 0));
          const x = pad.left + i * stepX;
          const y = pad.top + plotH - Math.min(1, val / maxVal) * plotH;
          if (i === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.stroke();
      }
    }

    // X-axis elapsed labels
    ctx.fillStyle = "#64748b";
    ctx.textAlign = "left";
    ctx.textBaseline = "top";
    const fmtElapsed = (pt) => {
      if (pt.elapsed_sec !== undefined && pt.elapsed_sec !== null) return `${Number(pt.elapsed_sec).toFixed(1)}s`;
      if (pt.label !== undefined && pt.label !== null) return String(pt.label);
      return "0s";
    };
    ctx.fillText(fmtElapsed(this.points[0]), pad.left, pad.top + plotH + 4);
    ctx.textAlign = "right";
    ctx.fillText(fmtElapsed(this.points[n - 1]), pad.left + plotW, pad.top + plotH + 4);

    ctx.restore();
  }

  _formatAxis(v) {
    if (v >= 1e6) return `${(v / 1e6).toFixed(1)}M`;
    if (v >= 1e3) return `${(v / 1e3).toFixed(1)}k`;
    if (v >= 100) return `${Math.round(v)}`;
    if (v >= 10) return `${v.toFixed(1)}`;
    return `${v.toFixed(2)}`;
  }
}
