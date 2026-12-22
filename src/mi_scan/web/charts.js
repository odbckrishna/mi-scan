/* MI-Scan — dependency-free SVG charts (from DDF-Scan).
 * Marks follow one spec: thin bars (<=16px) with 4px rounded data-ends, 2px lines, >=8px markers
 * with a 2px surface ring, 2px surface gaps between touching fills, hairline grid, one axis.
 * All labels are inserted as text nodes (never innerHTML).
 */
(function () {
  "use strict";
  const NS = "http://www.w3.org/2000/svg";

  function s(tag, attrs, ...kids) {
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      el.setAttribute(k, String(v));
    }
    for (const kid of kids.flat()) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }

  function cssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  const nf = new Intl.NumberFormat();
  const compact = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });
  function fmt(n) { return Math.abs(n) >= 10000 ? compact.format(n) : nf.format(n); }

  function niceStep(max, count) {
    if (max <= 0) return 1;
    const raw = max / count;
    const pow = Math.pow(10, Math.floor(Math.log10(raw)));
    const norm = raw / pow;
    const step = norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 5 ? 5 : 10;
    return Math.max(1, step * pow);
  }

  // ------------------------------------------------------------------ tooltip
  const tip = {
    el: null,
    get node() { return this.el || (this.el = document.getElementById("tooltip")); },
    show(evt, title, rows) {
      const node = this.node;
      node.replaceChildren();
      if (title) node.append(Object.assign(document.createElement("div"), { className: "tt-title", textContent: title }));
      for (const row of rows) {
        const r = document.createElement("div");
        r.className = "tt-row";
        if (row.color) {
          const k = document.createElement("span");
          k.className = "tt-key";
          k.style.background = row.color;
          r.append(k);
        }
        const b = document.createElement("b");
        b.textContent = row.value;
        r.append(b);
        if (row.label) {
          const l = document.createElement("span");
          l.textContent = row.label;
          l.style.color = "var(--text-2)";
          r.append(l);
        }
        node.append(r);
      }
      node.hidden = false;
      this.move(evt);
    },
    move(evt) {
      const node = this.node;
      if (node.hidden) return;
      const pad = 14;
      let x, y;
      if (evt && "clientX" in evt && evt.clientX) {
        x = evt.clientX + pad; y = evt.clientY + pad;
      } else if (evt && evt.target && evt.target.getBoundingClientRect) {
        const r = evt.target.getBoundingClientRect();
        x = r.left + r.width / 2; y = r.bottom + 8;
      } else { x = 0; y = 0; }
      const w = node.offsetWidth, h = node.offsetHeight;
      if (x + w > window.innerWidth - 8) x = Math.max(8, x - w - pad * 2);
      if (y + h > window.innerHeight - 8) y = Math.max(8, y - h - pad * 2);
      node.style.left = x + "px";
      node.style.top = y + "px";
    },
    hide() { this.node.hidden = true; },
  };

  function bindHover(el, contentFn, group) {
    const enter = (evt) => {
      const c = contentFn();
      tip.show(evt, c.title, c.rows);
      if (group) { group.root.classList.add("dim"); group.marks().forEach((m) => m.classList.add("hl")); }
    };
    const leave = () => {
      tip.hide();
      if (group) { group.root.classList.remove("dim"); group.marks().forEach((m) => m.classList.remove("hl")); }
    };
    el.addEventListener("pointerenter", enter);
    el.addEventListener("pointermove", (e) => tip.move(e));
    el.addEventListener("pointerleave", leave);
    el.addEventListener("focus", enter);
    el.addEventListener("blur", leave);
  }

  function responsive(container, render) {
    let last = 0;
    const run = () => {
      const w = Math.floor(container.clientWidth);
      if (w > 0 && w !== last) { last = w; render(w); }
    };
    if (window.ResizeObserver) new ResizeObserver(run).observe(container);
    requestAnimationFrame(run);
    return { refresh() { last = 0; run(); } };
  }

  function roundedRight(x, y, w, h, r) {
    r = Math.min(r, w / 2, h / 2);
    return `M${x},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h - r}Q${x + w},${y + h} ${x + w - r},${y + h}H${x}Z`;
  }
  function roundedTop(x, y, w, h, r) {
    r = Math.min(r, w / 2, h);
    return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
  }

  function legend(items, kind) {
    const wrap = document.createElement("div");
    wrap.className = "legend";
    for (const it of items) {
      const key = document.createElement("span");
      key.className = "key";
      const sw = document.createElement("span");
      sw.className = "sw" + (kind ? " " + kind : "");
      sw.style.background = it.color;
      key.append(sw, document.createTextNode(it.label));
      if (it.value !== undefined) {
        const b = document.createElement("b");
        b.textContent = fmt(it.value);
        key.append(" ", b);
      }
      wrap.append(key);
    }
    return wrap;
  }

  // ------------------------------------------------------------------ segmented (one whole, split into parts)
  function segmented(container, parts, opts) {
    opts = opts || {};
    const H = opts.height || 28;
    const total = parts.reduce((a, p) => a + p.value, 0);
    const chart = document.createElement("div");
    chart.className = "chart";
    container.replaceChildren(chart);
    if (opts.legend !== false) container.append(legend(parts.map((p) => ({ label: p.label, color: p.color, value: p.value }))));
    const render = (W) => {
      const svg = s("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": opts.ariaLabel || parts.map((p) => `${p.label} ${p.value}`).join(", ") });
      const visible = parts.filter((p) => p.value > 0);
      if (!total) {
        svg.append(s("rect", { x: 0, y: 0, width: W, height: H, rx: 4, fill: cssVar("--surface-3") }));
        svg.append(s("text", { x: W / 2, y: H / 2 + 4, "text-anchor": "middle", class: "label" }, opts.emptyText || "Nothing to show"));
        chart.replaceChildren(svg);
        return;
      }
      const gap = 2;
      const avail = W - gap * (visible.length - 1);
      let x = 0;
      const g = s("g", {});
      svg.append(g);
      visible.forEach((p) => {
        const w = Math.max(2, (p.value / total) * avail);
        const rect = s("rect", { x, y: 0, width: w, height: H, rx: 4, fill: p.color, class: "mark", tabindex: 0, role: "img", "aria-label": `${p.label}: ${p.value} (${Math.round((p.value / total) * 100)}%)` });
        g.append(rect);
        const share = Math.round((p.value / total) * 100) + "%";
        const txt = opts.inside === "value" ? fmt(p.value) : share;
        if (w >= txt.length * 7.5 + 14) {
          g.append(s("text", { x: x + 8, y: H / 2 + 4, class: "inside", fill: p.ink || "#ffffff", "pointer-events": "none" }, txt));
        }
        bindHover(rect, () => ({ title: p.label, rows: [{ color: p.color, value: fmt(p.value), label: share + " of " + fmt(total) }] }), { root: g, marks: () => [rect] });
        x += w + gap;
      });
      chart.replaceChildren(svg);
    };
    return responsive(chart, render);
  }

  // ------------------------------------------------------------------ horizontal bars (optionally stacked)
  function hbars(container, items, opts) {
    opts = opts || {};
    const rowH = 30, thick = 14, labelW = opts.labelWidth || 150;
    const stack = opts.stack || null;
    const chart = document.createElement("div");
    chart.className = "chart";
    container.replaceChildren(chart);
    if (stack) container.append(legend(stack.map((k) => ({ label: k.label, color: k.color }))));
    const totals = items.map((it) => (stack ? stack.reduce((a, k) => a + (it.values[k.key] || 0), 0) : it.value));
    const max = Math.max(1, ...totals);
    const render = (W) => {
      const H = Math.max(rowH, items.length * rowH);
      const x0 = Math.min(labelW, W * 0.42) + 10;
      const span = Math.max(40, W - x0 - 44);
      const svg = s("svg", { width: W, height: H + 4, viewBox: `0 0 ${W} ${H + 4}`, role: "img", "aria-label": opts.ariaLabel || "bar chart" });
      const g = s("g", {});
      svg.append(s("line", { x1: x0, x2: x0, y1: 0, y2: H, class: "baseline" }), g);
      if (!items.length) {
        svg.append(s("text", { x: W / 2, y: rowH / 2 + 4, "text-anchor": "middle", class: "label" }, opts.emptyText || "Nothing to show"));
      }
      items.forEach((it, i) => {
        const y = i * rowH + (rowH - thick) / 2;
        const label = s("text", { x: x0 - 10, y: y + thick / 2 + 4, "text-anchor": "end", class: "label" }, it.label);
        svg.append(label);
        const maxChars = Math.floor((x0 - 14) / 6.6);
        if (it.label.length > maxChars) label.textContent = it.label.slice(0, Math.max(3, maxChars - 1)) + "…";
        const marks = [];
        const segs = stack
          ? stack.map((k) => ({ key: k, v: it.values[k.key] || 0 })).filter((sg) => sg.v > 0)
          : [{ key: { label: opts.seriesLabel || "Value", color: opts.color || cssVar("--s1") }, v: it.value }];
        let x = x0 + 1;
        segs.forEach((sg, j) => {
          const w = Math.max(2, (sg.v / max) * span - (j < segs.length - 1 ? 2 : 0));
          const last = j === segs.length - 1;
          const el = last ? s("path", { d: roundedRight(x, y, w, thick, 4), fill: sg.key.color, class: "mark" })
                          : s("rect", { x, y, width: w, height: thick, fill: sg.key.color, class: "mark" });
          g.append(el);
          marks.push(el);
          x += w + 2;
        });
        svg.append(s("text", { x: x + 4, y: y + thick / 2 + 4, class: "value" }, fmt(totals[i])));
        const hit = s("rect", { x: 0, y: i * rowH, width: W, height: rowH, class: "hit", tabindex: 0, role: "img", "aria-label": `${it.label}: ${totals[i]}` });
        svg.append(hit);
        bindHover(hit, () => ({
          title: it.label,
          rows: stack ? segs.map((sg) => ({ color: sg.key.color, value: fmt(sg.v), label: sg.key.label })).concat([{ value: fmt(totals[i]), label: "total" }])
                      : [{ color: segs[0].key.color, value: fmt(totals[i]), label: segs[0].key.label }],
        }), { root: g, marks: () => marks });
        if (opts.onClick) { hit.style.cursor = "pointer"; hit.addEventListener("click", () => opts.onClick(it)); }
      });
      chart.replaceChildren(svg);
    };
    return responsive(chart, render);
  }

  // ------------------------------------------------------------------ ring (checklist review progress)
  function meter(parts, total) {
    const wrap = document.createElement("div");
    wrap.className = "meter";
    const sum = total || parts.reduce((a, p) => a + p.value, 0) || 1;
    parts.forEach((p) => {
      if (p.value <= 0) return;
      const seg = document.createElement("span");
      seg.style.flex = String(p.value / sum);
      seg.style.background = p.color;
      seg.style.borderRadius = "4px";
      seg.title = `${p.label}: ${p.value}`;
      wrap.append(seg);
    });
    return wrap;
  }


  // ------------------------------------------------------------------ donut (one whole, with the total in the middle)
  function donut(container, parts, opts) {
    opts = opts || {};
    const size = opts.size || 180, thick = opts.thickness || 26;
    const total = parts.reduce((a, p) => a + p.value, 0);
    const chart = document.createElement("div");
    chart.className = "chart donut";
    const r = (size - thick) / 2, cx = size / 2, cy = size / 2, circ = 2 * Math.PI * r;
    const svg = s("svg", { width: size, height: size, viewBox: `0 0 ${size} ${size}`, role: "img",
      "aria-label": opts.ariaLabel || parts.map((p) => `${p.label} ${p.value}`).join(", ") });
    svg.append(s("circle", { cx, cy, r, fill: "none", stroke: cssVar("--mp-track") || "#e1e1f3", "stroke-width": thick }));
    const g = s("g", { transform: `rotate(-90 ${cx} ${cy})` });
    svg.append(g);
    const visible = parts.filter((p) => p.value > 0);
    const gap = visible.length > 1 ? 2 : 0;
    let offset = 0;
    visible.forEach((p) => {
      const len = (p.value / total) * circ;
      const arc = s("circle", { cx, cy, r, fill: "none", stroke: p.color, "stroke-width": thick, class: "mark", tabindex: 0,
        "stroke-dasharray": `${Math.max(0.5, len - gap)} ${circ}`, "stroke-dashoffset": -offset, role: "img",
        "aria-label": `${p.label}: ${p.value} (${Math.round((p.value / total) * 100)}%)` });
      g.append(arc);
      bindHover(arc, () => ({ title: p.label, rows: [{ color: p.color, value: fmt(p.value), label: Math.round((p.value / total) * 100) + "% of " + fmt(total) }] }),
        { root: g, marks: () => [arc] });
      offset += len;
    });
    svg.append(s("text", { x: cx, y: cy + 2, "text-anchor": "middle", class: "donut-value" }, fmt(total)));
    svg.append(s("text", { x: cx, y: cy + 20, "text-anchor": "middle", class: "donut-label" }, opts.centerLabel || "total"));
    chart.append(svg);
    container.replaceChildren(chart);
    if (opts.legend !== false) container.append(legend(parts.map((p) => ({ label: p.label, color: p.color, value: p.value }))));
    return chart;
  }

  window.Charts = { segmented, hbars, donut, meter, legend, tip, fmt, cssVar };
})();
