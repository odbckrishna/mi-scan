/* MI-Scan: single-page UI. Talks only to this server's /api (and, for Microsoft sign-in in the browser, to
 * login.microsoftonline.com). Text from repositories is always inserted as text nodes (never innerHTML).
 * Layout and components come from DDF-Scan; every colour comes from /api/theme.css. */
(function () {
  "use strict";

  const app = document.getElementById("app");
  const C = window.Charts;
  const state = {
    meta: null,
    // Microsoft sign-in: kept in this tab's memory only, sent only to this server.
    azureToken: null, azureRefreshToken: null, azureExpiresAt: 0, azureRefreshPromise: null,
    poll: null, view: "home", runId: null,
    mode: null,        // home: browse | url | local
    browse: null,      // organization browser
    sel: new Map(),    // repositories to scan: key -> entry
    runName: "", starting: false,
  };
  let openDD = null;
  let toastTimer = null;

  // ================================================================== helpers
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "style") Object.assign(el.style, v);
      else if (k === "dataset") Object.assign(el.dataset, v);
      else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : String(v));
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }

  function put(el, ...kids) {
    el.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
    return el;
  }

  const ICONS = {
    check: "M20 6 9 17l-5-5",
    x: "M18 6 6 18M6 6l12 12",
    plus: "M12 5v14M5 12h14",
    alert: "M12 9v4M12 17h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z",
    info: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 16v-4M12 8h.01",
    dot: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 12h.01",
    checkCircle: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM8 12l3 3 5-6",
    xCircle: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM15 9l-6 6M9 9l6 6",
    shield: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z",
    shieldCheck: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM9 12l2 2 4-4",
    branch: "M6 3v12M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 9a9 9 0 0 1-9 9",
    key: "M15.5 7.5 19 4m2-2-2 2 3 3-3.5 3.5-3-3M11.4 11.6a5.5 5.5 0 1 1-7.8 7.8 5.5 5.5 0 0 1 7.8-7.8z",
    lock: "M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4",
    clock: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 6v6l4 2",
    search: "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3",
    download: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3",
    refresh: "M21 12a9 9 0 0 1-15.5 6.3L3 16M3 12a9 9 0 0 1 15.5-6.3L21 8M21 3v5h-5M3 21v-5h5",
    trash: "M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6",
    arrowLeft: "M19 12H5M11 5l-7 7 7 7",
    chevDown: "M6 9l6 6 6-6",
    policy: "M9 2h6v4H9zM9 4H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2h-3M9 14l2 2 4-4",
    table: "M3 3h18v18H3zM3 9h18M3 15h18M9 3v18",
    chart: "M3 3v18h18M7 16l4-4 3 3 5-6",
    file: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6",
    git: "M6 3v12M6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 9c0 6-12 3-12 9",
    layers: "M12 2 2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5",
    folder: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z",
    building: "M3 21h18M5 21V7l7-4 7 4v14M9 9h1M14 9h1M9 13h1M14 13h1M9 17h1M14 17h1",
    link: "M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7",
    printer: "M6 9V2h12v7M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2M6 14h12v8H6z",
    play: "M6 4l14 8-14 8z",
    list: "M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01",
    user: "M20 21a8 8 0 0 0-16 0M12 13a5 5 0 1 0 0-10 5 5 0 0 0 0 10z",
  };
  function icon(name, cls) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("class", "icon" + (cls ? " " + cls : ""));
    svg.setAttribute("aria-hidden", "true");
    const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
    p.setAttribute("d", ICONS[name] || ICONS.dot);
    svg.append(p);
    return svg;
  }

  const nf = new Intl.NumberFormat();
  const n = (v) => (v === null || v === undefined ? "—" : nf.format(v));
  const days = (v) => (v === null || v === undefined ? "—" : new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(v));
  const pct = (v) => Math.round((v || 0) * 100) + "%";
  const plural = (k, one, many) => `${n(k)} ${k === 1 ? one : many}`;
  function fmtBytes(b) {
    if (!b) return null;
    const u = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i += 1; }
    return (i ? b.toFixed(b < 10 ? 1 : 0) : String(b)) + " " + u[i];
  }
  function fmtDate(iso) {
    if (!iso) return "—";
    return new Date(iso).toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  }
  function rel(iso) {
    if (!iso) return "—";
    const abs = Math.abs((Date.now() - new Date(iso).getTime()) / 1000);
    if (abs < 60) return "just now";
    if (abs < 3600) return Math.round(abs / 60) + " min ago";
    if (abs < 86400) return Math.round(abs / 3600) + " h ago";
    if (abs < 86400 * 45) return Math.round(abs / 86400) + " d ago";
    return new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
  }
  const when = (iso) => h("span", { title: fmtDate(iso), class: "nowrap" }, rel(iso));
  function fmtSecs(s) { return s < 60 ? s + " s" : Math.floor(s / 60) + " min " + String(s % 60).padStart(2, "0") + " s"; }

  const STATUS_CLASS = { "Needs change": "needs", "Partially migrated": "partial", "Migrated": "migrated" };
  const RUN_STATUS = { queued: "Waiting", cloning: "Downloading", scanning: "Scanning", running: "Running", done: "Done", failed: "Failed" };
  const statusBadge = (s) => h("span", { class: "badge " + (s || "queued") }, RUN_STATUS[s] || s);
  const effortBadge = (k, label) => h("span", { class: "badge " + k }, label);

  async function api(path, opts) {
    const headers = Object.assign({ "Content-Type": "application/json" }, (opts && opts.headers) || {});
    const token = await azureAccessToken();
    if (token) headers["X-Azure-DevOps-Token"] = token;
    const res = await fetch(path, Object.assign({}, opts || {}, { headers }));
    let body = null;
    try { body = await res.json(); } catch (_) { /* empty */ }
    if (!res.ok) {
      const d = body && body.detail;
      const msg = typeof d === "string" ? d : Array.isArray(d) ? d.map((x) => x.msg || JSON.stringify(x)).join("; ") : d ? JSON.stringify(d) : "";
      const err = new Error(msg || "Request failed (" + res.status + ")");
      err.status = res.status;
      throw err;
    }
    return body;
  }

  function toast(msg, ms) {
    const t = document.getElementById("toast");
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.hidden = true; }, ms || 2800);
  }

  // ================================================================== Microsoft sign-in (PKCE, as in DDF-Scan)
  function base64Url(bytes) {
    let binary = "";
    bytes.forEach((value) => { binary += String.fromCharCode(value); });
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function getAzureAuthConfig() {
    const response = await fetch("/api/auth/config");
    if (!response.ok) throw new Error("Unable to load Microsoft sign-in configuration.");
    const config = await response.json();
    if (!config.configured) throw new Error("Set MI_AZURE_CLIENT_ID (or DDF_AZURE_CLIENT_ID) to enable Microsoft sign-in.");
    return config;
  }

  async function requestAzureToken(tenant, fields) {
    const response = await fetch(`https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(fields),
    });
    let result = null;
    try { result = await response.json(); } catch (_) { /* invalid response */ }
    if (!response.ok || !result || typeof result.access_token !== "string" || !result.access_token) {
      throw new Error("Microsoft sign-in failed (HTTP " + response.status + ").");
    }
    const lifetime = Number(result.expires_in);
    if (!Number.isFinite(lifetime) || lifetime <= 0) throw new Error("Microsoft sign-in returned an invalid token lifetime.");
    state.azureToken = result.access_token;
    state.azureRefreshToken = result.refresh_token || state.azureRefreshToken;
    state.azureExpiresAt = Date.now() + lifetime * 1000;
  }

  async function azureAccessToken() {
    if (!state.azureToken) return null;
    if (Date.now() < state.azureExpiresAt - 60000) return state.azureToken;
    if (!state.azureRefreshToken) { clearAzureAuth(); return null; }
    if (!state.azureRefreshPromise) {
      state.azureRefreshPromise = (async () => {
        try {
          const config = await getAzureAuthConfig();
          await requestAzureToken(config.tenant_id, {
            client_id: config.client_id, grant_type: "refresh_token",
            refresh_token: state.azureRefreshToken, scope: config.scope + " offline_access",
          });
          return state.azureToken;
        } catch (_) {
          clearAzureAuth();
          toast("Microsoft sign-in expired. Sign in again.");
          return null;
        } finally {
          state.azureRefreshPromise = null;
        }
      })();
    }
    return state.azureRefreshPromise;
  }

  function clearAzureAuth() {
    state.azureToken = null;
    state.azureRefreshToken = null;
    state.azureExpiresAt = 0;
  }

  async function beginAzureSignIn() {
    const config = await getAzureAuthConfig();
    const verifier = base64Url(crypto.getRandomValues(new Uint8Array(32)));
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    const challenge = base64Url(new Uint8Array(digest));
    const authState = base64Url(crypto.getRandomValues(new Uint8Array(32)));
    sessionStorage.setItem("mi-oauth-transaction", JSON.stringify({
      state: authState, verifier, clientId: config.client_id, tenantId: config.tenant_id,
      redirectUri: config.redirect_uri, scope: config.scope,
    }));
    const authorize = new URL(`https://login.microsoftonline.com/${encodeURIComponent(config.tenant_id)}/oauth2/v2.0/authorize`);
    authorize.search = new URLSearchParams({
      client_id: config.client_id, response_type: "code", redirect_uri: config.redirect_uri, response_mode: "query",
      scope: config.scope + " offline_access", state: authState, code_challenge: challenge, code_challenge_method: "S256",
    });
    location.assign(authorize);
  }

  async function finishAzureSignIn() {
    const params = new URLSearchParams(location.search);
    const code = params.get("code");
    const oauthError = params.get("error");
    if (!code && !oauthError) return;
    history.replaceState(null, "", location.pathname + location.hash);
    let transaction = null;
    try {
      transaction = JSON.parse(sessionStorage.getItem("mi-oauth-transaction") || "null");
      sessionStorage.removeItem("mi-oauth-transaction");
    } catch (_) { /* no stored PKCE transaction */ }
    if (oauthError || !code || !transaction || params.get("state") !== transaction.state) {
      throw new Error("Microsoft sign-in was cancelled or its state could not be verified.");
    }
    await requestAzureToken(transaction.tenantId, {
      client_id: transaction.clientId, grant_type: "authorization_code", code,
      redirect_uri: transaction.redirectUri, code_verifier: transaction.verifier, scope: transaction.scope + " offline_access",
    });
  }

  // Sign-in changed (sign-out, `az login` done): refresh the top bar and the organization list.
  async function reloadMeta() {
    try { state.meta = await api("/api/meta"); } catch (_) { /* keep the old state */ }
    renderTopbar();
    if (state.view === "home") { state.browse = null; renderHome(); }
  }

  // ================================================================== top bar
  function pillEl(dot, text, title) {
    return h("span", { class: "pill", title: title || null }, h("span", { class: "dot " + dot }), text);
  }

  function connection(m) {
    const a = m.azure || {};
    const cli = a.cli || {};
    const signIn = h("button", { class: "btn primary sm", onclick: async () => {
      try { await beginAzureSignIn(); } catch (error) { toast(error.message, 6000); }
    } }, "Sign in");
    if (state.azureToken) {
      return [pillEl("on", "Microsoft · " + (a.account || "signed in"), "Signed in with Microsoft Entra ID. The token stays in this tab's memory."),
        h("button", { class: "btn sm", onclick: () => { clearAzureAuth(); reloadMeta(); toast("Signed out."); } }, "Sign out")];
    }
    if (cli.enabled) {
      return [pillEl(cli.signed_in ? "on" : "off", cli.signed_in ? "Azure CLI · " + (cli.account || "signed in") : "Azure CLI not signed in",
        cli.signed_in ? "Azure DevOps requests use your az login sign-in (token in memory only)" : cli.error),
        a.sso_configured ? signIn : cli.signed_in ? null : h("button", { class: "btn sm", title: cli.error, onclick: async () => {
          await reloadMeta();
          const ok = state.meta && state.meta.azure && state.meta.azure.cli && state.meta.azure.cli.signed_in;
          toast(ok ? "Connected with your Azure CLI sign-in." : "Still not signed in: run az login in a terminal.");
        } }, "Check again")];
    }
    if (a.pipeline_token) return [pillEl("on", "Azure Pipelines token", "Uses the pipeline's SYSTEM_ACCESSTOKEN")];
    if (a.sso_configured) return [pillEl("off", "Not signed in", "Sign in with Microsoft to list your organizations and scan their repositories"), signIn];
    const howTo = a.not_connected || "Not connected to Azure DevOps.";
    return [pillEl("off", "Azure DevOps not connected", howTo), h("button", { class: "btn sm", title: howTo, onclick: () => toast(howTo, 10000) }, "How to connect")];
  }

  function renderTopbar() {
    const m = state.meta || {};
    const nav = document.getElementById("topnav");
    const tab = (href, label, ic, on) => h("a", { href, class: on ? "active" : null, "aria-current": on ? "page" : null }, icon(ic), label);
    put(nav, tab("#/", "New scan", "search", state.view === "home"), tab("#/runs", "Past scans", "list", state.view === "runs" || state.view === "run"));
    put(document.getElementById("topbar-right"),
      h("span", { class: "pill", title: "Everything runs on this server. Azure DevOps is only read (GET requests and a read-only git download). No AI or LLM calls." }, icon("lock"), "Read-only · no AI calls"),
      m.demo ? pillEl("demo", "Demo organization", "The fictitious organization acme-demo is available for trying MI-Scan") : null,
      connection(m));
  }

  // ================================================================== routing
  function stopPoll() { if (state.poll) { clearTimeout(state.poll); state.poll = null; } }
  function setPrintCss(runId) {
    const link = document.getElementById("print-css");
    if (!link) return;
    if (runId) link.setAttribute("href", "/api/runs/" + encodeURIComponent(runId) + "/print.css");
    else link.removeAttribute("href");
  }
  function route() {
    stopPoll();
    if (openDD) openDD.close();
    setPrintCss(null);
    const run = location.hash.match(/^#\/run\/([A-Za-z0-9-]{6,64})\/?$/);
    if (run) {
      state.view = "run";
      state.runId = run[1];
      put(app, h("div", { class: "splash", role: "status" }, h("span", { class: "spinner", "aria-hidden": "true" }), "Loading the scan…"));
      loadRun(run[1]);
    } else if (/^#\/runs\/?$/.test(location.hash)) {
      state.view = "runs";
      state.runId = null;
      renderRuns();
    } else {
      state.view = "home";
      state.runId = null;
      renderHome();
    }
    renderTopbar();
    window.scrollTo(0, 0);
  }

  // ================================================================== dropdown (from DDF-Scan)
  document.addEventListener("mousedown", (e) => { if (openDD && !openDD.root.contains(e.target)) openDD.close(); });

  function dropdown(cfg) {
    const root = h("div", { class: "dd" });
    const trigger = h("button", { type: "button", class: "dd-trigger", "aria-haspopup": "true", "aria-expanded": "false" });
    const panel = h("div", { class: "dd-panel", hidden: true });
    const actions = h("div", { class: "dd-actions" });
    const noteEl = h("div", {});
    const list = h("div", { class: "dd-list", role: cfg.multi ? "group" : "listbox", "aria-label": cfg.label });
    const footEl = h("div", {});
    let query = "";
    const search = cfg.search ? h("input", { type: "search", placeholder: cfg.searchPlaceholder || "Search", "aria-label": "Filter " + cfg.label.toLowerCase() }) : null;
    if (search) search.addEventListener("input", () => { query = search.value.trim().toLowerCase(); paintList(); });

    const self = {
      root,
      open() {
        if (trigger.disabled) return;
        if (openDD && openDD !== self) openDD.close();
        openDD = self;
        panel.hidden = false;
        trigger.setAttribute("aria-expanded", "true");
        root.classList.add("open");
        paintList();
        (search || list.querySelector("input:not([disabled]),button:not([disabled])") || trigger).focus();
      },
      close(refocus) {
        if (openDD === self) openDD = null;
        panel.hidden = true;
        trigger.setAttribute("aria-expanded", "false");
        root.classList.remove("open");
        if (refocus) trigger.focus();
      },
      refresh() { paintTrigger(); if (!panel.hidden) paintList(); },
    };
    trigger.addEventListener("click", () => (panel.hidden ? self.open() : self.close()));
    root.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !panel.hidden) { e.preventDefault(); e.stopPropagation(); self.close(true); }
      if (e.key === "ArrowDown" && e.target === trigger && panel.hidden) { e.preventDefault(); self.open(); }
    });

    const visible = () => {
      const opts = cfg.options() || [];
      return query ? opts.filter((o) => (o.label + " " + (o.group || "") + " " + (o.sub || "")).toLowerCase().includes(query)) : opts;
    };
    function paintTrigger() {
      const dis = !!(cfg.isDisabled && cfg.isDisabled());
      trigger.disabled = dis;
      root.classList.toggle("disabled", dis);
      const sum = cfg.summary();
      put(trigger, icon(cfg.icon), h("span", { class: "dd-value" + (sum.placeholder ? " placeholder" : "") }, sum.text), icon("chevDown", "dd-chev"));
      trigger.setAttribute("aria-label", `${cfg.label}: ${sum.text}`);
    }
    function option(o) {
      const sel = cfg.isSelected(o.value);
      const body = [
        h("span", { class: "dd-opt-text" }, h("span", { class: "dd-opt-label" }, o.label), o.sub ? h("span", { class: "dd-opt-sub" }, o.sub) : null),
        o.reason ? h("span", { class: "tag" }, o.reason) : o.tag ? h("span", { class: "tag default" }, o.tag) : o.meta ? h("span", { class: "dd-opt-meta" }, o.meta) : null,
      ];
      if (cfg.multi) {
        const box = h("input", { type: "checkbox", checked: sel, disabled: o.disabled, class: "sr-only" });
        box.dataset.v = o.value;
        box.addEventListener("change", () => {
          cfg.onToggle(o.value, box.checked);
          paintTrigger();
          paintList();
          const again = list.querySelector(`input[data-v="${CSS.escape(o.value)}"]`);
          if (again) again.focus();
        });
        return h("label", { class: "dd-opt" + (o.disabled ? " disabled" : "") + (sel ? " selected" : ""), title: o.title || null },
          box, h("span", { class: "dd-box", "aria-hidden": "true" }, icon("check")), body);
      }
      return h("button", {
        type: "button", class: "dd-opt" + (sel ? " selected" : ""), role: "option", "aria-selected": String(sel), disabled: o.disabled, title: o.title || null,
        onclick: () => { self.close(true); cfg.onToggle(o.value, true); paintTrigger(); },
      }, h("span", { class: "dd-radio", "aria-hidden": "true" }, icon("check")), body);
    }
    function paintList() {
      if (cfg.multi) {
        const vis = visible().filter((o) => !o.disabled);
        const allOn = vis.length > 0 && vis.every((o) => cfg.isSelected(o.value));
        put(actions,
          h("button", { type: "button", class: "link-btn", disabled: !vis.length, onclick: () => { cfg.onSetMany(vis.map((o) => o.value), !allOn); paintTrigger(); paintList(); } },
            allOn ? (query ? "Deselect matches" : "Deselect all") : (query ? `Select ${vis.length} match${vis.length === 1 ? "" : "es"}` : "Select all")),
          h("span", { class: "faint" }, cfg.countText ? cfg.countText() : ""),
          h("button", { type: "button", class: "link-btn", onclick: () => { cfg.onClear(); paintTrigger(); paintList(); } }, "Clear"));
      }
      put(noteEl, cfg.note ? cfg.note() : null);
      put(footEl, cfg.footer ? cfg.footer() : null);
      const st = cfg.status ? cfg.status() : null;
      const opts = visible();
      const kids = [];
      if (st && st.loading) kids.push(h("div", { class: "dd-empty" }, h("span", { class: "spinner", "aria-hidden": "true" }), st.loading));
      else if (st && st.error) kids.push(h("div", { class: "dd-empty error" }, icon("alert"), st.error));
      else {
        if (!opts.length) kids.push(h("div", { class: "dd-empty" }, query ? "No matches." : cfg.emptyText || "Nothing to show."));
        let group = null;
        opts.forEach((o) => {
          if (o.group && o.group !== group) {
            group = o.group;
            const g = group;
            const inGroup = opts.filter((x) => x.group === g && !x.disabled);
            const allOn = inGroup.length > 0 && inGroup.every((x) => cfg.isSelected(x.value));
            kids.push(h("div", { class: "dd-group" }, icon("folder"), h("span", { class: "grow" }, g),
              cfg.multi && inGroup.length ? h("button", { type: "button", class: "link-btn", onclick: () => { cfg.onSetMany(inGroup.map((x) => x.value), !allOn); paintTrigger(); paintList(); } }, allOn ? "None" : "All") : null));
          }
          kids.push(option(o));
        });
      }
      put(list, kids);
    }
    put(panel, search ? h("label", { class: "dd-search" }, icon("search"), search) : null, cfg.multi ? actions : null, noteEl, list, footEl);
    put(root, h("div", { class: "dd-label" + (cfg.hideLabel ? " sr-only" : "") }, cfg.label), trigger, panel);
    paintTrigger();
    return self;
  }

  // ================================================================== the repositories to scan
  // entry: { key, source: browse | url | local, org, project, repo, url, path, title, sub,
  //          branches, defaultBranch, branch, manual, loading, error, unavailable, row }
  const azKey = (org, project, repo) => ("az:" + org + "/" + project + "/" + repo).toLowerCase();
  const isReady = (e) => !!(e.branch && e.branch.trim()) && !e.unavailable && !e.loading;
  function selectionChanged() {
    paintBranches();
    if (state.browse && state.browse.refresh) state.browse.refresh();
  }
  function removeEntry(key) {
    state.sel.delete(key);
    selectionChanged();
  }

  function applyBranches(e, info) {
    e.branches = info.branches || [];
    e.defaultBranch = info.default_branch || e.defaultBranch || null;
    e.manual = !!info.manual;
    e.unavailable = info.disabled ? "Disabled in Azure DevOps, so it cannot be scanned. Remove it to continue."
      : info.empty ? "Empty repository: nothing to scan. Remove it to continue."
      : !e.manual && !e.branches.length ? "No branches found. Remove it to continue." : null;
    if (e.unavailable) { e.branch = null; return; }
    if (e.manual) { e.branch = e.branch || info.branch_hint || ""; return; }
    if (!e.branch || !e.branches.includes(e.branch)) {
      const hint = info.branch_hint && e.branches.includes(info.branch_hint) ? info.branch_hint : null;
      e.branch = hint || (e.defaultBranch && e.branches.includes(e.defaultBranch) ? e.defaultBranch : null);
    }
  }

  async function loadBranches(e) {
    e.loading = true;
    e.error = null;
    paintRow(e);
    paintStart();
    try {
      const info = e.source === "browse"
        ? await api("/api/azure/branches?" + new URLSearchParams({ org: e.org, project: e.project, repo: e.repo }))
        : await api("/api/resolve", { method: "POST", body: JSON.stringify(e.path ? { path: e.path } : { url: e.url }) });
      applyBranches(e, info);
    } catch (ex) {
      e.error = ex.message;
    }
    e.loading = false;
    if (state.sel.get(e.key) === e) { paintRow(e); paintStart(); }
  }

  function addBrowseEntry(org, r) {
    const key = azKey(org, r.project, r.name);
    if (state.sel.has(key)) return;
    const e = { key, source: "browse", org, project: r.project, repo: r.name, title: r.project + " / " + r.name,
      sub: org, defaultBranch: r.default_branch || null, branches: null, branch: null };
    state.sel.set(key, e);
    loadBranches(e);
  }

  // A pasted URL or a local folder, as /api/resolve described it.
  function addResolved(info, raw) {
    const local = info.kind === "local" || info.kind === "folder";
    const isRepo = !local && !info.manual && info.org && info.project && info.repo;
    const key = isRepo ? azKey(info.org, info.project, info.repo) : local ? "path:" + String(info.path || raw).toLowerCase() : "url:" + String(info.url || raw).toLowerCase();
    if (state.sel.has(key)) { toast((info.display || raw) + " is already in the list."); return false; }
    const e = { key, source: local ? "local" : "url", org: info.org || null, project: info.project || null, repo: info.repo || null,
      url: info.url || raw, path: local ? info.path : null, title: info.display || raw,
      sub: local ? info.path : info.kind === "demo" ? info.org + " (demo)" : info.manual ? info.url : info.org, branch: null };
    applyBranches(e, info);
    state.sel.set(key, e);
    selectionChanged();
    return true;
  }

  // ------------------------------------------------------------------ Azure DevOps organization browser
  const ORG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,49}$/;
  const repoKey = (r) => r.project + "/" + r.name;

  function browsePanel() {
    if (!state.browse) {
      let org = null;
      try { org = localStorage.getItem("mi-org"); } catch (_) { /* ignore */ }
      state.browse = {
        org: org && ORG_RE.test(org) ? org : null, orgs: null, info: null,
        projects: null, projErr: null, projLoading: false, selProjects: new Set(), pseq: 0,
        repos: null, repoErr: null, repoLoading: false, rseq: 0, refresh: null,
      };
    }
    const B = state.browse;
    const selInfo = h("span", { class: "sel-info" });
    const inOrg = () => [...state.sel.values()].filter((e) => e.source !== "local" && e.org && B.org && e.org.toLowerCase() === B.org.toLowerCase());
    const keyOf = (v) => { const r = (B.repos || []).find((x) => repoKey(x) === v); return r ? azKey(B.org, r.project, r.name) : null; };

    const setRepo = (v, on) => {
      const r = (B.repos || []).find((x) => repoKey(x) === v);
      if (!r) return;
      if (on) { if (!r.disabled && !r.empty) addBrowseEntry(B.org, r); } else state.sel.delete(azKey(B.org, r.project, r.name));
    };

    const orgInput = h("input", { type: "text", placeholder: "Organization name", "aria-label": "Organization name", maxlength: "50", spellcheck: "false", autocomplete: "off" });
    const useOrg = () => {
      const v = orgInput.value.trim();
      if (!ORG_RE.test(v)) { toast("Enter a valid organization name (letters, digits, - _ .)"); orgInput.focus(); return; }
      orgDD.close(true);
      selectOrg(v);
    };
    orgInput.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); useOrg(); } });
    const orgFooter = h("div", { class: "dd-footer" }, h("span", { class: "faint" }, "Other organization"), h("div", { class: "dd-footer-row" }, orgInput, h("button", { type: "button", class: "btn sm", onclick: useOrg }, "Open")));

    const SOURCE = { demo: "Fictitious demo organization", config: "Configured on the server", sso: "From your sign-in", manual: "Entered by name" };
    const orgDD = dropdown({
      label: "Organization", icon: "building",
      options: () => {
        const list = (B.orgs || []).map((o) => ({ value: o.name, label: o.name, sub: SOURCE[o.source] }));
        if (B.org && !list.some((o) => o.value === B.org)) list.push({ value: B.org, label: B.org, sub: SOURCE.manual });
        return list;
      },
      isSelected: (v) => B.org === v,
      onToggle: (v) => selectOrg(v),
      summary: () => (B.org ? { text: B.org } : { text: B.orgs === null ? "Loading…" : "Choose an organization", placeholder: true }),
      status: () => (B.orgs === null ? { loading: "Looking for organizations…" } : null),
      note: () => (B.info && B.info.discovery_error ? h("div", { class: "dd-note" }, icon("info"), B.info.discovery_error) : null),
      footer: () => (B.info && B.info.restricted ? null : orgFooter),
      emptyText: "No organizations found.",
    });
    const projDD = dropdown({
      label: "Projects", icon: "layers", multi: true, search: true, searchPlaceholder: "Filter projects",
      isDisabled: () => !B.org,
      options: () => (B.projects || []).map((p) => ({ value: p.name, label: p.name, sub: p.description || null, meta: p.visibility === "public" ? "public" : null })),
      isSelected: (v) => B.selProjects.has(v),
      onToggle: (v, on) => { if (on) B.selProjects.add(v); else B.selProjects.delete(v); projectsChanged(); },
      onSetMany: (vals, on) => { vals.forEach((v) => (on ? B.selProjects.add(v) : B.selProjects.delete(v))); projectsChanged(); },
      onClear: () => { B.selProjects.clear(); projectsChanged(); },
      summary: () => {
        const k = B.selProjects.size;
        if (!B.org) return { text: "Choose an organization first", placeholder: true };
        if (!k) return { text: B.projLoading ? "Loading projects…" : B.projErr ? "Projects unavailable" : "Select projects", placeholder: true };
        return { text: k === 1 ? [...B.selProjects][0] : `${k} projects selected` };
      },
      countText: () => (B.projects ? `${B.selProjects.size} of ${B.projects.length}` : ""),
      status: () => (B.projLoading ? { loading: "Loading projects…" } : B.projErr ? { error: B.projErr } : null),
      emptyText: "No projects visible to this sign-in.",
    });
    const repoDD = dropdown({
      label: "Repositories", icon: "git", multi: true, search: true, searchPlaceholder: "Filter repositories",
      isDisabled: () => !B.selProjects.size,
      options: () => (B.repos || []).map((r) => ({
        value: repoKey(r), label: r.name, group: r.project,
        sub: [r.default_branch, fmtBytes(r.size)].filter(Boolean).join(" · ") || null,
        disabled: r.disabled || r.empty, reason: r.disabled ? "disabled" : r.empty ? "empty" : null,
        title: r.disabled ? "Disabled in Azure DevOps: it cannot be scanned" : r.empty ? "Empty repository: nothing to scan" : null,
      })),
      isSelected: (v) => { const k = keyOf(v); return !!k && state.sel.has(k); },
      onToggle: (v, on) => { setRepo(v, on); selectionChanged(); },
      onSetMany: (vals, on) => { vals.forEach((v) => setRepo(v, on)); selectionChanged(); },
      onClear: () => { (B.repos || []).forEach((r) => state.sel.delete(azKey(B.org, r.project, r.name))); selectionChanged(); },
      summary: () => {
        const k = (B.repos || []).filter((r) => state.sel.has(azKey(B.org, r.project, r.name))).length;
        if (!B.selProjects.size) return { text: "Select projects first", placeholder: true };
        if (!k) return { text: B.repoLoading ? "Loading repositories…" : "Select repositories", placeholder: true };
        return { text: k === 1 ? (B.repos || []).find((r) => state.sel.has(azKey(B.org, r.project, r.name))).name : `${k} repositories selected` };
      },
      countText: () => (B.repos ? `${(B.repos || []).filter((r) => state.sel.has(azKey(B.org, r.project, r.name))).length} of ${B.repos.filter((r) => !r.disabled && !r.empty).length}` : ""),
      status: () => (B.repoLoading ? { loading: "Loading repositories…" } : B.repoErr && !(B.repos || []).length ? { error: B.repoErr } : null),
      note: () => (B.repoErr && (B.repos || []).length ? h("div", { class: "dd-note" }, icon("alert"), B.repoErr) : null),
      emptyText: "No repositories in the selected projects.",
    });

    function paintInfo() {
      const k = inOrg().length;
      const total = state.sel.size;
      put(selInfo, !B.org ? "Choose an organization to list its projects."
        : !B.selProjects.size && !k ? "Select one or more projects, then tick the repositories to scan."
        : k ? `${plural(k, "repository", "repositories")} from ${B.org} selected` + (total > k ? ` (${total} in the list below)` : "") + ". Choose their branches below."
        : "Tick the repositories to scan. Use “Select all” or a project's “All” to take every repository.");
    }
    function refreshAll() { orgDD.refresh(); projDD.refresh(); repoDD.refresh(); paintInfo(); }
    B.refresh = () => { repoDD.refresh(); paintInfo(); };

    async function selectOrg(name) {
      if (B.org === name && (B.projects || B.projLoading)) return;
      B.org = name;
      try { localStorage.setItem("mi-org", name); } catch (_) { /* ignore */ }
      B.projects = null; B.projErr = null; B.selProjects.clear();
      B.repos = null; B.repoErr = null; B.rseq += 1;
      B.projLoading = true;
      refreshAll();
      const seq = ++B.pseq;
      try {
        const res = await api("/api/azure/projects?org=" + encodeURIComponent(name));
        if (seq !== B.pseq) return;
        B.projects = res.projects;
      } catch (ex) {
        if (seq !== B.pseq) return;
        B.projErr = ex.message;
      }
      B.projLoading = false;
      refreshAll();
      if (B.projects && B.projects.length === 1) { B.selProjects.add(B.projects[0].name); projectsChanged(); }
    }

    let repoTimer = null;
    function projectsChanged() {
      // Repositories of projects that are no longer selected leave the list.
      for (const e of inOrg()) if (e.source === "browse" && !B.selProjects.has(e.project)) state.sel.delete(e.key);
      clearTimeout(repoTimer);
      B.rseq += 1;
      selectionChanged();
      if (!B.selProjects.size) { B.repos = null; B.repoErr = null; B.repoLoading = false; refreshAll(); return; }
      B.repoLoading = true;
      refreshAll();
      repoTimer = setTimeout(loadRepos, 250);
    }
    async function loadRepos() {
      const seq = ++B.rseq;
      const qs = new URLSearchParams({ org: B.org });
      [...B.selProjects].forEach((p) => qs.append("project", p));
      try {
        const res = await api("/api/azure/repos?" + qs.toString());
        if (seq !== B.rseq) return;
        B.repos = res.repos;
        const errs = Object.entries(res.errors || {});
        B.repoErr = errs.length ? errs.map(([p, m]) => `${p}: ${m}`).join(" · ") : null;
      } catch (ex) {
        if (seq !== B.rseq) return;
        B.repos = [];
        B.repoErr = ex.message;
      }
      B.repoLoading = false;
      refreshAll();
    }

    paintInfo();
    if (B.orgs === null) {
      api("/api/azure/orgs").then((res) => {
        B.orgs = res.orgs;
        B.info = res;
        const names = res.orgs.map((o) => o.name);
        if (res.restricted && B.org && !names.includes(B.org)) B.org = null;
        if (names.length && (!B.org || !names.includes(B.org))) B.org = names[0];
        refreshAll();
        if (B.org) { const o = B.org; B.org = null; selectOrg(o); }
      }).catch((ex) => { B.orgs = []; B.info = { discovery_error: ex.message }; refreshAll(); });
    }

    return [
      h("div", { class: "browse" },
        h("div", { class: "browse-grid" }, orgDD.root, projDD.root, repoDD.root),
        h("div", { class: "browse-foot" }, h("div", { class: "browse-sel" }, selInfo))),
      h("div", { class: "form-hint" }, icon("lock"), "Listing uses your Azure DevOps sign-in and read-only requests to dev.azure.com. Nothing is changed there."),
    ];
  }

  // ------------------------------------------------------------------ pasted repository URLs
  function urlPanel() {
    const input = h("input", { class: "text-input", type: "text", placeholder: "https://dev.azure.com/{organization}/{project}/_git/{repository}", "aria-label": "Repository URL", spellcheck: "false", autocomplete: "off" });
    const err = h("div", { class: "form-error", role: "alert", hidden: true });
    const add = h("button", { type: "button", class: "btn primary" }, icon("plus"), "Add");
    async function go() {
      const urls = input.value.split(/\s+/).map((u) => u.trim()).filter(Boolean);
      if (!urls.length) { input.focus(); return; }
      err.hidden = true;
      add.disabled = true;
      const failed = [];
      for (const raw of urls) {
        try {
          const info = await api("/api/resolve", { method: "POST", body: JSON.stringify({ url: raw }) });
          addResolved(info, raw);
        } catch (ex) { failed.push([raw, ex.message]); }
      }
      add.disabled = false;
      input.value = failed.map(([u]) => u).join(" ");
      if (failed.length) {
        put(err, icon("alert"), h("span", {}, failed.map(([u, m]) => `${u}: ${m}`).join(" · ")));
        err.hidden = false;
      }
    }
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); go(); } });
    add.addEventListener("click", go);
    return [h("div", { class: "add-row" }, input, add), err,
      h("div", { class: "form-hint" }, icon("info"),
        "Paste the address of an Azure Repos repository (from the browser or the clone URL); several at once work too, separated by spaces. A branch in the URL (",
        h("code", {}, "?version=GBmain"), ") is pre-selected.")];
  }

  // ------------------------------------------------------------------ local folders (only with --allow-local)
  function localPanel() {
    const lf = (state.meta && state.meta.local_folders) || {};
    const input = h("input", { class: "text-input", type: "text", placeholder: lf.windows ? "C:\\code\\my-repository" : "/home/me/code/my-repository", "aria-label": "Folder path", spellcheck: "false", autocomplete: "off" });
    const err = h("div", { class: "form-error", role: "alert", hidden: true });
    const add = h("button", { type: "button", class: "btn primary" }, icon("plus"), "Add");
    async function go() {
      const path = input.value.trim();
      if (!path) { input.focus(); return; }
      err.hidden = true;
      add.disabled = true;
      try {
        const info = await api("/api/resolve", { method: "POST", body: JSON.stringify({ path }) });
        if (addResolved(info, path)) input.value = "";
      } catch (ex) { put(err, icon("alert"), ex.message); err.hidden = false; }
      add.disabled = false;
    }
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); go(); } });
    add.addEventListener("click", go);
    return [h("div", { class: "add-row" }, input, add), err,
      h("div", { class: "form-hint" }, icon("folder"), "A folder on this computer, read in place and never changed. For a git repository choose one of its branches, or ",
        h("code", {}, (state.meta && state.meta.working_folder) || "(working folder)"), " for the files as they are now.",
        lf.roots && lf.roots.length ? [" Allowed folders: ", lf.roots.join(", "), "."] : null)];
  }

  // ------------------------------------------------------------------ step 2: a branch for every repository
  function branchCell(e) {
    if (e.loading) return h("div", { class: "sel-branch-msg" }, h("span", { class: "spinner", "aria-hidden": "true" }), "Loading branches…");
    if (e.error) return h("div", { class: "sel-branch-msg error" }, icon("alert"), h("span", {}, e.error), h("button", { type: "button", class: "link-btn", onclick: () => loadBranches(e) }, "Retry"));
    if (e.unavailable) return h("div", { class: "sel-branch-msg error" }, icon("alert"), e.unavailable);
    if (e.manual) {
      const input = h("input", { class: "text-input", type: "text", value: e.branch || "", placeholder: "Type the branch name", "aria-label": "Branch of " + e.title, spellcheck: "false", maxlength: "250" });
      input.addEventListener("input", () => { e.branch = input.value.trim(); e.row.classList.toggle("missing", !e.branch); paintStart(); });
      return h("div", {}, input, h("div", { class: "cell-sub" }, "Azure DevOps Server: branches are not listed, type the name."));
    }
    const dd = dropdown({
      label: "Branch of " + e.title, hideLabel: true, icon: "branch", search: e.branches.length > 8, searchPlaceholder: "Filter branches",
      options: () => e.branches.map((b) => ({ value: b, label: b, tag: b === e.defaultBranch ? "default" : null })),
      isSelected: (v) => e.branch === v,
      onToggle: (v) => { e.branch = v; e.row.classList.remove("missing"); paintStart(); },
      summary: () => (e.branch ? { text: e.branch } : { text: "Choose a branch", placeholder: true }),
      emptyText: "No branches.",
    });
    return dd.root;
  }

  function paintRow(e) {
    if (!e.row) return;
    e.row.className = "sel-row" + (!isReady(e) && !e.loading ? " missing" : "");
    put(e.row,
      h("div", { role: "cell" }, h("div", { class: "cell-title" }, e.source === "local" ? [icon("folder"), " "] : null, e.title), e.sub ? h("div", { class: "cell-sub" }, e.sub) : null),
      h("div", { role: "cell" }, branchCell(e)),
      h("div", { role: "cell", class: "num" }, h("button", { type: "button", class: "btn ghost icon-only sm", "aria-label": "Remove " + e.title, title: "Remove", onclick: () => removeEntry(e.key) }, icon("x"))));
  }

  function paintStart() {
    const go = document.getElementById("start-btn");
    const hint = document.getElementById("start-hint");
    if (!go || !hint) return;
    const list = [...state.sel.values()];
    const waiting = list.filter((e) => !isReady(e));
    const max = (state.meta && state.meta.max_targets) || 200;
    go.disabled = !list.length || waiting.length > 0 || list.length > max || state.starting;
    if (!state.starting) put(go, icon("play"), list.length > 1 ? `Start scan of ${list.length} repositories` : "Start scan");
    hint.textContent = !list.length ? ""
      : list.length > max ? `At most ${max} repositories in one scan.`
      : waiting.some((e) => e.loading) ? "Loading branches…"
      : waiting.length ? `Choose a branch for ${waiting.length === 1 ? "1 more repository" : waiting.length + " more repositories"} (or remove ${waiting.length === 1 ? "it" : "them"}).`
      : "Every repository has a branch.";
  }

  function paintBranches() {
    const card = document.getElementById("branch-card");
    if (!card) return;
    const list = [...state.sel.values()];
    const head = h("div", { class: "card-head" },
      h("div", { class: "step" + (list.length ? "" : " off") }, h("span", { class: "step-n" }, "2"),
        h("div", {}, h("h2", { class: "card-title" }, "Choose a branch for each repository"),
          h("p", { class: "card-sub" }, "The default branch is pre-selected. Only the current files on that branch are scanned, not the history."))),
      list.length ? h("button", { type: "button", class: "btn ghost sm", onclick: () => { state.sel.clear(); selectionChanged(); } }, icon("x"), "Clear the list") : null);
    if (!list.length) {
      put(card, head, h("div", { class: "card-body" }, h("div", { class: "empty" }, "No repositories yet: choose them above.")));
      return;
    }
    const rows = list.map((e) => { e.row = h("div", { class: "sel-row", role: "row" }); paintRow(e); return e.row; });
    const nameInput = h("input", { class: "text-input plain", type: "text", maxlength: "120", value: state.runName, placeholder: "Scan name (optional), for example Data platform, December", "aria-label": "Scan name (optional)" });
    nameInput.addEventListener("input", () => { state.runName = nameInput.value; });
    put(card, head, h("div", { class: "card-body" },
      h("div", { class: "sel-list", role: "table", "aria-label": "Repositories and branches to scan" },
        h("div", { class: "sel-head", role: "row" }, h("span", { role: "columnheader" }, `Repository (${list.length})`), h("span", { role: "columnheader" }, "Branch"), h("span", { role: "columnheader", class: "sr-only" }, "Remove")),
        rows),
      h("div", { class: "start-row" },
        h("div", { class: "name" }, nameInput),
        h("div", { class: "grp" }, h("span", { class: "start-hint", id: "start-hint", "aria-live": "polite" }),
          h("button", { type: "button", class: "btn primary go", id: "start-btn", onclick: startScan }, icon("play"), "Start scan"))),
      h("div", { class: "form-error", role: "alert", id: "start-err", hidden: true })));
    paintStart();
  }

  async function startScan() {
    const list = [...state.sel.values()];
    if (!list.length || list.some((e) => !isReady(e)) || state.starting) return;
    const go = document.getElementById("start-btn");
    const err = document.getElementById("start-err");
    state.starting = true;
    paintStart();
    put(go, h("span", { class: "spinner", "aria-hidden": "true" }), "Starting…");
    err.hidden = true;
    const targets = list.map((e) => (e.source === "browse" ? { org: e.org, project: e.project, repo: e.repo, branch: e.branch }
      : e.path ? { path: e.path, branch: e.branch } : { url: e.url, branch: e.branch }));
    try {
      const res = await api("/api/runs", { method: "POST", body: JSON.stringify({ name: state.runName.trim() || null, targets }) });
      state.starting = false;
      location.hash = "#/run/" + res.id;
    } catch (ex) {
      state.starting = false;
      put(err, icon("alert"), ex.message);
      err.hidden = false;
      paintStart();
    }
  }

  // ================================================================== home
  function renderHome() {
    document.title = "MI-Scan · Service principal to managed identity migration";
    const m = state.meta || {};
    const local = !!(m.local_folders && m.local_folders.enabled);
    const modes = [["browse", "Azure DevOps organization", "building"], ["url", "Paste a URL", "link"]];
    if (local) modes.push(["local", "Local folder", "folder"]);
    if (!state.mode || !modes.some(([k]) => k === state.mode)) state.mode = "browse";
    const tabs = h("div", { class: "mode-tabs", role: "tablist", "aria-label": "How to choose repositories" },
      modes.map(([k, label, ic]) => h("button", { type: "button", role: "tab", "aria-selected": String(state.mode === k), onclick: () => { state.mode = k; renderHome(); } }, icon(ic), label)));
    const fact = (ic, text) => h("span", { class: "pill" }, icon(ic), text);
    const recent = h("section", { class: "card section-gap", hidden: true });
    put(app,
      h("section", { class: "hero" },
        h("h1", {}, "Find every service principal sign-in"),
        h("p", {}, "Choose Azure DevOps repositories and a branch for each. MI-Scan reads the current files on that branch, finds every place a service principal signs in (Databricks, Data Factory, pipelines, infrastructure, application code and configuration) and says what to change to use a managed identity instead. The result is an Excel workbook to plan and track the work, and a dashboard."),
        h("div", { class: "facts" },
          fact("lock", "Read-only: nothing in Azure DevOps is changed"),
          fact("shield", "Rule-based and local: no AI calls"),
          fact("key", "Secret values are always masked"),
          m.rules ? fact("policy", `${m.rules} rules · version ${m.rules_version}`) : null)),
      h("section", { class: "card" },
        h("div", { class: "card-head" },
          h("div", { class: "step" }, h("span", { class: "step-n" }, "1"),
            h("div", {}, h("h2", { class: "card-title" }, "Choose repositories"),
              h("p", { class: "card-sub" }, "Pick them from an organization, paste repository URLs" + (local ? " or add local folders." : ".")))),
          tabs),
        h("div", { class: "card-body" }, state.mode === "browse" ? browsePanel() : state.mode === "url" ? urlPanel() : localPanel())),
      h("section", { class: "card section-gap", id: "branch-card" }),
      recent);
    paintBranches();
    loadRecent(recent);
  }

  async function loadRecent(card) {
    let runs = [];
    try { runs = (await api("/api/runs?limit=5")).runs; } catch (_) { /* ignore */ }
    if (!runs.length || state.view !== "home") return;
    card.hidden = false;
    put(card,
      h("div", { class: "card-head" }, h("div", {}, h("h2", { class: "card-title" }, "Recent scans"), h("p", { class: "card-sub" }, "Open a dashboard or download the Excel workbook again.")),
        h("a", { class: "btn sm", href: "#/runs" }, icon("list"), "All past scans")),
      h("div", { class: "card-body" }, runsTable(runs, () => loadRecent(card))));
  }

  // ================================================================== past scans
  const statusColors = () => ({ needs: C.cssVar("--mp-status-needs"), partial: C.cssVar("--mp-status-partial"), migrated: C.cssVar("--mp-status-migrated") });
  function statusMeter(t) {
    const sc = statusColors();
    const meter = C.meter([{ label: "Needs change", value: t.needs || 0, color: sc.needs }, { label: "Partially migrated", value: t.partial || 0, color: sc.partial },
      { label: "Migrated", value: t.migrated || 0, color: sc.migrated }], t.change_points);
    meter.setAttribute("role", "img");
    meter.setAttribute("aria-label", `Needs change ${t.needs || 0}, partially migrated ${t.partial || 0}, migrated ${t.migrated || 0}`);
    meter.title = `Needs change ${n(t.needs)} · Partially migrated ${n(t.partial)} · Migrated ${n(t.migrated)}`;
    return meter;
  }

  function runsTable(runs, reload) {
    const rows = runs.map((r) => {
      const t = r.totals || {};
      const names = (r.targets || []).map((x) => x.display || x.repository);
      const done = r.status !== "running";
      const href = "#/run/" + r.id;
      const label = r.name || (names.length === 1 ? names[0] : `Scan of ${names.length} repositories`);
      return h("tr", {},
        h("td", {}, h("div", { class: "cell-title" }, h("a", { href }, label)),
          h("div", { class: "cell-sub" }, names.slice(0, 4).join(", ") + (names.length > 4 ? ` and ${names.length - 4} more` : ""))),
        h("td", {}, r.organization || "—", h("div", { class: "cell-sub" }, r.who || "")),
        h("td", { class: "muted" }, when(r.created)),
        h("td", {}, r.status === "running" && r.progress ? h("span", { class: "badge running" }, `Running · ${r.progress.done} of ${r.progress.total}`) : statusBadge(r.status)),
        h("td", { class: "num" }, done && t.change_points !== undefined ? n(t.change_points) : "—"),
        h("td", {}, done && t.change_points ? h("div", { class: "pct" }, statusMeter(t), h("span", { class: "num faint" }, pct(t.pct_migrated))) : "—"),
        h("td", { class: "num" }, done && t.days !== undefined ? days(t.days) : "—"),
        h("td", {}, h("div", { class: "grp" },
          h("a", { class: "btn sm", href }, icon(done ? "chart" : "clock"), done ? "Dashboard" : "Progress"),
          done ? h("a", { class: "btn sm", href: "/api/runs/" + encodeURIComponent(r.id) + "/excel", download: "" }, icon("download"), "Excel") : null,
          done ? h("button", { type: "button", class: "btn ghost icon-only sm", "aria-label": "Delete the scan " + label, title: "Delete this scan", onclick: async () => {
            if (!confirm(`Delete the scan "${label}" of ${fmtDate(r.created)}? Its dashboard and workbook can no longer be opened.`)) return;
            try { await api("/api/runs/" + encodeURIComponent(r.id), { method: "DELETE" }); toast("Scan deleted."); reload(); } catch (ex) { toast(ex.message); }
          } }, icon("trash")) : null)));
    });
    return h("div", { class: "table-wrap runs-table" }, h("table", { class: "data" },
      h("thead", {}, h("tr", {}, h("th", {}, "Scan"), h("th", {}, "Organization · run by"), h("th", {}, "Started"), h("th", {}, "Status"),
        h("th", { class: "num" }, "Change points"), h("th", {}, "% migrated"), h("th", { class: "num" }, "Est. days"), h("th", { class: "num" }, h("span", { class: "sr-only" }, "Actions")))),
      h("tbody", {}, rows)));
  }

  function renderRuns() {
    document.title = "Past scans · MI-Scan";
    const body = h("div", { class: "card-body" }, h("div", { class: "splash" }, h("span", { class: "spinner", "aria-hidden": "true" }), "Loading…"));
    put(app,
      h("section", { class: "hero" }, h("h1", {}, "Past scans"),
        h("p", {}, "Every scan run on this server. Open its dashboard, or download its Excel workbook again: it is rebuilt from the stored result.")),
      h("section", { class: "card" }, body));
    refreshRuns(body);
  }
  async function refreshRuns(body) {
    let runs;
    try { runs = (await api("/api/runs?limit=200")).runs; } catch (ex) {
      if (state.view === "runs") put(body, h("div", { class: "banner error" }, icon("alert"), ex.message));
      return;
    }
    if (state.view !== "runs") return;
    put(body, runs.length ? runsTable(runs, () => refreshRuns(body)) : h("div", { class: "empty" }, "No scans yet. ", h("a", { href: "#/" }, "Start one.")));
    stopPoll();
    if (runs.some((r) => r.status === "running")) state.poll = setTimeout(() => { if (state.view === "runs") refreshRuns(body); }, 3000);
  }

  // ================================================================== progress
  async function loadRun(id) {
    let run;
    try { run = await api("/api/runs/" + encodeURIComponent(id)); } catch (ex) {
      if (state.runId === id && state.view === "run") renderMissing(ex.message);
      return;
    }
    if (state.runId !== id || state.view !== "run") return;
    if (run.status === "running") {
      renderProgress(run);
      state.poll = setTimeout(() => loadRun(id), 1000);
      return;
    }
    loadDashboard(id, 0);
  }

  async function loadDashboard(id, attempt) {
    let d;
    try { d = await api("/api/runs/" + encodeURIComponent(id) + "/dashboard"); } catch (ex) {
      if (state.runId !== id || state.view !== "run") return;
      if (ex.status === 409 && attempt < 30) { state.poll = setTimeout(() => loadDashboard(id, attempt + 1), 700); return; }
      renderMissing(ex.message);
      return;
    }
    if (state.runId !== id || state.view !== "run") return;
    renderDashboard(d);
  }

  function renderMissing(msg) {
    document.title = "Scan not available · MI-Scan";
    put(app, h("div", { class: "card progress-card" },
      h("div", { class: "progress-title" }, h("div", { class: "cap-icon" }, icon("alert")), h("h2", {}, "This scan is not available")),
      h("p", { class: "muted" }, msg),
      h("div", { class: "btn-row" }, h("a", { class: "btn", href: "#/runs" }, "Past scans"), h("a", { class: "btn primary", href: "#/" }, "New scan"))));
  }

  function progressRow(r) {
    const t = r.target || {};
    const scanned = r.files_total ? Math.min(1, (r.files_scanned || 0) / r.files_total) : 0.5;
    const p = r.status === "done" || r.status === "failed" ? 100 : r.status === "scanning" ? Math.round(30 + 70 * scanned) : r.status === "cloning" ? 15 : 0;
    const msg = r.status === "failed" ? r.error || r.message || "Failed"
      : r.status === "queued" ? "Waiting for a free worker"
      : r.status === "done" ? `${plural(r.files_scanned || 0, "file", "files")} scanned` + (r.skipped_count ? ` · ${n(r.skipped_count)} skipped` : "")
      : r.message || "";
    return h("li", { class: "progress-row " + r.status },
      h("div", {}, h("div", { class: "cell-title" }, t.display || t.repository || t.url), h("div", { class: "cell-sub" }, icon("branch"), " ", t.branch || "")),
      h("div", {}, h("div", { class: "bar slim", role: "progressbar", "aria-label": (t.display || "") + " progress", "aria-valuenow": String(p), "aria-valuemin": "0", "aria-valuemax": "100" }, h("span", { style: { width: p + "%" } })),
        h("div", { class: "msg" }, msg)),
      h("div", { class: "result" }, r.status === "done" ? h("span", { class: "badge done" }, plural(r.change_points || 0, "change point", "change points")) : statusBadge(r.status)));
  }

  function renderProgress(run) {
    const repos = run.repos || [];
    const total = repos.length;
    const finished = repos.filter((r) => r.status === "done" || r.status === "failed").length;
    const failed = repos.filter((r) => r.status === "failed").length;
    const p = total ? Math.round((finished / total) * 100) : 0;
    const secs = Math.max(0, Math.round((Date.now() - new Date(run.created).getTime()) / 1000));
    const what = total ? plural(total, "repository", "repositories") : "";
    document.title = `Scanning ${what} · MI-Scan`;
    put(app, h("div", { class: "card progress-card" },
      h("div", { class: "progress-title" }, h("div", { class: "cap-icon" }, icon("search")),
        h("div", {}, h("h2", {}, run.phase === "saving" ? "Saving the results…" : total ? `Scanning ${what}` : "Starting the scan…"),
          h("div", { class: "muted" }, [run.name, run.organization].filter(Boolean).join(" · ")))),
      h("div", { class: "bar", role: "progressbar", "aria-label": "Overall progress", "aria-valuenow": String(p), "aria-valuemin": "0", "aria-valuemax": "100" }, h("span", { style: { width: p + "%" } })),
      h("div", { class: "progress-meta" }, h("span", {}, `${finished} of ${total} finished` + (failed ? ` · ${failed} failed` : "")), h("span", { class: "num" }, `${p}% · ${fmtSecs(secs)}`)),
      total ? h("ul", { class: "progress-list" }, repos.map(progressRow)) : null,
      h("div", { class: "btn-row" }, h("a", { class: "btn", href: "#/" }, icon("arrowLeft"), "New scan"),
        h("span", { class: "faint" }, "You can leave this page: the scan carries on and is listed under Past scans."))));
  }

  // ================================================================== dashboard (the same figures as the workbook's Summary sheet)
  const NUM_COLS = [["workflows", "Workflows found"], ["change_points", "Change points"], ["small", "Small"], ["medium", "Medium"], ["large", "Large"], ["days", "Estimated days"], ["pct_migrated", "% migrated"]];
  function numCells(r) {
    return NUM_COLS.map(([k]) => h("td", { class: "num" },
      k === "days" ? days(r[k]) : k === "pct_migrated" ? (r.change_points ? h("span", { class: "pct" }, statusMeter(r), pct(r.pct_migrated)) : "—") : n(r[k])));
  }
  function numHead(first) {
    return h("thead", {}, h("tr", {}, first.map((l) => h("th", {}, l)), NUM_COLS.map(([, l]) => h("th", { class: "num" }, l))));
  }
  function kpi(cls, label, value, sub) {
    return h("div", { class: "kpi" + (cls ? " " + cls : "") }, h("div", { class: "kpi-label" }, label), h("div", { class: "kpi-value" }, value), h("div", { class: "kpi-sub" }, sub));
  }
  function card(title, sub, body, extra) {
    return h("section", { class: "card" + (extra ? " " + extra : "") },
      h("div", { class: "card-head" }, h("div", {}, h("h2", { class: "card-title" }, title), sub ? h("p", { class: "card-sub" }, sub) : null)),
      h("div", { class: "card-body" }, body));
  }
  function repoLabel(r, all) {
    const twice = all.filter((x) => x.repository === r.repository).length > 1;
    return twice ? `${r.repository} (${r.branch})` : r.repository;
  }

  function repoTable(d) {
    const rows = d.per_repo.map((r) => h("tr", {},
      h("td", {}, h("div", { class: "cell-title" }, r.url ? h("a", { href: r.url, target: "_blank", rel: "noopener noreferrer" }, r.repository) : r.repository,
        r.status === "failed" ? [" ", h("span", { class: "badge failed", title: r.error || "" }, "Not scanned")] : null),
      r.organization ? h("div", { class: "cell-sub" }, r.organization) : null),
      h("td", { class: "mono" }, r.branch),
      numCells(r)));
    return h("div", { class: "table-wrap" }, h("table", { class: "data" }, numHead(["Repository", "Branch"]), h("tbody", {}, rows),
      h("tfoot", {}, h("tr", {}, h("td", {}, "Total"), h("td", {}, ""), numCells(d.totals)))));
  }

  function categoryTable(d) {
    return h("div", { class: "table-wrap" }, h("table", { class: "data" }, numHead(["Category"]),
      h("tbody", {}, d.per_category.map((c) => h("tr", {}, h("td", { class: "cell-title" }, c.category), numCells(c)))),
      h("tfoot", {}, h("tr", {}, h("td", {}, "Total"), numCells(d.totals)))));
  }

  function scanDetails(d) {
    return h("div", { class: "table-wrap" }, h("table", { class: "data" },
      h("thead", {}, h("tr", {}, h("th", {}, "Repository"), h("th", {}, "Branch"), h("th", {}, "Commit"), h("th", { class: "num" }, "Files scanned"), h("th", { class: "num" }, "Files skipped"), h("th", {}, "Result"))),
      h("tbody", {}, d.repos.map((r) => h("tr", {},
        h("td", { class: "cell-title" }, r.name), h("td", { class: "mono" }, r.branch), h("td", { class: "mono", title: r.commit || "" }, r.commit ? r.commit.slice(0, 10) : "—"),
        h("td", { class: "num" }, n(r.files_scanned)), h("td", { class: "num" }, n(r.skipped)),
        h("td", {}, r.status === "failed" ? h("span", { title: r.error || "" }, statusBadge("failed"), " ", h("span", { class: "cell-sub" }, r.error || "")) : statusBadge(r.status)))))));
  }

  function renderDashboard(d) {
    const t = d.totals || {};
    const w = d.weights || {};
    const sc = statusColors();
    const sps = d.service_principals || { count: 0 };
    const failed = (d.repos || []).filter((r) => r.status === "failed");
    const title = d.name || "Service principal migration scan";
    document.title = title + " · MI-Scan";
    setPrintCss(d.id);
    const remaining = (t.small || 0) + (t.medium || 0) + (t.large || 0);
    const share = (k) => (t.change_points ? Math.round(((k || 0) / t.change_points) * 100) + "% of change points" : "No change points");
    const barBox = h("div", {});
    const donutBox = h("div", {});
    put(app,
      h("section", { class: "rp-hero" },
        h("div", { class: "rp-hero-text" },
          h("div", { class: "rp-kicker" }, "Confidential · Migration scan"),
          h("h1", {}, title),
          h("p", {}, plural(t.repositories || 0, "repository", "repositories"), d.organization ? ` in ${d.organization}` : "",
            ` · scanned ${fmtDate(d.created)} by ${d.who || "—"} · rules ${d.rules_version} · ${d.app} ${d.version}`)),
        h("img", { class: "rp-hero-logo", src: "/api/logo", alt: "Mars" })),
      h("div", { class: "dash-actions" },
        h("div", { class: "grp" }, h("a", { class: "btn ghost", href: "#/runs" }, icon("arrowLeft"), "Past scans")),
        h("div", { class: "grp" },
          h("button", { type: "button", class: "btn", onclick: () => window.print() }, icon("printer"), "Print"),
          h("a", { class: "btn primary", href: "/api/runs/" + encodeURIComponent(d.id) + "/excel", download: d.excel_name || "" }, icon("download"), "Download Excel"))),
      d.status === "failed" && d.error ? h("div", { class: "banner error", role: "alert" }, icon("alert"), h("div", {}, h("b", {}, "The scan did not finish. "), d.error)) : null,
      failed.length ? h("div", { class: "banner error", role: "alert" }, icon("alert"),
        h("div", {}, h("b", {}, plural(failed.length, "repository", "repositories") + " could not be scanned"), ` and ${failed.length === 1 ? "is" : "are"} not counted below.`,
          h("ul", {}, failed.map((r) => h("li", {}, h("b", {}, r.name), ` (${r.branch}): `, r.error || "failed"))))) : null,
      h("div", { class: "kpis" },
        kpi("", "Change points", n(t.change_points), `${plural(t.workflows || 0, "workflow", "workflows")} · ${plural(sps.count || 0, "service principal", "service principals")}`),
        kpi("needs", "Needs change", n(t.needs), share(t.needs)),
        kpi("partial", "Partially migrated", n(t.partial), share(t.partial)),
        kpi("migrated", "Migrated", n(t.migrated), `${pct(t.pct_migrated)} of change points migrated`),
        kpi("", "Remaining work", n(remaining), h("div", { class: "effort-row" }, effortBadge("small", `Small ${n(t.small)}`), effortBadge("medium", `Medium ${n(t.medium)}`), effortBadge("large", `Large ${n(t.large)}`))),
        kpi("", "Rough estimate", days(t.days) + " days", `Small ${days(w.Small)}, Medium ${days(w.Medium)}, Large ${days(w.Large)} days each. An estimate, not a plan.`)),
      h("div", { class: "grid grid-main section-gap" },
        card("Change points per repository", ["By status.", h("span", { class: "no-print" }, " Hover a bar for the numbers.")], barBox),
        card("Status split", "Every change point in this scan", donutBox)),
      card("By repository", "The same figures as the Summary sheet of the Excel workbook.", repoTable(d), "section-gap"),
      card("By category", "Where the change points are.", categoryTable(d), "section-gap"),
      card("Scan details", "What was read: one branch per repository, current files only.", scanDetails(d), "section-gap"),
      h("p", { class: "foot-note" },
        `Estimated days = Small × ${days(w.Small)} + Medium × ${days(w.Medium)} + Large × ${days(w.Large)} days, counting change points that are not migrated yet. `,
        "Change the Assumptions cells on the workbook's Summary sheet to try other figures. Every change point, with its file, line, recommended change and effort, is in the workbook."));
    C.hbars(barBox, d.per_repo.map((r) => ({ label: repoLabel(r, d.per_repo), values: { needs: r.needs, partial: r.partial, migrated: r.migrated } })), {
      stack: [{ key: "needs", label: "Needs change", color: sc.needs }, { key: "partial", label: "Partially migrated", color: sc.partial }, { key: "migrated", label: "Migrated", color: sc.migrated }],
      labelWidth: 230, ariaLabel: "Change points per repository, by status", emptyText: "No repositories",
    });
    C.donut(donutBox, [{ label: "Needs change", value: t.needs || 0, color: sc.needs }, { label: "Partially migrated", value: t.partial || 0, color: sc.partial },
      { label: "Migrated", value: t.migrated || 0, color: sc.migrated }], {
      centerLabel: "change points", ariaLabel: `Status split: ${n(t.needs)} need change, ${n(t.partial)} partially migrated, ${n(t.migrated)} migrated`,
    });
  }

  // ================================================================== boot
  async function boot() {
    try { await finishAzureSignIn(); } catch (error) { toast(error.message, 6000); }
    try { state.meta = await api("/api/meta"); } catch (_) { state.meta = null; }
    window.addEventListener("hashchange", route);
    route();
  }
  boot();
})();
