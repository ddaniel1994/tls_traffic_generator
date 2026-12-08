import { RollingLineChart } from "/static/charts.js?v=20261208b";

const $ = (id) => document.getElementById(id);

const RESERVED_PORTS = new Set([2001, 2002, 8000, 8001, 8002, 8080]);
const TLS_ORDER = { TLSv1: 1, "TLSv1.0": 1, "TLSv1.1": 2, "TLSv1.2": 3, "TLSv1.3": 4 };

const appState = {
  cluster: null,
  capabilities: null,
  defaultConfig: null,
  profiles: [],
  selectedProfileId: null,
  profileSearch: "",
  nextSeq: 1,
  activeView: "builder",
  activeSubtab: "general",
  activeTlsCat: "protocol",
  activeCipherCat: "tls13",
  activeLoadCat: "traffic",
  activeSide: "shared",
  asymmetric: false,
  telemetryFilter: "",
  runState: "IDLE",
  latestSnapshot: null,
  charts: {},
  sse: null,
  isSyncing: false,
  historyRuns: [],
  viewingHistoryRunId: "",
  launchIfaces: { client: "eth0", server: "eth0", autoCleanup: true },
};

function deepClone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function escHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function makeFallbackDefaultConfig() {
  return {
    name: "New TLS Profile",
    allow_mismatch_negative_test: false,
    network: {
      client_interface: "eth0",
      server_interface: "eth0",
      client_cidr: "172.20.0.0/16",
      server_cidr: "172.21.0.0/20",
      server_ports: [443],
      tuple_distribution: "round_robin",
      auto_cleanup_routes: true,
    },
    load: {
      mode: "cps",
      worker_threads: 4,
      max_concurrent: 2000,
      target_cps: 0,
      ramp_up_sec: 1,
      ramp_down_sec: 3,
      stop_condition: {
        type: "total_connections",
        duration_sec: 30,
        total_connections: 1000000,
        total_bytes: 0,
      },
      close_mode: "graceful_fin",
      payload_direction: "bidirectional",
      io_chunk_bytes: 4096,
      payload_bytes: 0,
      request_bytes: 64,
      response_bytes: 64,
      requests_per_conn: 0,
      think_time_ms: 0,
    },
    tls: {
      shared: {
        seclevel: 2,
        min_version: "TLSv1.2",
        max_version: "TLSv1.3",
        cipher_list:
          "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305",
        ciphersuites: "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
        groups: "X25519:secp256r1:secp384r1",
        sigalgs: "ECDSA+SHA256:RSA-PSS+SHA256:RSA+SHA256",
        client_sigalgs: "",
        server_cipher_preference: true,
        alpn: ["h2", "http/1.1"],
        alpn_enforce: false,
        resumption: { mode: "none", reuse_count: 0, ticket_lifetime_sec: 300, num_tickets: 2 },
        mtls_verify: "none",
        verify_hostname: false,
        verify_depth: 4,
        ocsp_stapling: { server_staple: false, client_require: false },
        extended_master_secret: true,
        encrypt_then_mac: true,
        middlebox_compat: true,
        allow_renegotiation: false,
        key_update_bytes: 0,
        early_data: false,
        max_send_fragment: 16384,
        ssl_conf_cmds: [],
      },
      client_overrides: null,
      server_overrides: null,
      sni: { mode: "fixed", value: "tls.lab.local", list: [] },
      pki: {
        mode: "auto_ephemeral",
        key_type: "ECDSA-P256",
        ca_pem: "",
        server_cert_pem: "",
        server_key_pem: "",
        client_cert_pem: "",
        client_key_pem: "",
      },
    },
  };
}

function getBaseDefaultConfig() {
  return deepClone(appState.defaultConfig || makeFallbackDefaultConfig());
}

function normalizeConfigShape(rawCfg) {
  const base = getBaseDefaultConfig();
  const src = rawCfg && typeof rawCfg === "object" ? rawCfg : {};
  const merged = deepClone(base);
  merged.name = String(src.name || merged.name || "Untitled Profile");
  merged.allow_mismatch_negative_test = Boolean(src.allow_mismatch_negative_test);

  if (src.network && typeof src.network === "object") {
    Object.assign(merged.network, src.network);
    if (!Array.isArray(merged.network.server_ports)) {
      merged.network.server_ports = [443];
    }
  }
  if (src.load && typeof src.load === "object") {
    const stopCond = { ...merged.load.stop_condition, ...(src.load.stop_condition || {}) };
    Object.assign(merged.load, src.load);
    merged.load.stop_condition = stopCond;
  }
  if (src.tls && typeof src.tls === "object") {
    if (src.tls.shared) {
      const res = { ...merged.tls.shared.resumption, ...(src.tls.shared.resumption || {}) };
      const ocsp = { ...merged.tls.shared.ocsp_stapling, ...(src.tls.shared.ocsp_stapling || {}) };
      Object.assign(merged.tls.shared, src.tls.shared);
      merged.tls.shared.resumption = res;
      merged.tls.shared.ocsp_stapling = ocsp;
    }
    merged.tls.client_overrides = src.tls.client_overrides ? deepClone(src.tls.client_overrides) : null;
    merged.tls.server_overrides = src.tls.server_overrides ? deepClone(src.tls.server_overrides) : null;
    if (src.tls.sni) merged.tls.sni = { ...merged.tls.sni, ...src.tls.sni };
    if (src.tls.pki) merged.tls.pki = { ...merged.tls.pki, ...src.tls.pki };
  }
  return merged;
}

function makeProfileItem(cfg, { enabled = false, dirty = false, builtin = false, savedOnServer = false } = {}) {
  const idx = appState.nextSeq++;
  const normalized = normalizeConfigShape(cfg);
  const slug =
    String(normalized.name || `prof_${idx}`)
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "_")
      .replace(/^[_-]+|[_-]+$/g, "")
      .slice(0, 28) || "profile";
  return {
    id: `p${idx}_${slug}`,
    enabled: Boolean(enabled),
    dirty: Boolean(dirty),
    builtin: Boolean(builtin),
    savedOnServer: Boolean(savedOnServer),
    config: normalized,
  };
}

function getSelectedItem() {
  if (!appState.profiles.length) return null;
  const found = appState.profiles.find((q) => q.id === appState.selectedProfileId);
  if (found) return found;
  appState.selectedProfileId = appState.profiles[0].id;
  return appState.profiles[0];
}

function apiFetch(url, opts = {}) {
  return fetch(url, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  }).then(async (res) => {
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text };
    }
    if (!res.ok) {
      const msg =
        (data && data.detail) ||
        (data && data.error) ||
        (data && data.validation && (data.validation.errors || []).join("; ")) ||
        `HTTP ${res.status}`;
      const err = new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  });
}

// ---------- IPv4 CIDR & Port Helpers ----------
function parseIPv4Cidr(raw) {
  const s = String(raw || "").trim();
  const m = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/);
  if (!m) return null;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (octets.some((o) => o < 0 || o > 255)) return null;
  const prefix = m[5] !== undefined ? Number(m[5]) : 32;
  if (prefix < 0 || prefix > 32) return null;
  const ipInt = (((octets[0] << 24) >>> 0) + ((octets[1] << 16) >>> 0) + ((octets[2] << 8) >>> 0) + octets[3]) >>> 0;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const net = (ipInt & mask) >>> 0;
  const size = Math.pow(2, 32 - prefix);
  return {
    start: net,
    end: (net + size - 1) >>> 0,
    prefix,
    count: size,
    norm: `${(net >>> 24) & 255}.${(net >>> 16) & 255}.${(net >>> 8) & 255}.${net & 255}/${prefix}`,
  };
}

function cidrsOverlap(a, b) {
  return Boolean(a && b && a.start <= b.end && b.start <= a.end);
}

function parsePortsInput(raw) {
  const parts = String(raw || "")
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const ports = [];
  const seen = new Set();
  for (const part of parts) {
    if (/^\d+-\d+$/.test(part)) {
      const [aStr, bStr] = part.split("-");
      const a = Number(aStr);
      const b = Number(bStr);
      if (a >= 1 && b <= 65535 && a <= b && b - a <= 512) {
        for (let p = a; p <= b; p++) {
          if (!seen.has(p)) {
            seen.add(p);
            ports.push(p);
          }
        }
      }
    } else if (/^\d+$/.test(part)) {
      const p = Number(part);
      if (p >= 1 && p <= 65535 && !seen.has(p)) {
        seen.add(p);
        ports.push(p);
      }
    }
  }
  return ports;
}

function isPortReserved(p) {
  return RESERVED_PORTS.has(p) || (p >= 30000 && p <= 31099);
}

function formatPortsShort(ports) {
  if (!ports || !ports.length) return "--";
  if (ports.length <= 3) return ports.map((p) => `:${p}`).join(",");
  return `:${ports[0]}..:${ports[ports.length - 1]} (${ports.length})`;
}

function formatCompactNum(n) {
  if (n >= 1e9) return `${(n / 1e9).toFixed(2)}B`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(2)}M`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)}K`;
  return String(n);
}

function formatBytes(b) {
  const n = Number(b || 0);
  if (n >= 1e9) return `${(n / 1e9).toFixed(2)} GB`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(2)} MB`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)} KB`;
  return `${n} B`;
}

function formatBps(bps) {
  const n = Number(bps || 0);
  if (n >= 1e9) return `${(n / 1e9).toFixed(2)} Gbps`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(2)} Mbps`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)} Kbps`;
  return `${Math.round(n)} bps`;
}

function pickNextFreePort() {
  const used = new Set([9100, 9101]);
  RESERVED_PORTS.forEach((p) => used.add(p));
  const listening = (appState.cluster?.server?.ports?.listening || []).map((x) => Number(x.port));
  listening.forEach((p) => used.add(p));
  appState.profiles.forEach((q) => {
    (q.config.network.server_ports || []).forEach((p) => used.add(Number(p)));
  });
  const candidates = [443, 8443, 8444, 8445, 8446, 9443, 9444, 9445, 9446];
  for (const c of candidates) {
    if (!used.has(c) && !isPortReserved(c)) return c;
  }
  for (let p = 10443; p < 29999; p++) {
    if (!used.has(p) && !isPortReserved(p)) return p;
  }
  return 8443;
}

// ---------- Client-side Conflict & Selection Summary ----------
function detectSelectionConflicts() {
  const byId = new Map();
  appState.profiles.forEach((q) => byId.set(q.id, []));

  const serverListening = new Set(
    ((appState.cluster?.server?.ports?.listening) || []).map((x) => Number(x.port))
  );

  const selected = appState.profiles.filter((q) => q.enabled);
  const parsed = selected.map((q) => {
    const net = q.config.network || {};
    const cNet = parseIPv4Cidr(net.client_cidr);
    const sNet = parseIPv4Cidr(net.server_cidr);
    const ports = Array.isArray(net.server_ports) ? net.server_ports.map(Number) : [];
    const sCount = sNet ? sNet.count : 0;
    const wildcard = sCount * ports.length > 256 || sCount === 0;
    return { item: q, cNet, sNet, ports, portSet: new Set(ports), wildcard };
  });

  for (const entry of parsed) {
    const errs = byId.get(entry.item.id);
    if (!entry.cNet) errs.push({ level: "err", msg: "Invalid Client CIDR" });
    if (!entry.sNet) errs.push({ level: "err", msg: "Invalid Server CIDR" });
    if (entry.cNet && entry.sNet && cidrsOverlap(entry.cNet, entry.sNet)) {
      errs.push({ level: "err", msg: "Client CIDR overlaps Server CIDR" });
    }
    if (!entry.ports.length) {
      errs.push({ level: "err", msg: "No valid Server port" });
    }
    for (const p of entry.ports) {
      if (isPortReserved(p)) {
        errs.push({ level: "err", msg: `Reserved port :${p}` });
        break;
      }
      if (serverListening.has(p)) {
        errs.push({ level: "err", msg: `Port :${p} already listening` });
        break;
      }
    }
  }

  for (let i = 0; i < parsed.length; i++) {
    for (let j = i + 1; j < parsed.length; j++) {
      const a = parsed[i];
      const b = parsed[j];
      const sharedPorts = a.ports.filter((p) => b.portSet.has(p));
      if (sharedPorts.length) {
        const collides = a.wildcard || b.wildcard || (a.sNet && b.sNet && cidrsOverlap(a.sNet, b.sNet));
        if (collides) {
          byId.get(a.item.id).push({
            level: "err",
            msg: `Port :${sharedPorts[0]} overlaps "${b.item.config.name}"`,
          });
          byId.get(b.item.id).push({
            level: "err",
            msg: `Port :${sharedPorts[0]} overlaps "${a.item.config.name}"`,
          });
        }
      }
      if (a.cNet && b.sNet && cidrsOverlap(a.cNet, b.sNet)) {
        byId.get(a.item.id).push({
          level: "err",
          msg: `Client CIDR overlaps "${b.item.config.name}" Server CIDR`,
        });
      }
      if (a.sNet && b.cNet && cidrsOverlap(a.sNet, b.cNet)) {
        byId.get(b.item.id).push({
          level: "err",
          msg: `Server CIDR overlaps "${a.item.config.name}" Client CIDR`,
        });
      }
      if (a.cNet && b.cNet && a.cNet.norm !== b.cNet.norm && cidrsOverlap(a.cNet, b.cNet)) {
        byId.get(a.item.id).push({
          level: "err",
          msg: `Client CIDR partially overlaps "${b.item.config.name}"`,
        });
      }
      if (a.sNet && b.sNet && a.sNet.norm !== b.sNet.norm && cidrsOverlap(a.sNet, b.sNet)) {
        byId.get(a.item.id).push({
          level: "err",
          msg: `Server CIDR partially overlaps "${b.item.config.name}"`,
        });
      }
    }
  }

  let hasErrors = false;
  let hasWarnings = false;
  let conflictCount = 0;
  for (const issues of byId.values()) {
    if (issues.some((x) => x.level === "err")) hasErrors = true;
    if (issues.some((x) => x.level === "warn")) hasWarnings = true;
    conflictCount += issues.length;
  }

  let totalTargetCps = 0;
  let hasUnthrottled = false;
  let totalWorkers = 0;
  for (const q of selected) {
    const cps = Number(q.config.load?.target_cps || 0);
    if (cps === 0) hasUnthrottled = true;
    totalTargetCps += cps;
    totalWorkers += Math.max(1, Number(q.config.load?.worker_threads || 1));
  }

  return {
    byId,
    hasErrors,
    hasWarnings,
    conflictCount,
    enabledCount: selected.length,
    totalCount: appState.profiles.length,
    totalTargetCps,
    hasUnthrottled,
    totalWorkers,
  };
}

// ---------- Effective TLS Side Helper ----------
function getEditableTlsObj(cfg) {
  if (!appState.asymmetric || appState.activeSide === "shared") {
    return cfg.tls.shared;
  }
  const key = appState.activeSide === "client" ? "client_overrides" : "server_overrides";
  if (!cfg.tls[key]) {
    cfg.tls[key] = deepClone(cfg.tls.shared);
  }
  return cfg.tls[key];
}

// ---------- Render Functions ----------
function renderProfilesList() {
  const analysis = detectSelectionConflicts();
  const sel = getSelectedItem();

  $("queue-enabled-summary").textContent = `${analysis.enabledCount} / ${analysis.totalCount} selected`;
  $("nav-queue-count").textContent = String(analysis.enabledCount);

  if (analysis.enabledCount === 0) {
    $("queue-total-cps").textContent = "0";
  } else if (analysis.hasUnthrottled) {
    $("queue-total-cps").textContent =
      analysis.totalTargetCps > 0 ? `${formatCompactNum(analysis.totalTargetCps)}+` : "Max";
  } else {
    $("queue-total-cps").textContent = `${formatCompactNum(analysis.totalTargetCps)}/s`;
  }
  $("queue-total-workers").textContent = String(analysis.totalWorkers);

  const statusEl = $("queue-conflict-summary");
  if (analysis.enabledCount === 0) {
    statusEl.textContent = "None selected";
    statusEl.className = "qm-status warn";
  } else if (analysis.hasErrors) {
    statusEl.textContent = `${analysis.conflictCount} conflict(s)`;
    statusEl.className = "qm-status err";
  } else if (analysis.hasWarnings) {
    statusEl.textContent = `${analysis.conflictCount} warning(s)`;
    statusEl.className = "qm-status warn";
  } else {
    statusEl.textContent = "Ready";
    statusEl.className = "qm-status ok";
  }

  const filter = (appState.profileSearch || "").trim().toLowerCase();
  const visible = filter
    ? appState.profiles.filter((item) => String(item.config.name || "").toLowerCase().includes(filter))
    : appState.profiles;

  const listEl = $("run-queue-list");
  if (!visible.length) {
    listEl.innerHTML = `
      <div class="empty-queue-box">
        <p><strong>${appState.profiles.length ? "No matching profiles" : "No profiles found"}</strong></p>
        <p class="field-hint">Create a new profile with + New or import JSON.</p>
      </div>`;
  } else {
    listEl.innerHTML = visible
      .map((item) => {
        const cfg = item.config;
        const tls = cfg.tls?.shared || {};
        const load = cfg.load || {};
        const net = cfg.network || {};
        const issues = analysis.byId.get(item.id) || [];
        const hasErr = issues.some((x) => x.level === "err");
        const isSel = sel && sel.id === item.id;

        const cpsLabel =
          Number(load.target_cps || 0) > 0 ? `${formatCompactNum(load.target_cps)}/s` : "max";
        const meta1 = `${escHtml(tls.min_version || "1.2")}–${escHtml(tls.max_version || "1.3")} · ${escHtml((load.mode || "cps").toUpperCase())} ${cpsLabel} · ${Number(load.worker_threads || 1)}w`;
        const meta2 = `${escHtml(net.client_cidr)} → ${escHtml(net.server_cidr)} ${escHtml(formatPortsShort(net.server_ports))}`;

        let badgesHtml = "";
        if (item.enabled) {
          if (issues.length) {
            badgesHtml = issues
              .slice(0, 2)
              .map((iss) => `<span class="conflict-badge ${iss.level}">${escHtml(iss.msg)}</span>`)
              .join("");
          } else {
            badgesHtml = `<span class="conflict-badge ok">Selected for Run</span>`;
          }
        } else {
          badgesHtml = `<span class="profile-source-pill">${item.builtin ? "Default" : item.savedOnServer ? "Saved" : "Draft"}</span>`;
        }

        const delBtn = item.builtin
          ? ""
          : `<button type="button" class="queue-btn del" data-action="del" data-id="${escHtml(item.id)}" title="Delete profile">✕</button>`;

        return `
          <div class="queue-item ${isSel ? "selected" : ""} ${item.enabled ? "" : "disabled"} ${hasErr ? "has-conflict" : ""}" data-id="${escHtml(item.id)}">
            <div class="queue-item-top">
              <div class="queue-item-left">
                <input type="checkbox" class="queue-item-enable" data-action="toggle" data-id="${escHtml(item.id)}" ${item.enabled ? "checked" : ""} aria-label="Select profile ${escHtml(cfg.name)} for run" />
                <span class="queue-item-name" title="${escHtml(cfg.name)}">${escHtml(cfg.name)}</span>
                ${item.dirty ? '<span class="dirty-dot" title="Unsaved changes"></span>' : ""}
              </div>
              <div class="queue-item-actions">
                <button type="button" class="queue-btn" data-action="dup" data-id="${escHtml(item.id)}" title="Duplicate profile">Dup</button>
                ${delBtn}
              </div>
            </div>
            <div class="queue-item-meta mono">${meta1}<br/>${meta2}</div>
            <div class="queue-item-badges">${badgesHtml}</div>
          </div>`;
      })
      .join("");
  }

  if (sel) {
    $("profile-dirty-badge").classList.toggle("hidden", !sel.dirty);
  }

  updateTopbarActionState(analysis.enabledCount, analysis.hasErrors);
}

function intToIPv4(n) {
  return `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
}

function renderTupleSamples() {
  const box = $("tuple-samples-box");
  const listEl = $("tuple-samples-list");
  if (!box || !listEl || box.classList.contains("hidden")) return;

  const cNet = parseIPv4Cidr($("net-client-cidr").value);
  const sNet = parseIPv4Cidr($("net-server-cidr").value);
  const ports = parsePortsInput($("net-server-ports").value);
  const dist = $("net-tuple-dist").value || "round_robin";

  if (!cNet || !sNet || !ports.length) {
    $("tuple-samples-title").textContent = "Sample 4-Tuples";
    listEl.innerHTML = `<span class="field-hint error">Enter valid Client CIDR, Server CIDR, and Server Port(s) to preview samples.</span>`;
    return;
  }

  $("tuple-samples-title").textContent =
    dist === "random"
      ? "Sample 4-Tuples — Random Hash (8 connections)"
      : "Sample 4-Tuples — Round Robin (first 8 connections)";

  const rows = [];
  for (let i = 0; i < 8; i++) {
    let cIdx;
    let sIdx;
    let pIdx;
    let ephPort;
    if (dist === "random") {
      cIdx = Math.floor(Math.random() * cNet.count);
      sIdx = Math.floor(Math.random() * sNet.count);
      pIdx = Math.floor(Math.random() * ports.length);
      ephPort = 32768 + Math.floor(Math.random() * 28232);
    } else {
      cIdx = i % cNet.count;
      sIdx = Math.floor(i / cNet.count) % sNet.count;
      pIdx = Math.floor(i / (cNet.count * sNet.count)) % ports.length;
      ephPort = 32768 + (i % 28232);
    }
    const cIp = intToIPv4((cNet.start + cIdx) >>> 0);
    const sIp = intToIPv4((sNet.start + sIdx) >>> 0);
    const sPort = ports[pIdx];
    rows.push(
      `<div class="tuple-sample-row"><span class="tuple-sample-idx">#${i + 1}</span><span>${cIp}:${ephPort} &rarr; ${sIp}:${sPort}</span></div>`
    );
  }
  listEl.innerHTML = rows.join("");
}

function updateScaleEstimate() {
  const sel = getSelectedItem();
  if (!sel) {
    $("est-ip-pairs").textContent = "--";
    $("est-tuple-space").textContent = "--";
    $("est-ram").textContent = "--";
    $("est-timewait").textContent = "--";
    return;
  }
  const cfg = sel.config;
  const cNet = parseIPv4Cidr(cfg.network.client_cidr);
  const sNet = parseIPv4Cidr(cfg.network.server_cidr);
  const ports = cfg.network.server_ports || [];

  $("client-cidr-count").textContent = cNet ? `${cNet.count.toLocaleString()} IPs` : "Invalid CIDR";
  $("server-cidr-count").textContent = sNet ? `${sNet.count.toLocaleString()} IPs` : "Invalid CIDR";

  const ipPairs = (cNet ? cNet.count : 0) * (sNet ? sNet.count : 0) * ports.length;
  const tupleSpace = ipPairs * 28232;
  const maxConc = Math.max(1, Number(cfg.load.max_concurrent || 1000));
  const chunk = Number(cfg.load.io_chunk_bytes || 4096);
  const perConnKb = 8 + (cfg.load.mode === "bulk" || cfg.load.mode === "keepalive" ? chunk / 1024 : 0.5);
  const estRamMb = (maxConc * perConnKb) / 1024 + 64;
  const sustainCps = tupleSpace / 60;

  $("est-ip-pairs").textContent = ipPairs > 0 ? ipPairs.toLocaleString() : "--";
  $("est-tuple-space").textContent = tupleSpace > 0 ? formatCompactNum(tupleSpace) : "--";
  $("est-ram").textContent = `${estRamMb.toFixed(1)} MB`;
  $("est-timewait").textContent =
    cfg.load.close_mode === "fast_rst"
      ? "Bypassed (RST)"
      : sustainCps > 0
      ? `~${formatCompactNum(Math.round(sustainCps))}/s`
      : "--";
}

const CIPHER_CATEGORIES = {
  tls13: { field: "ciphersuites", capKey: "tls13_ciphersuites", countId: "count-tls13", isCipher: true },
  tls12: { field: "cipher_list", capKey: "tls12_ciphers", countId: "count-tls12", isCipher: true },
  groups: { field: "groups", capKey: "groups", countId: "count-groups", isCipher: false },
  sigalgs: { field: "sigalgs", capKey: "sigalgs", countId: "count-sigalgs", isCipher: false },
};

function renderPickersForItem(cfg) {
  const caps = appState.capabilities;
  const tls = getEditableTlsObj(cfg);
  const seclevel = Number(tls.seclevel ?? 2);

  // Update counts across all 4 category pills
  for (const [catKey, meta] of Object.entries(CIPHER_CATEGORIES)) {
    const selList = String(tls[meta.field] || "")
      .split(":")
      .map((s) => s.trim())
      .filter(Boolean);
    $(meta.countId).textContent = String(selList.length);
    document.querySelectorAll(`.cipher-cat-btn[data-cat="${catKey}"]`).forEach((b) => {
      b.classList.toggle("active", appState.activeCipherCat === catKey);
    });
  }

  const activeMeta = CIPHER_CATEGORIES[appState.activeCipherCat] || CIPHER_CATEGORIES.tls13;
  const items = caps?.[activeMeta.capKey] || [];
  const rawVal = String(tls[activeMeta.field] || "");
  const selected = rawVal
    .split(":")
    .map((s) => s.trim())
    .filter(Boolean);
  const selSet = new Set(selected);

  const availEl = $("cipher-avail-list");
  const selEl = $("cipher-selected-list");
  const prevAvailScroll = availEl.scrollTop;
  const prevSelScroll = selEl.scrollTop;

  // Build lookup for capability metadata
  const itemMap = new Map();
  for (const item of items) {
    const name = typeof item === "string" ? item : item.name || "";
    if (name && !itemMap.has(name)) itemMap.set(name, item);
  }

  const formatMeta = (itemObj) => {
    if (!itemObj || typeof itemObj !== "object") return "";
    const maxSec = itemObj.max_seclevel !== undefined ? Number(itemObj.max_seclevel) : 5;
    return [itemObj.protocol || itemObj.kx || "", itemObj.auth_bits ? `${itemObj.auth_bits}b` : "", maxSec < 5 ? `@SEC<=${maxSec}` : ""]
      .filter(Boolean)
      .join(" ");
  };

  // Left Pane: Available (unchecked)
  if (!items.length) {
    $("cipher-avail-count").textContent = "0 available";
    availEl.innerHTML = `<div class="transfer-empty">Start or connect VM agents to load OpenSSL capabilities.</div>`;
  } else {
    const availRows = [];
    for (const item of items.slice(0, 180)) {
      const name = typeof item === "string" ? item : item.name || "";
      if (!name || selSet.has(name)) continue;
      const maxSec = typeof item === "object" && item.max_seclevel !== undefined ? Number(item.max_seclevel) : 5;
      const blocked = activeMeta.isCipher && maxSec < seclevel;
      availRows.push(`
        <div class="transfer-row avail ${blocked ? "disabled-cipher" : ""}" data-add="${escHtml(name)}" title="Click to add ${escHtml(name)}">
          <div class="transfer-left">
            <span class="mono transfer-name">${escHtml(name)}</span>
          </div>
          <span class="picker-item-right">
            <span class="picker-item-meta mono">${escHtml(formatMeta(item))}</span>
            <span class="transfer-add-tag">+ Add</span>
          </span>
        </div>`);
    }
    $("cipher-avail-count").textContent = `${availRows.length} available`;
    availEl.innerHTML = availRows.length
      ? availRows.join("")
      : `<div class="transfer-empty">All available options are already selected.</div>`;
  }

  // Right Pane: Selected & Priority Order
  const isWildcardRule =
    activeMeta.field === "cipher_list" &&
    selected.some((s) => s === "ALL" || s.startsWith("ALL:") || s.startsWith("@SECLEVEL"));

  if (!selected.length) {
    selEl.innerHTML = `<div class="transfer-empty">Nothing selected yet.<br/>Click items on the left to build your priority list.</div>`;
  } else if (isWildcardRule) {
    selEl.innerHTML = `
      <div class="transfer-row selected-item" data-val="${escHtml(rawVal)}">
        <div class="transfer-left">
          <span class="prio-badge">Rule</span>
          <span class="mono transfer-name">${escHtml(rawVal)}</span>
        </div>
        <span class="picker-item-right">
          <button type="button" class="prio-btn" data-remove="${escHtml(rawVal)}" title="Remove rule">✕</button>
        </span>
      </div>`;
  } else {
    selEl.innerHTML = selected
      .map((name, idx) => {
        const itemObj = itemMap.get(name);
        return `
          <div class="transfer-row selected-item" draggable="true" data-val="${escHtml(name)}">
            <div class="transfer-left">
              <span class="drag-handle" title="Drag to reorder">⋮⋮</span>
              <span class="prio-badge">#${idx + 1}</span>
              <span class="mono transfer-name">${escHtml(name)}</span>
            </div>
            <span class="picker-item-right">
              <span class="picker-item-meta mono">${escHtml(formatMeta(itemObj))}</span>
              <span class="prio-controls">
                <button type="button" class="prio-btn" data-move="up" data-val="${escHtml(name)}" ${idx === 0 ? "disabled" : ""} title="Move up (higher priority)">▲</button>
                <button type="button" class="prio-btn" data-move="down" data-val="${escHtml(name)}" ${idx >= selected.length - 1 ? "disabled" : ""} title="Move down (lower priority)">▼</button>
                <button type="button" class="prio-btn" data-remove="${escHtml(name)}" title="Remove">✕</button>
              </span>
            </span>
          </div>`;
      })
      .join("");
  }

  availEl.scrollTop = prevAvailScroll;
  selEl.scrollTop = prevSelScroll;
}

function setFieldEnabled(fieldId, enabled) {
  const el = $(fieldId);
  if (!el) return;
  el.disabled = !enabled;
  const lbl = el.closest("label");
  if (lbl) lbl.classList.toggle("field-muted", !enabled);
}

function applyLoadContextualStates(cfg) {
  const load = cfg.load || {};
  const mode = load.mode || "cps";
  const stopType = load.stop_condition?.type || "total_connections";
  const pkiMode = cfg.tls?.pki?.mode || "auto_ephemeral";

  // 1. Traffic pattern mode -> grey out irrelevant payload fields
  const isCps = mode === "cps";
  const isBulk = mode === "bulk";
  const isKa = mode === "keepalive";
  const hasPayload = isBulk || isKa || (isCps && Number(load.payload_bytes || 0) > 0);

  setFieldEnabled("load-chunk-bytes", isBulk);
  setFieldEnabled("load-payload-bytes", isCps);
  setFieldEnabled("load-reqs-per-conn", isKa);
  setFieldEnabled("load-request-bytes", isKa);
  setFieldEnabled("load-response-bytes", isKa);
  setFieldEnabled("load-think-ms", isKa);
  setFieldEnabled("load-direction", hasPayload);

  // 2. Stop condition -> grey out irrelevant target fields
  setFieldEnabled("load-duration", stopType === "duration");
  setFieldEnabled("load-total-conns", stopType === "total_connections");
  setFieldEnabled("load-total-bytes", stopType === "total_bytes");

  // 3. PKI mode -> grey out Key Type & preview button when using Custom PEM
  const isAutoPki = pkiMode === "auto_ephemeral";
  setFieldEnabled("pki-key-type", isAutoPki);
  if ($("btn-gen-pki")) $("btn-gen-pki").disabled = !isAutoPki;

  // Update category badges & summary card
  $("badge-load-traffic").textContent = `${mode} · ${load.worker_threads || 4}w`;
  $("badge-load-stop").textContent =
    stopType === "duration"
      ? `${load.stop_condition?.duration_sec || 30}s`
      : stopType === "total_connections"
      ? formatCompactNum(load.stop_condition?.total_connections || 0)
      : stopType === "total_bytes"
      ? formatBytes(load.stop_condition?.total_bytes || 0)
      : "manual";
  $("badge-load-pki").textContent = isAutoPki ? cfg.tls?.pki?.key_type || "ECDSA-P256" : "custom_pem";
  renderLoadProjection(cfg);
}

function _buildTimelineChartSvg({
  gradId,
  series,
  yLabel,
  rampEndSec,
  estTotalSec,
  drainEndSec,
  rampDownSec,
  stopType,
  horizon,
}) {
  const W = 460;
  const H = 170;
  const padL = 54;
  const padR = 16;
  const padT = 18;
  const padB = 26;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const yBase = padT + plotH;

  const xOf = (t) => padL + Math.min(1, Math.max(0, t / horizon)) * plotW;
  const rampX = xOf(rampEndSec);
  const stopX = stopType === "manual" ? padL + plotW : xOf(estTotalSec);
  const drainX = stopType === "manual" ? stopX : xOf(drainEndSec);

  const xLabels = [`<text x="${padL}" y="${H - 7}" text-anchor="start" font-size="10" fill="#64748b" class="mono">0s</text>`];
  if (rampEndSec > 0 && rampX - padL >= 26 && stopX - rampX >= 22) {
    xLabels.push(`<text x="${rampX.toFixed(1)}" y="${H - 7}" text-anchor="middle" font-size="10" fill="#2563eb" class="mono">${rampEndSec}s</text>`);
  }
  if (stopType !== "manual") {
    const showStop = stopX - padL >= 26 && (rampDownSec === 0 || drainX - stopX >= 26);
    if (showStop) {
      xLabels.push(`<text x="${stopX.toFixed(1)}" y="${H - 7}" text-anchor="middle" font-size="10" fill="#dc2626" class="mono">${estTotalSec}s</text>`);
    }
    if (rampDownSec > 0) {
      xLabels.push(`<text x="${drainX.toFixed(1)}" y="${H - 7}" text-anchor="end" font-size="10" fill="#d97706" class="mono">${drainEndSec}s</text>`);
    }
  } else {
    xLabels.push(`<text x="${stopX.toFixed(1)}" y="${H - 7}" text-anchor="end" font-size="10" fill="#64748b" class="mono">∞</text>`);
  }

  const pathsHtml = series
    .map((s, idx) => {
      const pts = s.points.map(([t, frac]) => `${xOf(t).toFixed(1)} ${(yBase - Math.min(1, Math.max(0, frac)) * plotH).toFixed(1)}`);
      const d = `M ${pts.join(" L ")}`;
      const area = idx === 0 ? `<path d="${d} L ${xOf(s.points[s.points.length - 1][0]).toFixed(1)} ${yBase} L ${xOf(s.points[0][0]).toFixed(1)} ${yBase} Z" fill="url(#${gradId})" />` : "";
      const dash = s.dashed ? 'stroke-dasharray="5 3"' : "";
      return `${area}<path d="${d}" fill="none" stroke="${s.color}" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" ${dash} />`;
    })
    .join("");

  return `
    <defs>
      <linearGradient id="${gradId}" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="${series[0].color}" stop-opacity="0.22" />
        <stop offset="100%" stop-color="${series[0].color}" stop-opacity="0.02" />
      </linearGradient>
    </defs>
    <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${yBase}" stroke="#cbd5e1" stroke-width="1" />
    <line x1="${padL}" y1="${yBase}" x2="${padL + plotW}" y2="${yBase}" stroke="#cbd5e1" stroke-width="1" />
    <line x1="${padL}" y1="${(padT + plotH * 0.5).toFixed(1)}" x2="${padL + plotW}" y2="${(padT + plotH * 0.5).toFixed(1)}" stroke="#e2e8f0" stroke-dasharray="3 3" stroke-width="1" />
    ${rampEndSec > 0 ? `<rect x="${padL}" y="${padT}" width="${Math.max(1, rampX - padL).toFixed(1)}" height="${plotH}" fill="#2563eb" fill-opacity="0.05" />` : ""}
    ${stopType !== "manual" && rampDownSec > 0 ? `<rect x="${stopX.toFixed(1)}" y="${padT}" width="${Math.max(1, drainX - stopX).toFixed(1)}" height="${plotH}" fill="#d97706" fill-opacity="0.07" />` : ""}
    ${pathsHtml}
    ${stopType !== "manual" ? `<line x1="${stopX.toFixed(1)}" y1="${padT}" x2="${stopX.toFixed(1)}" y2="${yBase}" stroke="#dc2626" stroke-dasharray="4 3" stroke-width="1.2" />` : ""}
    <text x="${padL - 5}" y="${padT + 8}" text-anchor="end" font-size="10" fill="${series[0].color}" class="mono">${escHtml(yLabel)}</text>
    <text x="${padL - 5}" y="${yBase}" text-anchor="end" font-size="10" fill="#94a3b8" class="mono">0</text>
    ${xLabels.join("")}
  `;
}

function renderLoadProjection(cfg) {
  const connsSvg = $("proj-conns-svg");
  const cpsSvg = $("proj-cps-svg");
  const tputSvg = $("proj-tput-svg");
  if (!connsSvg || !cpsSvg || !tputSvg) return;

  const load = cfg.load || {};
  const mode = load.mode || "cps";
  const maxConc = Math.max(1, Number(load.max_concurrent || 1));
  const targetCps = Math.max(0, Number(load.target_cps || 0));
  const rampSec = Math.max(0, Number(load.ramp_up_sec || 0));
  const rampDownSec = Math.max(0, Number(load.ramp_down_sec ?? 3));
  const stop = load.stop_condition || {};
  const stopType = stop.type || "total_connections";
  const closeMode = load.close_mode === "fast_rst" ? "Fast RST" : "Graceful FIN";
  const dir = load.payload_direction || "bidirectional";

  const modeLabels = {
    cps: "CPS Churn",
    bulk: "Bulk Throughput",
    keepalive: "Keep-Alive Sessions",
  };

  let estTotalSec = 30;
  let stopLabel = "Manual Stop";
  if (stopType === "duration") {
    estTotalSec = Math.max(1, Number(stop.duration_sec || 30));
    stopLabel = `Stop: ${estTotalSec}s`;
  } else if (stopType === "total_connections") {
    const tc = Math.max(1, Number(stop.total_connections || 1000000));
    const effCps = mode === "cps" && targetCps > 0 ? targetCps : Math.max(500, maxConc * 4);
    estTotalSec = Math.max(2, Math.min(300, Math.round(tc / effCps + rampSec * 0.5)));
    stopLabel = `Stop: ${formatCompactNum(tc)} conns`;
  } else if (stopType === "total_bytes") {
    const tb = Math.max(1, Number(stop.total_bytes || 0));
    estTotalSec = Math.max(4, 30);
    stopLabel = `Stop: ${formatBytes(tb)}`;
  } else {
    estTotalSec = Math.max(rampSec + 15, 30);
    stopLabel = "Manual Stop (∞)";
  }

  const rampEndSec = Math.min(rampSec, estTotalSec);
  const drainEndSec = estTotalSec + (stopType === "manual" ? 0 : rampDownSec);
  const horizon = Math.max(drainEndSec, 4);
  const common = { rampEndSec, estTotalSec, drainEndSec, rampDownSec, stopType, horizon };

  // 1. Connections at any given time
  $("proj-conns-peak").textContent = `${formatCompactNum(maxConc)} conns`;
  const connsPts =
    stopType === "manual"
      ? [[0, 0], [rampEndSec, 0.9], [estTotalSec, 0.9]]
      : [[0, 0], [rampEndSec, 0.9], [estTotalSec, 0.9], [drainEndSec, 0]];
  connsSvg.innerHTML = _buildTimelineChartSvg({
    ...common,
    gradId: "projConnsGrad",
    yLabel: formatCompactNum(maxConc),
    series: [{ color: "#059669", points: connsPts }],
  });

  // 2. Projected CPS
  let cpsLabel = "Max/s";
  let cpsPts;
  let cpsDashed = false;
  if (mode === "cps") {
    cpsLabel = targetCps > 0 ? `${formatCompactNum(targetCps)}/s` : "Max/s";
    cpsDashed = targetCps === 0;
    cpsPts =
      stopType === "manual"
        ? [[0, 0], [rampEndSec, 0.9], [estTotalSec, 0.9]]
        : [[0, 0], [rampEndSec, 0.9], [estTotalSec, 0.9], [estTotalSec, 0]];
  } else {
    // Bulk / Keep-Alive: linear open rate during ramp-up, then 0/s (or recycle rate if requests_per_conn > 0)
    const openRate = Math.max(1, Math.round(maxConc / Math.max(1, rampEndSec || 1)));
    const reqsPerConn = mode === "keepalive" ? Number(load.requests_per_conn ?? 0) : 0;
    if (mode === "keepalive" && reqsPerConn > 0) {
      const thinkMs = Math.max(0, Number(load.think_time_ms || 0));
      const estRps = thinkMs > 0 ? (maxConc * 1000) / thinkMs : maxConc * reqsPerConn;
      const steadyCps = Math.round(estRps / reqsPerConn);
      const peakCps = Math.max(openRate, steadyCps, 1);
      cpsLabel = `${formatCompactNum(peakCps)}/s`;
      const rampFracY = (openRate / peakCps) * 0.9;
      const steadyFracY = (steadyCps / peakCps) * 0.9;
      const rEnd = Math.max(rampEndSec, 0.8);
      cpsPts =
        stopType === "manual"
          ? [[0, rampFracY], [rEnd, rampFracY], [rEnd, steadyFracY], [estTotalSec, steadyFracY]]
          : [[0, rampFracY], [rEnd, rampFracY], [rEnd, steadyFracY], [estTotalSec, steadyFracY], [estTotalSec, 0]];
    } else {
      cpsLabel = `${formatCompactNum(openRate)}/s ramp → 0`;
      if (rampEndSec > 0) {
        cpsPts = [[0, 0.9], [rampEndSec, 0.9], [rampEndSec, 0], [estTotalSec, 0]];
      } else {
        const spikeEnd = Math.min(estTotalSec, Math.max(0.8, horizon * 0.04));
        cpsPts = [[0, 0.9], [spikeEnd, 0.9], [spikeEnd, 0], [estTotalSec, 0]];
      }
    }
  }
  $("proj-cps-peak").textContent = cpsLabel;
  cpsSvg.innerHTML = _buildTimelineChartSvg({
    ...common,
    gradId: "projCpsGrad",
    yLabel: cpsLabel,
    series: [{ color: "#2563eb", points: cpsPts, dashed: cpsDashed }],
  });

  // 3. Projected Throughput (TX / RX)
  let txBps = 0;
  let rxBps = 0;
  let tputLabel = "Max Mbps";
  let tputDashed = false;
  if (mode === "cps") {
    const effCps = targetCps > 0 ? targetCps : maxConc * 10;
    const pb = Number(load.payload_bytes || 0);
    const bytesPerConn = pb > 0 ? pb : 2048; // handshake overhead estimate if 0
    const multTx = dir === "server_to_client" ? 0.15 : 1;
    const multRx = dir === "client_to_server" ? 0.15 : 1;
    txBps = effCps * bytesPerConn * 8 * multTx;
    rxBps = effCps * bytesPerConn * 8 * multRx;
    tputDashed = targetCps === 0;
  } else if (mode === "keepalive") {
    const reqs = Number(load.requests_per_conn ?? 0);
    const thinkMs = Math.max(0, Number(load.think_time_ms || 0));
    const estRps = thinkMs > 0 ? (maxConc * 1000) / thinkMs : maxConc * Math.max(1, reqs) * 10;
    const rq = Number(load.request_bytes || 64);
    const rp = Number(load.response_bytes || 64);
    txBps = estRps * (dir === "server_to_client" ? 0 : rq) * 8;
    rxBps = estRps * (dir === "client_to_server" ? 0 : rp) * 8;
  } else {
    // Bulk: unthrottled encrypted stream
    tputDashed = true;
    const chunk = Number(load.io_chunk_bytes || 16384);
    const estBps = maxConc * chunk * 8 * 50;
    txBps = dir === "server_to_client" ? 0 : estBps;
    rxBps = dir === "client_to_server" ? 0 : estBps;
  }
  const peakBps = Math.max(txBps, rxBps, 1);
  tputLabel = mode === "bulk" ? "Line Rate" : formatBps(peakBps);
  const txFrac = (txBps / peakBps) * 0.9;
  const rxFrac = (rxBps / peakBps) * 0.86;
  const mkTputPts = (frac) =>
    stopType === "manual"
      ? [[0, 0], [rampEndSec, frac], [estTotalSec, frac]]
      : [[0, 0], [rampEndSec, frac], [estTotalSec, frac], [drainEndSec, 0]];

  tputSvg.innerHTML = _buildTimelineChartSvg({
    ...common,
    gradId: "projTputGrad",
    yLabel: tputLabel,
    series: [
      { color: "#0284c7", points: mkTputPts(txFrac), dashed: tputDashed },
      { color: "#7c3aed", points: mkTputPts(rxFrac), dashed: tputDashed },
    ],
  });

  // 4. Per-Connection Wire Lifecycle
  const wireSvg = $("proj-wire-svg");
  if (wireSvg) {
    const workers = Math.max(1, Number(load.worker_threads || 1));
    const pkiMode = cfg.tls?.pki?.mode === "custom_pem" ? "Custom PEM" : `Auto ${cfg.tls?.pki?.key_type || "ECDSA-P256"}`;
    const resMode = cfg.tls?.shared?.resumption?.mode || "none";
    const reuseCnt = Number(cfg.tls?.shared?.resumption?.reuse_count || 0);
    const resNote = resMode !== "none" && reuseCnt > 0 ? ` · ${resMode} (${reuseCnt}x reuse)` : "";
    if ($("proj-wire-note")) $("proj-wire-note").textContent = `${workers}w · ${pkiMode}${resNote}`;

    const steps = [{ title: "TCP + TLS", sub: "Handshake", color: "#2563eb", bg: "#eff6ff" }];
    if (mode === "cps") {
      const pb = Number(load.payload_bytes || 0);
      if (pb > 0) {
        steps.push({ title: `Probe ${formatBytes(pb)}`, sub: dir === "bidirectional" ? "Echo" : dir.replace(/_/g, " "), color: "#0284c7", bg: "#f0f9ff" });
      } else {
        steps.push({ title: "No Payload", sub: "Handshake only", color: "#64748b", bg: "#f8fafc" });
      }
    } else if (mode === "bulk") {
      const chunk = Number(load.io_chunk_bytes || 16384);
      steps.push({ title: `Stream ${formatBytes(chunk)}`, sub: dir === "bidirectional" ? "Full-Duplex" : dir.replace(/_/g, " "), color: "#059669", bg: "#ecfdf5" });
    } else {
      const reqs = Number(load.requests_per_conn ?? 0);
      const reqB = Number(load.request_bytes || 64);
      const respB = Number(load.response_bytes || 64);
      const thinkMs = Number(load.think_time_ms || 0);
      steps.push({ title: reqs > 0 ? `${reqs}x Req/Resp` : "Steady Req/Resp", sub: `${reqB}B ⇄ ${respB}B`, color: "#7c3aed", bg: "#f5f3ff" });
      if (thinkMs > 0) {
        steps.push({ title: `Think ${thinkMs}ms`, sub: "Idle hold", color: "#d97706", bg: "#fffbeb" });
      }
    }
    steps.push({ title: closeMode, sub: load.close_mode === "fast_rst" ? "SO_LINGER=0" : "close_notify", color: "#dc2626", bg: "#fef2f2" });

    const n = steps.length;
    const gap = 28;
    const boxW = Math.floor((896 - gap * (n - 1)) / n);
    const boxH = 62;
    const startX = 12;
    const boxY = 30;

    const boxesHtml = steps
      .map((st, idx) => {
        const x = startX + idx * (boxW + gap);
        const arrow =
          idx < n - 1
            ? `<line x1="${x + boxW + 2}" y1="${boxY + boxH / 2}" x2="${x + boxW + gap - 4}" y2="${boxY + boxH / 2}" stroke="#94a3b8" stroke-width="1.8" />
               <polygon points="${x + boxW + gap - 1},${boxY + boxH / 2} ${x + boxW + gap - 8},${boxY + boxH / 2 - 4} ${x + boxW + gap - 8},${boxY + boxH / 2 + 4}" fill="#94a3b8" />`
            : "";
        return `
          <rect x="${x}" y="${boxY}" width="${boxW}" height="${boxH}" rx="8" fill="${st.bg}" stroke="${st.color}" stroke-opacity="0.45" stroke-width="1.2" />
          <text x="${x + boxW / 2}" y="${boxY + 26}" text-anchor="middle" font-size="12.5" font-weight="600" fill="${st.color}">${escHtml(st.title)}</text>
          <text x="${x + boxW / 2}" y="${boxY + 45}" text-anchor="middle" font-size="10.5" fill="#475569" class="mono">${escHtml(st.sub)}</text>
          ${arrow}
        `;
      })
      .join("");

    wireSvg.innerHTML = `
      <text x="12" y="18" font-size="11" fill="#64748b">Client Engine (${workers}w × up to ${formatCompactNum(maxConc)} sockets) → Server Engine</text>
      ${boxesHtml}
      <text x="12" y="116" font-size="11" fill="#475569" class="mono">Mode: ${escHtml(modeLabels[mode] || mode)} · ${escHtml(stopLabel)} · Ramp-Up: ${rampSec}s · Drain: ${rampDownSec}s · Close: ${escHtml(closeMode)}</text>
    `;
  }
}

function updateModeTagsAndSeclevel(cfg) {
  const mode = cfg.load.mode || "cps";
  $("tag-mode-bulk").classList.toggle("active-mode", mode === "bulk");
  $("tag-mode-cps").classList.toggle("active-mode", mode === "cps");
  $("tag-mode-ka").classList.toggle("active-mode", mode === "keepalive");
  applyLoadContextualStates(cfg);

  const tls = getEditableTlsObj(cfg);
  const minOrd = TLS_ORDER[tls.min_version] || 3;
  const maxOrd = TLS_ORDER[tls.max_version] || 4;
  const sec = Number(tls.seclevel ?? 2);
  const warn = $("seclevel-warning");

  if (minOrd <= 2 && sec >= 2) {
    warn.textContent = `${tls.min_version} requires @SECLEVEL <= 1 on OpenSSL 3.0.13 (currently @SECLEVEL=${sec}).`;
    warn.classList.remove("hidden");
  } else if (minOrd > maxOrd) {
    warn.textContent = `Min TLS (${tls.min_version}) exceeds Max TLS (${tls.max_version}).`;
    warn.classList.remove("hidden");
  } else if (sec < 2) {
    warn.textContent = `@SECLEVEL=${sec} relaxes OpenSSL policy below Ubuntu default (2).`;
    warn.classList.remove("hidden");
  } else {
    warn.classList.add("hidden");
  }

  $("acc-pki-badge").textContent =
    cfg.tls.pki.mode === "custom_pem" ? "Custom PEMs" : `Auto-Ephemeral ${cfg.tls.pki.key_type || "ECDSA-P256"}`;

  const nonDefaults = [];
  if (!tls.extended_master_secret) nonDefaults.push("No-EMS");
  if (!tls.encrypt_then_mac) nonDefaults.push("No-EtM");
  if (tls.early_data) nonDefaults.push("0-RTT");
  if (Number(tls.key_update_bytes || 0) > 0) nonDefaults.push("KeyUpdate");
  if ((tls.ssl_conf_cmds || []).length) nonDefaults.push(`${tls.ssl_conf_cmds.length} SSL_CONF`);
  $("acc-ext-badge").textContent = nonDefaults.length ? nonDefaults.join(" · ") : "Defaults";

  // Update TLS Options category badges
  $("badge-tls-proto").textContent = `${tls.min_version || "1.2"}–${tls.max_version || "1.3"}`;
  $("badge-tls-sni").textContent = cfg.tls.sni?.mode || "fixed";
  $("badge-tls-res").textContent = tls.resumption?.mode || "none";
}

function setFieldError(fieldId, message) {
  const el = $(fieldId);
  if (!el) return;
  el.classList.add("input-invalid");
  const container = el.closest(".editor-name-wrap, .input-with-hint, label") || el.parentElement;
  const anchor = el.closest(".input-with-hint, .editor-name-row") || el;
  const parent = el.closest(".input-with-hint") ? el.closest("label") || container : container;
  let errEl = parent.querySelector(`.field-error-msg[data-error-for="${fieldId}"]`);
  if (!errEl) {
    errEl = document.createElement("div");
    errEl.className = "field-error-msg";
    errEl.dataset.errorFor = fieldId;
    anchor.insertAdjacentElement("afterend", errEl);
  }
  errEl.textContent = message;
}

function clearFieldError(fieldId) {
  const el = $(fieldId);
  if (el) el.classList.remove("input-invalid");
  document.querySelectorAll(`.field-error-msg[data-error-for="${fieldId}"]`).forEach((n) => n.remove());
}

function clearContainerFieldErrors(rootSelector) {
  const root = document.querySelector(rootSelector);
  if (!root) return;
  root.querySelectorAll(".input-invalid").forEach((el) => el.classList.remove("input-invalid"));
  root.querySelectorAll(".field-error-msg").forEach((el) => el.remove());
}

function validateSelectedEditorMandatory({ showErrors = true } = {}) {
  const item = getSelectedItem();
  if (!item) return { valid: true, firstField: null, firstSubtab: null };
  if (showErrors) clearContainerFieldErrors("#editor-panel");

  const failures = [];
  const addErr = (id, subtab, msg) => {
    failures.push({ id, subtab, msg });
    if (showErrors) setFieldError(id, msg);
  };

  if (!$("cfg-name").value.trim()) {
    addErr("cfg-name", null, "Profile name is required.");
  }

  const cCidrRaw = $("net-client-cidr").value.trim();
  if (!cCidrRaw) {
    addErr("net-client-cidr", "general", "Client IP Pool (CIDR) is required.");
  } else if (!parseIPv4Cidr(cCidrRaw)) {
    addErr("net-client-cidr", "general", "Enter a valid IPv4 CIDR (e.g. 172.20.0.0/16).");
  }

  const sCidrRaw = $("net-server-cidr").value.trim();
  if (!sCidrRaw) {
    addErr("net-server-cidr", "general", "Server IP Pool (CIDR) is required.");
  } else if (!parseIPv4Cidr(sCidrRaw)) {
    addErr("net-server-cidr", "general", "Enter a valid IPv4 CIDR (e.g. 172.21.0.0/20).");
  }

  const portsRaw = $("net-server-ports").value.trim();
  if (!portsRaw) {
    addErr("net-server-ports", "general", "Server Listen Ports is required.");
  } else if (!parsePortsInput(portsRaw).length) {
    addErr("net-server-ports", "general", "Enter valid TCP port(s) between 1 and 65535.");
  }

  if (!$("net-tuple-dist").value) {
    addErr("net-tuple-dist", "general", "4-Tuple Distribution is required.");
  }

  for (const [id, label] of [
    ["tls-min-version", "Min TLS Version"],
    ["tls-max-version", "Max TLS Version"],
    ["tls-seclevel", "@SECLEVEL Policy"],
    ["sni-mode", "SNI Mode"],
    ["tls-resumption-mode", "Session Resumption"],
    ["tls-mtls-verify", "mTLS Verification"],
  ]) {
    if (!$(id).value) addErr(id, "tls-options", `${label} is required.`);
  }

  if (!$("load-mode").value) addErr("load-mode", "load-pki", "Traffic Pattern Mode is required.");
  const workersRaw = $("load-workers").value.trim();
  if (!workersRaw || Number(workersRaw) < 1) {
    addErr("load-workers", "load-pki", "Worker Threads per VM must be at least 1.");
  }
  const concRaw = $("load-max-conc").value.trim();
  if (!concRaw || Number(concRaw) < 1) {
    addErr("load-max-conc", "load-pki", "Max Concurrent Connections must be at least 1.");
  }
  if (!$("load-stop-type").value) addErr("load-stop-type", "load-pki", "Stop Condition is required.");
  if (!$("load-close-mode").value) addErr("load-close-mode", "load-pki", "TCP Close Mode is required.");
  if (!$("pki-mode").value) addErr("pki-mode", "load-pki", "PKI Mode is required.");

  return {
    valid: failures.length === 0,
    firstField: failures[0]?.id || null,
    firstSubtab: failures[0]?.subtab || null,
  };
}

function validateProfileObjectMandatory(cfg) {
  if (!String(cfg.name || "").trim()) return false;
  if (!parseIPv4Cidr(cfg.network?.client_cidr)) return false;
  if (!parseIPv4Cidr(cfg.network?.server_cidr)) return false;
  if (!Array.isArray(cfg.network?.server_ports) || !cfg.network.server_ports.length) return false;
  if (!cfg.network?.tuple_distribution) return false;
  const tls = cfg.tls?.shared || {};
  if (!tls.min_version || !tls.max_version || tls.seclevel === undefined || tls.seclevel === null) return false;
  if (!cfg.tls?.sni?.mode || !tls.resumption?.mode || !tls.mtls_verify) return false;
  if (!cfg.load?.mode || Number(cfg.load?.worker_threads || 0) < 1 || Number(cfg.load?.max_concurrent || 0) < 1) return false;
  if (!cfg.load?.stop_condition?.type || !cfg.load?.close_mode || !cfg.tls?.pki?.mode) return false;
  return true;
}

function validateLaunchModalMandatory({ checkIfaces = true } = {}) {
  clearContainerFieldErrors("#start-run-modal");
  let firstInvalid = null;
  const fail = (id, msg) => {
    setFieldError(id, msg);
    if (!firstInvalid) firstInvalid = id;
  };

  if (checkIfaces && !$("launch-run-name").value.trim()) {
    fail("launch-run-name", "Run Name is required.");
  }
  if (!$("launch-client-ip").value.trim()) {
    fail("launch-client-ip", "Client VM IP is required.");
  }
  const cPort = Number($("launch-client-port").value);
  if (!$("launch-client-port").value.trim() || !Number.isInteger(cPort) || cPort < 1 || cPort > 65535) {
    fail("launch-client-port", "Valid port (1–65535) is required.");
  }
  if (checkIfaces && !$("launch-client-iface").value) {
    fail("launch-client-iface", "Client Data Interface is required.");
  }
  if (!$("launch-server-ip").value.trim()) {
    fail("launch-server-ip", "Server VM IP is required.");
  }
  const sPort = Number($("launch-server-port").value);
  if (!$("launch-server-port").value.trim() || !Number.isInteger(sPort) || sPort < 1 || sPort > 65535) {
    fail("launch-server-port", "Valid port (1–65535) is required.");
  }
  if (checkIfaces && !$("launch-server-iface").value) {
    fail("launch-server-iface", "Server Data Interface is required.");
  }

  if (firstInvalid) $(firstInvalid)?.focus();
  return !firstInvalid;
}

function applyTlsSideFieldVisibility() {
  const root = $("subtab-tls-options");
  if (!root) return;
  root.querySelectorAll("[data-tls-side]").forEach((el) => {
    const side = el.dataset.tlsSide;
    const hide = appState.asymmetric && appState.activeSide !== "shared" && side !== appState.activeSide;
    el.classList.toggle("hidden", hide);
  });
}

function populateEditorFromSelected() {
  const item = getSelectedItem();
  const editorPanel = $("editor-panel");
  if (!item) {
    editorPanel.style.opacity = "0.6";
    updateScaleEstimate();
    return;
  }
  editorPanel.style.opacity = "1";
  appState.isSyncing = true;
  try {
    const cfg = item.config;
    const net = cfg.network;
    const load = cfg.load;
    const hasAsym = Boolean(cfg.tls.client_overrides || cfg.tls.server_overrides);
    appState.asymmetric = hasAsym || appState.asymmetric;
    if (!appState.asymmetric) appState.activeSide = "shared";
    else if (appState.activeSide === "shared") appState.activeSide = "client";

    $("cfg-name").value = cfg.name || "";
    $("cfg-allow-mismatch").checked = Boolean(cfg.allow_mismatch_negative_test);
    $("net-client-cidr").value = net.client_cidr || "";
    $("net-server-cidr").value = net.server_cidr || "";
    $("net-server-ports").value = Array.isArray(net.server_ports) ? net.server_ports.join(", ") : "443";
    $("net-tuple-dist").value = net.tuple_distribution || "round_robin";

    $("btn-tls-scope-shared").classList.toggle("active", !appState.asymmetric);
    $("btn-tls-scope-split").classList.toggle("active", appState.asymmetric);
    $("btn-scope-shared").classList.toggle("active", !appState.asymmetric);
    $("btn-scope-split").classList.toggle("active", appState.asymmetric);
    $("tls-side-tabs").classList.toggle("hidden", !appState.asymmetric);
    $("ciphers-side-tabs").classList.toggle("hidden", !appState.asymmetric);
    document.querySelectorAll(".side-tab-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.side === appState.activeSide);
    });
    applyTlsSideFieldVisibility();

    const tls =
      appState.asymmetric && appState.activeSide !== "shared"
        ? cfg.tls[`${appState.activeSide}_overrides`] || cfg.tls.shared
        : cfg.tls.shared;

    $("tls-min-version").value = tls.min_version || "TLSv1.2";
    $("tls-max-version").value = tls.max_version || "TLSv1.3";
    $("tls-seclevel").value = String(tls.seclevel ?? 2);
    $("tls-server-pref").checked = Boolean(tls.server_cipher_preference);

    $("sni-mode").value = cfg.tls.sni?.mode || "fixed";
    $("sni-value").value =
      cfg.tls.sni?.mode === "list"
        ? (cfg.tls.sni.list || []).join(", ")
        : cfg.tls.sni?.value || "tls.lab.local";
    $("tls-alpn").value = (tls.alpn || []).join(",");
    $("tls-alpn-enforce").checked = Boolean(tls.alpn_enforce);

    $("tls-resumption-mode").value = tls.resumption?.mode || "none";
    $("tls-reuse-count").value = Number(tls.resumption?.reuse_count || 0);
    $("tls-num-tickets").value = Number(tls.resumption?.num_tickets ?? 2);
    $("tls-mtls-verify").value = tls.mtls_verify || "none";
    $("tls-verify-depth").value = Number(tls.verify_depth ?? 4);
    $("tls-verify-hostname").checked = Boolean(tls.verify_hostname);
    $("tls-ocsp-server").checked = Boolean(tls.ocsp_stapling?.server_staple);
    $("tls-ocsp-client").checked = Boolean(tls.ocsp_stapling?.client_require);

    $("ext-ems").checked = tls.extended_master_secret !== false;
    $("ext-etm").checked = tls.encrypt_then_mac !== false;
    $("ext-middlebox").checked = tls.middlebox_compat !== false;
    $("ext-reneg").checked = Boolean(tls.allow_renegotiation);
    $("ext-early-data").checked = Boolean(tls.early_data);
    $("ext-key-update").value = Number(tls.key_update_bytes || 0);
    $("ext-max-frag").value = String(tls.max_send_fragment || 16384);
    $("ssl-conf-cmds").value = (tls.ssl_conf_cmds || []).join("\n");

    $("load-mode").value = load.mode || "cps";
    $("load-workers").value = Number(load.worker_threads || 4);
    $("load-max-conc").value = Number(load.max_concurrent || 2000);
    $("load-target-cps").value = Number(load.target_cps || 0);
    $("load-ramp-up").value = Number(load.ramp_up_sec ?? 1);
    if ($("load-ramp-down")) $("load-ramp-down").value = Number(load.ramp_down_sec ?? 3);
    $("load-stop-type").value = load.stop_condition?.type || "total_connections";
    $("load-duration").value = Number(load.stop_condition?.duration_sec || 30);
    $("load-total-conns").value = Number(load.stop_condition?.total_connections || 1000000);
    $("load-total-bytes").value = Number(load.stop_condition?.total_bytes || 0);
    $("load-close-mode").value = load.close_mode || "graceful_fin";
    $("load-direction").value = load.payload_direction || "bidirectional";
    $("load-chunk-bytes").value = Number(load.io_chunk_bytes || 4096);
    $("load-payload-bytes").value = Number(load.payload_bytes || 0);
    $("load-reqs-per-conn").value = Number(load.requests_per_conn ?? 0);
    $("load-request-bytes").value = Number(load.request_bytes || 64);
    $("load-response-bytes").value = Number(load.response_bytes || 64);
    $("load-think-ms").value = Number(load.think_time_ms || 0);

    $("pki-mode").value = cfg.tls.pki?.mode || "auto_ephemeral";
    $("pki-key-type").value = cfg.tls.pki?.key_type || "ECDSA-P256";
    $("custom-pki-fields").classList.toggle("hidden", $("pki-mode").value !== "custom_pem");
    $("pki-ca-pem").value = cfg.tls.pki?.ca_pem || "";
    $("pki-server-cert").value = cfg.tls.pki?.server_cert_pem || "";
    $("pki-server-key").value = cfg.tls.pki?.server_key_pem || "";
    $("pki-client-cert").value = cfg.tls.pki?.client_cert_pem || "";
    $("pki-client-key").value = cfg.tls.pki?.client_key_pem || "";

    renderPickersForItem(cfg);
    updateModeTagsAndSeclevel(cfg);
    updateScaleEstimate();
    validateSelectedEditorMandatory({ showErrors: true });
  } finally {
    appState.isSyncing = false;
  }
}

function syncEditorToSelected({ markDirty = true } = {}) {
  if (appState.isSyncing) return;
  const item = getSelectedItem();
  if (!item) return;

  const cfg = item.config;
  cfg.name = $("cfg-name").value.trim();
  cfg.allow_mismatch_negative_test = $("cfg-allow-mismatch").checked;
  cfg.network.client_cidr = $("net-client-cidr").value.trim();
  cfg.network.server_cidr = $("net-server-cidr").value.trim();
  cfg.network.server_ports = parsePortsInput($("net-server-ports").value);
  cfg.network.tuple_distribution = $("net-tuple-dist").value;

  const tls = getEditableTlsObj(cfg);
  tls.min_version = $("tls-min-version").value;
  tls.max_version = $("tls-max-version").value;
  tls.seclevel = Number($("tls-seclevel").value);
  tls.server_cipher_preference = $("tls-server-pref").checked;

  const sniMode = $("sni-mode").value;
  const sniRaw = $("sni-value").value.trim();
  cfg.tls.sni.mode = sniMode;
  if (sniMode === "list") {
    cfg.tls.sni.list = sniRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  } else {
    cfg.tls.sni.value = sniRaw;
  }

  tls.alpn = $("tls-alpn")
    .value.split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  tls.alpn_enforce = $("tls-alpn-enforce").checked;

  tls.resumption.mode = $("tls-resumption-mode").value;
  tls.resumption.reuse_count = Math.max(0, Number($("tls-reuse-count").value || 0));
  tls.resumption.num_tickets = Math.max(0, Number($("tls-num-tickets").value || 0));
  tls.mtls_verify = $("tls-mtls-verify").value;
  tls.verify_depth = Math.max(1, Number($("tls-verify-depth").value || 4));
  tls.verify_hostname = $("tls-verify-hostname").checked;
  tls.ocsp_stapling.server_staple = $("tls-ocsp-server").checked;
  tls.ocsp_stapling.client_require = $("tls-ocsp-client").checked;

  tls.extended_master_secret = $("ext-ems").checked;
  tls.encrypt_then_mac = $("ext-etm").checked;
  tls.middlebox_compat = $("ext-middlebox").checked;
  tls.allow_renegotiation = $("ext-reneg").checked;
  tls.early_data = $("ext-early-data").checked;
  tls.key_update_bytes = Math.max(0, Number($("ext-key-update").value || 0));
  tls.max_send_fragment = Number($("ext-max-frag").value || 16384);
  tls.ssl_conf_cmds = $("ssl-conf-cmds")
    .value.split("\n")
    .map((s) => s.trim())
    .filter(Boolean);

  cfg.load.mode = $("load-mode").value;
  const wRaw = $("load-workers").value.trim();
  cfg.load.worker_threads = wRaw === "" ? 0 : Math.max(0, Number(wRaw));
  const cRaw = $("load-max-conc").value.trim();
  cfg.load.max_concurrent = cRaw === "" ? 0 : Math.max(0, Number(cRaw));
  cfg.load.target_cps = Math.max(0, Number($("load-target-cps").value || 0));
  cfg.load.ramp_up_sec = Math.max(0, Number($("load-ramp-up").value || 0));
  if ($("load-ramp-down")) cfg.load.ramp_down_sec = Math.max(0, Number($("load-ramp-down").value || 0));
  cfg.load.stop_condition.type = $("load-stop-type").value;
  cfg.load.stop_condition.duration_sec = Math.max(1, Number($("load-duration").value || 30));
  cfg.load.stop_condition.total_connections = Math.max(0, Number($("load-total-conns").value || 0));
  cfg.load.stop_condition.total_bytes = Math.max(0, Number($("load-total-bytes").value || 0));
  cfg.load.close_mode = $("load-close-mode").value;
  cfg.load.payload_direction = $("load-direction").value;
  cfg.load.io_chunk_bytes = Math.max(64, Number($("load-chunk-bytes").value || 4096));
  cfg.load.payload_bytes = Math.max(0, Number($("load-payload-bytes").value || 0));
  const rpcRaw = $("load-reqs-per-conn").value.trim();
  cfg.load.requests_per_conn = rpcRaw === "" ? 0 : Math.max(0, Number(rpcRaw));
  cfg.load.request_bytes = Math.max(0, Number($("load-request-bytes").value || 0));
  cfg.load.response_bytes = Math.max(0, Number($("load-response-bytes").value || 0));
  cfg.load.think_time_ms = Math.max(0, Number($("load-think-ms").value || 0));

  cfg.tls.pki.mode = $("pki-mode").value;
  cfg.tls.pki.key_type = $("pki-key-type").value;
  $("custom-pki-fields").classList.toggle("hidden", cfg.tls.pki.mode !== "custom_pem");
  cfg.tls.pki.ca_pem = $("pki-ca-pem").value;
  cfg.tls.pki.server_cert_pem = $("pki-server-cert").value;
  cfg.tls.pki.server_key_pem = $("pki-server-key").value;
  cfg.tls.pki.client_cert_pem = $("pki-client-cert").value;
  cfg.tls.pki.client_key_pem = $("pki-client-key").value;

  if (markDirty) item.dirty = true;
  updateModeTagsAndSeclevel(cfg);
  updateScaleEstimate();
  renderTupleSamples();
  renderProfilesList();
  validateSelectedEditorMandatory({ showErrors: true });
}

// ---------- Navigation, Banners & Topbar ----------
function switchView(viewName) {
  appState.activeView = viewName;
  document.querySelectorAll(".view-tab-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === viewName);
  });
  document.querySelectorAll(".view-pane").forEach((pane) => {
    pane.classList.toggle("active", pane.id === `view-${viewName}`);
  });
  updateLiveSummaryStripVisibility();
  if (viewName === "telemetry") {
    requestAnimationFrame(() => {
      Object.values(appState.charts).forEach((ch) => ch.draw());
    });
  }
}

function switchSubtab(subtabName) {
  appState.activeSubtab = subtabName;
  document.querySelectorAll(".subtab-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.subtab === subtabName);
  });
  document.querySelectorAll(".subtab-pane").forEach((pane) => {
    pane.classList.toggle("active", pane.id === `subtab-${subtabName}`);
  });
}

function updateTopbarActionState(enabledCount = null, hasConflicts = null) {
  const selected = appState.profiles.filter((q) => q.enabled);
  const count = enabledCount !== null ? enabledCount : selected.length;
  const conflicts = hasConflicts !== null ? hasConflicts : detectSelectionConflicts().hasErrors;
  const missingMandatory = selected.some((q) => !validateProfileObjectMandatory(q.config));
  const hasIssues = conflicts || missingMandatory;

  const s = appState.runState;
  const idle = s === "IDLE" || s === "ERROR";

  const pill = $("global-state-pill");
  pill.textContent = s;
  pill.className = `state-pill state-${s}`;

  $("btn-start").disabled = !idle || count === 0 || hasIssues;
  let startLabel = count > 1 ? `Configure & Start Run (${count} profiles)` : "Configure & Start Run";
  if (count === 0) {
    startLabel = "Select at least one profile to start";
  } else if (hasIssues) {
    startLabel = "Resolve conflicts or missing mandatory fields in selected profile(s) to start";
  }
  $("btn-start").title = startLabel;
  $("btn-start").dataset.tip = startLabel;
  $("btn-start").setAttribute("aria-label", startLabel);
  const startCountEl = $("btn-start-count");
  if (startCountEl) {
    startCountEl.textContent = String(count);
    startCountEl.classList.toggle("hidden", count <= 1);
  }
  $("btn-stop").disabled = !(s === "RUNNING" || s === "SETTING_UP");
  $("btn-abort").disabled = !(s === "RUNNING" || s === "SETTING_UP" || s === "STOPPING");

  $("tab-live-dot").classList.toggle("hidden", s !== "RUNNING");
  updateLiveSummaryStripVisibility();
}

function updateLiveSummaryStripVisibility() {
  const show = appState.runState === "RUNNING" && appState.activeView !== "telemetry";
  $("live-summary-strip").classList.toggle("hidden", !show);
}

function showStatusBanner(level, title, details = []) {
  const el = $("status-banner");
  if (!title) {
    el.classList.add("hidden");
    return;
  }
  const items = (details || []).map((d) => `<li>${escHtml(d)}</li>`).join("");
  el.className = `status-banner ${level}`;
  el.innerHTML = `
    <div class="banner-head">
      <strong>${escHtml(title)}</strong>
      <button type="button" class="btn-icon" id="btn-dismiss-banner" title="Dismiss">✕</button>
    </div>
    ${items ? `<ul>${items}</ul>` : ""}`;
  $("btn-dismiss-banner").addEventListener("click", () => el.classList.add("hidden"));
}

// ---------- Cluster Status & Profiles Bootstrap ----------
function parseHostPortFromUrl(url) {
  try {
    const u = new URL(url);
    return { ip: u.hostname, port: u.port || "9101" };
  } catch {
    return { ip: "", port: "9101" };
  }
}

function renderClusterStatus(data) {
  appState.cluster = data;
  appState.runState = data.state || "IDLE";
  if (data.capabilities) appState.capabilities = data.capabilities;
  if (data.default_config && !appState.defaultConfig) {
    appState.defaultConfig = data.default_config;
  }

  if (!$("start-run-modal").classList.contains("hidden")) {
    syncLaunchModalVmFields(data, { preserveInputs: true });
  }

  const sel = getSelectedItem();
  if (sel && appState.capabilities) {
    renderPickersForItem(sel.config);
  }
  updateTopbarActionState();
}

async function refreshClusterStatus() {
  try {
    const data = await apiFetch("/api/cluster/status");
    renderClusterStatus(data);
    return data;
  } catch (err) {
    console.warn("Cluster status refresh failed:", err);
    return null;
  }
}

async function loadAllProfilesIntoLeftCard() {
  try {
    const data = await apiFetch("/api/profiles");
    const rawList = data.profiles || [];
    if (rawList.length) {
      appState.profiles = rawList.map((p, idx) =>
        makeProfileItem(p.config, {
          enabled: idx === 0,
          dirty: false,
          builtin: Boolean(p.builtin),
          savedOnServer: !p.builtin,
        })
      );
    } else {
      appState.profiles = [
        makeProfileItem(getBaseDefaultConfig(), { enabled: true, dirty: false, builtin: false }),
      ];
    }
    appState.selectedProfileId = appState.profiles[0]?.id || null;
    renderProfilesList();
    try {
      populateEditorFromSelected();
    } catch (e) {
      console.error("Failed populating initial profile editor:", e);
    }
  } catch (err) {
    console.warn("Failed loading profiles:", err);
    if (!appState.profiles.length) {
      const def = makeProfileItem(getBaseDefaultConfig(), { enabled: true });
      appState.profiles.push(def);
      appState.selectedProfileId = def.id;
      populateEditorFromSelected();
      renderProfilesList();
    }
  }
}

// ---------- Start Run Modal (VM Targets + Data Interfaces + Auto-Populated Run Name) ----------
function generateDefaultRunName(selectedProfiles) {
  const now = new Date();
  const pad = (n) => String(n).padStart(2, "0");
  const stamp = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())} ${pad(now.getHours())}:${pad(now.getMinutes())}`;
  if (!selectedProfiles.length) return `TLS Run - ${stamp}`;
  if (selectedProfiles.length === 1) {
    return `${selectedProfiles[0].config.name} - ${stamp}`;
  }
  const names = selectedProfiles.slice(0, 2).map((p) => p.config.name);
  const tail = selectedProfiles.length > 2 ? ` +${selectedProfiles.length - 2}` : "";
  return `${selectedProfiles.length} Profiles (${names.join(" + ")}${tail}) - ${stamp}`;
}

function populateLaunchIfaceSelect(selectEl, infoObj, preferredVal) {
  const ifaces = infoObj?.interfaces || [];
  const defName = infoObj?.default_data_interface || "";
  const opts = [`<option value="eth0">eth0 (auto → ${escHtml(defName || "detect")})</option>`];
  for (const i of ifaces) {
    const addrs = (i.ipv4_addrs || []).join(", ");
    const state = i.operstate || "UNKNOWN";
    opts.push(
      `<option value="${escHtml(i.name)}">${escHtml(i.name)} [${escHtml(state)}]${addrs ? ` (${escHtml(addrs)})` : ""}</option>`
    );
  }
  selectEl.innerHTML = opts.join("");
  if (preferredVal && Array.from(selectEl.options).some((o) => o.value === preferredVal)) {
    selectEl.value = preferredVal;
  } else {
    selectEl.value = "eth0";
  }
}

function syncLaunchModalVmFields(clusterData, { preserveInputs = false } = {}) {
  if (!clusterData) return;
  const c = clusterData.client || {};
  const s = clusterData.server || {};
  const cHp = parseHostPortFromUrl(c.url || "");
  const sHp = parseHostPortFromUrl(s.url || "");

  if (!preserveInputs) {
    $("launch-client-ip").value = cHp.ip || "10.204.138.16";
    $("launch-client-port").value = cHp.port || "9101";
    $("launch-server-ip").value = sHp.ip || "10.204.138.54";
    $("launch-server-port").value = sHp.port || "9101";
  }

  const cBadge = $("launch-client-status");
  cBadge.textContent = c.reachable ? "Online" : "Unreachable";
  cBadge.className = `badge ${c.reachable ? "badge-ok" : "badge-err"}`;
  $("launch-client-meta").textContent = c.reachable
    ? `${c.health?.cpu_count ?? "?"} vCPUs · ${c.health?.mem_avail_mb ?? "--"} MB free`
    : c.error || "Cannot reach agent";

  const sBadge = $("launch-server-status");
  sBadge.textContent = s.reachable ? "Online" : "Unreachable";
  sBadge.className = `badge ${s.reachable ? "badge-ok" : "badge-err"}`;
  $("launch-server-meta").textContent = s.reachable
    ? `${s.health?.cpu_count ?? "?"} vCPUs · ${s.health?.mem_avail_mb ?? "--"} MB free`
    : s.error || "Cannot reach agent";

  const curC = $("launch-client-iface").value || appState.launchIfaces.client || "eth0";
  const curS = $("launch-server-iface").value || appState.launchIfaces.server || "eth0";
  populateLaunchIfaceSelect($("launch-client-iface"), c.interfaces, curC);
  populateLaunchIfaceSelect($("launch-server-iface"), s.interfaces, curS);
}

async function openStartRunModal() {
  syncEditorToSelected({ markDirty: false });
  const selected = appState.profiles.filter((p) => p.enabled);
  if (!selected.length) {
    showStatusBanner("warn", "Select at least one profile in the Profiles panel before starting a run.");
    return;
  }

  for (const prof of selected) {
    if (!validateProfileObjectMandatory(prof.config)) {
      appState.selectedProfileId = prof.id;
      populateEditorFromSelected();
      renderProfilesList();
      const check = validateSelectedEditorMandatory({ showErrors: true });
      if (check.firstSubtab) switchSubtab(check.firstSubtab);
      if (check.firstField) $(check.firstField)?.focus();
      return;
    }
  }
  clearContainerFieldErrors("#start-run-modal");

  $("launch-run-name").value = generateDefaultRunName(selected);
  $("launch-profiles-count").textContent = String(selected.length);
  $("launch-profiles-summary").innerHTML = selected
    .map((p) => {
      const tls = p.config.tls.shared;
      const net = p.config.network;
      return `<span class="chip">${escHtml(p.config.name)} · ${escHtml(formatPortsShort(net.server_ports))} · ${escHtml(tls.min_version)}–${escHtml(tls.max_version)} (${escHtml((p.config.load.mode || "cps").toUpperCase())})</span>`;
    })
    .join("");

  const firstNet = selected[0].config.network || {};
  appState.launchIfaces = {
    client: firstNet.client_interface || appState.launchIfaces.client || "eth0",
    server: firstNet.server_interface || appState.launchIfaces.server || "eth0",
    autoCleanup: firstNet.auto_cleanup_routes !== false,
  };
  $("launch-auto-cleanup").checked = appState.launchIfaces.autoCleanup;
  $("launch-feedback").textContent = "";
  $("launch-feedback").className = "inline-feedback";

  if (appState.cluster) {
    syncLaunchModalVmFields(appState.cluster, { preserveInputs: false });
  }
  $("start-run-modal").classList.remove("hidden");

  const fresh = await refreshClusterStatus();
  if (fresh) {
    syncLaunchModalVmFields(fresh, { preserveInputs: false });
  }
}

async function applyLaunchModalVmTargets() {
  if (!validateLaunchModalMandatory({ checkIfaces: false })) return null;
  const fb = $("launch-feedback");
  fb.textContent = "Connecting to VM agents & fetching data interfaces...";
  fb.className = "inline-feedback";
  try {
    const data = await apiFetch("/api/cluster/targets", {
      method: "POST",
      body: JSON.stringify({
        client_ip: $("launch-client-ip").value.trim(),
        client_port: Number($("launch-client-port").value || 9101),
        server_ip: $("launch-server-ip").value.trim(),
        server_port: Number($("launch-server-port").value || 9101),
      }),
    });
    renderClusterStatus(data);
    syncLaunchModalVmFields(data, { preserveInputs: true });
    const ok = data.client?.reachable && data.server?.reachable;
    fb.textContent = ok
      ? "Both VM agents reachable and data interfaces refreshed."
      : "Updated targets; one or both VMs appear unreachable.";
    fb.className = `inline-feedback ${ok ? "ok" : "err"}`;
    return data;
  } catch (err) {
    fb.textContent = err.message;
    fb.className = "inline-feedback err";
    throw err;
  }
}

async function handleConfirmStartRun() {
  const selected = appState.profiles.filter((p) => p.enabled);
  if (!selected.length) return;
  if (!validateLaunchModalMandatory({ checkIfaces: true })) return;

  const fb = $("launch-feedback");
  const launchBtn = $("btn-confirm-start-run");
  launchBtn.disabled = true;
  try {
    const curCHp = parseHostPortFromUrl(appState.cluster?.client?.url || "");
    const curSHp = parseHostPortFromUrl(appState.cluster?.server?.url || "");
    const reqCIp = $("launch-client-ip").value.trim();
    const reqCPort = String($("launch-client-port").value || "9101");
    const reqSIp = $("launch-server-ip").value.trim();
    const reqSPort = String($("launch-server-port").value || "9101");

    if (reqCIp !== curCHp.ip || reqCPort !== curCHp.port || reqSIp !== curSHp.ip || reqSPort !== curSHp.port) {
      await applyLaunchModalVmTargets();
    }

    const cIface = $("launch-client-iface").value || "eth0";
    const sIface = $("launch-server-iface").value || "eth0";
    const autoClean = $("launch-auto-cleanup").checked;
    appState.launchIfaces = { client: cIface, server: sIface, autoCleanup: autoClean };

    const runName = $("launch-run-name").value.trim();
    const profilesPayload = selected.map((q) => {
      const cfg = deepClone(q.config);
      cfg.network.client_interface = cIface;
      cfg.network.server_interface = sIface;
      cfg.network.auto_cleanup_routes = autoClean;
      return {
        ...cfg,
        stream_id: q.id,
        profile_name: cfg.name || q.id,
        enabled: true,
      };
    });

    fb.textContent = "Starting engines and configuring AnyIP routes...";
    fb.className = "inline-feedback";

    clearChartsAndTelemetry();
    appState.runState = "SETTING_UP";
    updateTopbarActionState(selected.length);

    const res = await apiFetch("/api/runs/start", {
      method: "POST",
      body: JSON.stringify({ name: runName, profiles: profilesPayload }),
    });

    $("start-run-modal").classList.add("hidden");
    appState.viewingHistoryRunId = "";
    $("run-history-select").value = "";
    showStatusBanner("ok", `Run "${res.run_name || runName}" started (${res.profile_count} profile(s)).`);
    appState.runState = res.state || "RUNNING";
    updateTopbarActionState(selected.length);
    switchView("telemetry");
    connectTelemetrySSE();
    await loadRunHistory();
  } catch (err) {
    const errs = err.data?.validation?.errors;
    fb.textContent = errs && errs.length ? errs.join(" | ") : err.message;
    fb.className = "inline-feedback err";
    await refreshClusterStatus();
  } finally {
    launchBtn.disabled = false;
  }
}

function openConfirmDialog({ title, message, confirmLabel = "Confirm", btnClass = "btn-danger" }) {
  return new Promise((resolve) => {
    const modal = $("confirm-modal");
    const okBtn = $("confirm-modal-ok");
    const cancelBtn = $("confirm-modal-cancel");
    const closeBtn = $("confirm-modal-close");

    $("confirm-modal-title").textContent = title;
    $("confirm-modal-message").textContent = message;
    okBtn.textContent = confirmLabel;
    okBtn.className = `btn ${btnClass} btn-sm`;
    modal.classList.remove("hidden");

    const cleanup = (result) => {
      modal.classList.add("hidden");
      okBtn.removeEventListener("click", onOk);
      cancelBtn.removeEventListener("click", onCancel);
      closeBtn.removeEventListener("click", onCancel);
      modal.removeEventListener("click", onBackdrop);
      document.removeEventListener("keydown", onKey);
      resolve(result);
    };
    const onOk = () => cleanup(true);
    const onCancel = () => cleanup(false);
    const onBackdrop = (e) => {
      if (e.target === modal) cleanup(false);
    };
    const onKey = (e) => {
      if (e.key === "Escape") cleanup(false);
    };

    okBtn.addEventListener("click", onOk);
    cancelBtn.addEventListener("click", onCancel);
    closeBtn.addEventListener("click", onCancel);
    modal.addEventListener("click", onBackdrop);
    document.addEventListener("keydown", onKey);
  });
}

async function handleStopRun(abort = false) {
  const runLabel = appState.latestSnapshot?.run_name || appState.latestSnapshot?.run_id || "current run";
  const confirmed = await openConfirmDialog(
    abort
      ? {
          title: "Abort Active Run",
          message: `Force abort "${runLabel}" immediately? All active connections will be terminated with SIGKILL and proto 199 routes cleaned up.`,
          confirmLabel: "Abort Run",
          btnClass: "btn-danger",
        }
      : {
          title: "Stop Active Run",
          message: `Gracefully stop "${runLabel}"? Clients will drain before servers shut down and AnyIP routes are cleaned up.`,
          confirmLabel: "Stop Run",
          btnClass: "btn-warn",
        }
  );
  if (!confirmed) return;

  const ep = abort ? "/api/runs/abort" : "/api/runs/stop";
  try {
    await apiFetch(ep, { method: "POST", body: "{}" });
  } catch (err) {
    showStatusBanner("err", `Stop Error: ${err.message}`);
  } finally {
    await refreshClusterStatus();
    await loadRunHistory();
  }
}

// ---------- Telemetry Charts & Breakdown Rendering ----------
function clearChartsAndTelemetry() {
  Object.values(appState.charts).forEach((ch) => ch.clear());
  appState.latestSnapshot = null;
  $("kpi-active").textContent = "0";
  $("kpi-server-active").textContent = "Server: 0";
  $("kpi-cps").textContent = "0 / 0";
  $("kpi-attempted-cps").textContent = "Attempted: 0/s";
  $("kpi-completed").textContent = "0";
  $("kpi-failed-total").textContent = "Failed: 0";
  $("kpi-tuples").textContent = "0";
  $("kpi-throughput").textContent = "0 / 0 Mbps";
  $("kpi-bytes-total").textContent = "0 B";
  $("kpi-latency").textContent = "0 / 0 ms";
  $("kpi-latency-p95").textContent = "p95: 0 ms";
  $("kpi-resumption").textContent = "0.0%";
  $("kpi-resumed-count").textContent = "Resumed: 0";
  $("tbl-per-profile").querySelector("tbody").innerHTML =
    `<tr><td colspan="9" class="muted">Waiting for telemetry samples...</td></tr>`;
}

function renderKeyCountTable(tableId, mapObj) {
  const tbody = $(tableId).querySelector("tbody");
  const entries = Object.entries(mapObj || {}).sort((a, b) => Number(b[1]) - Number(a[1]));
  if (!entries.length) {
    tbody.innerHTML = `<tr><td colspan="2" class="muted">--</td></tr>`;
    return;
  }
  tbody.innerHTML = entries
    .map(([k, v]) => `<tr><td class="mono">${escHtml(k)}</td><td class="num">${Number(v || 0).toLocaleString()}</td></tr>`)
    .join("");
}

function findProfileConfigForRow(row) {
  return (
    appState.profiles.find((q) => q.id === row.stream_id) ||
    appState.profiles.find((q) => q.config.name === row.profile_name) ||
    null
  );
}

function renderPerProfileTable(profilesList) {
  const rows = Array.isArray(profilesList) ? profilesList : [];
  $("telemetry-profile-count").textContent = `${rows.length} profile${rows.length === 1 ? "" : "s"}`;
  const filter = (appState.telemetryFilter || "").trim().toLowerCase();
  const visible = filter
    ? rows.filter((r) => String(r.profile_name || r.stream_id || "").toLowerCase().includes(filter))
    : rows;

  const tbody = $("tbl-per-profile").querySelector("tbody");
  if (!visible.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="muted">${rows.length ? "No matching profiles." : "No per-profile telemetry yet."}</td></tr>`;
    return;
  }

  tbody.innerHTML = visible
    .map((r) => {
      const q = findProfileConfigForRow(r);
      const net = q?.config?.network;
      const tls = q?.config?.tls?.shared;
      const load = q?.config?.load;

      const subtitle = q
        ? `${tls?.min_version || "1.2"}–${tls?.max_version || "1.3"} · ${(load?.mode || "cps").toUpperCase()}`
        : `stream: ${r.stream_id}`;
      const portsCidrs = net
        ? `${formatPortsShort(net.server_ports)} · ${net.client_cidr} → ${net.server_cidr}`
        : "--";

      const st = String(r.engine_state || "IDLE").toUpperCase();
      const badgeCls =
        st === "RUNNING"
          ? "badge-ok"
          : st === "CRASHED" || st === "ERROR"
          ? "badge-err"
          : "badge-neutral";

      const p50ms = ((Number(r.p50_us || 0)) / 1000).toFixed(2);
      const p99ms = ((Number(r.p99_us || 0)) / 1000).toFixed(2);
      const txMbps = (Number(r.tx_bps || 0) / 1e6).toFixed(2);
      const rxMbps = (Number(r.rx_bps || 0) / 1e6).toFixed(2);
      const errs = Number(r.errors_total || r.failed_total || 0);

      return `
        <tr>
          <td>
            <strong>${escHtml(r.profile_name || r.stream_id)}</strong>
            <div class="muted" style="font-size:11px;">${escHtml(subtitle)}</div>
          </td>
          <td><span class="badge ${badgeCls}">${escHtml(st)}</span></td>
          <td class="mono">${escHtml(portsCidrs)}</td>
          <td class="num">${Number(r.active_conns || 0)} / ${Number(r.server_active_conns || 0)}</td>
          <td class="num">${Math.round(Number(r.succeeded_cps || 0)).toLocaleString()} / ${Math.round(Number(r.failed_cps || 0)).toLocaleString()}</td>
          <td class="num">${Number(r.completed_total || 0).toLocaleString()} / ${Number(r.failed_total || 0).toLocaleString()}</td>
          <td class="num">${txMbps} / ${rxMbps}</td>
          <td class="num">${p50ms} / ${p99ms}</td>
          <td class="num">${errs > 0 ? `<span class="error-dot"></span>${errs.toLocaleString()}` : "0"}</td>
        </tr>`;
    })
    .join("");
}

function applyTelemetrySnapshot(snap, { pushChart = true } = {}) {
  if (!snap) return;
  appState.latestSnapshot = snap;
  if (snap.state && !appState.viewingHistoryRunId) {
    appState.runState = snap.state;
    updateTopbarActionState();
  }

  const comb = snap.combined || {};
  const lat = comb.latency_us || {};
  const tLabel = `${Number(snap.elapsed_sec || 0).toFixed(1)}s`;
  const profCount = (snap.profiles || []).length || 1;
  const runTitle = snap.run_name ? `${snap.run_name} (${snap.run_id})` : snap.run_id;

  $("run-id-label").textContent = snap.run_id
    ? `Run: ${runTitle} · ${Number(snap.elapsed_sec || 0).toFixed(1)}s · ${profCount} profile${profCount === 1 ? "" : "s"}`
    : "No active run";

  $("kpi-active").textContent = Number(comb.active_conns || 0).toLocaleString();
  $("kpi-server-active").textContent = `Server: ${Number(comb.server_active_conns || 0).toLocaleString()}`;
  $("kpi-cps").textContent = `${Math.round(comb.succeeded_cps || 0).toLocaleString()} / ${Math.round(comb.failed_cps || 0).toLocaleString()}`;
  $("kpi-attempted-cps").textContent = `Attempted: ${Math.round(comb.attempted_cps || 0).toLocaleString()}/s`;
  $("kpi-completed").textContent = Number(comb.completed_total || 0).toLocaleString();
  $("kpi-failed-total").textContent = `Failed: ${Number(comb.failed_total || 0).toLocaleString()}`;
  $("kpi-tuples").textContent = Number(comb.unique_4tuples || 0).toLocaleString();
  $("kpi-throughput").textContent = `${formatBps(comb.tx_bps || 0)} / ${formatBps(comb.rx_bps || 0)}`;
  $("kpi-bytes-total").textContent = `TX ${formatBytes(comb.bytes_tx || 0)} · RX ${formatBytes(comb.bytes_rx || 0)}`;
  $("kpi-latency").textContent = `${((lat.p50 || 0) / 1000).toFixed(2)} / ${((lat.p99 || 0) / 1000).toFixed(2)} ms`;
  $("kpi-latency-p95").textContent = `p95: ${((lat.p95 || 0) / 1000).toFixed(2)} ms`;
  $("kpi-resumption").textContent = `${Number(comb.resumption_hit_pct || 0).toFixed(1)}%`;
  $("kpi-resumed-count").textContent = `Resumed: ${Number(comb.resumed_total || 0).toLocaleString()}`;

  $("strip-run-id").textContent = `Run: ${snap.run_name || snap.run_id || "--"}`;
  $("strip-profiles-count").textContent = `${profCount} profile${profCount === 1 ? "" : "s"}`;
  $("strip-elapsed").textContent = tLabel;
  $("strip-active").textContent = Number(comb.active_conns || 0).toLocaleString();
  $("strip-cps").textContent = `${Math.round(comb.succeeded_cps || 0).toLocaleString()}/s`;
  $("strip-throughput").textContent = formatBps((comb.tx_bps || 0) + (comb.rx_bps || 0));
  $("strip-latency").textContent = `${((lat.p99 || 0) / 1000).toFixed(2)} ms`;

  if (pushChart) {
    const elSec = Number(snap.elapsed_sec || 0);
    appState.charts.cps?.push({
      elapsed_sec: elSec,
      label: tLabel,
      ok: Number(comb.succeeded_cps || 0),
      fail: Number(comb.failed_cps || 0),
    });
    appState.charts.throughput?.push({
      elapsed_sec: elSec,
      label: tLabel,
      tx: Number(comb.tx_bps || 0) / 1e6,
      rx: Number(comb.rx_bps || 0) / 1e6,
    });
    appState.charts.latency?.push({
      elapsed_sec: elSec,
      label: tLabel,
      p50: Number(lat.p50 || 0) / 1000,
      p95: Number(lat.p95 || 0) / 1000,
      p99: Number(lat.p99 || 0) / 1000,
    });
    const cVm = snap.client?.vm_health || snap.client || {};
    const sVm = snap.server?.vm_health || snap.server || {};
    const cRamPct = cVm.mem_total_mb ? ((cVm.mem_total_mb - (cVm.mem_avail_mb || 0)) / cVm.mem_total_mb) * 100 : 0;
    const sRamPct = sVm.mem_total_mb ? ((sVm.mem_total_mb - (sVm.mem_avail_mb || 0)) / sVm.mem_total_mb) * 100 : 0;
    appState.charts.vm?.push({
      elapsed_sec: elSec,
      label: tLabel,
      c_cpu: Number(cVm.cpu_pct || 0),
      s_cpu: Number(sVm.cpu_pct || 0),
      c_ram: cRamPct,
      s_ram: sRamPct,
    });
    appState.charts.conns?.push({
      elapsed_sec: elSec,
      label: tLabel,
      client: Number(comb.active_conns || 0),
      server: Number(comb.server_active_conns || 0),
    });
    appState.charts.resumption?.push({
      elapsed_sec: elSec,
      label: tLabel,
      pct: Number(comb.resumption_hit_pct || 0),
    });
  }

  renderPerProfileTable(snap.profiles || []);

  const brk = comb.tls_breakdown || {};
  renderKeyCountTable("tbl-versions", brk.by_tls_version);
  renderKeyCountTable("tbl-ciphers", brk.by_cipher);
  renderKeyCountTable("tbl-alpn", brk.by_alpn);

  const errs = comb.errors || {};
  renderKeyCountTable("tbl-error-cats", errs.by_category);
  const recent = errs.recent_openssl_errors || [];
  $("recent-openssl-errors").textContent = recent.length ? recent.join("\n") : "No errors observed.";
}

function connectTelemetrySSE() {
  if (appState.sse) {
    appState.sse.close();
    appState.sse = null;
  }
  const es = new EventSource("/api/runs/current/stream");
  es.addEventListener("telemetry", (ev) => {
    if (appState.viewingHistoryRunId) return;
    try {
      const snap = JSON.parse(ev.data);
      applyTelemetrySnapshot(snap, { pushChart: Boolean(snap.run_id && snap.combined && Object.keys(snap.combined).length) });
    } catch (e) {
      console.warn("Bad telemetry SSE JSON:", e);
    }
  });
  es.addEventListener("status", (ev) => {
    try {
      const st = JSON.parse(ev.data);
      if (st.state && st.state !== appState.runState) {
        appState.runState = st.state;
        updateTopbarActionState();
        if (st.state === "IDLE" || st.state === "ERROR") {
          refreshClusterStatus();
          loadRunHistory();
        }
      }
    } catch {
      /* ignore */
    }
  });
  appState.sse = es;
}

async function loadRunHistory() {
  try {
    const data = await apiFetch("/api/runs");
    const runs = data.runs || [];
    appState.historyRuns = runs;
    const sel = $("run-history-select");
    const prev = sel.value;
    sel.innerHTML =
      `<option value="">-- Current / Live Run --</option>` +
      runs
        .map((r) => {
          const label = r.name ? `${r.name} (${r.run_id})` : r.run_id;
          return `<option value="${escHtml(r.run_id)}">${escHtml(label)} [${escHtml(r.status || "DONE")}]</option>`;
        })
        .join("");
    if (prev && Array.from(sel.options).some((o) => o.value === prev)) {
      sel.value = prev;
    }
    const targetExportId = sel.value || appState.latestSnapshot?.run_id || runs[0]?.run_id || "";
    $("btn-export-json").disabled = !targetExportId;
    $("btn-export-csv").disabled = !targetExportId;
  } catch (e) {
    console.warn("Failed loading run history:", e);
  }
}

// ---------- Profile Import / Export / Save ----------
function downloadJsonFile(filename, dataObj) {
  const blob = new Blob([JSON.stringify(dataObj, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

async function importJsonText(jsonText, { replaceSelected = false } = {}) {
  let parsed;
  try {
    parsed = JSON.parse(jsonText);
  } catch (err) {
    showStatusBanner("err", `Invalid JSON: ${err.message}`);
    return;
  }

  try {
    const res = await apiFetch("/api/profiles/import", {
      method: "POST",
      body: JSON.stringify({ payload: parsed, save: true }),
    });

    if (res.kind === "tlsgen-run-bundle/v1" && Array.isArray(res.profiles)) {
      appState.profiles.forEach((p) => {
        p.enabled = false;
      });
      const addedItems = res.profiles.map((p) =>
        makeProfileItem(p, { enabled: p.enabled !== false, dirty: true, builtin: false })
      );
      appState.profiles.unshift(...addedItems);
      appState.selectedProfileId = addedItems[0]?.id || appState.selectedProfileId;
      populateEditorFromSelected();
      renderProfilesList();
      showStatusBanner("ok", `Imported bundle "${res.name}" (${addedItems.length} profiles added & selected).`);
      return;
    }

    const cfg = res.config;
    if (replaceSelected) {
      const sel = getSelectedItem();
      if (sel) {
        sel.config = normalizeConfigShape(cfg);
        sel.dirty = false;
        sel.builtin = false;
        sel.savedOnServer = Boolean(res.saved);
      } else {
        const added = makeProfileItem(cfg, { enabled: true, dirty: false, savedOnServer: Boolean(res.saved) });
        appState.profiles.unshift(added);
        appState.selectedProfileId = added.id;
      }
    } else {
      const added = makeProfileItem(cfg, { enabled: true, dirty: false, savedOnServer: Boolean(res.saved) });
      appState.profiles.unshift(added);
      appState.selectedProfileId = added.id;
    }
    populateEditorFromSelected();
    renderProfilesList();
    showStatusBanner("ok", `Imported profile "${res.name}".`);
  } catch (err) {
    showStatusBanner("err", `Import Failed: ${err.message}`);
  }
}

function duplicateProfileItem(item) {
  const clonedCfg = deepClone(item.config);
  clonedCfg.name = `${clonedCfg.name} (Copy)`;
  clonedCfg.network.server_ports = [pickNextFreePort()];
  const copyItem = makeProfileItem(clonedCfg, { enabled: true, dirty: true, builtin: false, savedOnServer: false });
  const idx = appState.profiles.findIndex((p) => p.id === item.id);
  appState.profiles.splice(idx >= 0 ? idx + 1 : 0, 0, copyItem);
  appState.selectedProfileId = copyItem.id;
  populateEditorFromSelected();
  renderProfilesList();
}

// ---------- Wire All Events ----------
function wireEvents() {
  // Top-Level View Tabs (2 Views: Profiles & Live Telemetry)
  document.querySelectorAll(".view-tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  $("btn-goto-telemetry").addEventListener("click", () => switchView("telemetry"));

  // Editor Sub-Tabs
  document.querySelectorAll(".subtab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchSubtab(btn.dataset.subtab));
  });

  // 4-Tuple Distribution Samples Preview
  $("btn-preview-tuples").addEventListener("click", () => {
    const box = $("tuple-samples-box");
    const isRandom = $("net-tuple-dist").value === "random";
    if (box.classList.contains("hidden") || isRandom) {
      box.classList.remove("hidden");
      renderTupleSamples();
    } else {
      box.classList.add("hidden");
    }
  });
  $("btn-close-tuple-samples").addEventListener("click", () => {
    $("tuple-samples-box").classList.add("hidden");
  });

  // Topbar Run Controls
  $("btn-start").addEventListener("click", openStartRunModal);
  $("btn-stop").addEventListener("click", () => handleStopRun(false));
  $("btn-abort").addEventListener("click", () => handleStopRun(true));

  // Start Run Modal Controls
  $("btn-close-start-modal").addEventListener("click", () => $("start-run-modal").classList.add("hidden"));
  $("btn-cancel-start-modal").addEventListener("click", () => $("start-run-modal").classList.add("hidden"));
  $("start-run-modal").addEventListener("click", (e) => {
    if (e.target === $("start-run-modal")) $("start-run-modal").classList.add("hidden");
  });
  $("btn-launch-probe-vms").addEventListener("click", () => {
    applyLaunchModalVmTargets().catch(() => {});
  });
  $("btn-launch-reset-defaults").addEventListener("click", () => {
    const cDef = parseHostPortFromUrl(appState.cluster?.default_client_agent_url || "http://10.204.138.16:9101");
    const sDef = parseHostPortFromUrl(appState.cluster?.default_server_agent_url || "http://10.204.138.54:9101");
    $("launch-client-ip").value = cDef.ip;
    $("launch-client-port").value = cDef.port;
    $("launch-server-ip").value = sDef.ip;
    $("launch-server-port").value = sDef.port;
    applyLaunchModalVmTargets().catch(() => {});
  });
  $("btn-confirm-start-run").addEventListener("click", handleConfirmStartRun);

  // Left Profiles Panel Actions
  $("profiles-search").addEventListener("input", (e) => {
    appState.profileSearch = e.target.value;
    renderProfilesList();
  });

  $("btn-new-profile").addEventListener("click", () => {
    const fresh = getBaseDefaultConfig();
    fresh.name = `Profile ${appState.nextSeq}`;
    fresh.network.server_ports = [pickNextFreePort()];
    const item = makeProfileItem(fresh, { enabled: true, dirty: true, builtin: false, savedOnServer: false });
    appState.profiles.unshift(item);
    appState.selectedProfileId = item.id;
    populateEditorFromSelected();
    renderProfilesList();
  });

  $("btn-export-bundle").addEventListener("click", () => {
    syncEditorToSelected({ markDirty: false });
    const selected = appState.profiles.filter((q) => q.enabled);
    const toExport = selected.length ? selected : appState.profiles;
    downloadJsonFile("tlsgen-profiles-bundle.json", {
      kind: "tlsgen-run-bundle/v1",
      name: "Exported Profiles Bundle",
      exported_at: new Date().toISOString(),
      profiles: toExport.map((q) => ({ ...deepClone(q.config), enabled: q.enabled })),
    });
  });

  $("btn-import-bundle").addEventListener("click", () => $("bundle-import-file").click());
  $("bundle-import-file").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    await importJsonText(await file.text(), { replaceSelected: false });
    e.target.value = "";
  });

  // Left Profiles List Delegation
  $("run-queue-list").addEventListener("click", async (e) => {
    const actionBtn = e.target.closest("[data-action]");
    if (actionBtn) {
      const action = actionBtn.dataset.action;
      const id = actionBtn.dataset.id;
      const idx = appState.profiles.findIndex((q) => q.id === id);
      if (idx < 0) return;

      if (action === "toggle") {
        appState.profiles[idx].enabled = actionBtn.checked;
        renderProfilesList();
        return;
      }
      e.stopPropagation();
      if (action === "dup") {
        duplicateProfileItem(appState.profiles[idx]);
      } else if (action === "del") {
        const target = appState.profiles[idx];
        const ok = await openConfirmDialog({
          title: "Delete Profile",
          message: `Delete profile "${target.config.name}"? ${target.savedOnServer ? "This will remove it from the server permanently." : "Unsaved changes will be lost."}`,
          confirmLabel: "Delete",
          btnClass: "btn-danger",
        });
        if (!ok) return;
        const curIdx = appState.profiles.findIndex((q) => q.id === id);
        if (curIdx < 0) return;
        if (target.savedOnServer && !target.builtin) {
          try {
            await apiFetch(`/api/profiles/${encodeURIComponent(target.config.name)}`, { method: "DELETE" });
          } catch (err) {
            if (err.status !== 404) {
              showStatusBanner("err", `Delete failed: ${err.message}`);
              return;
            }
          }
        }
        appState.profiles.splice(curIdx, 1);
        if (appState.selectedProfileId === id) {
          appState.selectedProfileId = appState.profiles[Math.max(0, curIdx - 1)]?.id || null;
          populateEditorFromSelected();
        }
        renderProfilesList();
      }
      return;
    }

    const row = e.target.closest(".queue-item");
    if (row && row.dataset.id) {
      if (row.dataset.id !== appState.selectedProfileId) {
        syncEditorToSelected({ markDirty: false });
        appState.selectedProfileId = row.dataset.id;
        appState.activeSide = "shared";
        populateEditorFromSelected();
        renderProfilesList();
      }
    }
  });

  // Editor Header Actions
  $("btn-quick-save-profile").addEventListener("click", async () => {
    syncEditorToSelected({ markDirty: false });
    const sel = getSelectedItem();
    if (!sel) return;
    const saveName = (sel.config.name || "").trim() || "Untitled Draft";
    if (!sel.config.name.trim()) {
      sel.config.name = saveName;
      $("cfg-name").value = saveName;
    }
    try {
      await apiFetch("/api/profiles", {
        method: "POST",
        body: JSON.stringify({ name: saveName, config: sel.config }),
      });
      sel.dirty = false;
      sel.builtin = false;
      sel.savedOnServer = true;
      renderProfilesList();
      validateSelectedEditorMandatory({ showErrors: true });
      showStatusBanner("ok", `Saved profile "${saveName}".`);
    } catch (err) {
      showStatusBanner("err", `Save Failed: ${err.message}`);
    }
  });

  // Asymmetric TLS Side Overrides (synced across TLS Options & Ciphers & Groups)
  const setAsymmetricEnabled = (enabled) => {
    const item = getSelectedItem();
    appState.asymmetric = Boolean(enabled);
    if (!appState.asymmetric) {
      appState.activeSide = "shared";
      if (item) {
        item.config.tls.client_overrides = null;
        item.config.tls.server_overrides = null;
      }
    } else if (appState.activeSide === "shared") {
      appState.activeSide = "client";
    }
    populateEditorFromSelected();
    renderProfilesList();
  };
  $("btn-tls-scope-shared").addEventListener("click", () => setAsymmetricEnabled(false));
  $("btn-tls-scope-split").addEventListener("click", () => setAsymmetricEnabled(true));
  $("btn-scope-shared").addEventListener("click", () => setAsymmetricEnabled(false));
  $("btn-scope-split").addEventListener("click", () => setAsymmetricEnabled(true));

  document.querySelectorAll(".tls-cat-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      appState.activeTlsCat = btn.dataset.tlsCat;
      document.querySelectorAll(".tls-cat-btn").forEach((b) => {
        b.classList.toggle("active", b.dataset.tlsCat === appState.activeTlsCat);
      });
      document.querySelectorAll(".tls-cat-pane").forEach((p) => {
        p.classList.toggle("active", p.id === `tls-cat-${appState.activeTlsCat}`);
      });
    });
  });

  document.querySelectorAll(".load-cat-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      appState.activeLoadCat = btn.dataset.loadCat;
      document.querySelectorAll(".load-cat-btn").forEach((b) => {
        b.classList.toggle("active", b.dataset.loadCat === appState.activeLoadCat);
      });
      document.querySelectorAll(".load-cat-pane").forEach((p) => {
        p.classList.toggle("active", p.id === `load-cat-${appState.activeLoadCat}`);
      });
    });
  });

  document.querySelectorAll(".side-tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      syncEditorToSelected({ markDirty: false });
      appState.activeSide = btn.dataset.side;
      populateEditorFromSelected();
    });
  });

  // Clear inline launch modal errors on edit
  [
    "launch-run-name", "launch-client-ip", "launch-client-port", "launch-client-iface",
    "launch-server-ip", "launch-server-port", "launch-server-iface",
  ].forEach((id) => {
    const el = $(id);
    if (!el) return;
    const ev = el.tagName === "SELECT" ? "change" : "input";
    el.addEventListener(ev, () => clearFieldError(id));
  });

  // Editor form field bindings
  const editorFieldIds = [
    "cfg-name", "cfg-allow-mismatch", "net-client-cidr", "net-server-cidr", "net-server-ports",
    "net-tuple-dist", "tls-min-version", "tls-max-version", "tls-seclevel", "tls-server-pref",
    "sni-mode", "sni-value", "tls-alpn", "tls-alpn-enforce", "tls-resumption-mode",
    "tls-reuse-count", "tls-num-tickets", "tls-mtls-verify", "tls-verify-depth",
    "tls-verify-hostname", "tls-ocsp-server", "tls-ocsp-client", "ext-ems", "ext-etm",
    "ext-middlebox", "ext-reneg", "ext-early-data", "ext-key-update", "ext-max-frag",
    "ssl-conf-cmds", "load-mode", "load-workers", "load-max-conc", "load-target-cps",
    "load-ramp-up", "load-ramp-down", "load-stop-type", "load-duration", "load-total-conns", "load-total-bytes",
    "load-close-mode", "load-direction", "load-chunk-bytes", "load-payload-bytes",
    "load-reqs-per-conn", "load-request-bytes", "load-response-bytes", "load-think-ms",
    "pki-mode", "pki-key-type", "pki-ca-pem", "pki-server-cert", "pki-server-key",
    "pki-client-cert", "pki-client-key",
  ];
  for (const id of editorFieldIds) {
    const el = $(id);
    if (!el) continue;
    const evType = el.tagName === "SELECT" || el.type === "checkbox" ? "change" : "input";
    el.addEventListener(evType, () => syncEditorToSelected({ markDirty: true }));
  }

  $("tls-seclevel").addEventListener("change", () => {
    const sel = getSelectedItem();
    if (sel) renderPickersForItem(sel.config);
  });

  // Redesigned Ciphers & Groups: Category Tabs + Transfer Add/Remove + Reorder + Drag-and-Drop
  document.querySelectorAll(".cipher-cat-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      appState.activeCipherCat = btn.dataset.cat;
      const sel = getSelectedItem();
      if (sel) renderPickersForItem(sel.config);
    });
  });

  const getActiveCipherField = () => (CIPHER_CATEGORIES[appState.activeCipherCat] || CIPHER_CATEGORIES.tls13).field;

  $("cipher-avail-list").addEventListener("click", (e) => {
    const row = e.target.closest(".transfer-row.avail[data-add]");
    const sel = getSelectedItem();
    if (!row || !sel) return;
    const val = row.dataset.add;
    const fieldKey = getActiveCipherField();
    const tls = getEditableTlsObj(sel.config);
    const cur = String(tls[fieldKey] || "")
      .split(":")
      .map((s) => s.trim())
      .filter((s) => s && s !== "ALL" && !s.startsWith("@SECLEVEL"));
    if (!cur.includes(val)) cur.push(val);
    tls[fieldKey] = cur.join(":");
    sel.dirty = true;
    renderPickersForItem(sel.config);
    renderProfilesList();
  });

  $("btn-cipher-clear-cat").addEventListener("click", () => {
    const sel = getSelectedItem();
    if (!sel) return;
    const fieldKey = getActiveCipherField();
    const tls = getEditableTlsObj(sel.config);
    tls[fieldKey] = "";
    sel.dirty = true;
    renderPickersForItem(sel.config);
    renderProfilesList();
  });

  const selListEl = $("cipher-selected-list");
  selListEl.addEventListener("click", (e) => {
    const sel = getSelectedItem();
    if (!sel) return;
    const fieldKey = getActiveCipherField();
    const tls = getEditableTlsObj(sel.config);

    const rmBtn = e.target.closest("[data-remove]");
    if (rmBtn) {
      const val = rmBtn.dataset.remove;
      if (val.startsWith("ALL:") || val === "ALL" || val.startsWith("@SECLEVEL")) {
        tls[fieldKey] = "";
      } else {
        const arr = String(tls[fieldKey] || "")
          .split(":")
          .map((s) => s.trim())
          .filter((s) => s && s !== val);
        tls[fieldKey] = arr.join(":");
      }
      sel.dirty = true;
      renderPickersForItem(sel.config);
      renderProfilesList();
      return;
    }

    const moveBtn = e.target.closest(".prio-btn[data-move]");
    if (moveBtn) {
      const val = moveBtn.dataset.val;
      const dir = moveBtn.dataset.move;
      const arr = String(tls[fieldKey] || "")
        .split(":")
        .map((s) => s.trim())
        .filter(Boolean);
      const idx = arr.indexOf(val);
      const swapIdx = dir === "up" ? idx - 1 : idx + 1;
      if (idx >= 0 && swapIdx >= 0 && swapIdx < arr.length) {
        [arr[idx], arr[swapIdx]] = [arr[swapIdx], arr[idx]];
        tls[fieldKey] = arr.join(":");
        sel.dirty = true;
        renderPickersForItem(sel.config);
        renderProfilesList();
      }
    }
  });

  let dragVal = null;
  selListEl.addEventListener("dragstart", (e) => {
    const row = e.target.closest(".transfer-row.selected-item[data-val]");
    if (!row) return;
    dragVal = row.dataset.val;
    row.classList.add("dragging");
    e.dataTransfer.effectAllowed = "move";
    e.dataTransfer.setData("text/plain", dragVal);
  });
  selListEl.addEventListener("dragend", () => {
    dragVal = null;
    selListEl.querySelectorAll(".dragging, .drag-over").forEach((el) => {
      el.classList.remove("dragging", "drag-over");
    });
  });
  selListEl.addEventListener("dragover", (e) => {
    const row = e.target.closest(".transfer-row.selected-item[data-val]");
    if (!row || !dragVal || row.dataset.val === dragVal) return;
    e.preventDefault();
    selListEl.querySelectorAll(".drag-over").forEach((el) => el.classList.remove("drag-over"));
    row.classList.add("drag-over");
  });
  selListEl.addEventListener("drop", (e) => {
    const row = e.target.closest(".transfer-row.selected-item[data-val]");
    const sel = getSelectedItem();
    if (!row || !sel || !dragVal || row.dataset.val === dragVal) return;
    e.preventDefault();
    const fieldKey = getActiveCipherField();
    const tls = getEditableTlsObj(sel.config);
    const arr = String(tls[fieldKey] || "")
      .split(":")
      .map((s) => s.trim())
      .filter(Boolean);
    const fromIdx = arr.indexOf(dragVal);
    const toIdx = arr.indexOf(row.dataset.val);
    if (fromIdx >= 0 && toIdx >= 0) {
      const [moved] = arr.splice(fromIdx, 1);
      arr.splice(toIdx, 0, moved);
      tls[fieldKey] = arr.join(":");
      sel.dirty = true;
      renderPickersForItem(sel.config);
      renderProfilesList();
    }
  });

  // Floating Info Tooltips (for .info-tip and topbar icon actions)
  const tooltip = $("ui-tooltip");
  const showTip = (target) => {
    const text = target?.dataset?.tip;
    if (!text || !tooltip) return;
    tooltip.textContent = text;
    tooltip.classList.remove("hidden");
    const rect = target.getBoundingClientRect();
    const tRect = tooltip.getBoundingClientRect();
    let left = rect.left + rect.width / 2 - tRect.width / 2;
    left = Math.max(8, Math.min(left, window.innerWidth - tRect.width - 8));
    let top = rect.top - tRect.height - 8;
    if (top < 8) {
      top = rect.bottom + 8;
    }
    tooltip.style.left = `${left}px`;
    tooltip.style.top = `${top}px`;
  };
  const hideTip = () => tooltip?.classList.add("hidden");
  document.addEventListener("click", (e) => {
    if (e.target.closest(".info-tip")) {
      e.preventDefault();
      e.stopPropagation();
    }
  });
  document.addEventListener("mouseover", (e) => {
    const tipEl = e.target.closest(".info-tip, .btn-icon-action[data-tip]");
    if (tipEl) showTip(tipEl);
  });
  document.addEventListener("mouseout", (e) => {
    if (e.target.closest(".info-tip, .btn-icon-action[data-tip]")) hideTip();
  });
  document.addEventListener("focusin", (e) => {
    const tipEl = e.target.closest(".info-tip, .btn-icon-action[data-tip]");
    if (tipEl) showTip(tipEl);
  });
  document.addEventListener("focusout", (e) => {
    if (e.target.closest(".info-tip, .btn-icon-action[data-tip]")) hideTip();
  });

  // PKI Generator & PEM Upload
  $("btn-gen-pki").addEventListener("click", async () => {
    const sel = getSelectedItem();
    if (!sel) return;
    $("pki-status-hint").textContent = "Generating CA + certificates...";
    try {
      const sniRaw = $("sni-value").value.trim();
      const sniHosts = sniRaw ? sniRaw.split(",").map((s) => s.trim()).filter(Boolean) : ["tls.lab.local"];
      const res = await apiFetch("/api/pki/generate", {
        method: "POST",
        body: JSON.stringify({
          key_type: $("pki-key-type").value,
          server_cidr: $("net-server-cidr").value.trim() || "172.21.0.0/24",
          sni_hosts: sniHosts.slice(0, 8),
          generate_client_cert: true,
          generate_ocsp_staple: $("tls-ocsp-server").checked,
        }),
      });
      $("pki-ca-pem").value = res.ca_pem || "";
      $("pki-server-cert").value = res.server_cert_pem || "";
      $("pki-server-key").value = res.server_key_pem || "";
      $("pki-client-cert").value = res.client_cert_pem || "";
      $("pki-client-key").value = res.client_key_pem || "";
      syncEditorToSelected({ markDirty: true });
      $("pki-status-hint").textContent = `Preview PKI generated (${res.key_type}, source=${res.source}).`;
    } catch (err) {
      $("pki-status-hint").textContent = `PKI error: ${err.message}`;
    }
  });

  document.querySelectorAll(".pem-upload").forEach((input) => {
    input.addEventListener("change", async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      $(input.dataset.target).value = await file.text();
      syncEditorToSelected({ markDirty: true });
    });
  });

  // Telemetry Filters & History
  $("telemetry-profile-filter").addEventListener("input", (e) => {
    appState.telemetryFilter = e.target.value;
    renderPerProfileTable(appState.latestSnapshot?.profiles || []);
  });

  $("run-history-select").addEventListener("change", async (e) => {
    const rid = e.target.value;
    appState.viewingHistoryRunId = rid;
    $("btn-export-json").disabled = !rid && !appState.latestSnapshot?.run_id;
    $("btn-export-csv").disabled = !rid && !appState.latestSnapshot?.run_id;
    if (!rid) {
      const cur = await apiFetch("/api/runs/current");
      if (cur.latest_snapshot) applyTelemetrySnapshot(cur.latest_snapshot, { pushChart: false });
      return;
    }
    try {
      const res = await fetch(`/api/runs/${encodeURIComponent(rid)}/export?format=json`);
      const rec = await res.json();
      const series = rec.timeseries || [];
      clearChartsAndTelemetry();
      series.forEach((pt) => applyTelemetrySnapshot(pt, { pushChart: true }));
      const label = rec.run_name ? `${rec.run_name} (${rid})` : rid;
      $("run-id-label").textContent = `History: ${label} (${rec.status || "DONE"})`;
      $("btn-export-json").disabled = false;
      $("btn-export-csv").disabled = false;
    } catch (err) {
      console.warn("Failed loading run export:", err);
    }
  });

  const exportSelectedRun = (fmt) => {
    const rid = $("run-history-select").value || appState.latestSnapshot?.run_id || appState.historyRuns[0]?.run_id;
    if (rid) window.location.href = `/api/runs/${encodeURIComponent(rid)}/export?format=${fmt}`;
  };
  $("btn-export-json").addEventListener("click", () => exportSelectedRun("json"));
  $("btn-export-csv").addEventListener("click", () => exportSelectedRun("csv"));
}

// ---------- Bootstrap ----------
function initCharts() {
  appState.charts = {
    cps: new RollingLineChart($("chart-cps"), [
      { key: "ok", label: "Succeeded/s", color: "#059669" },
      { key: "fail", label: "Failed/s", color: "#dc2626" },
    ]),
    throughput: new RollingLineChart($("chart-throughput"), [
      { key: "tx", label: "TX Mbps", color: "#2563eb" },
      { key: "rx", label: "RX Mbps", color: "#0891b2" },
    ]),
    latency: new RollingLineChart($("chart-latency"), [
      { key: "p50", label: "p50 ms", color: "#059669" },
      { key: "p95", label: "p95 ms", color: "#d97706" },
      { key: "p99", label: "p99 ms", color: "#dc2626" },
    ]),
    vm: new RollingLineChart($("chart-vm"), [
      { key: "c_cpu", label: "Client CPU%", color: "#2563eb" },
      { key: "s_cpu", label: "Server CPU%", color: "#7c3aed" },
      { key: "c_ram", label: "Client RAM%", color: "#0891b2" },
      { key: "s_ram", label: "Server RAM%", color: "#d97706" },
    ], { fixedMax: 100 }),
    conns: new RollingLineChart($("chart-conns"), [
      { key: "client", label: "Client Active", color: "#2563eb" },
      { key: "server", label: "Server Active", color: "#059669" },
    ]),
    resumption: new RollingLineChart($("chart-resumption"), [
      { key: "pct", label: "Hit %", color: "#7c3aed" },
    ], { fixedMax: 100, unit: "%" }),
  };
}

async function boot() {
  initCharts();
  wireEvents();
  await refreshClusterStatus();
  await loadAllProfilesIntoLeftCard();
  await loadRunHistory();
  try {
    const cur = await apiFetch("/api/runs/current");
    if (cur.state) {
      appState.runState = cur.state;
      updateTopbarActionState();
    }
    if (cur.latest_snapshot) {
      applyTelemetrySnapshot(cur.latest_snapshot, { pushChart: true });
    }
    if (cur.state === "RUNNING") {
      connectTelemetrySSE();
    }
  } catch (e) {
    console.warn("Current run check failed:", e);
  }
  setInterval(refreshClusterStatus, 10000);
}

boot();
