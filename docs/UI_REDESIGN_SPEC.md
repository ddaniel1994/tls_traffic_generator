# TLS Traffic Generator — Web UI Light & Compact Redesign Specification

**Target Codebase:** `/root/teamwork_projects/tls_traffic_generator/orchestrator/static/` (`index.html`, `styles.css`, `app.js`, `charts.js`)  
**Stack Constraints:** Vanilla ES2022 + CSS Custom Properties + HTML5 Canvas (zero external CDNs, zero build step)  
**Design Goals:**
1. Replace the dark theme with a crisp, high-contrast **light operational theme**.
2. De-clutter the stacked single-page layout into a **compact 4-tab workspace** with progressive disclosure (`<details>` accordions, compact capability pickers, and a persistent run summary strip).
3. Add first-class controls for both **VM Agent Target IPs** (`POST /api/cluster/targets`) and **Virtual AnyIP CIDRs**.
4. Upgrade **Profile Management** to support **Save, Load, Import (`.json`), Export (`.json`), and Delete** seamlessly.
5. Preserve **100% compatibility** with all existing DOM element IDs and backend API contracts.

---

## 1. User Flow & Information Architecture

### 1.1 High-Level Workspace Structure

Instead of stacking the entire configuration panel above the entire telemetry panel (which creates >1,400px of vertical scrolling), the UI uses a **single-viewport-friendly Tabbed Shell**:

```
┌──────────────────────────────────────────────────────────────────────────────────┐
│ TOP BAR (sticky, ~52px):                                                         │
│ [TLSGEN]  [● Client 10.204.138.16 ✎] ↔ [NIC|AnyIP|STATE] ↔ [● Server 10.204.138.54 ✎] │
│           Actions: [Validate] [Start] [Stop] [Abort] [Reset] | [Profiles ▾]      │
├──────────────────────────────────────────────────────────────────────────────────┤
│ VALIDATION BANNER (hidden unless triggered; dismissible ×)                       │
├──────────────────────────────────────────────────────────────────────────────────┤
│ LIVE RUN SUMMARY STRIP (visible whenever runState !== IDLE || currentRunId)      │
│ Run #abc | 14s | Active: 4,210 | CPS: 24.8k / 0 | 1.4 Gbps | p50/p99 | [Telemetry →]│
├──────────────────────────────────────────────────────────────────────────────────┤
│ WORKSPACE NAV BAR (~42px):                                                       │
│ [1. Network & VMs] [2. TLS & Ciphers] [3. Load & Scale] [4. Live Telemetry ●]    │
│ Right side: Profile Name [#cfg-name] + Dirty Dot + Quick [Save] [Import] [Export]│
├──────────────────────────────────────────────────────────────────────────────────┤
│ ACTIVE TAB PANE (fills viewport cleanly without excessive scrolling)             │
└──────────────────────────────────────────────────────────────────────────────────┘
```

### 1.2 Navigation & Auto-Switching Flows

1. **Workspace Tabs** (`.tab-btn[data-tab]`):
   - `network` — **1. Network & VMs**: VM Agent Targets (`Client VM IP/Port`, `Server VM IP/Port`), Virtual AnyIP CIDRs & Ports, Interfaces & Routing, live Scale Estimate ribbon, and collapsible Server Listening Sockets guard.
   - `tls` — **2. TLS & Ciphers**: Presets & Asymmetric/Negative toggles, 3-column Protocol/SNI/Resumption cards, compact 2-column Cipher/Group/Sigalg pickers, and collapsed-by-default `<details>` accordions for Extensions/`SSL_CONF_cmd` and PKI/Certificates.
   - `load` — **3. Load & Scale**: 3-column compact grid for Mode & Concurrency, Stop Condition & Pacing (with inactive stop fields visually muted), and Payload & Socket Close.
   - `telemetry` — **4. Live Telemetry**: Run selector + JSON/CSV telemetry export, 7-card compact KPI ribbon, 2×2 HTML5 Canvas charts, and 2-column TLS Breakdown + Error Diagnostics.
2. **Auto-Switch Behavior**:
   - Clicking **Start Test** (`#btn-start`) on any tab validates/starts the run and on `ok === true` **automatically switches to `4. Live Telemetry`** so operators immediately see live handshakes, throughput, and errors without scrolling.
   - When `runState === "RUNNING"`, Tab 4 displays a subtle pulsing emerald indicator dot inside the tab button (`#tab-live-dot`).
   - Clicking `[View Telemetry →]` on the **Live Run Summary Strip** switches directly to Tab 4.
3. **Config Locking During Active Runs**:
   - While `runState` is `VALIDATING`, `SETTING_UP`, `RUNNING`, or `STOPPING`, the **VM Agent Target inputs (`#btn-apply-targets`)** must be disabled with helper text: `"Stop or reset the active run before changing VM targets."`

---

## 2. Light Theme Design System & CSS Tokens

### 2.1 Color & Surface Tokens (`:root` in `styles.css`)

All combinations meet **WCAG AA (>= 4.5:1 text contrast, >= 3:1 UI component contrast)** on light backgrounds.

```css
:root {
  /* Light Operational Canvas & Surfaces */
  --bg: #f4f6f9;               /* App canvas */
  --surface: #ffffff;          /* Primary cards, modals, workspace shell */
  --surface-2: #f8fafc;        /* Secondary nested panels, table headers, KPI tiles */
  --surface-3: #f1f5f9;        /* Hover states, subtle chips, inactive pills */
  --input-bg: #ffffff;         /* Form inputs & selects */
  --input-disabled: #f1f5f9;   /* Disabled controls */

  /* Borders & Dividers */
  --border: #e2e8f0;           /* Standard hairline border */
  --border-strong: #cbd5e1;    /* Inputs, interactive buttons, active card outlines */
  --divider: #eef2f6;          /* Internal card row dividers */

  /* Typography Ink */
  --text: #0f172a;             /* Slate 900 — primary text & values (17.4:1 on white) */
  --text-secondary: #334155;   /* Slate 700 — labels & card headings (10.3:1 on white) */
  --muted: #475569;            /* Slate 600 — hints & secondary metadata (7.5:1 on white) */
  --subtle: #64748b;           /* Slate 500 — placeholders & icons (4.8:1 on white) */

  /* Brand & Interactive Accents */
  --accent: #2563eb;           /* Blue 600 — primary CTA & active tab (5.1:1 with white text) */
  --accent-hover: #1d4ed8;     /* Blue 700 */
  --accent-soft: #eff6ff;      /* Blue 50 — active side-scope banner & focus tint */
  --accent-border: #93c5fd;    /* Blue 300 */

  /* Semantic Status Colors (High-Contrast Daylight Pairs) */
  --green: #059669;            /* Emerald 600 — dot & chart series */
  --green-bg: #dcfce7;         /* Emerald 100 */
  --green-text: #166534;       /* Emerald 800 */
  --green-border: #86efac;

  --amber: #d97706;            /* Amber 600 */
  --amber-bg: #fef3c7;         /* Amber 100 */
  --amber-text: #92400e;       /* Amber 800 */
  --amber-border: #fcd34d;

  --red: #dc2626;              /* Red 600 */
  --red-bg: #fee2e2;           /* Red 100 */
  --red-text: #991b1b;         /* Red 800 */
  --red-border: #fca5a5;

  --cyan: #0891b2;             /* Cyan 600 — numeric table highlights */
  --cyan-bg: #e0f2fe;          /* Sky 100 */
  --cyan-text: #075985;        /* Sky 800 */
  --cyan-border: #7dd3fc;

  /* Elevation & Radius */
  --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.05);
  --shadow-md: 0 4px 12px rgba(15, 23, 42, 0.08);
  --shadow-lg: 0 12px 28px rgba(15, 23, 42, 0.14);
  --radius-sm: 5px;
  --radius-md: 8px;
  --radius-lg: 10px;

  /* Typography */
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: system-ui, -apple-system, Segoe UI, Roboto, Ubuntu, sans-serif;
}
```

### 2.2 Status Pill & Badge Mapping (Light Theme)

| Component / Class | Background | Text | Border |
|---|---|---|---|
| `.state-IDLE` | `#f1f5f9` | `#334155` | `#cbd5e1` |
| `.state-VALIDATING` | `#dbeafe` | `#1e40af` | `#93c5fd` |
| `.state-SETTING_UP` | `#fef3c7` | `#92400e` | `#fcd34d` |
| `.state-RUNNING` | `#dcfce7` | `#166534` | `#86efac` |
| `.state-STOPPING` | `#ffedd5` | `#9a3412` | `#fdba74` |
| `.state-ERROR` | `#fee2e2` | `#991b1b` | `#fca5a5` |
| `.badge.mapped` | `#e0f2fe` | `#075985` | `#7dd3fc` |
| `.badge.active-routes` | `#fef3c7` | `#92400e` | `#fcd34d` |
| `.chip.reserved` | `#fef3c7` | `#92400e` | `#fcd34d` |

### 2.3 Light-Background HTML5 Canvas Chart Palette (`charts.js` + `app.js`)

Update `RollingLineChart.draw()` in `charts.js` for crisp daylight readability:
- **Canvas background:** `#ffffff` (matches `.chart-card` background `#ffffff` with `1px solid var(--border)`).
- **Gridlines:** `#e2e8f0` (1px crisp hairline).
- **Axis tick & elapsed labels:** `#475569` (`10px ui-monospace, monospace`).
- **Top legend text:** `#0f172a` with `10×4px` color swatch.
- **Empty state text:** `#64748b` (`"Waiting for telemetry..."`).
- **Series colors in `app.js` (high-contrast on `#ffffff`):**
  - `chart-cps`: Succeeded `#059669`, Failed `#dc2626`
  - `chart-throughput`: TX `#2563eb`, RX `#0891b2`
  - `chart-latency`: p50 `#059669`, p95 `#d97706`, p99 `#dc2626`
  - `chart-vm`: Client CPU `#2563eb`, Server CPU `#0891b2`, Client RAM `#7c3aed`, Server RAM `#d97706`

> **CRITICAL IMPLEMENTATION NOTE (`charts.js`):** When Tab 4 (`#tab-telemetry`) is hidden (`display: none`), `canvas.getBoundingClientRect().width` returns `0`. Add a `redrawAllCharts()` helper invoked whenever switching to Tab 4 (and on `window.resize`), and ensure `RollingLineChart.draw()` skips resizing canvas to `0` if `rect.width === 0` while hidden.

### 2.4 Compact Typography & Spacing Scale

- **Base body:** `12.5px` / `line-height: 1.4` (`--sans`), `background: var(--bg)`, `color: var(--text)`.
- **Card headers (`h3`):** `12.5px`, `font-weight: 700`, `color: var(--text)`, `margin: 0 0 8px`, `padding-bottom: 5px`, `border-bottom: 1px solid var(--divider)`.
- **Form labels:** `11px`, `font-weight: 600`, `color: var(--muted)`.
- **Inputs / Selects / Textareas:** `padding: 4px 8px`, `height: 28px` (for single-line inputs/selects), `font-size: 12px`, `border: 1px solid var(--border-strong)`, `background: var(--input-bg)`, `color: var(--text)`. Focus ring: `border-color: var(--accent); box-shadow: 0 0 0 2px rgba(37, 99, 235, 0.15)`.
- **Card padding:** `10px 12px` (down from `14px`/`12px` double-nested padding).
- **Grid gap:** `10px` (consistent across `.grid-2`, `.grid-3`, `.kpi-grid`, `.charts-grid`).
- **Inline code (`code`):** `background: var(--surface-3)`, `color: #0f172a`, `border: 1px solid var(--border)`, `padding: 1px 4px`, `font-size: 11px`.
- **Error log (`#recent-openssl-errors`):** `background: #fef2f2`, `border: 1px solid var(--red-border)`, `color: #991b1b` (readable high-contrast light error box instead of black terminal box).

---

## 3. Component & Layout Specifications

### 3.1 Slim Sticky Top Bar (`.topbar`)

Single-row desktop layout (`flex-wrap: wrap` only below `1180px`), `padding: 7px 14px`, `background: var(--surface)`, `border-bottom: 1px solid var(--border)`, `box-shadow: var(--shadow-sm)`:

1. **Brand (`.brand`)**:
   - `TLSGEN` (`14px`, `font-weight: 800`, `color: var(--accent)`) + compact sublabel `Control Plane` (`10.5px`, hidden `< 1280px`).
2. **Interactive Topology & Target Strip (`.topology-strip`)**:
   - **Client VM Pill (`#client-vm-pill`)**: clickable button-styled pill (`cursor: pointer`, subtle hover border `--accent-border`, edit icon `✎` on right). Shows:
     - `#client-dot` (`8px` circle: `--green` online, `--red` offline)
     - `Client` + `#client-ip-label` (monospace bold, e.g. `10.204.138.16`)
     - `#client-meta` (`10.5px` single-line summary, e.g. `8 vCPU · 14.2/16 GB`)
   - **Link Badges (`.link-badges`)**:
     - `#nic-mapping-badge` (`NIC: eth0 → enp6s18`)
     - `#anyip-badge` (`AnyIP: CLEAN` / `AnyIP: ACTIVE`)
     - `#global-state-pill` (`IDLE`, `RUNNING`, etc.)
   - **Server VM Pill (`#server-vm-pill`)**: mirrors Client VM Pill with `#server-dot`, `#server-ip-label`, `#server-meta`.
   - **Click Behavior**: Clicking `#client-vm-pill` or `#server-vm-pill` opens the **VM Targets Quick-Edit Popover** (`#vm-targets-popover`) anchored beneath `.topology-strip` (details in Section 4.1).
3. **Action Bar (`.action-bar`)**:
   - Compact `btn-sm` / `28px` height buttons:
     - `Validate` (`#btn-validate`, secondary)
     - `Start` (`#btn-start`, primary `#2563eb`)
     - `Stop` (`#btn-stop`, amber outline/fill)
     - `Abort` (`#btn-abort`, red)
     - `Reset` (`#btn-reset`, ghost)
     - Divider `|` + `Profiles` (`#btn-profiles-modal`, secondary with folder/bookmark icon)

### 3.2 Live Run Summary Strip (`#live-summary-strip`)

A compact `34px`-tall horizontal bar placed directly above the Workspace Tabs:
- **Visibility:** `.hidden` when `runState === "IDLE" && !currentRunId`. Visible during any active/completed run.
- **Contents (inline flex with monospace values):**
  - Status dot + `Run: <run_id>` (`#strip-run-id`) + `Elapsed: <N>s` (`#strip-elapsed`)
  - `Active: <N>` (`#strip-active`)
  - `CPS: <ok> / <fail>` (`#strip-cps`)
  - `Throughput: <tx> / <rx>` (`#strip-throughput`)
  - `Latency p50/p99: <p50> / <p99> ms` (`#strip-latency`)
  - Right-aligned button: `View Telemetry →` (`#btn-goto-telemetry`, hidden when Tab 4 is already active).

### 3.3 Compact Workspace Tabs & Profile Quick Bar (`.tab-header`)

- **Left:** 4 compact tab buttons:
  1. `1. Network & VMs` (`data-tab="network"`)
  2. `2. TLS & Ciphers` (`data-tab="tls"`)
  3. `3. Load & Scale` (`data-tab="load"`)
  4. `4. Live Telemetry` (`data-tab="telemetry"`, includes `#tab-live-dot` indicator when `RUNNING`)
- **Right (`.run-name-wrap` — Profile Quick Bar):**
  - `Profile` label + `#cfg-name` input (`width: 210px`) + dirty badge `#profile-dirty-badge` (`"Modified"` amber dot, hidden when clean)
  - Quick actions (`btn-sm`):
    - `#btn-quick-save-profile` (`Save`) — saves directly under `#cfg-name` (or opens modal if empty)
    - `#btn-quick-import-profile` (`Import`) — triggers `#profile-import-file`
    - `#btn-quick-export-profile` (`Export`) — downloads current config as `.json`

---

## 4. Client & Server IP Controls (VM Targets + Virtual AnyIP)

Operators must be able to change **both** layers of IPs clearly without confusing control-plane VM addresses with data-plane AnyIP pools.

### 4.1 Level 1 — VM Agent Host IPs (Control Plane: `POST /api/cluster/targets`)

Provide **synchronized** controls in two places:
1. **Tab 1 (`1. Network & VMs`) — "VM Agent Targets (Control Plane)" Card** (top-left of a 3-card grid or full-width compact bar above the 2-column Network cards):
   - Compact 5-column inline row:
     - **Client VM IP / Host** (`#target-client-ip`, `type="text"`, placeholder `10.204.138.16`)
     - **Client Port** (`#target-client-port`, `type="number"`, default `9101`, min `1`, max `65535`, width `76px`)
     - **Server VM IP / Host** (`#target-server-ip`, `type="text"`, placeholder `10.204.138.54`)
     - **Server Port** (`#target-server-port`, `type="number"`, default `9101`, min `1`, max `65535`, width `76px`)
     - **Action Button**: `Apply Targets` (`#btn-apply-targets`, `.btn-primary .btn-sm`) + `Reset Defaults` (`#btn-reset-targets`, optional secondary or inline hint).
   - **Feedback line (`#targets-feedback`)**: displays validation error, `"Applying & probing VMs..."` spinner state, or `"Targets updated: Client (online) / Server (online)"` or partial reachability warning (`"Targets saved, but Server VM 10.204.138.99 is unreachable"`).
2. **Topbar Quick-Edit Popover (`#vm-targets-popover`)**:
   - Triggered by clicking `#client-vm-pill` or `#server-vm-pill` in the top bar (toggles open/closed; `Esc` or click-outside closes it).
   - Contains mirrored inputs (`#pop-client-ip`, `#pop-client-port`, `#pop-server-ip`, `#pop-server-port`), `Apply Targets` (`#pop-btn-apply-targets`), and `Cancel`. Focuses the clicked side's IP input automatically.
   - Kept 100% synchronized with `#target-*` inputs whenever `cluster.client.url` / `cluster.server.url` loads or updates.

**Client-Side Validation & API Contract (`POST /api/cluster/targets`):**
- Trim whitespace; validate non-empty IPv4 or valid hostname (no spaces, no scheme prefix—if user pastes `http://10.204.138.16:9101`, parse out host and port gracefully!).
- Validate port `1..65535`.
- Build URLs: `client_agent_url = "http://<client_ip>:<client_port>"`, `server_agent_url = "http://<server_ip>:<server_port>"`.
- Also send `client_ip`, `client_port`, `server_ip`, `server_port` if helpful, or canonical payload:
  ```json
  {
    "client_agent_url": "http://10.204.138.16:9101",
    "server_agent_url": "http://10.204.138.54:9101"
  }
  ```
- On `200 OK`:
  - Call `await refreshClusterStatus()` immediately so VM health dots, NIC dropdowns (`#net-client-iface`, `#net-server-iface`), listening ports (`#listening-ports-chips`), and OpenSSL capabilities (`renderAllPickers()`) refresh from the newly targeted VMs!
- On `409 Conflict` / `400 Bad Request` / network error:
  - Display the server error message inline in `#targets-feedback` (and `#pop-targets-feedback`) without closing the popover on error.
- **Dirty-input protection:** Do NOT overwrite `#target-client-ip` / `#target-server-ip` during the 5-second `refreshClusterStatus()` polling if the user currently has focus inside any `#target-*` or `#pop-*` input.

### 4.2 Level 2 — Virtual AnyIP Traffic Pools (Data Plane CIDRs)

Inside **Tab 1 (`1. Network & VMs`) — "Virtual AnyIP Pools & Ports" Card**:
- Keep `#net-client-cidr` and `#net-server-cidr` in a clean side-by-side `.form-row-2` with **live IP pool size pill** inside each label:
  - `Client Virtual CIDR` + `<span class="inline-pill" id="client-cidr-count">65,536 IPs</span>`
  - `Server Virtual CIDR` + `<span class="inline-pill" id="server-cidr-count">4,096 IPs</span>`
- Inline CIDR syntax validation: if `cidrSize(val) === 0` or IPv4 format is invalid, add `.input-invalid` (`border-color: var(--red)`) and show `"Invalid IPv4/prefix"` in the pill.
- Keep `#net-server-ports` and `#net-tuple-dist` in the same compact card.
- **Active Server Listening Sockets (`#listening-ports-chips`)**: wrap in a compact `<details open>` or slim single-card footer (`max-height: 84px; overflow-y: auto`) so large port lists never bloat Tab 1 height.

---

## 5. Compact Tab Details (Tabs 2, 3, and 4)

### 5.1 Tab 2: `2. TLS & Ciphers`

1. **Compact Preset & Mode Bar (`.preset-bar`)**:
   - Preset chips: `TLS 1.3 Modern`, `TLS 1.2 Strong`, `Legacy Compat @SECLEVEL=0`, `mTLS Strict`.
   - Right-aligned compact switches: `#tls-asymmetric-toggle` (`Independent Client/Server Overrides`), `#cfg-allow-mismatch` (`Allow Negative / Mismatch Test`).
   - Conditional `#tls-side-tabs` (`Shared Baseline` | `Client Override` | `Server Override` | `Reset Current Override`) styled cleanly with `--accent-soft`.
2. **Row 1 — `.grid-3` Core Settings**:
   - Card 1: **Protocol & Security Policy** (`#tls-min-version`, `#tls-max-version`, `#tls-seclevel`, `#seclevel-warning`, `#tls-server-pref`).
   - Card 2: **SNI & ALPN** (`#sni-mode`, `#sni-value`, `#tls-alpn`, `#tls-alpn-enforce`).
   - Card 3: **Resumption, mTLS & OCSP** (`#tls-resumption-mode`, `#tls-reuse-count`, `#tls-num-tickets`, `#tls-mtls-verify`, `#tls-verify-hostname`, `#tls-verify-depth`, `#tls-ocsp-server`, `#tls-ocsp-client`).
3. **Row 2 — `.grid-2` Compact Capability Pickers**:
   - Each picker (`picker-tls13`, `picker-tls12`, `picker-groups`, `picker-sigalgs`) displays:
     - Label + **Selected Count Pill** (e.g., `3 selected`, `#count-tls13`, `#count-tls12`, `#count-groups`, `#count-sigalgs`) + `Select All / Clear` micro-links or compact search input.
     - Single-line colon-separated text input (`#tls-ciphersuites-str`, etc.).
     - Compact scrollable `.picker-list` (`max-height: 104px`, `background: var(--surface-2)`, `border: 1px solid var(--border)`).
4. **Row 3 — Collapsible `<details>` Accordions (Closed by Default)**:
   - `<details class="accordion-card" id="acc-extensions">`:
     - `<summary>`: **Extensions & Raw `SSL_CONF_cmd`** + compact summary badge (e.g. `Defaults` or `Custom` when non-default flags or `ssl_conf_cmds` are set).
     - Body: `#ext-ems`, `#ext-etm`, `#ext-middlebox`, `#ext-reneg`, `#ext-early-data`, `#ext-key-update`, `#ext-max-frag`, `#ssl-conf-cmds`.
   - `<details class="accordion-card" id="acc-pki">`:
     - `<summary>`: **PKI & Certificates** + live mode badge (`Auto-Ephemeral · ECDSA-P256` or `Custom PEM`).
     - Body: `#pki-mode`, `#pki-key-type`, `#btn-gen-pki`, `#pki-status-hint`, and `#custom-pki-fields` (`#pki-ca-pem`, `#pki-server-cert`, `#pki-server-key`, `#pki-client-cert`, `#pki-client-key` + `.pem-upload`).
     - **UX Rule:** Auto-open `#acc-pki` when user switches `#pki-mode` to `"custom"`, and hide `#custom-pki-fields` unless `pki-mode === "custom"` OR `appState.pkiPreview` has been generated (reduces vertical bloat by ~260px!).

### 5.2 Tab 3: `3. Load & Scale`

- Clean `.grid-3` layout preserving all 17 load controls:
  - Card 1: **Traffic Mode & Concurrency** (`#load-mode`, `#load-workers`, `#load-target-cps`, `#load-max-conc`).
  - Card 2: **Stop Condition & Pacing** (`#load-ramp-up`, `#load-stop-type`, `#load-duration`, `#load-total-conns`, `#load-total-bytes`). Highlight the active stop-condition input (`duration` / `total_connections` / `total_bytes`) and subtly dim inactive ones (`opacity: 0.55`) without breaking form submission.
  - Card 3: **Payload & Socket Close** (`#load-close-mode`, `#load-direction`, `#load-chunk-bytes`, `#load-payload-bytes`, `#load-request-bytes`, `#load-response-bytes`, `#load-reqs-per-conn`, `#load-think-ms`). Highlight mode-relevant payload inputs (e.g., `io_chunk_bytes` for `bulk`, `request/response/reqs_per_conn/think_ms` for `keepalive`, `payload_bytes` for `cps`).

### 5.3 Tab 4: `4. Live Telemetry`

- **Header Row**: `Live Telemetry & Diagnostics`, `#run-id-label`, `#run-history-select`, `#btn-export-json`, `#btn-export-csv`.
- **7-Tile Compact KPI Ribbon (`.kpi-grid`)**: `grid-template-columns: repeat(auto-fit, minmax(150px, 1fr))` so all 7 KPIs fit on **1 row** at `>= 1280px` desktop widths (`padding: 8px 10px`, KPI value `16px` monospace bold).
- **2×2 Charts Grid (`.charts-grid`)**: `grid-template-columns: repeat(2, minmax(0, 1fr))` on `>= 900px` (1 col on narrow screens), canvas height `165px`.
- **2-Column Diagnostics (`.grid-2`)**:
  - Left: **Negotiated TLS Breakdown** (`#tbl-versions`, `#tbl-ciphers`, `#tbl-alpn`).
  - Right: **Error Classification & OpenSSL Diagnostics** (`#tbl-error-cats`, `#recent-openssl-errors`).

---

## 6. Profile Management UX (Save, Load, Import, Export, Delete)

### 6.1 Profiles Modal (`#profiles-modal`) & Quick Bar

Expand `#profiles-modal` (`width: min(640px, 94vw)`) into a clean, light-themed **Profile Manager**:

1. **Save Section (Top)**:
   - Input `#save-profile-name` (pre-filled with `#cfg-name` value if empty when modal opens) + `#btn-save-profile` (`Save Current Config`).
   - If a custom profile with the same name exists, overwrite cleanly (or show inline status `"Saved '<name>'"`); if user types a built-in preset name, show an inline warning or save cleanly per backend behavior and refresh list.
2. **Import / Export Toolbar**:
   - **Import `.json` Dropzone / File Picker (`#profile-dropzone` + `#profile-import-file` + `#btn-import-profile`)**:
     - Accepts `.json` files via click or drag-and-drop.
     - **Parsing & Normalization Rules (`importProfileFromJson(text, filename)`):**
       1. Parse JSON cleanly inside `try/catch`; show clear red error in `#profile-import-status` on malformed JSON.
       2. Support **3 JSON shapes** seamlessly:
          - Canonical `RunConfig` (`{ name, network, load, tls, ... }`)
          - Wrapped profile (`{ name, config: { network, load, tls, ... } }`)
          - Exported Run Report (`{ run_id, config: { network, load, tls, ... }, ... }`)
       3. Validate that `network`, `load`, and `tls` objects exist (otherwise show `"Invalid profile JSON: missing network/load/tls sections."`).
       4. Deep-merge with `initDefaultConfig()` defaults for any omitted optional keys so older/partial profiles never crash `loadConfigToForm()`.
       5. Derive name from `parsed.name` or filename stem if missing; load into `appState.config` + `loadConfigToForm()`.
       6. **Persist to Server Library**: If `"Save imported profile to library"` checkbox (`#chk-import-autosave`, checked by default) is checked, automatically `POST /api/profiles` with `{ name, config }` and refresh `#profiles-list`; otherwise load into editor only and mark dirty.
   - **Export Current Config (`#btn-export-current-profile`)**:
     - Calls `saveFormToConfig()`, serializes `appState.config` with `JSON.stringify(appState.config, null, 2)`, and triggers a client-side download `<slug>.json` via `Blob` + `URL.createObjectURL`.
3. **Profile Library List (`#profiles-list`)**:
   - Optional search filter input (`#profiles-search`) at top of list if > 6 profiles.
   - Each `.profile-row` displays:
     - **Left:** Profile Name + Tag badge (`Built-in` neutral pill or `Custom` blue pill) + 1-line summary (`TLSv1.2–1.3 · cps · 172.20.0.0/16 → 172.21.0.0/20`).
     - **Right Actions:**
       - `Load` (`.load-prof-btn`, primary-outline/secondary): loads config into editor, clears dirty flag, closes modal, shows toast/status.
       - `Export` (`.export-prof-btn`, ghost): downloads `p.config` directly as `<slug>.json` without altering current editor state.
       - `Delete` (`.del-prof-btn`, danger, **Custom profiles only**): inline two-click confirm (`Delete` → `Confirm?` / `Cancel`, auto-resets after 4s) calling `DELETE /api/profiles/{name}` and refreshing list.

---

## 7. Accessibility, Edge Cases & Empty/Error States

1. **Keyboard & Focus Management**:
   - All clickable pills (`#client-vm-pill`, `#server-vm-pill`) must be semantic `<button type="button">` (or have `role="button" tabindex="0"` + `Enter`/`Space` handling) with `aria-expanded` for the popover.
   - Modal (`#profiles-modal`) supports `Escape` key to close, backdrop click to close, and `role="dialog" aria-modal="true"`.
   - Visible `:focus-visible` outline (`2px solid var(--accent)`, `outline-offset: 2px`) on all interactive controls.
2. **Error, Offline & Empty States**:
   - **Unreachable VM Agent**: VM pill shows red dot, `Offline` / `Unreachable` meta, tooltip with exact `info.error`; NIC `<select>` keeps existing options or falls back to `eth0` without throwing.
   - **Empty Capability Lists**: Picker shows `"No matching items"` muted row when filter matches nothing.
   - **Idle / No Active Run**: Tab 4 KPIs show `0` / `0.0%`, charts display `"Waiting for telemetry..."` centered in `#64748b`, breakdown tables show `"No data yet"`, errors box shows `"No errors recorded."`, Export buttons stay disabled until a run is active or selected from `#run-history-select`.
   - **Responsive Breakpoints**:
     - `>= 1200px`: Full single-row topbar, 3-col grids, 2×2 charts, 7-col KPI strip.
     - `768px – 1199px`: Wrapping topbar, 2-col grids, 2×2 charts, 3–4 col KPI strip.
     - `< 768px`: Single-column cards/charts, stacked topbar sections.

---

## 8. Implementation Handoff Contract for UI Developer

### 8.1 Preserved DOM Element IDs & Selectors (Must Not Break)

Keep **every existing ID and selector** used by `app.js`:
- **Topbar & Global:** `client-vm-pill`, `client-dot`, `client-ip-label`, `client-meta`, `server-vm-pill`, `server-dot`, `server-ip-label`, `server-meta`, `nic-mapping-badge`, `anyip-badge`, `global-state-pill`, `btn-validate`, `btn-start`, `btn-stop`, `btn-abort`, `btn-reset`, `btn-profiles-modal`, `validation-banner`
- **Tabs & Profile Name:** `.tab-btn[data-tab]`, `.tab-pane`, `tab-network`, `tab-tls`, `tab-load`, `cfg-name`
- **Network Tab:** `scale-estimate-banner`, `est-ip-pairs`, `est-tuple-space`, `est-ram`, `est-timewait`, `net-client-iface`, `client-iface-hint`, `net-server-iface`, `server-iface-hint`, `net-auto-cleanup`, `net-client-cidr`, `net-server-cidr`, `net-server-ports`, `net-tuple-dist`, `listening-ports-chips`
- **TLS Tab:** `.preset-btn[data-preset]`, `tls-asymmetric-toggle`, `cfg-allow-mismatch`, `tls-side-tabs`, `.side-btn[data-side]`, `btn-clear-side-override`, `tls-min-version`, `tls-max-version`, `tls-seclevel`, `seclevel-warning`, `tls-server-pref`, `sni-mode`, `sni-value`, `tls-alpn`, `tls-alpn-enforce`, `tls-resumption-mode`, `tls-reuse-count`, `tls-num-tickets`, `tls-mtls-verify`, `tls-verify-hostname`, `tls-verify-depth`, `tls-ocsp-server`, `tls-ocsp-client`, `tls-ciphersuites-str`, `picker-tls13`, `list-tls13`, `tls-cipherlist-str`, `picker-tls12`, `list-tls12`, `tls-groups-str`, `picker-groups`, `list-groups`, `tls-sigalgs-str`, `picker-sigalgs`, `list-sigalgs`, `.picker-search[data-target]`, `ext-ems`, `ext-etm`, `ext-middlebox`, `ext-reneg`, `ext-early-data`, `ext-key-update`, `ext-max-frag`, `ssl-conf-cmds`, `pki-mode`, `pki-key-type`, `btn-gen-pki`, `pki-status-hint`, `custom-pki-fields`, `pki-ca-pem`, `pki-server-cert`, `pki-server-key`, `pki-client-cert`, `pki-client-key`, `.pem-upload[data-field]`
- **Load Tab:** `load-mode`, `load-workers`, `load-target-cps`, `load-max-conc`, `load-ramp-up`, `load-stop-type`, `load-duration`, `load-total-conns`, `load-total-bytes`, `load-close-mode`, `load-direction`, `load-chunk-bytes`, `load-payload-bytes`, `load-request-bytes`, `load-response-bytes`, `load-reqs-per-conn`, `load-think-ms`
- **Telemetry Tab:** `run-id-label`, `run-history-select`, `btn-export-json`, `btn-export-csv`, `kpi-active`, `kpi-server-active`, `kpi-cps`, `kpi-attempted-cps`, `kpi-completed`, `kpi-failed-total`, `kpi-tuples`, `kpi-throughput`, `kpi-bytes-total`, `kpi-latency`, `kpi-latency-p95`, `kpi-resumption`, `kpi-resumed-count`, `chart-cps`, `chart-throughput`, `chart-latency`, `chart-vm`, `tbl-versions`, `tbl-ciphers`, `tbl-alpn`, `tbl-error-cats`, `recent-openssl-errors`
- **Profiles Modal:** `profiles-modal`, `btn-close-modal`, `save-profile-name`, `btn-save-profile`, `profiles-list`

### 8.2 New DOM IDs to Add

- **Telemetry Tab & Strip:** `tab-telemetry`, `tab-live-dot`, `live-summary-strip`, `strip-run-id`, `strip-elapsed`, `strip-active`, `strip-cps`, `strip-throughput`, `strip-latency`, `btn-goto-telemetry`
- **VM Target IP Controls:**
  - Tab 1 card: `target-client-ip`, `target-client-port`, `target-server-ip`, `target-server-port`, `btn-apply-targets`, `targets-feedback`
  - Topbar popover: `vm-targets-popover`, `pop-client-ip`, `pop-client-port`, `pop-server-ip`, `pop-server-port`, `pop-btn-apply-targets`, `pop-btn-cancel-targets`, `pop-targets-feedback`
- **Network CIDR Count Badges:** `client-cidr-count`, `server-cidr-count`
- **TLS Accordions & Counts:** `acc-extensions`, `acc-pki`, `count-tls13`, `count-tls12`, `count-groups`, `count-sigalgs`
- **Profile Quick Bar & Import/Export:** `profile-dirty-badge`, `btn-quick-save-profile`, `btn-quick-import-profile`, `btn-quick-export-profile`, `btn-export-current-profile`, `btn-import-profile`, `profile-import-file`, `profile-dropzone`, `chk-import-autosave`, `profile-import-status`, `profiles-search`

### 8.3 Wiring Guardrails in `app.js`

1. **Do NOT bind VM target inputs to `saveFormToConfig()`**: Exclude `.target-control` (and `.popover input`) from the `.config-panel input, select, textarea` change listener so editing VM target IPs does not mutate `appState.config` unexpectedly.
2. **Preserve `network` vs Full Load**:
   - Loading a **Tab 2 Preset** (`.preset-btn`) continues to preserve `appState.config.network` (existing behavior).
   - Loading or Importing a **Profile** in `#profiles-modal` loads the full `RunConfig` (`network`, `load`, `tls`).
3. **Chart Redraw on Tab Activation**:
   - Call `Object.values(appState.charts).forEach((ch) => ch.draw())` inside the tab-switch handler whenever `tab === "telemetry"` becomes active, and attach a `window.addEventListener("resize", ...)` redraw.
4. **Validation Banner Dismiss**:
   - Render a small `×` button (`#btn-dismiss-validation`) inside `#validation-banner` so operators can clear it without waiting for Reset.
