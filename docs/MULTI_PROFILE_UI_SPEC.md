# Multi-Profile Run & UI Cleanup Specification

**Target Application:** `/root/teamwork_projects/tls_traffic_generator/orchestrator/static/` (`index.html`, `styles.css`, `app.js`, `charts.js`)  
**Theme:** Crisp Light Operational Theme (`#f4f6f9` canvas, `#ffffff` surfaces, Slate typography, light HTML5 Canvas charts)  
**Scope:** Complete UI/UX redesign to support running **multiple TLS profiles concurrently in a single coordinated run** while eliminating visual clutter via progressive disclosure.

---

## 1. Design Goals & UX Critique of Current UI

### Problems Identified in Current UI (`index.html` / `styles.css`)
1. **Overcrowded Tab 2 (`TLS & Ciphers`)**: Displays 7+ stacked panels simultaneously (Presets bar, Asymmetric bar, 3-column Protocol/SNI/Resumption cards, 2-column 4-list Cipher/Group/SigAlg pickers, plus 2 wide accordions for Extensions and PKI). Users must scroll past unrelated controls to change a cipher or upload a cert.
2. **Mixed Concerns in Tab 1 (`Network & VMs`)**: Combines infrequent cluster setup (VM Agent IPs/ports, NIC dropdowns, active listening socket guard) with per-profile traffic pool parameters (Client/Server CIDRs, Server Ports, 4-Tuple Distribution).
3. **Single-Profile Bottleneck**: `appState.config` holds only one profile at a time. There is no way to compose, toggle, conflict-check, or launch multiple heterogeneous traffic profiles (e.g., TLS 1.3 High-CPS on `:443` + TLS 1.2 mTLS Keep-Alive on `:8443` + Legacy `@SECLEVEL=0` on `:8444`) in one run, nor view per-profile telemetry alongside combined totals.

### Redesign Principles
- **Crisp Light Aesthetic Retained**: Keep the `#f4f6f9` canvas, `#ffffff` cards, high-contrast `#0f172a` slate text, `#2563eb` primary accent, semantic status colors (`#059669` green, `#d97706` amber, `#dc2626` red, `#0891b2` cyan), and `RollingLineChart` light canvas style.
- **3 Focused Top-Level Views**: Separate daily traffic-run authoring (`Run Builder`), infrequent infrastructure wiring (`VM & Ports`), and execution monitoring (`Live Telemetry`).
- **Progressive Disclosure Inside Profile Editing**: Replace the single sprawling TLS/Load pages with a **Master–Detail Run Builder** (Run Queue on the left, 4 focused sub-tabs on the right: `General & Network`, `TLS Options`, `Ciphers & Groups`, `Load & PKI`) so only **one** focused group of controls is visible at a time.
- **Zero-Regression Compatibility**: Preserve all existing form control IDs, chart canvas IDs, modal IDs, and cluster/validation/SSE hooks where possible, mapping them cleanly into the new layout.

---

## 2. User Flow & Information Architecture

```
┌───────────────────────────────────────────────────────────────────────────────────┐
│ SLIM TOPBAR (Sticky)                                                              │
│ [TLSGEN]  [● Client 10.204.138.16 ✎]  [AnyIP] [State]  [● Server 10.204.138.54 ✎] │
│           └─ Click opens #vm-targets-popover                                      │
│ Actions:  [Validate]  [Start Run (N)]  [Stop]  [Abort]  [Reset]  [Profiles]       │
└───────────────────────────────────────────────────────────────────────────────────┘
│ #validation-banner (Dismissible pre-flight errors / warnings / conflict summary)  │
│ #live-summary-strip (Persistent compact strip when RUNNING or post-run)           │
├───────────────────────────────────────────────────────────────────────────────────┤
│ TOP-LEVEL VIEW SWITCHER (3 Views)                                                 │
│  (1) Run Builder  |  (2) VM & Ports  |  (3) Live Telemetry [●]                    │
├───────────────────────────────────────────────────────────────────────────────────┤
│ VIEW CONTENT                                                                      │
│  • View 1 (Run Builder):                                                          │
│      Left Rail (340–380px): Multi-Profile Run Queue + Bundle Import/Export        │
│      Right Main Area: Selected Profile Header + 4 Sub-Tabs:                       │
│        [General & Network] [TLS Options] [Ciphers & Groups] [Load & PKI]          │
│  • View 2 (VM & Ports):                                                           │
│      VM Agent Targets · Data-Plane NIC Mapping · Server Listening Port Guard      │
│  • View 3 (Live Telemetry):                                                       │
│      Combined Run KPIs · 2x2 Rolling Charts · Per-Profile Live Breakdown Table ·  │
│      TLS Breakdown · Error Diagnostics · History & JSON/CSV Export                │
└───────────────────────────────────────────────────────────────────────────────────┘
```

### Primary User Flows
1. **Multi-Profile Run Assembly (`Run Builder`)**:
   - User opens the app on **View 1: Run Builder** with a default 1-profile Run Queue (`enabled: true`).
   - User adds profiles via `+ Add Existing` (opens `#profiles-modal` in "Add to Queue" mode or quick-picks saved/built-in profiles) or `+ New Profile` (creates a blank/default profile with an auto-incremented non-conflicting server port or prompt).
   - User clicks any row in the **Run Queue** to select it (`selectedProfileId`). The right-hand **Sub-Tabbed Editor** immediately binds to that profile's config.
   - User can toggle `Enable/Disable` per row, `Duplicate` (clones profile and bumps port/name suffix to help avoid conflict), or `Remove` (guarded if last remaining profile, or shows clean empty-queue state).
   - Live client-side **Conflict & Resource Detector** annotates queue rows immediately (Port/CIDR overlap, Reserved port, Listening socket collision) and summarizes queue totals (Enabled count, Aggregate Target CPS, Total Worker Threads, Aggregate 4-Tuple Space).
   - User clicks **Validate** (`#btn-validate`) to run full server-side pre-flight validation across all enabled profiles, then clicks **Start Run** (`#btn-start`) to launch all enabled profiles as a single coordinated run and auto-switch to **View 3: Live Telemetry**.
2. **Infrastructure & Port Guard (`VM & Ports`)**:
   - Infrequent VM IP/port edits happen either quickly via the topbar `#vm-targets-popover` or in full detail on **View 2: VM & Ports** (NIC selection, `Auto-cleanup AnyIP proto 199`, live listening socket chips).
3. **Run & Bundle Portability**:
   - Individual profile JSON import/export works from both the Profile Editor quick bar and `#profiles-modal`.
   - Full multi-profile **Run Bundle** JSON (`{ format: "tlsgen-run-bundle/v1", name, profiles: [...] }`) can be exported (`#btn-export-bundle`) and imported (`#btn-import-bundle` or drag-and-drop onto `#profile-dropzone`, which auto-detects single profile vs. multi-profile bundle).

---

## 3. Layout & Component Hierarchy

### 3.1 Slim Topbar (`<header class="topbar">`)
Single sticky row (`min-height: 48px`, `padding: 7px 16px`, `background: #ffffff`, `border-bottom: 1px solid var(--border-subtle)`):
- **Left — Brand**: `.brand` (`#brand-mark`: `TLSGEN`, `.brand-sub`: `Multi-IP TLS Generator`).
- **Center — Topology & Health Strip** (`.topology-wrap`):
  - `#client-vm-pill` (clickable button: `#client-dot`, `#client-ip-label`, `#client-meta`).
  - `.link-badges`:
    - `#anyip-badge` (`AnyIP: CLEAN` / `AnyIP: ACTIVE (proto 199)`).
    - `#global-state-pill` (`IDLE` / `VALIDATING` / `SETTING_UP` / `RUNNING` / `STOPPING` / `ERROR`).
    - `#nic-mapping-badge` (compact pill, e.g. `NIC: enp6s18`, hidden on `< 960px` to keep topbar slim).
  - `#server-vm-pill` (clickable button: `#server-dot`, `#server-ip-label`, `#server-meta`).
  - `#vm-targets-popover` (anchored below `.topology-wrap`; retains `#pop-client-ip`, `#pop-client-port`, `#pop-server-ip`, `#pop-server-port`, `#pop-targets-feedback`, `#pop-btn-cancel-targets`, `#pop-btn-apply-targets`).
- **Right — Primary Run Controls** (`.action-bar`):
  - `#btn-validate` (`Validate`)
  - `#btn-start` (`Start Run` — displays dynamic enabled count badge or label `Start Run (N)` when `N >= 1`)
  - `#btn-stop` (`Stop`)
  - `#btn-abort` (`Abort`)
  - `#btn-reset` (`Reset`)
  - `#btn-profiles-modal` (`Profiles`)

### 3.2 Persistent Banners (Below Topbar)
1. `#validation-banner` (`.validation-banner.hidden`): Displays combined pre-flight errors/warnings, prefixed with `[Profile Name]` when specific to a profile in the queue.
2. `#live-summary-strip` (`.live-summary-strip.hidden`): Visible whenever a run is active or post-run telemetry exists and user is not currently on `Live Telemetry`. Shows `#strip-run-id`, `#strip-elapsed`, `#strip-active`, `#strip-cps`, `#strip-throughput`, `#strip-latency`, active profile count (`#strip-profiles-count`, e.g., `3 profiles`), and `#btn-goto-telemetry` (`View Telemetry →`).

### 3.3 Top-Level View Navigation (`.view-nav`)
Clean underline/pill segmented bar at top of `.workspace-panel`:
- `button.view-tab-btn[data-view="builder"]` — `1. Run Builder` (badge showing enabled count, e.g., `#nav-queue-count`)
- `button.view-tab-btn[data-view="vms"]` — `2. VM & Ports` (optional subtle warning dot if a VM is offline)
- `button.view-tab-btn[data-view="telemetry"]` — `3. Live Telemetry` (with `#tab-live-dot` pulsing green dot while `RUNNING`)

> **Compatibility note**: Keep `.tab-btn` / `.tab-pane` behavior or alias `switchView(viewName)` + `switchSubtab(subtabName)` cleanly so programmatic navigation to `telemetry` works identically.

---

### 3.4 View 1: `Run Builder` (`#view-builder`)

Two-column responsive Master–Detail grid (`grid-template-columns: 360px minmax(0, 1fr)` on desktop `>= 1100px`; stacked single column on narrower screens):

#### A. Left Column — Multi-Profile Run Queue (`.queue-panel`)
1. **Queue Header & Bundle Bar** (`.queue-header`):
   - Title: `Run Queue` + `#queue-enabled-summary` (`2 of 3 enabled`).
   - Run Bundle Actions (compact row):
     - `#run-bundle-name` (editable text input, default `"Multi-Profile TLS Run"`, used as run label & bundle export filename).
     - `#btn-add-existing-profile` (`+ Add Profile` — opens `#profiles-modal` focused on adding to queue).
     - `#btn-new-profile` (`+ New` — appends a fresh default profile to queue and selects it).
     - `#btn-import-bundle` (`Import` — accepts either single profile `.json` or multi-profile bundle `.json`).
     - `#btn-export-bundle` (`Export` — downloads full bundle `.json`).
2. **Aggregate Queue Summary Strip** (`.queue-metrics-strip`):
   - Compact 3-cell bar:
     - `Target CPS`: `#queue-total-cps` (sum of enabled profiles' `target_cps`, or `Unthrottled` if any enabled profile has `0`)
     - `Workers`: `#queue-total-workers` (sum of enabled `worker_threads` with warning highlight if exceeding client/server CPU count)
     - `Status`: `#queue-conflict-summary` (`Ready · No conflicts` in green, or `N conflict(s)` in red/amber)
3. **Queue List** (`#run-queue-list`, scrollable up to viewport height):
   - Each `.queue-item` card represents one profile entry `{ id, enabled, dirty, config }`:
     - **Selection state**: `.queue-item.selected` has `2px` `#2563eb` left border + `#eff6ff` soft tint.
     - **Disabled state**: `.queue-item.disabled` has reduced opacity (`0.62`) and muted text, remaining clickable for editing.
     - **Row Layout**:
       - Top row:
         - Enable/Disable toggle switch (`input.queue-item-enable`, `aria-label="Enable profile <name>"`)
         - Profile Name (`strong.queue-item-name`) + unsaved dot if modified from library
         - Row actions (shown cleanly on right, compact icon/text buttons): `Duplicate` (`.queue-item-dup`), `Remove` (`.queue-item-del`)
       - Parameter summary line (`.queue-item-meta`, monospace `11px`):
         - TLS Range + Load Mode + Target CPS: e.g. `TLSv1.2–1.3 · CPS 25k/s · 12w`
         - Network & Ports: e.g. `172.20.0.0/16 → 172.21.0.0/20 :443`
       - Status / Conflict badges (`.queue-item-badges`):
         - Conflict badge (`.conflict-badge.err` or `.conflict-badge.warn`), e.g.:
           - `Port Conflict: :443 overlaps "TLS 1.2 Strong"`
           - `Reserved Port: 8080`
           - `Listener Collision: :9100 active on Server VM`
           - `Client CIDR Overlap` (amber warning)
         - Or clean subtle pill `Ready` when enabled & valid.
   - **Empty Queue State**: If all profiles are removed (if allowed) or filtered, displays a centered empty state card with `+ Add Existing Profile` and `+ Create New Profile` buttons.

#### B. Right Column — Selected Profile Editor (`.editor-panel`)
Displays the currently selected profile from `#run-queue-list`.

1. **Profile Editor Header** (`.editor-header`):
   - Left: Profile Name input (`#cfg-name`), unsaved badge (`#profile-dirty-badge`), quick `Preset ▾` selector (`#cfg-preset-select` or compact `.preset-btn` pills) to apply a TLS preset to the selected profile without overwriting its network CIDRs/ports.
   - Right: `#btn-quick-save-profile` (`Save to Library`), `#btn-quick-import-profile` (`Import`), `#btn-quick-export-profile` (`Export`).
2. **Compact Scale Estimate Strip** (`#scale-estimate-banner`):
   - 4 compact metrics for the selected profile: `#est-ip-pairs` (`IP-Pair Space`), `#est-tuple-space` (`4-Tuple Space`), `#est-ram` (`Est. VM RAM`), `#est-timewait` (`TIME_WAIT Headroom`).
3. **4 Focused Sub-Tabs** (`.subtabs` inside `.editor-subtabs-bar`):
   - `button.subtab-btn[data-subtab="general"]` — **1. General & Network**
   - `button.subtab-btn[data-subtab="tls-options"]` — **2. TLS Options**
   - `button.subtab-btn[data-subtab="ciphers"]` — **3. Ciphers & Groups**
   - `button.subtab-btn[data-subtab="load-pki"]` — **4. Load & PKI**

   Only **one** `.subtab-pane.active` is visible at a time:

   - **Sub-Tab 1: `General & Network`** (`#subtab-general`)
     - **Card 1: Virtual AnyIP Pools & Ports (Data Plane)**
       - `#net-client-cidr` + `#client-cidr-count`
       - `#net-server-cidr` + `#server-cidr-count`
       - `#net-server-ports` (CSV / range, e.g., `443` or `8443-8446`; shows live inline conflict hint if overlapping another enabled profile in the queue or a guarded port)
       - `#net-tuple-dist` (`round_robin` / `random`)
       - Hint line noting reserved ports (`2001, 2002, 8000–8002, 8080, 30000–31099`) and single-IP `/32` auto-expansion.
     - **Card 2: Profile Behavior & Test Flags**
       - `#cfg-allow-mismatch` (`Negative / Mismatch Test` — allows intentionally incompatible client/server TLS settings)
       - Read-only compact link to VM interfaces currently configured in **View 2: VM & Ports** (e.g., `Using Data NICs: Client eth0 (enp6s18) · Server eth0 (enp6s18) — Change in VM & Ports →`).
       - Note: `#net-client-iface`, `#net-server-iface`, `#net-auto-cleanup` are shared cluster/run-level controls located in View 2 (`VM & Ports`) so they aren't duplicated inconsistently across profiles (syncing to all profiles in the bundle on save/start).

   - **Sub-Tab 2: `TLS Options`** (`#subtab-tls-options`)
     - **Top Bar**:
       - Quick TLS Presets (`.preset-btn` buttons: `TLS 1.3 Modern`, `TLS 1.2 Strong`, `Legacy Compat @SECLEVEL=0`, `mTLS Strict`)
       - `#tls-asymmetric-toggle` (`Client/Server Overrides`)
       - `#tls-side-tabs` (shown when asymmetric toggle is checked: `Shared Baseline`, `Client Override`, `Server Override`, `#btn-clear-side-override`)
     - **3 Clean Cards (`.grid-3` or clean 2-col + 1-col)**:
       - Card A (`Protocol & Security Policy`): `#tls-min-version`, `#tls-max-version`, `#tls-seclevel`, `#seclevel-warning`, `#tls-server-pref`.
       - Card B (`SNI & ALPN`): `#sni-mode`, `#sni-value`, `#tls-alpn`, `#tls-alpn-enforce`.
       - Card C (`Resumption, mTLS & OCSP`): `#tls-resumption-mode`, `#tls-reuse-count`, `#tls-num-tickets`, `#tls-mtls-verify`, `#tls-verify-depth`, `#tls-verify-hostname`, `#tls-ocsp-server`, `#tls-ocsp-client`.

   - **Sub-Tab 3: `Ciphers & Groups`** (`#subtab-ciphers`)
     - **2-Column Clean Picker Layout (`.grid-2`)**:
       - Left Card (`Ciphersuites & Cipher List`):
         - `#tls-ciphersuites-str`, `#count-tls13`, `#picker-tls13`, `#list-tls13`
         - `#tls-cipherlist-str`, `#count-tls12`, `#picker-tls12`, `#list-tls12`
       - Right Card (`Groups & Signature Algorithms`):
         - `#tls-groups-str`, `#count-groups`, `#picker-groups`, `#list-groups`
         - `#tls-sigalgs-str`, `#count-sigalgs`, `#picker-sigalgs`, `#list-sigalgs`
     - **Collapsed-by-Default Accordion**:
       - `#acc-extensions` (`Extensions & Raw SSL_CONF_cmd`, badge `#acc-ext-badge`): `#ext-ems`, `#ext-etm`, `#ext-middlebox`, `#ext-reneg`, `#ext-early-data`, `#ext-key-update`, `#ext-max-frag`, `#ssl-conf-cmds`.

   - **Sub-Tab 4: `Load & PKI`** (`#subtab-load-pki`)
     - **Load & Scale (`.grid-3`)**:
       - Card A (`Traffic Mode & Concurrency`): `#load-mode`, `#load-workers`, `#load-max-conc`, `#load-target-cps`.
       - Card B (`Stop Condition & Pacing`): `#load-ramp-up`, `#load-stop-type`, `#load-duration`, `#load-total-conns`, `#load-total-bytes`.
       - Card C (`Payload & Socket Close`): `#load-close-mode`, `#load-direction`, `#load-chunk-bytes`, `#load-payload-bytes`, `#load-reqs-per-conn`, `#load-request-bytes`, `#load-response-bytes`, `#load-think-ms`.
         - *UX Improvement*: Visually highlight or badge mode-relevant fields (`CPS Probe Bytes` for `cps`, `Bulk Chunk Bytes` for `bulk`, `Keep-Alive Req/Resp/Think` for `keepalive`) while keeping all inputs accessible.
     - **PKI & Certificates Card/Accordion** (`#acc-pki`, expanded or clean card below Load):
       - `#pki-mode`, `#pki-key-type`, `#btn-gen-pki`, `#pki-status-hint`, `#acc-pki-badge`
       - `#custom-pki-fields` (`#pki-ca-pem`, `#pki-server-cert`, `#pki-server-key`, `#pki-client-cert`, `#pki-client-key`, `.pem-upload`).

---

### 3.5 View 2: `VM & Ports` (`#view-vms`)

Dedicated infrastructure configuration view—clean, spacious, and completely separated from profile tuning:

1. **Card 1: VM Agent Targets (Control Plane)** (`.targets-card`):
   - `#target-client-ip`, `#target-client-port`, `#target-server-ip`, `#target-server-port`
   - `#btn-apply-targets` (`Apply Targets`), `#btn-reset-targets` (`Defaults`), `#targets-feedback`
   - Inline VM capability & health readout cards (Client VM CPU/RAM/OpenSSL version, Server VM CPU/RAM/OpenSSL version) showing live reachability without crowding the topbar.
2. **Card 2: Data-Plane Interfaces & Routing** (`.grid-2` left):
   - `#net-client-iface` + `#client-iface-hint`
   - `#net-server-iface` + `#server-iface-hint`
   - `#net-auto-cleanup` (`Auto-cleanup AnyIP proto 199 routes on stop/disconnect`)
3. **Card 3: Active Server Listening Sockets (Non-Interference Guard)** (`.grid-2` right):
   - `#listening-ports-chips` showing all observed listening sockets on the Server VM (`chip.reserved` amber highlight for guarded ports `2001, 2002, 8000–8002, 8080, 30000–31099`).
   - `#btn-refresh-cluster` (`Refresh VM Status`) button to re-probe interfaces and listening sockets on demand.

---

### 3.6 View 3: `Live Telemetry` (`#view-telemetry`)

Auto-activated when `Start Run` succeeds. Layout order top-to-bottom:

1. **Telemetry Header**:
   - Title `Live Telemetry & Diagnostics`, `#run-id-label` (`Run: <id> (<elapsed>s) · <N> profiles`), `#run-history-select`, `#btn-export-json`, `#btn-export-csv`.
2. **Combined Run KPIs** (`.kpi-grid` — 7 crisp KPI cards):
   - `#kpi-active` (`Active Conns`, sub `#kpi-server-active`)
   - `#kpi-cps` (`Succeeded / Failed CPS`, sub `#kpi-attempted-cps`)
   - `#kpi-completed` (`Cumulative Completed`, sub `#kpi-failed-total`)
   - `#kpi-tuples` (`Unique 4-Tuples`)
   - `#kpi-throughput` (`Throughput TX / RX`, sub `#kpi-bytes-total`)
   - `#kpi-latency` (`Handshake p50 / p99`, sub `#kpi-latency-p95`)
   - `#kpi-resumption` (`Resumption Hit %`, sub `#kpi-resumed-count`)
3. **2×2 Rolling Time-Series Charts** (`.charts-grid`):
   - `#chart-cps` (`Connections / sec (CPS)`)
   - `#chart-throughput` (`Encrypted Throughput (Mbps)`)
   - `#chart-latency` (`Handshake Latency (ms: p50 / p95 / p99)`)
   - `#chart-vm` (`VM Health (Client/Server CPU % & RAM Used %)`)
4. **NEW — Per-Profile Live Breakdown Table** (`.card.per-profile-card`):
   - Header: `Per-Profile Breakdown` + profile count pill (`#telemetry-profile-count`).
   - Table `#tbl-per-profile` with sticky header and horizontal scroll on narrow screens:
     - Columns:
       1. `Profile` (Name + TLS version range & load mode subtitle)
       2. `State` (Status pill: `RUNNING`, `COMPLETED`, `FAILED`, `STOPPED`)
       3. `Ports / CIDRs` (e.g. `:443 · 172.20.0.0/16 → 172.21.0.0/20`)
       4. `Active` (Client / Server active conns)
       5. `CPS (OK / Fail)` (`succeeded_cps / failed_cps`)
       6. `Completed / Failed` (Cumulative totals)
       7. `Throughput (TX / RX)` (`Mbps` / `Gbps`)
       8. `Latency (p50 / p99)` (`ms`)
       9. `Resumption %`
   - **Single-Profile Fallback**: Even for a 1-profile run, renders cleanly with 1 row (or summarizes the single running profile).
   - **Optional Filter**: Clicking a row sets an optional `#telemetry-profile-filter` highlight/filter on TLS Breakdown & Errors if per-profile breakdown data is provided by the backend, with a `"Show Combined"` reset pill.
5. **TLS Breakdown & Error Diagnostics** (`.grid-2`):
   - Left Card: `Negotiated TLS Breakdown` (`#tbl-versions`, `#tbl-ciphers`, `#tbl-alpn`).
   - Right Card: `Error Classification & OpenSSL Diagnostics` (`#tbl-error-cats`, `#recent-openssl-errors`).

---

### 3.7 Profiles Modal (`#profiles-modal`) Upgrades

Preserves all existing IDs while adding multi-profile queue support:
- Header: `Profiles & Run Bundles — Save, Load, Import & Export`, `#btn-close-modal`.
- Save section: `#save-profile-name`, `#btn-save-profile` (saves currently selected profile in editor), `#btn-export-current-profile`.
- Import section: `#chk-import-autosave`, `#profile-dropzone`, `#profile-import-file`, `#btn-import-profile`, `#profile-import-status`.
  - **Smart Import Handling**:
    - Single profile JSON → saves (if checked) and either adds to Run Queue or loads into selected slot.
    - Multi-profile bundle JSON (`profiles: [...]`) → loads all profiles in the bundle into the Run Queue (with confirmation or replacing empty/default queue) and updates `#run-bundle-name`.
- Library list (`#profiles-search`, `#profiles-list`):
  - Each `.profile-row` exposes:
    - `+ Queue` (`.add-queue-prof-btn`, primary-subtle button) — appends profile to Run Queue and selects it.
    - `Replace` (`.load-prof-btn`) — replaces currently selected queue item's config.
    - `Export` (`.export-prof-btn`)
    - `Delete` (`.del-prof-btn` with two-click inline `Confirm?` guard, hidden on built-ins).

---

## 4. Design Tokens & Visual System

Preserve and extend the existing `:root` tokens in `styles.css`:

### 4.1 Color Tokens
| Token | Value | Usage |
|---|---|---|
| `--bg` | `#f4f6f9` | Page canvas background |
| `--surface` | `#ffffff` | Topbar, workspace shell, charts, modals, inputs |
| `--surface-2` | `#f8fafc` | Inner cards, queue list rail, subtle table stripes |
| `--surface-3` | `#f1f5f9` | Hover states, tags, secondary chips |
| `--border` | `#cbd5e1` | Input borders, secondary buttons, popovers |
| `--border-subtle` | `#e2e8f0` | Card borders, dividers, table row hairlines |
| `--text` | `#0f172a` | Primary headings, values, labels |
| `--text-2` | `#334155` | Form labels, table body |
| `--muted` | `#475569` | Secondary hints, metadata, axis labels (WCAG AA compliant on `#ffffff` and `#f4f6f9`) |
| `--accent` | `#2563eb` | Primary CTA (`Start Run`), active tab/subtab, selected queue item border |
| `--accent-hover` | `#1d4ed8` | Primary hover |
| `--accent-soft` | `#eff6ff` | Selected queue item background, active view pill, scale banner |
| `--green` / `--green-soft` | `#059669` / `#ecfdf5` | Online VM, `RUNNING`, `Ready` status |
| `--amber` / `--amber-soft` | `#d97706` / `#fffbeb` | Warnings, `Unsaved`, `AnyIP: ACTIVE`, CIDR overlap warning |
| `--red` / `--red-soft` | `#dc2626` / `#fef2f2` | `Abort`, offline VM, port/CIDR conflicts, errors |
| `--cyan` / `--cyan-soft` | `#0891b2` / `#ecfeff` | `NIC` mapped badge, RX throughput chart series |

### 4.2 Typography & Spacing Scale
- **Font stacks**: `--sans: system-ui, -apple-system, Segoe UI, Roboto, Ubuntu, sans-serif`, `--mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace`.
- **Base body**: `12.5px`, `line-height: 1.4`.
- **View Tabs**: `13px`, `font-weight: 600`, `padding: 7px 14px`.
- **Sub-Tabs**: `12px`, `font-weight: 600`, `padding: 6px 12px`, clean bottom underline (`2px solid var(--accent)`) or soft pill inside `.editor-subtabs-bar`.
- **Spacing Rhythm**:
  - Layout container: `max-width: 1520px`, `padding: 12px 16px 28px`, `gap: 10px`.
  - Card padding: `12px 14px` (increased slightly from `10px 11px` for breathing room), `gap: 12px` between cards.
  - Queue rail width: `360px` (`minmax(320px, 380px)`), card gap `8px`.
- **Radii**: `6px` buttons/inputs, `8px` cards/queue rows, `10px` workspace shell/modals, `999px` status pills.

### 4.3 Component Interactive States
- **Queue Item**:
  - Default: `background: var(--surface)`, `border: 1px solid var(--border-subtle)`.
  - Hover: `border-color: var(--border)`, `background: var(--surface-2)`.
  - Selected: `border: 1px solid #93c5fd`, `box-shadow: inset 3px 0 0 var(--accent)`, `background: var(--accent-soft)`.
  - Conflict (Error): `border-color: #fca5a5`, subtle left/badge red indicator; when selected + conflict, retains red conflict badge while keeping blue focus/selection ring.
  - Disabled (`enabled: false`): `opacity: 0.62`, grayscale/muted status pill `Disabled`, excluded from conflict checks and `Start Run`.
- **Sub-Tabs**:
  - Default: muted text, transparent background.
  - Active: `#2563eb` text, `#eff6ff` background, `2px` bottom accent bar.
  - Error indicator dot: If a sub-tab contains invalid inputs (e.g. invalid CIDR on `General & Network` or blocked cipher on `Ciphers & Groups`), display a small `6px` amber/red dot on that sub-tab button so errors are never hidden by progressive disclosure.
- **Run Locking**:
  - When `runState` is `RUNNING`, `SETTING_UP`, `VALIDATING`, or `STOPPING`:
    - Lock VM Target controls (`.target-control`, `#btn-apply-targets`, `#btn-reset-targets`, `#pop-btn-apply-targets`).
    - Lock Run Queue mutations (`Add`, `New`, `Duplicate`, `Remove`, `Enable/Disable` toggle, `Import Bundle`) and form edits, or clearly show a `"Run active — editing locked"` subtle notice on `Run Builder` while allowing inspection.

---

## 5. Multi-Profile Conflict Detection & Validation Rules

Client-side real-time conflict detection runs whenever any profile in `appState.runQueue` is added, toggled, edited, duplicated, or removed, and whenever `listening` ports refresh from Server VM:

1. **Server Endpoint Overlap (Blocking Error)**:
   - Parse each enabled profile's `network.server_cidr` into `[startIp, endIp]` integer range and `network.server_ports` into `Set<number>`.
   - Two enabled profiles `A` and `B` conflict if `ipRangesOverlap(A.server_cidr, B.server_cidr)` **AND** `setsIntersect(A.server_ports, B.server_ports)`.
   - Badge: `Port Conflict: :<port> overlaps "<other.name>"` (`.conflict-badge.err`).
2. **Reserved / Listening Port Guard (Blocking Error)**:
   - Port in `RESERVED_PORTS` (`2001, 2002, 8000, 8001, 8002, 8080`) or `30000..31099` → `Reserved port <p>`.
   - Port present in `appState.cluster.server.ports.listening` on an overlapping IP (or `0.0.0.0`) → `Port <p> in use on Server VM`.
3. **Client CIDR Overlap (Warning)**:
   - If two enabled profiles have overlapping `client_cidr` ranges (`ipRangesOverlap(A.client_cidr, B.client_cidr)`), show an amber warning badge: `Client CIDR overlaps "<other.name>"` (`.conflict-badge.warn`), unless their server endpoints are disjoint and backend supports shared client pools.
4. **Zero Enabled Profiles Guard**:
   - If `enabledCount === 0`, disable `#btn-validate` and `#btn-start` (or show immediate `#validation-banner.err`: `"Enable at least one profile in the Run Queue to start."`).
5. **Aggregate Worker / RAM Advisory**:
   - Sum `worker_threads` and estimated RAM across all enabled profiles. If total workers exceed `2 * client.cpu_count` or estimated RAM exceeds `0.85 * min(client.mem_avail_mb, server.mem_avail_mb)`, surface a warning in `#queue-conflict-summary` and `#validation-banner`.

---

## 6. Accessibility & Edge-Case States

- **Keyboard Navigation**:
  - Top-level view tabs (`.view-tab-btn`) and editor sub-tabs (`.subtab-btn`) use `role="tablist"` and `role="tab"` with `aria-selected="true|false"` and `aria-controls`.
  - Queue list (`#run-queue-list`) supports keyboard selection (`tabindex="0"` on rows or focused buttons, `Enter`/`Space` to select row).
  - Escape closes `#vm-targets-popover` and `#profiles-modal`; clicking outside popover/modal backdrop closes them.
- **WCAG AA Contrast**:
  - All primary/muted text (`#0f172a`, `#334155`, `#475569`) meets `>= 4.5:1` on `#ffffff` and `#f8fafc`.
  - Status badges use dark text on soft pastel tints (`#991b1b` on `#fef2f2`, `#92400e` on `#fffbeb`, `#065f46` on `#ecfdf5`).
- **Edge-Case & Empty States**:
  - **Empty Run Queue**: Centered helpful panel with `+ Add Existing Profile` and `+ New Profile`.
  - **Server/Client VM Offline**: Topbar pills turn red (`Offline`), `VM & Ports` shows diagnostic URL + error message, `Listening Sockets` shows fallback note; `Run Builder` remains usable for offline authoring/export.
  - **Capability Picker Empty / Filtered Out**: `"No matching items"` row inside `.picker-list`.
  - **Live Telemetry Before First Sample / Zero Errors**: Charts render `"Waiting for telemetry..."`; `#tbl-per-profile` renders `"No active or recorded run profiles."`; `#recent-openssl-errors` renders `"No errors recorded."`.
  - **Responsive Breakpoints**:
    - `<= 1180px`: Queue rail narrows to `310px`; `.kpi-grid` goes from `7` columns to `4`; `.grid-3` goes to `2`.
    - `<= 920px`: `Run Builder` stacks Queue above Profile Editor (`grid-template-columns: 1fr`); Queue list caps at `max-height: 260px` so the editor stays accessible without excessive scrolling.
    - `<= 780px`: `.grid-2`, `.grid-3`, `.charts-grid`, `.breakdown-tables`, `.scale-banner`, `.pem-grid` collapse to `1fr`; `.kpi-grid` collapses to `2` columns; `#tbl-per-profile` wraps in `.table-scroll` (`overflow-x: auto`).

---

## 7. Implementation Handoff Notes for UI Developer

### 7.1 Frontend State Model (`appState` Extensions in `app.js`)
```js
appState = {
  // Existing fields
  cluster: null,
  capabilities: deepClone(FALLBACK_CAPS),
  presets: {},
  profilesList: [],
  editingSide: "shared",
  pkiPreview: null,
  customPki: { ... },
  currentRunId: null,
  runState: "IDLE",
  sse: null,
  charts: {},

  // Redesigned navigation & multi-profile queue state
  activeView: "builder",       // "builder" | "vms" | "telemetry"
  activeSubtab: "general",     // "general" | "tls-options" | "ciphers" | "load-pki"
  bundleName: "Multi-Profile TLS Run",
  runQueue: [
    // { id: "prof_1", enabled: true, dirty: false, config: makeDefaultConfigObject(...) }
  ],
  selectedProfileId: "prof_1",
  telemetryFilterProfileId: null,
}
```
- **Getter compatibility**: `getSelectedQueueItem()` returns the item matching `appState.selectedProfileId`; `appState.config` can be kept synchronized as a reference to `getSelectedQueueItem().config` so existing form load/save helpers (`loadConfigToForm()`, `saveFormToConfig()`, `getEffectiveTlsScope()`) work with minimal friction.
- **Switching Queue Items**: Before changing `selectedProfileId`, call `saveFormToConfig(false)` so edits are never lost, then load the newly selected item via `loadConfigToForm()`.

### 7.2 Backend API Contract (Multi-Profile + Single-Profile Backward Compatibility)
- **Validate**: `POST /api/runs/validate`
  - Send `{ run_name: appState.bundleName, profiles: enabledConfigs, run_config: enabledConfigs[0] }` (or updated multi-profile payload expected by backend) so both single-profile and multi-profile orchestrator handlers are supported cleanly.
- **Start Run**: `POST /api/runs/start`
  - Send `{ run_name: appState.bundleName, profiles: enabledConfigs, run_config: enabledConfigs[0] }`.
  - If `enabledConfigs.length === 0`, block client-side before request and show `#validation-banner.err`.
- **Telemetry Snapshots (SSE `/api/runs/current/stream` & `GET /api/runs/current`)**:
  - Continue reading `snap.combined` for KPIs, 2×2 charts, TLS breakdown, and errors.
  - Read `snap.profiles` (array or map keyed by profile ID/name) to populate `#tbl-per-profile`. If `snap.profiles` is absent (e.g., single-profile legacy run), synthesize a single row from `snap.combined` + `appState.runQueue.find(p => p.enabled)` so the table always renders gracefully.

### 7.3 Complete Element ID Preservation & Mapping Table

#### Preserved Existing IDs (Must Remain Intact)
| ID | New Location | Notes |
|---|---|---|
| `client-vm-pill`, `client-dot`, `client-ip-label`, `client-meta` | Topbar | Client VM health pill & popover trigger |
| `server-vm-pill`, `server-dot`, `server-ip-label`, `server-meta` | Topbar | Server VM health pill & popover trigger |
| `nic-mapping-badge`, `anyip-badge`, `global-state-pill` | Topbar | Status & AnyIP badges |
| `vm-targets-popover`, `pop-client-ip`, `pop-client-port`, `pop-server-ip`, `pop-server-port`, `pop-targets-feedback`, `pop-btn-cancel-targets`, `pop-btn-apply-targets` | Topbar Popover | Quick VM Agent IP editor |
| `btn-validate`, `btn-start`, `btn-stop`, `btn-abort`, `btn-reset`, `btn-profiles-modal` | Topbar | Primary action bar (`btn-start` text updated to `Start Run`) |
| `validation-banner` | Below Topbar | Validation & conflict alerts |
| `live-summary-strip`, `strip-run-id`, `strip-elapsed`, `strip-active`, `strip-cps`, `strip-throughput`, `strip-latency`, `btn-goto-telemetry` | Below Topbar | Compact persistent run strip |
| `tab-live-dot` | View 3 Tab (`Live Telemetry`) | Pulsing green live dot |
| `cfg-name`, `profile-dirty-badge`, `btn-quick-save-profile`, `btn-quick-import-profile`, `btn-quick-export-profile` | View 1 → Editor Header | Selected profile header controls |
| `scale-estimate-banner`, `est-ip-pairs`, `est-tuple-space`, `est-ram`, `est-timewait` | View 1 → Editor Header/General | Selected profile scale estimate |
| `net-client-cidr`, `client-cidr-count`, `net-server-cidr`, `server-cidr-count`, `net-server-ports`, `net-tuple-dist`, `cfg-allow-mismatch` | View 1 → Sub-Tab `General & Network` | Per-profile AnyIP pools, ports & negative test toggle |
| `tls-asymmetric-toggle`, `tls-side-tabs`, `btn-clear-side-override`, `tls-min-version`, `tls-max-version`, `tls-seclevel`, `seclevel-warning`, `tls-server-pref`, `sni-mode`, `sni-value`, `tls-alpn`, `tls-alpn-enforce`, `tls-resumption-mode`, `tls-reuse-count`, `tls-num-tickets`, `tls-mtls-verify`, `tls-verify-depth`, `tls-verify-hostname`, `tls-ocsp-server`, `tls-ocsp-client` | View 1 → Sub-Tab `TLS Options` | Focused TLS protocol, SNI/ALPN, resumption & mTLS |
| `tls-ciphersuites-str`, `count-tls13`, `picker-tls13`, `list-tls13`, `tls-cipherlist-str`, `count-tls12`, `picker-tls12`, `list-tls12`, `tls-groups-str`, `count-groups`, `picker-groups`, `list-groups`, `tls-sigalgs-str`, `count-sigalgs`, `picker-sigalgs`, `list-sigalgs`, `acc-extensions`, `acc-ext-badge`, `ext-ems`, `ext-etm`, `ext-middlebox`, `ext-reneg`, `ext-early-data`, `ext-key-update`, `ext-max-frag`, `ssl-conf-cmds` | View 1 → Sub-Tab `Ciphers & Groups` | Focused cipher/group/sigalg pickers + extensions |
| `load-mode`, `load-workers`, `load-max-conc`, `load-target-cps`, `load-ramp-up`, `load-stop-type`, `load-duration`, `load-total-conns`, `load-total-bytes`, `load-close-mode`, `load-direction`, `load-chunk-bytes`, `load-payload-bytes`, `load-reqs-per-conn`, `load-request-bytes`, `load-response-bytes`, `load-think-ms`, `acc-pki`, `acc-pki-badge`, `pki-mode`, `pki-key-type`, `btn-gen-pki`, `pki-status-hint`, `custom-pki-fields`, `pki-ca-pem`, `pki-server-cert`, `pki-server-key`, `pki-client-cert`, `pki-client-key` | View 1 → Sub-Tab `Load & PKI` | Workload, stop conditions, payload & PKI |
| `target-client-ip`, `target-client-port`, `target-server-ip`, `target-server-port`, `btn-apply-targets`, `btn-reset-targets`, `targets-feedback`, `net-client-iface`, `client-iface-hint`, `net-server-iface`, `server-iface-hint`, `net-auto-cleanup`, `listening-ports-chips` | View 2 → `VM & Ports` | Dedicated VM target, NIC & listening socket guard page |
| `run-id-label`, `run-history-select`, `btn-export-json`, `btn-export-csv`, `kpi-active`, `kpi-server-active`, `kpi-cps`, `kpi-attempted-cps`, `kpi-completed`, `kpi-failed-total`, `kpi-tuples`, `kpi-throughput`, `kpi-bytes-total`, `kpi-latency`, `kpi-latency-p95`, `kpi-resumption`, `kpi-resumed-count`, `chart-cps`, `chart-throughput`, `chart-latency`, `chart-vm`, `tbl-versions`, `tbl-ciphers`, `tbl-alpn`, `tbl-error-cats`, `recent-openssl-errors` | View 3 → `Live Telemetry` | Telemetry KPIs, charts, breakdowns & error diagnostics |
| `profiles-modal`, `btn-close-modal`, `save-profile-name`, `btn-save-profile`, `btn-export-current-profile`, `chk-import-autosave`, `profile-dropzone`, `profile-import-file`, `btn-import-profile`, `profile-import-status`, `profiles-search`, `profiles-list`, `toast-msg` | Modals & Toast | Profile & bundle manager modal + toast notifications |

#### New IDs to Add
| ID | Purpose |
|---|---|
| `view-builder`, `view-vms`, `view-telemetry` | Top-level 3 view containers (`.view-pane`) |
| `nav-queue-count`, `nav-vms-alert` | Badges on top-level view tabs |
| `run-bundle-name`, `btn-add-existing-profile`, `btn-new-profile`, `btn-import-bundle`, `btn-export-bundle`, `bundle-import-file` | Run Queue header & multi-profile bundle I/O |
| `queue-enabled-summary`, `queue-total-cps`, `queue-total-workers`, `queue-conflict-summary`, `run-queue-list` | Multi-Profile Run Queue summary & list container |
| `subtab-general`, `subtab-tls-options`, `subtab-ciphers`, `subtab-load-pki` | 4 sub-tab panes inside selected Profile Editor |
| `editor-nic-summary`, `btn-goto-vms` | Subtle cross-link in `General & Network` to `VM & Ports` |
| `btn-refresh-cluster`, `vm-client-health-detail`, `vm-server-health-detail` | On-demand refresh & expanded VM specs in `VM & Ports` |
| `strip-profiles-count` | Enabled profile count in `#live-summary-strip` |
| `tbl-per-profile`, `telemetry-profile-count`, `telemetry-profile-filter` | Per-profile live breakdown table in `Live Telemetry` |
