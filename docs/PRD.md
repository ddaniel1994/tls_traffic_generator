# Product Requirements Document (PRD): High-Throughput Multi-IP TLS Traffic Generator

**Project Path:** `/root/teamwork_projects/tls_traffic_generator`  
**Document Status:** Draft v1.0  
**Target Environment:** Two-VM Linux Testbed (`10.204.138.16` Client VM, `10.204.138.54` Server VM, `10.204.138.47` Build/Control Host)

---

## 1. Problem & Goal

### 1.1 Problem Statement
Network security appliances, load balancers, TLS proxies, NGFWs, and observability pipelines must be validated under realistic, high-scale TLS workloads. Existing ad-hoc tools (such as `openssl s_time`, `curl`, or single-IP HTTP load generators) suffer from major operational gaps:
- They cannot easily generate **millions of unique 4-tuples** `(client_ip, client_port, server_ip, server_port)` across arbitrary virtual client and server IP pools.
- They rarely expose the **full matrix of TLS 1.0–1.3 options, cipher suites, curves, signature algorithms, mTLS, ALPN, SNI, and session resumption** in one unified workflow.
- They lack a **centralized Web UI** to coordinate distributed client/server VMs, validate TLS/network configurations before running, and stream live per-cipher, latency, CPS, and throughput telemetry.

### 1.2 Product Goal
Deliver a production-grade, operator-friendly **distributed TLS Traffic Generator** with:
1. A **TLS Server Engine & Agent** on the server VM (`10.204.138.54`).
2. A **TLS Client Engine & Agent** on the client VM (`10.204.138.16`).
3. A **Web UI Control Plane** that configures both VMs, discovers supported TLS capabilities dynamically from the host OpenSSL stack, prevents invalid configurations or port/IP conflicts, manages AnyIP virtual subnets cleanly, and renders live telemetry.

### 1.3 Success Metrics
- **Scale:** Sustainably generate and track **>= 1,000,000 unique 4-tuple TLS connections** in a single run without ephemeral port exhaustion, file descriptor exhaustion, or memory leaks.
- **Throughput & CPS:** Saturate available CPU/network headroom cleanly on 12-vCPU VMs (targeting tens of thousands of CPS in TLS handshake-heavy tests and multi-Gbps bulk encrypted throughput in keep-alive/stream tests, bounded cleanly by configured limits).
- **TLS Coverage:** Expose 100% of valid TLS protocols, cipher suites, key exchange groups, and signature algorithms supported by the installed OpenSSL 3.0.13 stack, with zero false-positive launches on invalid combinations.
- **Operational Safety:** Zero disruption to pre-existing services on ports `2001`, `2002`, `8000`, `8001`, `8002`, `8080`, and `30000-31099`, and zero orphaned AnyIP routes or leaked sockets after stop/abort.

---

## 2. Verified Environment & Operational Constraints

The product must be designed around the verified testbed baseline:

| Aspect | Verified Specification | Product Implication |
| :--- | :--- | :--- |
| **Client VM** | `10.204.138.16` (Ubuntu 24.04.4 LTS, `x86_64`, 12 vCPUs, 7.7 GiB RAM, kernel `7.0.0-28-generic`) | Client engine must run cleanly within 7.7 GiB RAM and scale across 12 vCPUs. |
| **Server VM** | `10.204.138.54` (Ubuntu 24.04.4 LTS, `x86_64`, 12 vCPUs, 7.7 GiB RAM, kernel `7.0.0-28-generic`) | Server engine must run cleanly within 7.7 GiB RAM and scale across 12 vCPUs. |
| **Build Host** | `10.204.138.47` (Rust, `gcc`/`g++`, `python3`, `node`/`npm`, `openssl`, `sshpass`) | Artifacts can be built/packaged on `10.204.138.47` and deployed to both VMs. |
| **TLS Library** | OpenSSL `3.0.13` | Dynamic capability discovery must query the live OpenSSL 3.0.13 runtime on each VM (accounting for `@SECLEVEL` policies). |
| **Active Data NIC** | `enp6s18` (`10.204.138.16/21` on client, `10.204.138.54/21` on server). `enp6s19`/`ut-000` is disconnected. | Data interface must be configurable; if user selects/requests `eth0` and `eth0` does not exist, smart-map/default to the active route interface `enp6s18` with clear UI visibility. |
| **Multi-IP Routing** | Verified AnyIP: `ip route replace local <cidr> dev enp6s18` + peer route `via <peer_ip> dev enp6s18` | Agents must manage AnyIP local & peer routes safely and atomically, with strict cleanup and overlap guards. |
| **Reserved Ports (Server VM)** | `2001`, `2002`, `8000`, `8001`, `8002`, `8080`, `30000-31099` | Control plane, agent APIs, and default TLS data ports MUST avoid these ranges and perform pre-flight port-availability checks. |

---

## 3. Scope & Non-Goals

### 3.1 In Scope
- Distributed Client Engine + Server Engine with privileged local agents for network/socket tuning and AnyIP route lifecycle.
- Centralized Web UI + Control API coordinating both VMs, validating configs, and aggregating real-time metrics.
- Full OpenSSL 3.0.13 TLS configuration surface (TLS 1.0–1.3, ciphers, groups, sigalgs, ALPN, SNI, session resumption, mTLS, OCSP stapling, verify modes, extensions/options).
- Multi-IP pool generation (CIDRs/ranges) on both client and server sides supporting millions of unique 4-tuples.
- Configurable load profiles: CPS (new connections/sec), bulk throughput (stream/payload), keep-alive reuse, ramp-up, fixed duration or fixed connection count.
- Real-time telemetry charts, counters, error diagnostics, and exportable run summaries (JSON/CSV).

### 3.2 Explicit Non-Goals (v1)
- **Full HTTP/2 or gRPC application protocol emulation:** Payload traffic in v1 is raw byte streams or lightweight configurable request/response framing (e.g., fixed/random payload or minimal HTTP/1.1-like echo probe), not a full browser/API behavioral simulator.
- **Custom non-OpenSSL TLS implementations:** v1 targets the system OpenSSL 3.0.13 capabilities rather than bundling custom/forked TLS libraries (e.g., BoringSSL/WolfSSL) to craft malformed/non-RFC wire packets.
- **Multi-tenant RBAC / internet-facing authentication:** Designed for trusted lab/operational networks (`10.204.138.x`), though basic API sanity and non-destructive safeguards are required.
- **Automated DUT (Device Under Test) configuration:** Any intermediate firewall/router between VMs (if inserted later) is managed externally.

---

## 4. Core System Components

The system consists of three logical components (implementation language/framework is left to the Architect, provided performance and OpenSSL 3.0.13 parity requirements are met):

1. **Server VM Agent & TLS Server Engine (`10.204.138.54`)**
   - **Control Agent:** Exposes a local management API on a reserved unused port (e.g., `9101` configurable), queries local OpenSSL 3.0.13 capabilities, discovers network interfaces, checks port collisions, configures kernel/AnyIP routes (`local <server_cidr>` + peer route to `<client_cidr>` via `10.204.138.16`), and manages server engine lifecycle.
   - **TLS Server Engine:** Binds non-local virtual server IPs (e.g., via AnyIP + `IP_FREEBIND`), accepts high-concurrency TLS connections across worker threads pinned/scaled to 12 vCPUs, enforces configured TLS parameters/certificates/session cache/OCSP staple, executes payload behavior (close, echo, sink, or send fixed/stream response), and emits structured telemetry.

2. **Client VM Agent & TLS Client Engine (`10.204.138.16`)**
   - **Control Agent:** Exposes a local management API on a reserved unused port (e.g., `9101` configurable), queries local OpenSSL 3.0.13 capabilities, discovers interfaces, configures AnyIP routes (`local <client_cidr>` + peer route to `<server_cidr>` via `10.204.138.54`), and manages client engine lifecycle.
   - **TLS Client Engine:** Sources connections from configured virtual client IPs and ephemeral/managed ports to target virtual server IPs/ports, drives configured CPS/concurrency/keep-alive/bulk load profiles, tracks per-connection handshake latency and negotiated TLS metadata, and streams telemetry.

3. **Web UI & Orchestration Control Plane (hosted on Build Host `10.204.138.47` or an unused non-conflicting port such as `9100`)**
   - **Orchestrator Backend:** Maintains connections to both VM agents, performs cross-VM capability intersection & config validation, synchronizes start/stop sequences (server ready + routes active before client traffic begins; client stops before server tears down), and aggregates 1-second telemetry snapshots and run history.
   - **Web UI Frontend:** Single-pane operational console for VM health, interface selection, TLS matrix configuration, IP pool & load setup, live telemetry visualizations, and diagnostics/export.

---

## 5. Functional Requirements & Acceptance Criteria

### Epic 1: Multi-VM Orchestration, Interface Selection & Port Safety

#### US-1.1: VM Discovery, Health & Interface Selection
- **As an** operator, **I want** the Web UI to show live connectivity, hardware/OS status, and network interfaces for both Client and Server VMs, with smart interface defaulting, **so that** traffic is always sent over the active link (`enp6s18`) without manual CLI guesswork.
- **Requirements:**
  - Display VM reachability, hostname/IP, CPU count, available RAM, OpenSSL version, and agent status.
  - Enumerate interfaces (`enp6s18`, `enp6s19`, etc.) with link state (`UP`/`DOWN`), IPv4 address/CIDR, and MTU.
  - Provide an interface selector per VM (or paired selector) defaulting to `enp6s18` when `eth0` is requested/absent, and explicitly warn or block selection of a `DOWN` interface (`enp6s19`/`ut-000`).
- **Acceptance Criteria:**
  - *Given* `eth0` does not exist on the VMs and `enp6s18` is `UP` with `10.204.138.16/21` and `10.204.138.54/21`, *when* the Web UI initializes a new profile, *then* `enp6s18` is automatically selected as the default data interface on both VMs.
  - *Given* `enp6s19` is `DOWN`, *when* the user views the interface dropdown, *then* `enp6s19` is marked `DOWN` and blocked from starting a test unless an active link is chosen.

#### US-1.2: Port Safety & Pre-Flight Conflict Detection
- **As an** operator, **I want** the platform to avoid existing service ports on the VMs and detect port conflicts before starting, **so that** existing workloads are never disturbed.
- **Requirements:**
  - Default agent/UI ports must avoid `2001`, `2002`, `8000`, `8001`, `8002`, `8080`, and `30000-31099` (e.g., use `9100` for Web UI/Orchestrator, `9101` for VM Agents; TLS data default `443` or `8443`).
  - Pre-flight check must inspect listening sockets on the target server/client VMs and block any run whose configured control or TLS data ports overlap occupied ports on the target bind IPs.
- **Acceptance Criteria:**
  - *Given* port `8080` or `30050` is already bound on `10.204.138.54`, *when* a user configures the TLS server to listen on `8080` (with wildcard/host IP overlap) and clicks Validate/Start, *then* pre-flight validation fails with a clear message identifying the conflicting port and refuses to start.

---

### Epic 2: Complete TLS Options, Dynamic Discovery & Validation

#### US-2.1: Dynamic TLS Capability Discovery
- **As an** operator, **I want** the system to dynamically query the actual OpenSSL 3.0.13 stack on both VMs, **so that** every valid cipher suite, curve, and signature algorithm available in the environment is selectable and unsupported ones are clearly flagged.
- **Requirements:**
  - Both agents expose a `/capabilities` endpoint returning runtime-discovered lists from OpenSSL 3.0.13:
    - Supported TLS protocol versions (`TLSv1`, `TLSv1.1`, `TLSv1.2`, `TLSv1.3`).
    - All valid TLS 1.0–1.2 cipher suites (`SSL_get_ciphers` / `openssl ciphers -V ALL:COMPLEMENTOFALL` with protocol version, key exchange, auth, encryption, MAC, and required `@SECLEVEL` metadata).
    - All valid TLS 1.3 ciphersuites (e.g., `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`, `TLS_AES_128_CCM_SHA256`, `TLS_AES_128_CCM_8_SHA256` if compiled/enabled).
    - Supported key exchange groups / elliptic curves (e.g., `X25519`, `P-256`/`prime256v1`, `P-384`, `P-521`, `X448`, FFDHE groups).
    - Supported signature algorithms (`ECDSA+SHA256`, `RSA-PSS+SHA256`, `Ed25519`, etc.).
    - Supported OpenSSL security levels (`0` through `5`, indicating Ubuntu 24.04 default `@SECLEVEL=2` constraints on legacy TLS 1.0/1.1 or `<2048`-bit RSA/SHA1 suites).
  - Control plane computes the intersection between Client VM and Server VM capabilities and surfaces any mismatch in the UI.
- **Acceptance Criteria:**
  - *Given* the VMs run OpenSSL 3.0.13, *when* the UI loads the TLS configuration panel, *then* all TLS 1.3 ciphersuites, TLS 1.0–1.2 cipher suites, groups, and signature algorithms reported by OpenSSL on the VMs are searchable and selectable, along with their minimum security level / version tags.

#### US-2.2: Full TLS Configuration Matrix
- **As an** operator, **I want** granular control over every TLS handshake and session parameter on both client and server, **so that** I can reproduce any real-world or edge-case TLS profile.
- **Requirements:**
  - **Protocol Versions:** Independent or paired `min_version` and `max_version` (`TLS 1.0`, `TLS 1.1`, `TLS 1.2`, `TLS 1.3`).
  - **Cipher Suites:**
    - TLS 1.2 & below `cipher_list` (preset profiles, multi-select from discovered ciphers, or raw OpenSSL cipher string).
    - TLS 1.3 `ciphersuites` (multi-select or raw colon-separated string).
    - Security Level (`@SECLEVEL=0..5`, with explicit warning when lowering below default `2` to test TLS 1.0/1.1 or legacy suites).
    - Cipher preference order (`server_preference` toggle).
  - **Key Exchange & Signatures:**
    - Supported Groups / Curves list (ordered multi-select or raw string).
    - Signature Algorithms (`sigalgs` and optional `client_sigalgs`).
  - **Server Name Indication (SNI):**
    - Modes: `None` (omit SNI), `Fixed` (e.g., `test.example.com`), `Templated/Indexed` (e.g., `host-{ip}.test.local` or rotating list from CSV/UI).
  - **ALPN:**
    - Configurable ordered list of ALPN protocols on client and server (e.g., `h2`, `http/1.1`, custom strings) with optional enforcement/mismatch testing.
  - **Session Resumption & Tickets:**
    - Mode: `Disabled` (full handshake every connection — required for pure CPS/handshake stress), `Session ID Cache` (stateful), `Session Tickets` (stateless RFC 5077 / TLS 1.3 PSK tickets), or `Both`.
    - Resumption ratio / reuse count (e.g., perform 1 full handshake then N resumed handshakes per virtual client/thread, configurable ticket lifetime).
  - **Certificates & mTLS:**
    - Verification modes: `None`, `Peer (Optional)`, `Peer + Fail if No Cert (Required / mTLS)`.
    - Hostname/SAN verification toggle on client.
    - Verify chain depth limit.
    - Built-in **Auto-Generate Ephemeral PKI** button (generates CA + Server Cert + optional Client Cert with selectable key algorithm: `RSA-2048`, `RSA-4096`, `ECDSA P-256`, `ECDSA P-384`, `Ed25519`, and SANs covering server IPs/SNI) **plus** Custom PEM upload/paste for CA bundle, Server cert/key/chain, and Client cert/key/chain.
  - **Extensions & Advanced TLS Options:**
    - OCSP Stapling (Server staple mock/valid OCSP response + Client `status_request` / staple check).
    - Extended Master Secret (EMS) toggle, Encrypt-then-MAC toggle, Renegotiation (`SSL_OP_ALLOW_CLIENT_RENEGOTIATION` / TLS 1.3 `KeyUpdate` interval for long-lived streams), TLS 1.3 Early Data / 0-RTT (optional when tickets enabled), Record/Fragment max size (`max_send_fragment`), Middlebox Compatibility Mode (`SSL_OP_ENABLE_MIDDLEBOX_COMPAT`).
- **Acceptance Criteria:**
  - *Given* a user selects `TLS 1.3` with `TLS_CHACHA20_POLY1305_SHA256`, curve `X25519`, ALPN `h2`, and SNI `api.lab.local`, *when* the test runs, *then* live telemetry confirms 100% of connections negotiate `TLSv1.3` with `TLS_CHACHA20_POLY1305_SHA256` and ALPN `h2`.
  - *Given* mTLS (`Required`) is enabled with auto-generated `ECDSA P-256` certs, *when* the client presents a valid cert signed by the shared CA, *then* connections succeed; *when* client cert is omitted or signed by a mismatched CA, *then* connections fail cleanly with handshake verification errors surfaced in telemetry.

#### US-2.3: Pre-Flight Configuration Validation & Rejection of Invalid Combinations
- **As an** operator, **I want** immediate, descriptive validation errors whenever I choose incompatible TLS settings, **so that** I don't waste time debugging silent failures at runtime.
- **Requirements:**
  - Validate both in the Web UI (instant feedback) and authoritatively in the Orchestrator/Agents (OpenSSL dry-run context creation before launching workers).
  - Explicitly catch and reject at minimum:
    1. `min_version > max_version`.
    2. `TLS 1.3` enabled (`min_version == max_version == TLS 1.3`) with empty TLS 1.3 `ciphersuites`.
    3. `TLS <= 1.2` enabled with empty `cipher_list` or no cipher compatible with the selected version range.
    4. TLS 1.0/1.1 or legacy ciphers (e.g., RSA kex, SHA1, 3DES) selected while `@SECLEVEL >= 2` blocks them (error message must explain why and suggest lowering `@SECLEVEL` if supported by OpenSSL build).
    5. Certificate key type mismatch against allowed ciphers/sigalgs (e.g., ECDSA-only cert with `kRSA`-only cipherlist, or RSA-1024 cert with `@SECLEVEL=2`).
    6. Client/server disjoint configuration (e.g., client allows only `TLS 1.2`, server allows only `TLS 1.3`, unless explicitly toggled into "Negative / Expected-Failure Test Mode").
    7. mTLS `Required` enabled without a server CA trust store or client certificate/key (unless in Negative Test Mode).
    8. Invalid PEM format or cert/private-key mismatch.
- **Acceptance Criteria:**
  - *Given* `min_version = TLS 1.3`, `max_version = TLS 1.3`, and all TLS 1.3 ciphersuites unchecked, *when* the user clicks Validate or Start, *then* the system rejects the config with an actionable error message and prevents test execution.
  - *Given* an ECDSA-only server certificate and a TLS 1.2 cipherlist restricted to `AES256-GCM-SHA384` (RSA auth only), *when* validated, *then* dry-run OpenSSL context validation detects no shared auth/cipher compatibility and rejects the run with a clear explanation.

---

### Epic 3: Multi-IP (AnyIP) & Million-Connection Scale Engine

#### US-3.1: Virtual Client & Server IP Pool Configuration + Safe AnyIP Lifecycle
- **As an** operator, **I want** to configure large client and server IP pools (CIDRs or ranges) that automatically route over `enp6s18`, **so that** traffic spans millions of unique 4-tuples without manual `ip route` commands.
- **Requirements:**
  - Configurable **Client IP Pool(s)** (CIDR notation, e.g., `192.168.0.0/16` or `172.16.0.0/12`, or start–end range) and **Server IP Pool(s)** (CIDR notation, e.g., `198.18.0.0/16` or single/multiple server IPs) + **Server Port(s)** (single port, list, or range excluding reserved ports).
  - **Subnet Safety Guard:** Reject any virtual client/server CIDR that overlaps the management/LAN subnet (`10.204.138.0/21`), loopback (`127.0.0.0/8`), multicast, or existing host routes, preventing accidental loss of SSH/control-plane connectivity.
  - **Automated AnyIP Route Setup & Cleanup:**
    - On Server VM: `ip route replace local <server_cidr> dev <iface>` and `ip route replace <client_cidr> via 10.204.138.16 dev <iface>`.
    - On Client VM: `ip route replace local <client_cidr> dev <iface>` and `ip route replace <server_cidr> via 10.204.138.54 dev <iface>`.
    - Tag managed routes (e.g., via kernel routing table/protocol ID or tracked manifest) so Stop, Abort, Agent Restart, or "Reset Routes" removes **only** routes created by this tool and leaves system routes untouched.
  - **4-Tuple Distribution Strategy:** Support `Sequential / Round-Robin` (maximizes deterministic unique 4-tuples) and `Random` selection across `(client_ip, client_port, server_ip, server_port)`.
- **Acceptance Criteria:**
  - *Given* Client CIDR `172.20.0.0/16` and Server CIDR `172.21.0.0/16` on `enp6s18`, *when* a test starts, *then* AnyIP local and peer routes are installed on both VMs, TLS handshakes succeed across virtual client/server IPs, and *when* the test stops (or is aborted), *then* those exact routes are cleanly removed.
  - *Given* a user enters `10.204.138.0/24` as a virtual pool, *when* validated, *then* the system rejects the pool because it overlaps the active host management subnet `10.204.138.0/21`.

#### US-3.2: Million-Connection Scale & Resource Hygiene
- **As an** operator, **I want** the engine to sustain millions of unique 4-tuple connections without running out of ports, file descriptors, or memory, **so that** long or high-volume runs complete reliably.
- **Requirements:**
  - **Source Port & `TIME_WAIT` Management:** Explicit client source IP + source port allocation across the virtual client IP pool (using `IP_FREEBIND` / `SO_REUSEADDR` / `SO_REUSEPORT` and/or `SO_LINGER` RST option where appropriate for CPS stress, or spreading across thousands of virtual client IPs so each `(client_ip, server_ip, server_port)` stays well below `TIME_WAIT` exhaustion).
  - **FD & Kernel Tuning Checks:** Agents verify/raise process `RLIMIT_NOFILE` (e.g., `>= 1,048,576` when running high concurrency) and report kernel sysctl readiness (`net.ipv4.ip_local_port_range`, `net.core.somaxconn`, `net.ipv4.tcp_max_syn_backlog`, `nf_conntrack` warnings if conntrack is loaded).
  - **Bounded Memory & Zero Leaks:** Pre-allocate or pool connection structures/buffers; enforce configurable max-concurrent-connections guardrails for 7.7 GiB RAM; guarantee every closed/failed socket and `SSL*` object is freed immediately.
- **Acceptance Criteria:**
  - *Given* a run configured for `1,000,000` total unique 4-tuple TLS connections across `172.20.0.0/16` -> `172.21.0.0/20`, *when* executed to completion, *then* telemetry reports `>= 1,000,000` completed unique 4-tuple connections, zero FD leaks (open FDs return to baseline after run), and RSS memory remains bounded with no monotonic leak across the run.

---

### Epic 4: Load Profiles & Traffic Modes

#### US-4.1: Traffic & Load Modes
- **As an** operator, **I want** to choose between CPS-focused, bulk-throughput-focused, and persistent keep-alive workloads, **so that** I can test handshake capacity, symmetric encryption throughput, and connection table scale independently.
- **Requirements:**
  - **Mode 1 — High CPS (New Connections/sec):** Connect, complete TLS handshake, optionally exchange a small L7 probe (0 bytes to configurable KB), close immediately (`FIN` or configurable fast `RST`/linger for maximum CPS), repeat at target CPS rate or max unthrottled speed.
  - **Mode 2 — High Bulk Throughput (Encrypted Stream):** Establish `N` concurrent TLS connections across the IP pool and pump continuous payload data (`Client->Server`, `Server->Client`, or `Bidirectional`) with configurable buffer/record size (e.g., 1 KB to 64 KB) to maximize Gbps.
  - **Mode 3 — Keep-Alive / Mixed:** Establish connections, send `K` request/response transactions per TLS connection with configurable think-time/delay, then close and open a new 4-tuple (supports testing steady concurrent session count + moderate CPS).
  - **Stop Conditions & Pacing:**
    - Stop after `Duration (seconds)` OR `Total Connections` OR `Total Bytes`, or run continuously until manual Stop.
    - Configurable `Ramp-up` period (e.g., linear ramp over 0–60s), `Target CPS` limit (or unlimited), `Max Concurrent Connections`, and `Worker Threads` (defaulting to vCPU count = 12).
- **Acceptance Criteria:**
  - *Given* High CPS mode with `target_cps = 5000` and `duration = 30s`, *when* executed, *then* measured CPS tracks within ±5% of `5000` (assuming CPU headroom) and stops cleanly at 30s.
  - *Given* Bulk Throughput mode with `concurrency = 128` and `direction = bidirectional`, *when* executed, *then* sustained encrypted TX/RX throughput (Mbps/Gbps) is reported accurately and connections remain open without spurious resets until duration expires.

---

### Epic 5: Web UI Control Plane & Live Telemetry

#### US-5.1: Unified Configuration & Run Control UI
- **As an** operator, **I want** an intuitive Web UI to configure, validate, launch, monitor, and reset tests without SSHing into either VM, **so that** test iterations take seconds.
- **Requirements:**
  - **Dashboard / Topology Bar:** Shows Client VM (`10.204.138.16`), Server VM (`10.204.138.54`), active interface (`enp6s18`), AnyIP route status, and global run state (`IDLE`, `VALIDATING`, `SETTING_UP`, `RUNNING`, `STOPPING`, `ERROR`).
  - **Configuration Tabs/Panels:**
    1. *Network & Scale:* Interface selector, Client CIDR/pool, Server CIDR/pool, Server port(s), 4-tuple distribution mode, route cleanup options.
    2. *TLS Configuration:* Quick presets (`TLS 1.3 Modern`, `TLS 1.2 Strong`, `Legacy Compat`, `mTLS Strict`) + full expandable panel powered by dynamic OpenSSL discovery (versions, TLS 1.2 ciphers, TLS 1.3 ciphersuites, curves, sigalgs, ALPN, SNI, resumption, mTLS/PKI generator & PEM upload, OCSP/extensions, `@SECLEVEL`).
    3. *Load Profile:* Mode (`CPS`, `Bulk Throughput`, `Keep-Alive`), concurrency, target CPS, payload size/direction, requests/conn, ramp-up, stop condition, worker threads.
  - **Action Controls:** `Validate / Pre-flight`, `Start Test`, `Graceful Stop`, `Force Abort`, `Reset / Cleanup Routes`, plus `Save / Load Profile (JSON)`.
- **Acceptance Criteria:**
  - *Given* a valid saved profile, *when* the operator clicks `Start Test`, *then* the UI transitions through `VALIDATING` -> `SETTING_UP` -> `RUNNING` without page reloads, and *when* `Graceful Stop` is clicked, *then* traffic stops, routes are cleaned up, and final summary stats are preserved until `Reset`.

#### US-5.2: Real-Time Telemetry & Diagnostics
- **As an** operator, **I want** live time-series charts and granular error counters during and after a run, **so that** I can immediately verify TLS behavior, spot bottlenecks, and diagnose failures.
- **Requirements:**
  - **1-Second Streaming Telemetry (WebSocket or SSE) + Post-Run Summary:**
    - **Throughput:** TX & RX Mbps / Gbps (both Client and Server perspective).
    - **Connections & CPS:** Attempted CPS, Succeeded CPS, Failed CPS; Active Concurrent Connections, Cumulative Completed Connections, Cumulative Failed Connections, Unique 4-Tuples generated.
    - **Handshake Latency:** Min, p50, p95, p99, Max (ms/us) sampled accurately across workers.
    - **TLS Protocol & Cipher Breakdown:** Live table/bar breakdown of negotiated TLS versions (`TLSv1.3`, `TLSv1.2`, etc.), negotiated cipher suites, session resumption hit rate (%), and ALPN negotiated counts.
    - **Error Classification:** Categorized counts + top error strings (e.g., TCP connect timeout/refused, socket/FD error, TLS handshake alert/version mismatch, cert verification failure, unexpected EOF) with last N diagnostic samples.
    - **VM Health Strip:** Per-VM CPU %, RAM used/available, open FDs, and NIC packet/byte rates during the run.
  - **Export:** Download full run configuration + time-series + summary report as JSON or CSV.
- **Acceptance Criteria:**
  - *Given* a test is `RUNNING`, *when* viewing the Web UI Telemetry dashboard, *then* charts and counters update every 1 second with < 2s end-to-end lag, and negotiated TLS version/cipher counts sum to total completed handshakes.

---

## 6. Non-Functional Requirements

| Category | Requirement |
| :--- | :--- |
| **Performance** | Engine data plane must be compiled/native (or C/Rust OpenSSL bindings) with multi-threaded event-driven I/O across all 12 vCPUs; zero lock contention on hot per-connection paths (thread-local stats aggregated periodically). |
| **Scale & Memory** | Must support `100,000+` concurrent connections and `1,000,000+` total unique 4-tuple connections within the `7.7 GiB` RAM budget per VM (keeping memory usage cleanly under 75% at peak test scale). |
| **Reliability & Cleanup** | Watchdog/heartbeat between Orchestrator and Agents: if Control Plane disconnects unexpectedly or an Agent crashes/restarts, previously installed AnyIP routes must be tracked and recoverable/cleanable via an idempotent cleanup routine. |
| **Observability** | Structured logs on both VMs and Control Plane; clear human-readable OpenSSL error stack messages (`ERR_error_string_n`) surfaced to the UI on handshake failures. |
| **Non-Interference** | Must never bind, kill, or modify ports `2001`, `2002`, `8000`, `8001`, `8002`, `8080`, `30000-31099`, nor alter default routes (`0.0.0.0/0` or `10.204.138.0/21`). |

---

## 7. Edge Cases, Trade-Offs & Open Product Questions

### 7.1 Key Edge Cases to Handle
1. **OpenSSL 3.0.13 Default Security Level (`@SECLEVEL=2`):** Ubuntu 24.04 disables TLS 1.0/1.1 and <2048-bit RSA/SHA-1 ciphers at default security level 2, and disables some legacy algorithms (e.g., SSLv3, RC4, export ciphers) at compile time. The dynamic discovery engine must report *both* compiled ciphers and `@SECLEVEL` requirements so users aren't confused when TLS 1.0/1.1 fails unless `@SECLEVEL=0` (or `1`) is selected.
2. **Ephemeral Port Exhaustion & `TIME_WAIT`:** Generating millions of connections from a *single* client IP to a *single* `(server_ip, server_port)` will hit the ~28k–60k ephemeral port limit within seconds. The product must warn users when `unique_client_ips * unique_server_ips * unique_server_ports` is too small for the requested CPS/duration, and either spread across the CIDR pool or offer an explicit `SO_LINGER(0)` / fast-close option (with tradeoff warning) for single-IP CPS stress.
3. **Asymmetric Client/Server Stop Timing:** If the Server stops while the Client still has in-flight handshakes, telemetry will show artificial trailing connection-refused errors. Orchestrator must stop the Client first, wait for drain (with timeout), then stop the Server.
4. **Interface Name Mismatch (`eth0` vs `enp6s18`):** Users accustomed to `eth0` must seamlessly get `enp6s18` without failing validation, while still allowing selection of another active NIC if added later.
5. **Memory Spike from Large Session Caches or Per-Connection Buffers:** Keep-alive/bulk modes with 100k concurrent connections and 64 KB buffers each would consume >6 GiB per side. Buffer sizes and TLS read-ahead/release-buffers (`SSL_MODE_RELEASE_BUFFERS`) should be tuned and validated against available RAM in pre-flight.

### 7.2 Open Questions / Decisions for Engineering Alignment
1. **Control Plane Hosting Location:** Should the Web UI & Orchestrator run on the Build Host (`10.204.138.47`, port `9100`) or on the Server VM (`10.204.138.54`, unused port `9100`)? *PM Recommendation:* Default to running the Web UI/Orchestrator on `10.204.138.47` (or optionally deployable on `10.204.138.54` on port `9100`) so the Server VM's 12 vCPUs / 7.7 GiB RAM remain 100% dedicated to TLS traffic generation.
2. **Client-Side Source IP Binding Method:** Should the Client Engine bind explicit `(client_ip, port=0)` per socket (relying on kernel ephemeral allocation per IP) or manage an internal port allocator / `IP_BIND_ADDRESS_NO_PORT` + `connect()`? *PM Recommendation:* Leave exact socket binding strategy to Architect/Coder as long as it achieves >1M unique 4-tuples cleanly across multi-IP pools without port collisions.
3. **Negative Testing Toggle:** Should intentionally mismatched client/server TLS configs be blocked by default with an "Allow Mismatch (Negative Test Mode)" override checkbox? *PM Recommendation:* Yes — block accidental mismatches by default, allow explicit override for negative/error-handling tests.

---

## 8. Suggested Milestones & Priority

| Milestone | Scope | Priority |
| :--- | :--- | :--- |
| **M1: Core Engines & Dynamic TLS Discovery** | Client & Server TLS engines using OpenSSL 3.0.13, dynamic capability discovery, full TLS 1.0–1.3 config & validation, ephemeral PKI generator, CLI/agent API on unused ports (`9101`). | **P0 (Must Have)** |
| **M2: AnyIP Multi-IP & High-Scale Data Plane** | Automated AnyIP route setup/cleanup on `enp6s18` with subnet safety guards, multi-IP 4-tuple spreading, FD/socket tuning, CPS + Bulk + Keep-Alive modes, 1M+ unique 4-tuple verification. | **P0 (Must Have)** |
| **M3: Web UI Control Plane & Live Telemetry** | Web UI (`9100`), interface smart-default (`eth0` -> `enp6s18`), full TLS matrix & validator UI, live 1s charts (CPS, Gbps, latency, cipher breakdown, VM health), JSON/CSV export. | **P0 (Must Have)** |
| **M4: Advanced TLS & Operational Polish** | OCSP stapling mock/verification, TLS 1.3 `KeyUpdate`, custom PEM upload manager, saved profile presets, negative-test mode override, crash-recovery route reaper. | **P1 (Should Have)** |

---

## 9. Two-VM Verification & Acceptance Plan (`enp6s18`)

All release-candidate verification must be executed on the real two-VM testbed (`10.204.138.16` <-> `10.204.138.54` over `enp6s18`):

1. **Port Non-Interference & Smart Interface Check:**
   - Verify pre-existing listeners on `2001`, `2002`, `8000`, `8001`, `8002`, `8080`, `30000-31099` remain untouched before, during, and after tests.
   - Verify requesting `eth0` maps cleanly to `enp6s18` and selecting disconnected `enp6s19` is blocked.
2. **Dynamic Discovery & Validation Matrix:**
   - Verify UI lists live OpenSSL 3.0.13 ciphers, TLS 1.3 ciphersuites, groups, and sigalgs.
   - Execute negative validation tests (invalid version range, empty TLS 1.3 ciphersuites, `@SECLEVEL` conflict, cert/cipher mismatch, subnet overlap with `10.204.138.0/21`, occupied server port `8080`) and confirm all are rejected pre-flight.
3. **TLS Feature Verification:**
   - Run passes covering: TLS 1.3 (`AES_128_GCM`, `CHACHA20_POLY1305`), TLS 1.2 (`ECDHE-ECDSA`, `ECDHE-RSA`), TLS 1.0/1.1 (with `@SECLEVEL=0` or `1` if enabled), mTLS (valid vs missing/invalid client cert), ALPN (`h2` + `http/1.1`), SNI (fixed + templated), and Session Resumption (Tickets & Session IDs showing >0% resumption hits).
4. **Million-Connection Multi-IP Scale Test:**
   - Configure virtual pools (e.g., Client `172.20.0.0/16`, Server `172.21.0.0/16`, `enp6s18`), run `>= 1,000,000` unique 4-tuple TLS connections, and confirm:
     - Successful completion without port or FD exhaustion.
     - Telemetry reflects ~1M+ unique 4-tuples, accurate CPS, latency percentiles, and cipher breakdown.
     - After stop (and after simulated force-abort), all AnyIP routes are cleanly removed and host SSH/LAN connectivity over `10.204.138.0/21` remains uninterrupted.
5. **Bulk Throughput Test:**
   - Run bidirectional encrypted stream mode across multi-IP concurrent connections; verify multi-Gbps encrypted throughput scaling across 12 vCPUs and stable RAM/FD usage.
