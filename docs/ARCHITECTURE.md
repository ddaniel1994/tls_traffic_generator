# System Architecture: High-Throughput Multi-IP TLS Traffic Generator

**Project Path:** `/root/teamwork_projects/tls_traffic_generator`  
**Document Status:** Architecture Baseline v1.0  
**Target Environment:**
- **Build & Control Host:** `10.204.138.47` (Ubuntu 24.04.5 LTS `x86_64`, `g++ 13.3.0`, OpenSSL `3.0.13`, Python `3.12.3` with `fastapi`, `uvicorn`, `aiohttp`, `uvloop`, `sse-starlette`, `websockets`)
- **Client VM:** `10.204.138.16` (Ubuntu 24.04.4 LTS `x86_64`, 12 vCPUs, 7.7 GiB RAM, kernel `7.0.0-28-generic`, OpenSSL `3.0.13` runtime, active NIC `enp6s18`)
- **Server VM:** `10.204.138.54` (Ubuntu 24.04.4 LTS `x86_64`, 12 vCPUs, 7.7 GiB RAM, kernel `7.0.0-28-generic`, OpenSSL `3.0.13` runtime, active NIC `enp6s18`)

---

## 1. Context, Verified Environment Constraints & Design Principles

### 1.1 Empirically Verified Environment Findings
Before selecting the technology stack, the build/control environment was inspected directly:
1. **Airgapped / Restricted Crate & Package Access:** `https://crates.io` returns HTTP `403`, and the local Cargo cache (`/root/.cargo/registry/cache`) lacks `openssl`, `openssl-sys`, `tokio-openssl`, `hyper`, and `axum`. Relying on Rust without `openssl-sys` would require writing brittle manual FFI shims around C macros and inline functions in `<openssl/ssl.h>`.
2. **Native C++20 + OpenSSL 3.0.13 Headers:** `g++ 13.3.0` and full OpenSSL `3.0.13` development headers (`/usr/include/openssl/ssl.h`, `conf.h`, `ocsp.h`, `err.h`, `ec.h`) and shared libraries (`libssl.so.3`, `libcrypto.so.3`) are installed locally, compiled with `-DOPENSSL_TLS_SECURITY_LEVEL=2` (Ubuntu 24.04 default `@SECLEVEL=2`).
3. **Python Async Control Plane Libraries:** On the build/control host (`10.204.138.47`), Python `3.12.3` includes `fastapi`, `uvicorn`, `uvloop`, `aiohttp`, `sse-starlette`, `websockets`, and `pyOpenSSL`/`cryptography`. Meanwhile, the Client and Server VMs require **zero third-party pip packages** if the VM agent uses pure Python `3.12` stdlib alongside a compiled C++20 data-plane binary.
4. **Reserved VM Ports (Strict Non-Interference):** Existing services occupy ports `2001`, `2002`, `8000`, `8001`, `8002`, `8080`, and `30000–31099`. Our architecture assigns:
   - `9100` (Control Host `10.204.138.47`): Central Orchestrator + Web UI
   - `9101` (Client VM `10.204.138.16` & Server VM `10.204.138.54`): VM Control Agents
   - `443` or `8443` (default TLS data ports; configurable with pre-flight conflict guard blocking any bound/reserved port)
5. **Network & Kernel Baseline:**
   - Primary data NIC is `enp6s18` (`10.204.138.16/21` <-> `10.204.138.54/21`). `eth0` does not exist; `enp6s19`/`ut-000` is `DOWN`.
   - `net.ipv4.ip_local_port_range = 32768 60999` (naturally disjoint from `2001`, `2002`, `8000–8002`, `8080`, `30000–31099`), `net.core.somaxconn = 4096`, `net.ipv4.tcp_max_syn_backlog = 4096`, `net.ipv4.tcp_tw_reuse = 2`.
   - `nf_conntrack` kernel module is loaded on the host/VM baseline — agents must inspect conntrack table limits (`nf_conntrack_max` vs requested concurrency/CPS) and surface warnings in pre-flight if conntrack pressure is possible.

### 1.2 Architectural Principles
1. **Split Control Plane from Data Plane:** Keep the hot TLS/socket loop in a dedicated native **C++20 + `epoll` + OpenSSL 3.0.13** binary (`tlsgen-engine`), supervised by a crash-isolated **Python 3.12 stdlib** daemon (`tlsgen-agent`) on each VM. If an engine run crashes or aborts, the agent survives, immediately reaps AnyIP routes, and reports clean diagnostics.
2. **Zero External Runtime Dependencies on VMs & Browser:** `tlsgen-engine` compiles with `-static-libstdc++ -static-libgcc` and dynamically links only standard Ubuntu 24.04 system libraries (`libc`, `libpthread`, `libssl.so.3`, `libcrypto.so.3`). `tlsgen-agent` uses Python 3.12 stdlib only. The Web UI uses zero-build Vanilla ES2022 + HTML5 Canvas (no CDN, no `npm`).
3. **Shared-Nothing Worker Threads:** One `epoll` loop per vCPU (`12` default), each owning its own `SSL_CTX*`, connection slab, 4-tuple slice, and cache-aligned telemetry counters. Zero locks on the connection hot path.
4. **Authoritative Dry-Run Validation:** Never guess OpenSSL behavior in UI-only rules; validate configs by instantiating real OpenSSL `SSL_CTX` objects and performing an in-memory `BIO_new_bio_pair` TLS handshake before launching any network workers.

---

## 2. System Topology & Component Architecture

```mermaid
flowchart LR
    Browser["Operator Browser"] -->|"HTTP/REST + SSE (:9100)"| Orch["Orchestrator & Web UI<br/>(10.204.138.47:9100)<br/>FastAPI + Uvicorn + Static SPA"]
    Orch -->|"HTTP/JSON (:9101)"| CAgent["Client VM Agent<br/>(10.204.138.16:9101)<br/>Python 3.12 stdlib"]
    Orch -->|"HTTP/JSON (:9101)"| SAgent["Server VM Agent<br/>(10.204.138.54:9101)<br/>Python 3.12 stdlib"]
    CAgent -->|"Subprocess + NDJSON stdout + SIGTERM"| CEng["tlsgen-engine --mode client<br/>(C++20 / 12 epoll workers / OpenSSL 3.0.13)"]
    SAgent -->|"Subprocess + NDJSON stdout + SIGTERM"| SEng["tlsgen-engine --mode server<br/>(C++20 / 12 epoll workers / OpenSSL 3.0.13)"]
    CEng <-->|"AnyIP Virtual Pools over enp6s18<br/>(1M+ unique 4-tuples, TLS 1.0-1.3)"| SEng
```

### 2.1 Component Responsibilities

| Component | Host | Port | Tech Stack | Core Responsibilities |
| :--- | :--- | :--- | :--- | :--- |
| **`tlsgen-engine`** | Both VMs (`10.204.138.16`, `10.204.138.54`) | N/A (managed binary) | C++20, Linux `epoll`, OpenSSL `3.0.13` (`libssl.so.3`, `libcrypto.so.3`) | High-throughput Client & Server TLS engines; `--capabilities` OpenSSL runtime discovery; `--validate` dry-run `BIO_pair` validator; `--gen-pki` ephemeral CA/cert/OCSP generator; 1s NDJSON telemetry stream. |
| **`tlsgen-agent`** | Both VMs (`10.204.138.16`, `10.204.138.54`) | `:9101` | Python 3.12 stdlib (`ThreadingHTTPServer`, `ipaddress`, `subprocess`) | HTTP/JSON control API; NIC discovery & `eth0 -> enp6s18` resolution; port conflict checks (`ss` / `/proc/net/tcp`); AnyIP `proto 199` route setup/cleanup & startup orphan reaper; `RLIMIT_NOFILE` & `/proc` VM health telemetry; `tlsgen-engine` supervisor. |
| **`tlsgen-orchestrator` & Web UI** | Control Host (`10.204.138.47`) | `:9100` | Python 3.12 (`FastAPI`, `uvicorn`, `aiohttp`, `uvloop`) + Vanilla ES2022/HTML5/Canvas | Cross-VM capability intersection; global state machine (`IDLE -> VALIDATING -> SETTING_UP -> RUNNING -> STOPPING`); ordered start (Server ready before Client starts) & ordered stop (Client drains before Server stops); SSE telemetry fan-out; run history + JSON/CSV export; single-page Web UI. |

---

## 3. High-Throughput Data Plane Engine (`tlsgen-engine`)

### 3.1 Binary CLI & Execution Modes
A single compiled binary `/opt/tlsgen/bin/tlsgen-engine` supports four deterministic commands:
1. `tlsgen-engine --capabilities` -> Emits JSON listing runtime-probed OpenSSL 3.0.13 protocols, TLS 1.0–1.2 cipher suites (with required `@SECLEVEL`), TLS 1.3 ciphersuites, groups/curves, signature algorithms, and provider/build info.
2. `tlsgen-engine --validate --config <path.json>` -> Validates config syntax, builds OpenSSL `SSL_CTX`, checks cert/key compatibility, optionally runs in-memory `BIO_new_bio_pair` client+server handshake, exits `0` on success or `2` with structured JSON diagnostics.
3. `tlsgen-engine --gen-pki --config <path.json>` -> Generates ephemeral CA + Server cert/key + optional Client cert/key + optional DER-encoded `OCSP_RESPONSE` staple using `EVP_PKEY` (`RSA-2048`, `RSA-4096`, `ECDSA-P256`, `ECDSA-P384`, `Ed25519`) with SANs covering configured server IPs/CIDRs and SNI patterns.
4. `tlsgen-engine --run --role <client|server> --config <path.json>` -> Raises `RLIMIT_NOFILE`, spawns `W` worker threads, runs `epoll` data plane, writes 1-line NDJSON telemetry snapshots to `stdout` every `1000 ms`, handles `SIGTERM`/`SIGINT` for graceful drain and `SIGUSR1` for immediate abort.

### 3.2 Shared-Nothing Multi-Core Threading Model
- **Worker Count:** Defaults to `12` (matching 12 vCPUs). Each worker thread `w in [0, W)` initializes:
  - **Dedicated `epoll_fd`:** `epoll_create1(EPOLL_CLOEXEC)` with edge-triggered (`EPOLLET`) or level-triggered (`EPOLLIN | EPOLLOUT | EPOLLRDHUP`) registration. Level-triggered with dynamic `EPOLLOUT` toggling is simpler and immune to missed-read edge bugs under OpenSSL `SSL_WANT_READ`/`SSL_WANT_WRITE` state transitions, while still handling `100k+` FDs efficiently via `epoll_wait(..., maxevents=1024, timeout_ms=5)`.
  - **Dedicated `SSL_CTX*` per Worker:**
    - Avoids OpenSSL internal `SSL_CTX` lock contention on reference counts, session ID cache locks, and ticket key locks across 12 cores.
    - **Cross-Worker Stateless Ticket Sharing:** When `session_resumption` uses `tickets` or `both`, all server workers configure an identical 80-byte deterministic ticket key via `SSL_CTX_set_tlsext_ticket_key_evp_cb` (key derived from run-scoped random seed in config). Thus, any server worker `j` can decrypt TLS 1.2 RFC 5077 tickets or TLS 1.3 PSK tickets issued by worker `i` with **zero mutex contention**.
    - **Per-Worker Stateful Session ID Cache:** Uses `SSL_SESS_CACHE_SERVER | SSL_SESS_CACHE_NO_INTERNAL_LOOKUP`? No—keep OpenSSL internal per-`SSL_CTX` cache enabled per worker (`SSL_SESS_CACHE_SERVER`) with bounded `SSL_CTX_sess_set_cache_size(ctx, max_sessions_per_worker)` so memory cannot grow unbounded.
  - **Pre-Allocated Connection Pool & Memory Hygiene:**
    - `SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS)` is enabled by default (cuts idle `SSL*` buffer footprint from ~34 KB to ~4–6 KB, enabling `100,000` concurrent connections in `< 1.0 GiB` out of `7.7 GiB` VM RAM).
    - Connections use a pre-allocated slot array (`ConnSlot` indexed by `fd` or slot ID stored in `epoll_event.data.u64`, with generation tag to prevent ABA stale-event bugs).
    - **RAII Cleanup Invariant:** Every socket close path transitions through a single `close_connection(slot, reason)` routine that calls `SSL_free(slot.ssl)` (if non-null) and `::close(slot.fd)` exactly once, guaranteeing zero FD or `SSL*` leaks.

### 3.3 Server Socket & Multi-IP Acceptance Strategy
To accept connections across arbitrary virtual Server IP pools (from `/32` up to `/16` = 65,536 IPs) **without** opening 65,536 sockets per worker and **without** interfering with reserved VM ports:
1. **AnyIP Local Route:** Agent installs `ip route replace local <server_cidr> dev <iface> proto 199`. Linux kernel delivers packets addressed to *any* IP in `<server_cidr>` locally.
2. **Dual Binding Strategy:**
   - **Small Explicit Pool (`|server_ips| * |server_ports| <= 256`):** Each of the `W` workers binds `(server_ip, port)` directly using `IP_FREEBIND` + `SO_REUSEADDR` + `SO_REUSEPORT`.
   - **Large CIDR Pool (`|server_ips| * |server_ports| > 256`):** Each of the `W` workers binds `0.0.0.0:<port>` with `IP_FREEBIND` + `SO_REUSEADDR` + `SO_REUSEPORT` + `SO_BINDTODEVICE` (`enp6s18`). Immediately after `accept4(..., SOCK_NONBLOCK | SOCK_CLOEXEC)`, the worker checks `getsockname(client_fd)` against the parsed `server_cidr` bitmask (`(ntohl(dst_ip) & mask) == net`). Any stray connection arriving on the VM management IP (`10.204.138.54`) is immediately reset (`SO_LINGER(0)` + `close()`), isolating management IP traffic completely.
3. **Kernel Accept Scaling:** `SO_REUSEPORT` lets the Linux kernel hash incoming 4-tuples directly across all `12` worker listen sockets, eliminating `accept()` thundering-herd contention. `listen(fd, 4096)` (capped at `somaxconn`) + `TCP_DEFER_ACCEPT` (optional in Bulk mode; disabled in pure CPS 0-byte handshake mode so zero-payload handshakes complete immediately).

### 3.4 Client 4-Tuple Generation & Million-Connection Scale
To generate `>= 1,000,000` unique `(src_ip, src_port, dst_ip, dst_port)` 4-tuples without ephemeral port exhaustion or `TIME_WAIT` collisions:
1. **AnyIP Client Route:** Agent installs `ip route replace local <client_cidr> dev <iface> proto 199`.
2. **Disjoint Worker IP/Tuple Partitioning:**
   - Suppose Client pool has `C` usable IPs (`N_c`), Server pool has `S` usable IPs (`N_s`), and Server ports has `P` ports (`N_p`).
   - Worker `w` generates tuples at global index `idx = w, w + W, w + 2W, ...`.
   - **Sequential / Round-Robin Mapping (Maximizes 4-Tuple Spread & `TIME_WAIT` Distance):**
     - `client_ip = C[idx % N_c]`
     - `server_ip = S[(idx / N_c) % N_s]`
     - `server_port = P[(idx / (N_c * N_s)) % N_p]`
     - Because `client_ip` rotates fastest on every connection, consecutive connections from the same `(client_ip, server_ip, server_port)` are separated by `N_c * N_s * N_p` connections! For example, `/20` client (`4,096` IPs) × `/24` server (`256` IPs) = `1,048,576` unique IP pairs before *any* `(client_ip, server_ip, server_port)` triplet repeats even once.
   - **Random Mapping:** Uses a fast 64-bit bijective Feistel/SplitMix permutation over `[0, N_c * N_s * N_p)` per worker epoch so distribution looks pseudo-random while preserving full coverage without hot-spotting.
3. **Source Socket Binding (`IP_FREEBIND` + `IP_BIND_ADDRESS_NO_PORT`):**
   - On each outbound socket:
     1. `setsockopt(fd, SOL_IP, IP_FREEBIND, &one, sizeof(one))`
     2. `setsockopt(fd, SOL_IP, IP_BIND_ADDRESS_NO_PORT, &one, sizeof(one))` (Linux kernel defers ephemeral port selection until `connect()`, allowing the kernel to select a free port from `net.ipv4.ip_local_port_range` (`32768–60999`) scoped to the full 4-tuple rather than locking out the port across all destinations).
     3. `bind(fd, src_ip, port=0)`
     4. `connect(fd, dst_ip, dst_port)` (non-blocking `EINPROGRESS`, monitored for `EPOLLOUT` -> `getsockopt(SO_ERROR)`).
   - Note that `32768–60999` is completely outside reserved ports `2001, 2002, 8000–8002, 8080, 30000–31099`.
4. **`TIME_WAIT` & Fast-Close Modes:**
   - `graceful_fin` (Default): Calls `SSL_shutdown()`, waits briefly or sends close_notify + `FIN`. Clean RFC behavior; safe for 1M+ connections whenever `N_c * N_s * N_p * 28,000 > target_cps * 60`.
   - `fast_rst` (Optional CPS Stress Mode): After TLS handshake and configured payload exchange complete, sets `struct linger{1, 0}` before `close(fd)` so the kernel sends `RST` and bypasses `TIME_WAIT` completely (useful when testing with tiny `/32` IP pools at high CPS). Pre-flight validation explicitly warns if a user picks a tiny IP pool with high CPS and `graceful_fin`.

### 3.5 Load Profiles & Pacing Engine
1. **Mode 1 — `cps` (Handshake Stress):**
   - Token-bucket pacer per worker (`worker_target_cps = global_target_cps / W`, `0` = unthrottled up to `max_concurrent`).
   - Supports linear `ramp_up_sec` (`current_rate = target * min(1.0, elapsed / ramp_up_sec)`).
   - Lifecycle: TCP Connect -> TLS Handshake -> optional small probe (`payload_bytes`, e.g., `0` or `64` bytes echo) -> Close -> immediately launch next connection until `duration_sec` or `total_connections` reached.
2. **Mode 2 — `bulk` (Encrypted Throughput):**
   - Maintains `max_concurrent` active TLS connections across workers.
   - Pumps continuous chunks (`io_chunk_bytes`, `1024..65536`) in configured direction: `client_to_server`, `server_to_client`, or `bidirectional` using pre-allocated shared immutable/scratch per-worker buffers (zero per-write heap allocation).
   - Optional TLS 1.3 `KeyUpdate` trigger every `key_update_bytes` or `key_update_sec` via `SSL_key_update(ssl, SSL_KEY_UPDATE_REQUESTED)`.
3. **Mode 3 — `keepalive` (Mixed Transactions):**
   - Establishes `max_concurrent` connections, executes `requests_per_conn` request/response cycles (`request_bytes` / `response_bytes`) with optional `think_time_ms` (via per-worker min-heap timer wheel), then closes and rotates to a fresh 4-tuple.

### 3.6 Lock-Free Telemetry & Latency Histograms
- Each worker updates **thread-local** `alignas(64) WorkerCounters` (zero atomics or relaxed atomic stores read by a dedicated 1-second reporter thread):
  - `attempts`, `tcp_connected`, `tls_handshakes_ok`, `tls_handshakes_err`, `resumed_sessions`, `active_conns`, `bytes_tx`, `bytes_rx`.
  - Fixed-size open-addressed / pre-populated flat map per worker for:
    - `by_tls_version` (`TLSv1`, `TLSv1.1`, `TLSv1.2`, `TLSv1.3`)
    - `by_cipher` (top negotiated cipher names indexed by `SSL_CIPHER_get_id`)
    - `by_alpn` (negotiated ALPN strings)
    - `errors_by_category` (`tcp_timeout`, `tcp_refused`, `tcp_reset`, `socket_fd`, `tls_alert`, `tls_version_cipher`, `cert_verify`, `eof_unexpected`, `other`) + ring buffer of last `10` human-readable OpenSSL error strings (`ERR_error_string_n`) per worker.
  - **Exact Merged Percentiles (`p50`, `p95`, `p99`, `min`, `max`):** Fixed logarithmic bucket histogram (`64` base-2 scales × `4` linear sub-buckets = `256` `uint64_t` counters = `2 KB` per worker, covering `1 us` to `~68 s` with `< 12.5%` bucket width). The reporter thread sums the 12 worker histograms in `< 10 us` every second to compute `p50`, `p95`, `p99`.
- **Unique 4-Tuple Accounting:** Because workers generate disjoint indices `(idx % W == w)` across `client_ips × server_ips × server_ports` and unique per-tuple ephemeral ports are tracked or bounded within the non-repeating window, total unique 4-tuples is reported accurately (`min(completed_or_attempted_unique, tuple_space)` with wrap detection counter if `4-tuple space` wraps).

---

## 4. Complete OpenSSL 3.0.13 Integration, Dynamic Discovery & Pre-Flight Validation

### 4.1 Runtime Capability Discovery (`--capabilities`)
Executed directly via C++ against `libssl.so.3` / `libcrypto.so.3` on each VM:
1. **Cipher Suites & Required `@SECLEVEL`:**
   - Creates a discovery `SSL_CTX*` with `TLS_method()`, `SSL_CTX_set_security_level(ctx, 0)`, `SSL_CTX_set_min_proto_version(ctx, 0)`, `SSL_CTX_set_max_proto_version(ctx, 0)`, `SSL_CTX_set_cipher_list(ctx, "ALL:COMPLEMENTOFALL:@SECLEVEL=0")`, and all TLS 1.3 ciphersuites via `SSL_CTX_set_ciphersuites`.
   - Iterates `SSL_CTX_get_ciphers(ctx)` extracting `SSL_CIPHER_get_name`, `SSL_CIPHER_standard_name`, `SSL_CIPHER_get_version`, `SSL_CIPHER_get_bits`, `SSL_CIPHER_get_kx_nid`, `SSL_CIPHER_get_auth_nid`.
   - For each cipher, probes `SSL_CTX_set_security_level(probe, lvl)` (`lvl = 5..0`) + `SSL_CTX_set_cipher_list(probe, name)` to attach the exact `min_seclevel` required on that host.
2. **Supported Groups / Curves:**
   - Queries `EC_get_builtin_curves` + standard TLS 1.3/1.2 named groups (`X25519`, `X448`, `secp256r1`, `secp384r1`, `secp521r1`, `secp256k1`, `ffdhe2048`, `ffdhe3072`, `ffdhe4096`, `ffdhe6144`, `ffdhe8192`) and verifies each via `SSL_CTX_set1_groups_list(probe, name) == 1`.
3. **Supported Signature Algorithms:**
   - Probes candidate OpenSSL 3.0.13 sigalgs (`ECDSA+SHA256`, `ECDSA+SHA384`, `ECDSA+SHA512`, `RSA-PSS+SHA256`, `RSA-PSS+SHA384`, `RSA-PSS+SHA512`, `RSA+SHA256`, `RSA+SHA384`, `RSA+SHA512`, `Ed25519`, `Ed448`, `RSA+SHA1`, `ECDSA+SHA1`) via `SSL_CTX_set1_sigalgs_list(probe, sigalg) == 1` across `seclevel` `0` and `2`.
4. **Protocol Versions & Default Policy:**
   - Reports support for `TLSv1`, `TLSv1.1`, `TLSv1.2`, `TLSv1.3` both at compiled level (`@SECLEVEL=0`) and Ubuntu default (`@SECLEVEL=2`), explicitly noting why `TLSv1`/`TLSv1.1` require `@SECLEVEL=0` (or `1`).

### 4.2 Full TLS Options Mapping
Every parameter in `tls_config` maps directly to verified OpenSSL `3.0.13` C APIs:

| Configuration Field | OpenSSL 3.0.13 API / Flag |
| :--- | :--- |
| `min_version`, `max_version` | `SSL_CTX_set_min_proto_version`, `SSL_CTX_set_max_proto_version` (`TLS1_VERSION`..`TLS1_3_VERSION`) |
| `seclevel` (`0..5`) | `SSL_CTX_set_security_level(ctx, seclevel)` |
| `cipher_list` (TLS <= 1.2) | `SSL_CTX_set_cipher_list(ctx, cipher_list)` |
| `ciphersuites` (TLS 1.3) | `SSL_CTX_set_ciphersuites(ctx, ciphersuites)` |
| `server_cipher_preference` | `SSL_OP_CIPHER_SERVER_PREFERENCE` |
| `groups` | `SSL_CTX_set1_groups_list(ctx, groups_colon_sep)` |
| `sigalgs`, `client_sigalgs` | `SSL_CTX_set1_sigalgs_list`, `SSL_CTX_set1_client_sigalgs_list` |
| `sni` (`none`, `fixed`, `templated`, `list`) | `SSL_set_tlsext_host_name(ssl, host)` + server SNI inspection callback `SSL_CTX_set_tlsext_servername_callback` |
| `alpn` (`protos[]`, `enforce_match`) | Client: `SSL_CTX_set_alpn_protos`; Server: `SSL_CTX_set_alpn_select_cb` (returns `SSL_TLSEXT_ERR_ALERT_FATAL` if `enforce_match` & no overlap) |
| `resumption` (`none`, `session_id`, `tickets`, `both`) | `SSL_CTX_set_session_cache_mode`, `SSL_OP_NO_TICKET`, `SSL_CTX_set_num_tickets`, shared deterministic ticket key callback |
| `mtls_verify` (`none`, `optional`, `required`), `verify_hostname`, `verify_depth` | `SSL_CTX_set_verify` (`SSL_VERIFY_NONE` / `SSL_VERIFY_PEER` / `SSL_VERIFY_PEER\|SSL_VERIFY_FAIL_IF_NO_PEER_CERT`), `SSL_set1_host`, `SSL_CTX_set_verify_depth` |
| `ocsp_stapling` (`server_staple`, `client_require_staple`) | Server: `SSL_CTX_set_tlsext_status_cb` serving DER `OCSP_RESPONSE`; Client: `SSL_set_tlsext_status_type(..., TLSEXT_STATUSTYPE_ocsp)` + `OCSP_basic_verify` |
| `extended_master_secret` | Clear/set `SSL_OP_NO_EXTENDED_MASTER_SECRET` |
| `encrypt_then_mac` | Clear/set `SSL_OP_NO_ENCRYPT_THEN_MAC` |
| `middlebox_compat` | Set/clear `SSL_OP_ENABLE_MIDDLEBOX_COMPAT` |
| `allow_renegotiation` | `SSL_OP_ALLOW_CLIENT_RENEGOTIATION` (TLS <= 1.2) |
| `key_update_bytes` / `key_update_sec` | `SSL_key_update(ssl, SSL_KEY_UPDATE_REQUESTED)` (TLS 1.3) |
| `early_data` (0-RTT) | `SSL_CTX_set_max_early_data` + `SSL_write_early_data` / `SSL_read_early_data` |
| `max_send_fragment` (`512..16384`) | `SSL_CTX_set_max_send_fragment(ctx, bytes)` |
| `ssl_conf_cmds[]` (Raw passthrough) | `SSL_CONF_CTX_new()`, `SSL_CONF_CTX_set_ssl_ctx()`, `SSL_CONF_cmd(cctx, cmd, val)` |

### 4.3 Multi-Layer Pre-Flight Validation & Dry-Run Handshake
Validation runs in **three stages** before any routes or sockets are created:
1. **Schema & Structural Checks (Orchestrator + UI):**
   - `min_version <= max_version`.
   - Interface is `UP` (and `eth0` auto-mapped to `enp6s18` when `eth0` absent).
   - Server ports do not overlap reserved ports (`2001, 2002, 8000, 8001, 8002, 8080, 30000–31099`) or bound sockets returned by Agent `/ports/listening`.
   - Virtual CIDRs pass Subnet Safety Guard (no overlap with `10.204.138.0/21`, host NIC subnets, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, or each other).
   - Estimated memory (`concurrency * per_conn_kb`) <= `75%` of VM available RAM.
   - 4-tuple space sufficiency check against requested `total_connections` / `target_cps * 60` (warns or requires `fast_rst` / larger CIDR if insufficient).
2. **Per-VM OpenSSL Context Validation (Both VM Agents -> `tlsgen-engine --validate`):**
   - Instantiates `SSL_CTX` with exact client/server config.
   - Checks PEM parsing, cert/key pair match (`SSL_CTX_check_private_key`), CA trust store validity, non-empty TLS 1.3 `ciphersuites` when TLS 1.3 is enabled, non-empty TLS <= 1.2 `SSL_CTX_get_ciphers` when TLS <= 1.2 is enabled.
   - Explicitly detects `@SECLEVEL` rejections (e.g., if `TLSv1` or `TLSv1.1` or `<2048`-bit RSA is configured with `seclevel >= 2`, returns an actionable error recommending `@SECLEVEL=0` or `1`).
3. **In-Memory `BIO_pair` Dry-Run Handshake (Orchestrator / Engine):**
   - Runs a real OpenSSL `BIO_new_bio_pair` TLS handshake between the Client `SSL_CTX` and Server `SSL_CTX`!
   - Catches subtle cross-side incompatibilities: ECDSA cert with `kRSA`-only cipherlist, disjoint TLS versions, disjoint sigalgs/groups, mTLS `required` missing client cert or mismatched CA, or strict ALPN mismatch.
   - **Negative Test Override:** If `allow_mismatch_negative_test == true`, cross-side handshake incompatibilities are downgraded from hard `BLOCK` to `WARNING` so operators can intentionally test handshake alerts and error telemetry!

---

## 5. AnyIP Network Manager & Operational Safety (`tlsgen-agent`)

### 5.1 Interface Smart-Defaulting (`eth0` -> `enp6s18`)
- `GET /interfaces` runs `ip -j addr show` and `ip -j route show default`.
- Resolution algorithm when profile specifies `interface`:
  1. If `interface` exists and `operstate == "UP"`, use it.
  2. If `interface == "eth0"` (or empty/`"auto"`) and `eth0` does not exist, select the interface carrying the default route or first non-loopback `UP` interface with a global IPv4 address (`enp6s18`), returning `{"requested_interface": "eth0", "resolved_interface": "enp6s18", "auto_mapped": true}`.
  3. If resolved interface is `DOWN` (e.g., `enp6s19`, `ut-000`), reject run start with HTTP `400`.

### 5.2 Subnet Safety Guard & Route Isolation (`proto 199`)
- **Protected Subnets:** Collected dynamically at validation time from all active host interfaces (`10.204.138.0/21`, `docker0` `172.17.0.0/16`, `lo` `127.0.0.0/8`), default gateway routes, plus link-local (`169.254.0.0/16`), multicast (`224.0.0.0/4`), and `0.0.0.0/8`.
- **Route Installation (Atomic & Idempotent):**
  - Server VM installs:
    - `ip route replace local <server_cidr> dev <iface> proto 199`
    - `ip route replace <client_cidr> via 10.204.138.16 dev <iface> proto 199`
  - Client VM installs:
    - `ip route replace local <client_cidr> dev <iface> proto 199`
    - `ip route replace <server_cidr> via 10.204.138.54 dev <iface> proto 199`
  - Every installed route is persisted to `/var/run/tlsgen-agent/routes.json` (fallback `/tmp/tlsgen-agent/routes.json`).
- **Teardown & Orphan Recovery:**
  - `POST /routes/cleanup` and agent startup (`reap_orphaned_routes()`) list `ip -j route show proto 199` (and `ip -j route show table local proto 199`) and delete **only** `proto 199` routes.
  - Because management/SSH/default routes use `proto kernel` / `proto dhcp` / `proto static`, **host connectivity on `10.204.138.0/21` can never be touched**.
  - **Orchestrator Heartbeat Watchdog:** If an active test stops receiving orchestrator heartbeats (`POST /heartbeat`) for `> 15s` (when `auto_cleanup_on_disconnect` is enabled), the agent automatically stops `tlsgen-engine` and reaps `proto 199` routes.

---

## 6. Control Plane API & Web UI Architecture

### 6.1 Distributed Run State Machine
The Orchestrator enforces strict ordering across both VMs:

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> VALIDATING: "POST /api/runs/validate or /start"
    VALIDATING --> IDLE: "Validation only / Failure"
    VALIDATING --> SETTING_UP: "Both VMs validated OK"
    SETTING_UP --> RUNNING: "1. Setup routes (both VMs)<br/>2. Start Server Engine (wait ready)<br/>3. Start Client Engine"
    SETTING_UP --> ERROR: "Setup failure -> rollback routes & server"
    RUNNING --> STOPPING: "User Stop / Stop condition met / Heartbeat loss"
    RUNNING --> ERROR: "Unexpected engine crash -> reap routes"
    STOPPING --> IDLE: "1. Stop Client & drain<br/>2. Stop Server<br/>3. Remove proto 199 routes"
    ERROR --> IDLE: "POST /api/reset (cleanup routes)"
```

### 6.2 VM Agent HTTP/JSON API (`:9101`)
Both `10.204.138.16:9101` (Client) and `10.204.138.54:9101` (Server) implement identical endpoints:

| Method & Path | Purpose | Key Request / Response Fields |
| :--- | :--- | :--- |
| `GET /health` | VM & agent readiness | `{status, role, hostname, cpu_count, mem_total_mb, mem_avail_mb, openssl_version, rlimit_nofile, sysctl, state, active_run_id}` |
| `GET /interfaces` | NIC discovery & `eth0` resolution | `{interfaces: [{name, operstate, mtu, ipv4_cidrs[], is_default_route}], default_data_interface}` |
| `GET /ports/listening` | Active TCP/UDP ports | `{listening: [{proto, local_ip, port}], reserved_ports: [2001,2002,8000,8001,8002,8080,"30000-31099"]}` |
| `GET /capabilities` | Cached runtime OpenSSL 3.0.13 discovery | `{openssl_version, default_seclevel, protocols[], tls12_ciphers[], tls13_ciphersuites[], groups[], sigalgs[]}` |
| `POST /validate` | Run `tlsgen-engine --validate` + port/subnet checks | Req: `{run_config}`; Resp: `{valid, errors[], warnings[], estimated_ram_mb}` |
| `POST /routes/setup` | Install `proto 199` AnyIP local + peer routes | Req: `{interface, local_cidr, peer_cidr, peer_gateway_ip}`; Resp: `{installed_routes[]}` |
| `POST /routes/cleanup` | Remove all `proto 199` routes | Resp: `{removed_routes[]}` |
| `POST /engine/start` | Write temp config/PEMs, spawn `tlsgen-engine`, wait ready | Req: `{run_id, role, engine_config, pki_bundle}`; Resp: `{pid, ready: true}` |
| `POST /engine/stop` | Graceful `SIGTERM` (`drain_timeout_sec`) or `SIGUSR1` abort | Req: `{force: bool}`; Resp: `{stopped: true, final_telemetry}` |
| `POST /heartbeat` | Watchdog keepalive from Orchestrator | Req: `{run_id}`; Resp: `{ok: true, state}` |
| `GET /telemetry` | Latest 1s engine snapshot + VM CPU/RAM/FD/NIC stats | `{ts_ms, engine_state, stats, latency_us, tls_breakdown, errors, vm_health}` |

### 6.3 Orchestrator REST + SSE API (`10.204.138.47:9100`)

| Method & Path | Purpose |
| :--- | :--- |
| `GET /api/cluster/status` | Aggregated health, interfaces, OpenSSL capabilities intersection & mismatches from both VMs |
| `POST /api/pki/generate` | Invokes `tlsgen-engine --gen-pki` locally to produce CA + Server + Client PEMs & optional OCSP staple |
| `POST /api/runs/validate` | Full 3-stage validation (schema/ports/subnets + both VM agents + `BIO_pair` dry-run handshake) |
| `POST /api/runs/start` | Validates -> sets up AnyIP routes -> starts Server -> starts Client -> transitions to `RUNNING` |
| `POST /api/runs/stop` | Ordered graceful stop (Client drain -> Server stop -> cleanup routes on both VMs) |
| `POST /api/runs/abort` | Immediate `SIGUSR1` abort on both engines + route cleanup |
| `POST /api/cluster/reset` | Forces `POST /routes/cleanup` on both VMs and resets state to `IDLE` |
| `GET /api/runs/current` | Full current run config, state, and latest snapshot |
| `GET /api/runs/current/stream` | **SSE (`text/event-stream`)** pushing 1-second combined Client + Server telemetry snapshots |
| `GET /api/runs/{run_id}/export?format=json\|csv` | Exports run configuration, summary metrics, and 1s time-series |
| `GET /api/profiles` / `POST /api/profiles` | Save/load named JSON test profiles on disk (`/opt/tlsgen/profiles/` or `./data/profiles/`) |

### 6.4 Canonical Run Configuration Schema (`RunConfig`)
```json
{
  "name": "TLS 1.3 High-CPS 1M Tuples",
  "allow_mismatch_negative_test": false,
  "network": {
    "client_interface": "eth0",
    "server_interface": "eth0",
    "client_cidr": "172.20.0.0/16",
    "server_cidr": "172.21.0.0/20",
    "server_ports": [443],
    "tuple_distribution": "round_robin",
    "auto_cleanup_routes": true
  },
  "load": {
    "mode": "cps",
    "worker_threads": 12,
    "target_cps": 25000,
    "max_concurrent": 10000,
    "ramp_up_sec": 5,
    "stop_condition": {
      "type": "total_connections",
      "duration_sec": 0,
      "total_connections": 1000000,
      "total_bytes": 0
    },
    "close_mode": "graceful_fin",
    "payload_direction": "bidirectional",
    "io_chunk_bytes": 4096,
    "requests_per_conn": 1,
    "think_time_ms": 0
  },
  "tls": {
    "shared": {
      "seclevel": 2,
      "min_version": "TLSv1.2",
      "max_version": "TLSv1.3",
      "cipher_list": "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305",
      "ciphersuites": "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
      "groups": "X25519:P-256:P-384",
      "sigalgs": "ECDSA+SHA256:RSA-PSS+SHA256:Ed25519",
      "server_cipher_preference": true,
      "alpn": ["h2", "http/1.1"],
      "alpn_enforce": false,
      "resumption": { "mode": "none", "reuse_count": 0, "ticket_lifetime_sec": 300, "num_tickets": 2 },
      "mtls_verify": "none",
      "verify_hostname": false,
      "verify_depth": 4,
      "ocsp_stapling": { "server_staple": false, "client_require": false },
      "extended_master_secret": true,
      "encrypt_then_mac": true,
      "middlebox_compat": true,
      "allow_renegotiation": false,
      "key_update_bytes": 0,
      "early_data": false,
      "max_send_fragment": 16384,
      "ssl_conf_cmds": []
    },
    "client_overrides": null,
    "server_overrides": null,
    "sni": { "mode": "fixed", "value": "tls.lab.local", "list": [] },
    "pki": {
      "mode": "auto_ephemeral",
      "key_type": "ECDSA-P256",
      "ca_pem": "",
      "server_cert_pem": "",
      "server_key_pem": "",
      "client_cert_pem": "",
      "client_key_pem": ""
    }
  }
}
```
*Note:* Supporting optional `client_overrides` and `server_overrides` allows both symmetric testing (editing `shared` once) AND asymmetric / negative testing (e.g., client only TLS 1.2, server only TLS 1.3) cleanly.

### 6.5 Web UI Single-Page Layout (Zero-Build Vanilla ES2022)
Served at `http://10.204.138.47:9100/`:
1. **Top Topology & Status Strip:** Client VM (`10.204.138.16`) health pill, active NIC badge (`enp6s18` with `eth0 -> enp6s18` indicator if mapped), AnyIP route status badge, global Run State pill (`IDLE` / `RUNNING` / etc.), Server VM (`10.204.138.54`) health pill, and primary action buttons (`Validate`, `Start Test`, `Graceful Stop`, `Force Abort`, `Reset Routes`, `Save/Load Profile`).
2. **Configuration Workspace (3 Tabs + Preset Bar):**
   - **Tab 1 — Network & Scale:** Interface selectors (`DOWN` NICs disabled with warning), Client/Server CIDRs, Server ports (with reserved port badges), 4-tuple distribution mode, live calculated 4-tuple space & RAM estimate banner.
   - **Tab 2 — TLS Matrix:** Quick presets (`TLS 1.3 Modern`, `TLS 1.2 Strong`, `Legacy Compat @SECLEVEL=0`, `mTLS Strict`), independent Client/Server override toggle, `@SECLEVEL 0–5` selector with live warning, searchable multi-select tables populated directly from `/api/cluster/status` capabilities (versions, TLS 1.0–1.2 ciphers, TLS 1.3 ciphersuites, groups, sigalgs), SNI/ALPN/Resumption/OCSP/Extensions controls, Ephemeral PKI generator + Custom PEM paste/upload, and "Negative Test Override" checkbox.
   - **Tab 3 — Load Profile:** Mode (`CPS`, `Bulk`, `Keep-Alive`), workers, target CPS, concurrency, ramp-up, stop condition, close mode (`graceful_fin` / `fast_rst`), payload sizing.
3. **Live Telemetry & Diagnostics Dashboard (Always accessible / auto-focused on Start):**
   - **KPI Cards:** Active Conns, Attempted/Succeeded/Failed CPS, Cumulative Completed, Unique 4-Tuples, TX/RX Gbps, Handshake p50/p99, Resumption Hit %.
   - **Real-Time Canvas Charts (60s–300s rolling window):** CPS (Success vs Fail), Throughput (TX/RX Mbps/Gbps), Handshake Latency (`p50`/`p95`/`p99`), and VM Health (CPU %, RAM %, Open FDs).
   - **TLS Protocol & Cipher Breakdown:** Live bar/table verifying negotiated versions, ciphers, ALPNs sum to completed handshakes.
   - **Error Classification & Diagnostic Log:** Categorized failure counters + latest OpenSSL `ERR_error_string_n` samples + JSON/CSV Export buttons.

---

## 7. Key Architectural Trade-Offs & Decisions

1. **C++20 Data Plane + Python 3.12 Stdlib VM Agent vs Monolithic Rust or Monolithic C++:**
   - *Chosen:* C++20 `tlsgen-engine` + Python 3.12 stdlib `tlsgen-agent` + FastAPI Orchestrator.
   - *Rejected Alternative A (Rust `tokio` + `openssl-sys`):* `crates.io` is inaccessible (`403`) and `openssl-sys` is absent from local cache.
   - *Rejected Alternative B (Pure C++ HTTP server + netlink inside one binary):* Mixing privileged `ip route` management, `/proc` parsing, and HTTP routing into the `epoll` data-plane process increases crash blast radius (an engine segfault would leave AnyIP routes orphaned). Separating `tlsgen-agent` guarantees route cleanup on engine crash.
2. **Dual Server Listen Strategy (`0.0.0.0:<port>` + `getsockname()` CIDR Filter for large pools vs Explicit Bind for small pools):**
   - *Chosen:* Bind `0.0.0.0:<port>` with `SO_REUSEPORT` + `SO_BINDTODEVICE` when `|server_ips| > 256`, verifying accepted socket local IP falls in `server_cidr`.
   - *Why:* Opening 65,536 listen sockets × 12 workers (`786,432` FDs) just to listen on a `/16` server CIDR would exhaust FDs before accepting a single client! One `0.0.0.0` socket per worker handles `/16` or `/12` at O(1) FDs while still enforcing `server_cidr` isolation.
3. **Per-Worker `SSL_CTX` + Deterministic Ticket Keys vs Shared `SSL_CTX`:**
   - *Chosen:* Per-worker `SSL_CTX` with shared deterministic RFC 5077/TLS 1.3 ticket key callback.
   - *Why:* Eliminates cross-thread OpenSSL `SSL_CTX` mutex contention at 12-core handshake saturation while preserving cross-worker stateless session resumption.
4. **In-Memory `BIO_new_bio_pair` Dry-Run Validation:**
   - *Chosen:* Execute an actual OpenSSL client/server handshake in memory during `POST /api/runs/validate`.
   - *Why:* Replicating all OpenSSL 3.0.13 `@SECLEVEL`, signature algorithm, certificate key-type, and cipher compatibility rules in Python regexes is error-prone; letting OpenSSL itself run the handshake in 100 microseconds catches 100% of real incompatibilities.

---

## 8. Repository Layout & Ordered Implementation Plan

### 8.1 Directory Layout (`/root/teamwork_projects/tls_traffic_generator/`)
```text
tls_traffic_generator/
├── docs/
│   ├── PRD.md
│   └── ARCHITECTURE.md
├── engine/                          # C++20 Data Plane (builds -> build/tlsgen-engine)
│   ├── CMakeLists.txt
│   ├── src/
│   │   ├── main.cpp                 # CLI router (--capabilities, --validate, --gen-pki, --run)
│   │   ├── common/
│   │   │   ├── json.hpp             # Minimal strict JSON parser & serializer (zero external deps)
│   │   │   ├── ip_pool.hpp          # CIDR parser, Subnet overlap check, 4-tuple Round-Robin/Random mapper
│   │   │   └── histogram.hpp        # Fixed 256-bin logarithmic latency histogram
│   │   ├── tls/
│   │   │   ├── capabilities.hpp/cpp # Runtime OpenSSL 3.0.13 discovery (ciphers, seclevels, groups, sigalgs)
│   │   │   ├── pki.hpp/cpp          # Ephemeral CA/Server/Client cert + OCSP DER staple generator
│   │   │   ├── ssl_ctx_builder.hpp/cpp # Full TLS 1.0-1.3 SSL_CTX + SSL_CONF_cmd + BIO_pair validator
│   │   │   └── error_classify.hpp   # OpenSSL ERR_* & errno categorization
│   │   └── dataplane/
│   │       ├── stats.hpp            # Cache-aligned WorkerStats + atomic/1s aggregator
│   │       ├── worker_base.hpp      # epoll loop + timer wheel + SSL_MODE_RELEASE_BUFFERS slot pool
│   │       ├── server_worker.cpp    # SO_REUSEPORT AnyIP server + payload handler + KeyUpdate
│   │       └── client_worker.cpp    # IP_FREEBIND + IP_BIND_ADDRESS_NO_PORT + CPS/Bulk/KeepAlive pacer
│   └── tests/
│       └── test_engine_unit.cpp     # Unit tests: JSON, CIDR/4-tuple math, histogram, BIO_pair validation
├── agent/                           # Python 3.12 stdlib VM Control Agent (zero pip deps)
│   ├── tlsgen_agent.py              # HTTP server (:9101), route manager (proto 199), port/RAM/sysctl checks
│   ├── net_manager.py               # ip -j parser, eth0->enp6s18 resolver, subnet guard, orphan reaper
│   └── sys_monitor.py               # /proc CPU, RAM, open FDs, /proc/net/dev rates, ss port inspector
├── orchestrator/                    # Python 3.12 FastAPI Control Plane (:9100) + Static SPA
│   ├── app.py                       # FastAPI app, cluster aggregator, ordered start/stop state machine, SSE
│   ├── validator.py                 # Cross-VM capability intersection, 4-tuple/RAM estimator, BIO_pair trigger
│   ├── exporter.py                  # Run history persistence & JSON/CSV export
│   └── static/
│       ├── index.html               # Single-page operator console
│       ├── styles.css               # Dark/clean operational UI styling
│       ├── app.js                   # State, API client, SSE telemetry consumer, preset profiles
│       └── charts.js                # Zero-dep HTML5 Canvas real-time charts
├── scripts/
│   ├── build.sh                     # Compiles engine/ -> dist/tlsgen-engine + packages VM bundle
│   ├── deploy_vms.sh                # sshpass/scp deployment + systemd/nohup service launcher for VMs & UI
│   └── verify_e2e.py                # Automated two-VM verification suite (port safety, TLS matrix, 1M scale)
└── tests/
    └── test_agent_and_orch.py       # Unit & integration tests for net_manager, validator, state machine
```

### 8.2 Ordered Work Packages for Implementation
1. **WP1 — Engine Foundation & OpenSSL Discovery/Validation (`engine/src/common/`, `engine/src/tls/`):**
   - Implement `json.hpp`, `ip_pool.hpp`, `histogram.hpp`, `capabilities.cpp`, `pki.cpp`, and `ssl_ctx_builder.cpp` (including `BIO_pair` dry-run handshake).
   - Verify with `test_engine_unit` and `tlsgen-engine --capabilities` / `--validate` / `--gen-pki`.
2. **WP2 — High-Scale `epoll` Server & Client Data Plane (`engine/src/dataplane/`):**
   - Implement `WorkerStats`, `server_worker.cpp`, `client_worker.cpp`, CPS token bucket, Bulk stream, Keep-Alive timer wheel, `SO_LINGER` `fast_rst` option, and 1s NDJSON stdout reporter.
   - Local loopback smoke test (`127.0.0.1` + `127.0.0.2`) verifying CPS, Bulk, Keep-Alive, mTLS, resumption, and zero FD/memory leaks.
3. **WP3 — Zero-Dependency VM Agent & AnyIP Route Manager (`agent/`):**
   - Implement `net_manager.py`, `sys_monitor.py`, and `tlsgen_agent.py` with `proto 199` route tracking, startup orphan reaper, `eth0 -> enp6s18` smart resolution, reserved port guard, and watchdog heartbeat.
   - Unit test subnet overlap rejection, `eth0` fallback, and port conflict detection.
4. **WP4 — Orchestrator & Web UI (`orchestrator/`):**
   - Implement `app.py`, `validator.py`, `exporter.py`, and zero-build SPA (`index.html`, `styles.css`, `app.js`, `charts.js`).
   - Test state machine transitions, capability intersection, SSE stream, and JSON/CSV export.
5. **WP5 — Packaging, Two-VM Deployment & Full Acceptance Verification (`scripts/`):**
   - Build release binary (`-O3`), deploy `tlsgen-engine` + `tlsgen-agent` to `10.204.138.16` and `10.204.138.54` (`:9101`), start Orchestrator on `10.204.138.47:9100`.
   - Execute full two-VM verification across `enp6s18`: port non-interference (`2001,2002,8000-8002,8080,30000-31099`), TLS 1.0–1.3 matrix, mTLS, ALPN/SNI/OCSP/Resumption, **1,000,000+ unique 4-tuple connections**, bulk Gbps throughput, and forced-abort AnyIP route cleanup.

---

## 9. Verification & Risk Mitigation Matrix

| Risk | Mitigation Built into Architecture | Verification Gate |
| :--- | :--- | :--- |
| **Disturbing existing VM ports (`2001, 2002, 8000–8002, 8080, 30000–31099`)** | Hardcoded reserved-port blocklist + live `ss`/`/proc/net/tcp` check; agents on `9101`, UI on `9100`, client ephemeral range `32768–60999` | Pre-flight rejects `8080`/`30050`; post-test `ss` diff confirms zero existing services disturbed |
| **Orphaned AnyIP routes breaking VM routing** | Dedicated kernel route `proto 199` + persistent manifest + startup reaper + 15s orchestrator heartbeat watchdog + strict overlap guard against `10.204.138.0/21` | `ip route show proto 199` empty after graceful stop, `SIGKILL` force-abort, and agent restart |
| **OOM under 100k concurrent connections on 7.7 GiB RAM** | `SSL_MODE_RELEASE_BUFFERS` enabled + bounded session cache + pre-flight 75% RAM guardrail | Monitor RSS during 100k concurrent / 1M total run (`< 5.7 GiB`) and verify baseline return |
| **FD leaks or ephemeral port exhaustion at 1M+ connections** | Single RAII `close_connection` path + `IP_BIND_ADDRESS_NO_PORT` + fastest-rotating `client_ip` stride + optional `fast_rst` | Confirm open FDs return to baseline (`lsof`/`/proc/<pid>/fd`) after 1M connection run |
| **Silent TLS failures (`@SECLEVEL=2`, cert/cipher mismatch)** | Dynamic `min_seclevel` discovery + `BIO_new_bio_pair` dry-run handshake before launch | Negative validation tests reject TLS 1.0 at `@SECLEVEL=2`, empty TLS 1.3 suites, and ECDSA/kRSA mismatch |
