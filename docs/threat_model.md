# UniShield — Threat Model

## Setting

UniShield observes traffic through capture files, Zeek logs, flow exports or
an addressless Linux capture interface. It must never probe, send packets
into, complete handshakes with, connect back into, block or decrypt anything
in the monitored network. A mirror/TAP or hardware diode supplies the traffic;
software alone cannot enforce a physical one-way link.

Analysts use the authenticated API and dashboard. Alerts are stored locally
and can be written to local export files. Built-in email, webhook and syslog
delivery are permanently rejected. The default database is local SQLite;
optional remote PostgreSQL makes database connections and lies outside the
strict zero-outbound transport boundary.

## Assets and adversaries

- **Monitored network**: hosts behind the one-way link. Adversaries are
  external attackers (floods, scans) and compromised internal hosts
  (beaconing to command-and-control, exfiltration, DGA, DNS tunnelling,
  unusual encrypted sessions, contact with known-bad infrastructure).
- **UniShield itself**: its API, stored alerts (which describe the internal
  network), accounts, audit log, imported threat intelligence and models.
  Adversaries are anyone who can reach the API
  (including authenticated users acting beyond their role and holders of
  stolen sessions or tokens), observers of the network between analysts and
  UniShield, and anyone who can tamper with its files, input or
  dependencies.
- **The one-way property**: an attacker who controls monitored traffic must
  not be able to make UniShield send anything back into the monitored
  network.

## Detected behaviours

| Class | ATT&CK | Evidence used | Not seen |
|---|---|---|---|
| SYN_FLOOD, UDP_FLOOD, DDOS_VOLUMETRIC | T1498, T1498.001, T1499.001 | per-destination peak packet/SYN/UDP rates, SYN-only ratio, number of sources | application-layer floods that look like normal requests |
| PORT_SCAN, HOST_SCAN | T1046, T1595.001 | per-source connection attempts across ports/hosts, failure ratio | very slow scans spread over more than the tracked history |
| C2_BEACONING | T1071 (+T1573 over TLS) | regular inter-arrival times to one destination over many windows | beacons with heavy jitter or long sleep times |
| DATA_EXFILTRATION | T1041, T1048 (+T1573, T1571) | upload volume and ratio, deviation from the source's own baseline, long upload sessions, rare destinations | slow "low and slow" uploads below the baseline noise |
| DGA_DETECTED | T1568.002 | many generated-looking registrable domains from one client, NXDOMAIN share | dictionary-word DGAs |
| DNS_TUNNELLING | T1071.004, T1572 | many unique long/high-entropy subdomains of one base domain, TXT/NULL share | low-rate tunnels with short labels |
| ENCRYPTED_SESSION_ANOMALY | T1573 (+T1571) | outdated TLS versions, JA3 on an operator blocklist or imported list, long low-rate sessions on unusual ports | anything inside the encrypted payload (never decrypted) |
| BRUTE_FORCE | T1110 | repeated short, small connections from one source to one login port on one host, mostly completing the handshake | slow guessing, attempts spread across hosts, HTTP logins; login success is not visible |
| SPAM_ACTIVITY | — (no ATT&CK technique for spam) | direct SMTP delivery from an internal host to many external mail servers | spam sent through a legitimate relay; message content |
| INTEL_MATCH | none by default; techniques listed with the indicator | an address, network, domain (or subdomain) on an imported list in a flow or DNS query | infrastructure not on the lists; stale or wrong list entries |
| STATISTICAL_ANOMALY | — | window metrics far from a vetted baseline; Isolation Forest | the cause: these are leads, not attributions |

Wording for encrypted traffic is deliberately cautious: "suspicious
encrypted-session behaviour", never a claim of malware. Intel matches state
which list named the indicator; their confidence is a list-match score.

## Passive and local output boundary

The Linux interface reader opens a packet socket only for reception, ignores
locally outgoing frames and refuses an interface with an IP address. The
NetFlow/IPFIX collector receives UDP datagrams without acknowledgements. File
readers and detectors have no packet-sending or scanning capability. The API
replies to analyst requests on its separately configured listener.

Alerts and audit records remain in the database. Local JSONL, CEF and STIX
exports can be written to the configured directory; a separate operator tool
may collect those files. UniShield does not initiate email, webhook or syslog
delivery. Old configuration enabling these channels fails validation, and
direct calls to their legacy transport entry points are rejected. No DNS
resolution is performed for delivery. `scripts/verify_passive_mode.py` checks
the boundary statically and at runtime in CI.

| Threat | Mitigation and remaining limit |
|---|---|
| Monitored traffic induces a response | Readers and detectors do not send packets or requests. A physical mirror or diode is needed to enforce one-way isolation beyond software. |
| Capture NIC transmits or gains an address | The reader rejects addressed interfaces and ignores outgoing frames. Host configuration and hardware isolation must still be checked on the real NIC. |
| Old delivery configuration reconnects to a network | Config validation and transport entry points permanently refuse email, webhook and syslog. |
| Export files expose network metadata | Files stay local; restrict volume access and protect backups. Exports are not encrypted by UniShield. |
| Optional remote database creates a network path | Use SQLite for a local-only store. PostgreSQL requires a connection and is outside the strict transport verifier. |

### Threat intelligence imports

| Threat | Mitigation |
|---|---|
| Poisoned or careless list flags whole networks or every domain | Networks broader than /8 (IPv4) or /32 (IPv6) rejected (configurable); single-label names and public suffixes rejected; URLs rejected (they name paths on shared hosts); every rejection reported |
| Oversized file exhausts memory or disk | `intel.max_file_mb` and `intel.max_indicators` per import; request body limit on the API |
| Stale indicators raise alerts forever | Per-indicator expiry (file column, STIX `valid_until`, `--expires`, `intel.default_ttl_days`); expired entries never match |
| Stored XSS through labels | Labels stored as text and rendered with `textContent` (live-checked with an HTML-like label) |
| Unauthorised import or removal | Administrator role (login session or admin service token), like other state-changing endpoints; imports, removals and purges audited (`intel.*`); status needs a viewer |
| Fetching feeds opens a path to the internet | UniShield never fetches; files are carried across by the operator |

## Threats to UniShield and mitigations

Operating details for each mitigation are in [deployment.md](deployment.md).

| Threat | Mitigation |
|---|---|
| Anyone who can reach the API reads alerts (internal addresses, attack evidence) | `auth.mode: accounts` (default): every data endpoint needs a login session or a service token with at least the viewer role; only `/health`, the login endpoints and the dashboard page are public. The lab-only open mode is refused in production |
| Unauthorised state changes (replays, deletion, account changes) | Roles viewer < analyst < admin; every route declares exactly one guard and the application refuses to build with an unguarded route; tests call every OpenAPI operation as anonymous, each role and service tokens. User management needs an interactive administrator session (tokens cannot mint or promote accounts); the last active administrator cannot be removed |
| Trusting the network position ("loopback is admin") | Removed: behind a reverse proxy on the same host every client is loopback. Access depends only on credentials |
| Password guessing and credential stuffing | Argon2id hashes (argon2-cffi, RFC 9106 parameters); minimum length 12; per-account lockout after 5 consecutive failures (15 min); per-address throttling of failed logins and API keys (HTTP 429); the same answer and hashing time for unknown, wrong, locked and disabled accounts |
| Session theft or fixation | Random 256-bit session ids stored only as SHA-256; HttpOnly, SameSite=Strict, Secure (HTTPS) cookie; a new id at every login; idle (30 min) and absolute (8 h) expiry; role, password and disable changes end sessions; logout deletes the session server-side |
| Cross-site request forgery | SameSite=Strict cookie; per-session CSRF token required in `X-CSRF-Token` for every state-changing request made with a cookie; requests with a foreign `Origin` refused; login only accepts a JSON body (a cross-site form cannot send one); rejections audited |
| Leaked or over-privileged automation credentials | Named service tokens with a fixed role, optional expiry and revocation, stored as SHA-256 and shown once; a wrong `X-API-Key` is refused (never ignored in favour of a cookie); the static `UNISHIELD_ADMIN_API_KEY` comes only from the environment, has a configurable role and is never returned or logged |
| Eavesdropping on logins and sessions | HTTPS from uvicorn (`tls.certfile`) or a TLS reverse proxy (nginx/Caddy examples); HSTS on HTTPS responses; Secure cookies; forwarded headers trusted only from `api.forwarded_allow_ips`; a warning when serving plain HTTP on a non-loopback address |
| Repudiation, unnoticed misuse | Audit log of logins (with the real failure reason), lockouts, denials, CSRF rejections, replays, data deletion, retention purges, user and token changes, service start (security-relevant configuration and what changed) and stop. No API route changes entries; SQLite/PostgreSQL triggers refuse UPDATE/DELETE/TRUNCATE |
| Reading arbitrary files through replay | Allow-list of data directories checked before existence; NUL bytes and over-long paths rejected; size limit; administrator only |
| SQL injection | All queries are SQLAlchemy expressions with bound parameters; filters are validated (patterns, enums, ranges) |
| Stored XSS via alert fields | Dashboard inserts all data with `textContent`; strict same-origin CSP; static test for HTML sinks; no credentials in browser storage |
| Tampered model files (joblib is pickle) | Registry refuses artifacts whose SHA-256 differs from the training metadata; `unishield-admin models verify` in CI and before releases; `/health` reports a mismatch in hybrid/ml mode |
| Vulnerable or substituted dependencies | Exact pins in `requirements*.txt`; pip-audit on every CI run; CycloneDX SBOM per commit; release procedure in [releasing.md](releasing.md) |
| Schema drift and failed upgrades | Alembic migrations; the API refuses to start on an outdated schema when auto-migration is off; tests check the migrated schema against the code on SQLite and PostgreSQL |
| Resource exhaustion | Bounded windows, sessionizer active-flow cap, bounded per-pair and per-source state, file size limit, request body limits in the proxy examples, password length cap (hashing cost), bounded rate-limiter memory, alert retention |
| Process compromise spreading on the host | systemd unit and container run unprivileged with no capabilities, a read-only system and only state/log directories writable |
| Accidental active behaviour in code | `scripts/verify_passive_mode.py` runs in CI: an AST scan and a runtime tripwire check transport entry points, readers, the pipeline and detectors for forbidden network operations. The receive-only collector and API replies are explicitly scoped. |
| Forged or flooding flow exports (UDP is spoofable) | `live.allowed_exporters` drops other sources (counted); bounded template cache (10,000) and datagram size; malformed datagrams are counted and skipped; the collector binds only the configured address and never replies, so it cannot be used to reflect traffic. A spoofed exporter address inside the allow-list is not detected: restrict the collector port at the firewall to the exporters' path |
| Hiding attacks with suppression rules (a careless or malicious analyst) | Rules need the analyst role, a reason, a source or destination (never a whole class) and an expiry of at most `feedback.max_suppression_days`; threat-intel matches are never suppressed; suppressed alerts are stored and listable, and rules record their hits; creation, switching and deletion are audited, and only administrators delete rules |
| Response advice read as an instruction to act on the monitored network | Playbooks are advisory text marked as such; containment steps are requests to the network's owners under their incident procedure and never ask anyone to probe or scan back a suspected attacker (checked by a test); UniShield executes nothing |
| Crafted Zeek log lines | Lines are parsed as data (JSON or TSV), malformed ones are counted; the enrichment cache is bounded (200,000 uids); the followed directory must lie under the data directories |

## Out of scope

Physical one-way enforcement by application code, payload inspection, response or blocking;
multi-tenant isolation; single sign-on (OIDC/SAML/LDAP) and multi-factor
authentication; fetching threat intelligence; encryption of export files
at rest; and protection against an attacker with write access to
the host or administrative access to the database (they can alter files,
drop the audit triggers or replace the code). See
[limitations.md](limitations.md).
