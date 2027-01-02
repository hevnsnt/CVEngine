# One scanner for cvENGINE: the plan for 1.4

Status: built and released in 1.4.0 (every phase below is done; the text below is the plan as it was written, with the built notes added). Built: the result contract (`cvengine_scanner/contract/sentinel_contract.json` in the scanner library), the Sentinel image
published (the built-in scanner follows its newest build), the built-in scanner as a default compose service that enrolls, re-enrolls, updates and rolls back with nobody running
anything, no local path for any kind (`CVENGINE_LOCAL_FALLBACK` is ignored since 1.4) with the derived
"scanner offline" state and non-fatal waiting, signed-in nuclei through the secure read, and the server's vantage point delivered to the
built-in scanner. The phases below say what each one moved. How the built-in scanner works for an operator is in [BUILTIN-SCANNER.md](BUILTIN-SCANNER.md).

## Why

cvENGINE and the Sentinel are two code bases that do the same scanning. The Sentinel image used to repeat the server's tool pins
(its Dockerfile said "keep them equal on purpose"); the server image now carries no scan tool at all. Command lines, output
parsers and scan policy exist twice and have drifted more than once (the 1.3.1 client handoff, the policy parity work). A fix
made on one side has to be carried across by hand.

## Decisions

1. The Sentinel stays its own repository. Deploying one is "point Docker at the repo and it builds".
2. The scanners leave cvENGINE. Every install runs a built-in Sentinel as a compose service, shown as "CVEngine Scanner".
   External Sentinels remain for networks the server cannot reach. There is one scanner code base.
   External Sentinels take all scanning first; the built-in scanner is the path of last resort ([below](#the-built-in-scanner-is-the-last-resort)).
3. bbot discovery and the HTTP probes move into the Sentinel too, not only the tool wrappers.
4. Signed-in (authenticated) work is done by the built-in Sentinel, through a secure read: the stored credential is never
   in a task row. Since 1.5.0 the sign-in's owner may also allow an external Sentinel for it (below); by default none is offered it.
5. OpenVAS is not part of the built-in scanner. It is installed only when it is enabled in Settings.
6. The Sentinel repository owns the shared scanner code. cvENGINE pins a release of it, the way it pins nuclei or WPScan.

## What exists today

The server runs these locally and dispatches some of them to a Sentinel (`web/agentapi/sentinel_dispatch.py`). Line counts are
rough sizes of the work.

### A. Tool wrappers that are already Sentinel task kinds

| Module | Tool | Notes |
|---|---|---|
| `cveFeed/port_stage.py`, `cveFeed/port_inventory.py` | nmap, naabu | the tools run on a Sentinel only; the server stores the report (`port_inventory.persist_inventory`) and reads it with the library's `parse_xml` |
| `cveFeed/nuclei_scan.py` (781), `nuclei_templates.py` (401) | nuclei | three kinds; signed-in passes go to the built-in scanner only. The server keeps no template set: the Sentinel builds the approved set from its baked templates and its library's template index (contract 11), and the server reads the same index for tags, panel products and a CVE's template |
| `cveFeed/wpscan_scan.py` | WPScan | one task per site (`wpscan`, quick pass) and one per site for the hours-long thorough pass (`wpscan_thorough`); the server only stores what a Sentinel reports (T8: the local runner is deleted, both kinds are `NEVER_LOCAL`) |
| `cveFeed/tls_audit.py` | testssl.sh | one task per host and port; the server's local run is deleted (`NEVER_LOCAL`), the module only picks targets and stores the report |
| `cveFeed/udp_scan.py` (608) | nmap -sU | raw XML is the one result the server parses itself |
| `cveFeed/openvas_scan.py` | GVM | opt-in; a Sentinel runs it (NEVER_LOCAL), no GMP session here |
| `cveFeed/internal_discovery.py` | nmap -sn | the `discover` kind, internal ranges only |

### B. Tool work that became Sentinel kinds in contract version 3

Built in 1.4: each module asks for a scanner first (`sentinel_dispatch.scanner_or_local`) and never runs here: when no scanner takes the work the stage
waits (`ScannerUnavailable`) and its targets stay due. The server keeps every decision (scope, exclusions,
the finding) and the scanner runs the tool. A Sentinel declares these kinds only to a server whose contract has them (`server_knows`).

| Module | What it runs | Kind | Notes |
|---|---|---|---|
| `cveFeed/fullscan.py` | nmap, all 65,535 ports of one IP; `-sV` on the new ports and on the known ones no service probe asked yet (`cveFeed/port_ask.py`) | `nmap_full`, then `nmap_verify` | the raw report is read by `port_inventory.parse_xml` and cut to the address asked about (`sentinel_dispatch.nmap_hosts`); waiting is not the address's failure, so no back-off. An address that answers on more than 100 ports (a tarpit, a firewall that accepts everything, a CDN edge) is a result, not a failure: the Sentinel returns the first 100 open ports with a `cvengine-note` element inside the report text (no field was added to the result contract), `nmap_hosts` marks the host `port_list_truncated`, the sweep succeeds with no back-off and no fingerprint pass, and one info hygiene finding (`portflood_many_ports`, `cveFeed/port_flood.py`) stands for the rest. A Sentinel that predates the note is cut the same way here when its report is under the 4 MiB cap |
| `cveFeed/probes.py` | the nmap probe (`--version-all` and the safe scripts) | `nmap_verify` | the scripts are named in the task; a Sentinel runs only names on the reviewed list `cvengine_scanner.flags.NSE_SCRIPTS`, the one list both sides import |
| `cveFeed/waf_fingerprint.py` | wafw00f | `waf` | one task per site at the address the server vetted; the local run is deleted (`NEVER_LOCAL`), the result goes through the product rule `_named` |
| `cveFeed/node2shell_scan.py` | the vendored detector | `node2shell` | the detector is vendored in the client the way it is here |
| `cveFeed/rdp_shot.py` | the RDP pre-authentication screenshot | `rdp_shot` | deleted locally (`NEVER_LOCAL`): the capture client is gone from the server. The PNG comes back (at most 4 MB; the signature and the image size in its header are checked before anything opens it); the AI reading stays on the server |
| `cveFeed/web_shot.py` | headless Chromium on every web page of every host | `web_screenshot` | deleted locally (`NEVER_LOCAL`): the browser, the sandbox check, the proxy and the worker are gone from the server, and so is Chromium from its image. The server queues pages and sends tasks of at most six with the scope policy (`probe_scope.for_screenshots`); the Sentinel proves Chromium's sandbox before any page, vets every connection and returns PNGs, which `agentapi/web_screenshot_results.py` checks (signature, header checksum, sides, size, closing chunk) and the server stores under names it chooses. With no Sentinel able to take it, pages stay queued |
| `cveFeed/ssh_scan.py` | the read-only inspection of SSH services (sshamble with the one `badkeys-blocklist` check, on the Sentinel) | `ssh_probe` | never ran on the server (`NEVER_LOCAL`; the server image installs no SSH tool). The stage `ssh_probe` runs after the port stage for the open ports that are port 22 or whose service or banner is SSH, once a week per endpoint (sooner when the banner or version changed, a day later when the inspection was incomplete). Observations are stored as `ProbeObservation` rows of kind `ssh` (an unverified one has the outcome `unverified`, never clean); a host key on the badkeys blocklist is a high severity finding the server sets itself. An endpoint the Sentinel did not answer stays due and the stage waits |
| `cveFeed/db_exposure.py` | one credential-less connect per database | `db_probe` | the finding is made here; `open: null` (no client for that database on the scanner) runs here when it may |
| `cveFeed/path_probe.py` | the plain SYN and the FIN+PSH+URG probe | `path_probe` | the built-in scanner while the install has one (`sentinel_broker.BUILTIN_KINDS`): it measures the path the scans leave from. With none, the project's own Sentinels run it and each one's verdict is kept as its own (`os_detection.record_sentinel_path`). One task per project that holds the addresses |
| `cveFeed/templategen.py` | `nuclei -validate`, the benign loopback fixture, an approved template's test | `nuclei_validate` | the built-in scanner while the install has one; with none, the project's own Sentinels of contract 4 under `agentapi.ai_checks` (approved, read-only, own target and port, bound by `template_sha256` and `GET sentinel/tasks/{id}/check`). The test is filed under the hosts' own project and never carries a signed-in run; with no scanner and no local nuclei, no AI template is written |
| `cvengine/discovery_events.py`, `cveFeed/discovery.py` | the discovery, a streaming producer for up to six hours | `bbot_discovery` | deleted locally (`NEVER_LOCAL`): a streamed task, also contract version 3 (see **bbot** under Target shape); the server keeps the modes table and the rules that name and file what comes back |

### C. In-process network probes (Python in server workers)

| Module | What it does | Decision |
|---|---|---|
| `cveFeed/probes.py` | version and identity probes | moved: the `http_probe` kind (contract 3), a batch of planned probes per task; the scanner runs them (`cvengine_scanner.probes.version_probes`), the server keeps the plan, the ledger and what is stored; `NEVER_LOCAL`: no scanner means `ScannerUnavailable` and the work stays due, the server's request code (`probes.fetch`, `probes.run_http_probe`, `route_auth.probe_url`) is deleted. `wpscan_scan.detect` (probe `wordpress-detect`) is a planned `http_probe` like the others |
| `cveFeed/route_auth.py` (894), `auth_routes.py` | route state, anonymous and signed in | anonymous half moved: the `route_probe` kind (contract 3), a batch of up to 25 hosts per task; the server keeps the plan, the ledger and what is stored (states, changes, retired and zombie routes, the secrets inventory), the scanner asks, classifies, compares with a path that cannot exist, reads the front page's scripts and counts sensitive data; the local path is deleted (`NEVER_LOCAL`; `CVENGINE_LOCAL_FALLBACK` is ignored since 1.4). The signed-in half (`auth_routes`) stays on the server, built-in only |
| `cveFeed/vhost_scan.py` (499), `subdir_apps.py` | other sites on an address; apps under a path | moved: the `vhost_probe` kind (an address, its default response and each of the project's own names as the Host header) and the `subdir_probe` kind (a web host, the curated mount paths, the directories its own URLs and `robots.txt`/`sitemap.xml` show), contract 3; the server keeps the choice of names and hosts, the ledger, the verdict rules (recomputed from the reported fingerprints) and what is stored; a name, address or host the scanner did not answer stays due; the local path is deleted (`NEVER_LOCAL`; `CVENGINE_LOCAL_FALLBACK` is ignored since 1.4) |
| `cveFeed/bucket_scan.py` (558), `bucket_probe.py` (427) | public cloud storage | moved: the `bucket_check` kind (contract 3), a batch of the sweep's due buckets per task; the server keeps the candidates, the ledger, the global rate (sent as the task's `rate`) and the evaluation; the local path is deleted (`NEVER_LOCAL`; `CVENGINE_LOCAL_FALLBACK` is ignored since 1.4) |
| `cveFeed/supplier_scan.py` (647) | third-party supplier posture | moved: the `supplier_check` kind (contract 3), one task per supplier with its validated names, the pacing and the request budget left; the scanner runs the network part (`cvengine_scanner.probes.suppliers`: DNS, TLS, the pages, the MTA-STS file) and the server keeps the list, the budget, the ledger, the CVE match, the text of what to ask and what is stored; the local path is deleted (`NEVER_LOCAL`; `CVENGINE_LOCAL_FALLBACK` is ignored since 1.4) |
| `cveFeed/zombie.py` | does a retired name's address still answer | moved: the `alive_check` kind (contract 3), the web check and then the bare connects of `changes._retire`; a check the scanner could not answer never retires a host; `NEVER_LOCAL`: the local checks are deleted |
| `cveFeed/hygiene.py`, `mailfail.py` | DNS, TLS, SPF/DKIM/DMARC | moved: the `hygiene_check` kind (contract 3), one task per target's sweep (its TLS endpoints and the names that may have mail); the scanner reads the certificates and runs the mail checks (`cvengine_scanner.probes.hygiene`, `mailfail`, `rdap`), the server keeps `evaluate_cert`, the rating, the folding and what is stored; an endpoint or mail domain the scanner did not answer keeps its open findings; `NEVER_LOCAL`: the sweep's own network path is deleted, and so are `probe_tls`, `_fetch_cert`, `_chain_error`, `email_findings`, the DNS readers (`fetch_txt`, `fetch_records`, `has_record`, `ask_txt`, `dns_askers`), `mailfail.review` and the MTA-STS fetch: the server keeps only the evaluators over what a Sentinel reports |
| `cveFeed/dangling_dns.py` | rating bbot's baddns findings | moved: the `dangling_dns_check` kind (contract 3), a batch of findings per task with the server's provider lists (`cveFeed/data/takeover_providers.json`); the scanner walks the zone cut, asks the registry and sends the control request (`cvengine_scanner.probes.dangling_dns`); a finding it could not rate keeps baddns's rating; `NEVER_LOCAL`: the server's `Net` and the local rating branch are deleted, only the rules and the provider lists stay |
| `egress_proxy.py`, `legacy_tls.py` (and the former `pinned_transport.py`, deleted with the server's last target lookup) | admission, proxy and TLS 1.0 client for the above | copied into the library (`cvengine_scanner.probes.transport`, `egress_proxy`, `legacy_tls`), held to the task's scope policy; a Sentinel takes its probe proxy from its own `CVENGINE_SENTINEL_PROBE_PROXY`, never from the server; the server's `legacy_tls.py` is deleted (nothing on the server speaks TLS 1.0), `pinned_transport` keeps only `resolve`, the address vetting that builds a task (the connection classes, `open_socket`, `read_body` and the proxy tunnel are deleted: this server opens no connection to a target) |
| DNS resolution in `discovery.resolve_names` | names to addresses | moved: the `dns_resolve` kind (contract 3) for `run_host_pipeline` and the retire check's lookups; `NEVER_LOCAL`: `discovery.resolve_names` is deleted. The CNAME, NS, MX, PTR, A and certificate-name reads of `hosting.py`, `domain_ownership.py`, `discovery.discover_ip` and the archive reviews moved as the `identity_check` kind (contract 3, `NEVER_LOCAL`) |
| `validation.run_http_head`, `run_script_read`, `run_fact_probe` | a validation re-test's HEAD, page and script re-read, version probe | moved: the `page_read` kind (contract 3: `head` and `libraries` reads under `probe_scope.for_page_read`) for the first two, `http_probe` and `nmap_verify` for the probe; `NEVER_LOCAL`: with no scanner the check is `failed` and retried, never read as clean. The reader of pages and scripts is `cvengine_scanner.probes.page_read` (Sentinel repo) |
| `nuclei_fp.control_get`, `wpscan_scan.plugin_titles` | the control GET of a path no site serves (the result screen's catch-all page test), the readme.txt of each WordPress plugin (the title an advisory is matched by) | moved: two more ops of `page_read`, `control` (answers status, redirect, length and a SHA-256 of the whitespace-collapsed body, never the body; only a `/.cvengine-control-<12 hex>` path is accepted; the path is a function of the origin so an asynchronous stage's replay asks the same task) and `readme` (up to 8 plugin slugs of one site, the title of each; `probe_scope.for_hosts` and `for_page_read` give the scope). One task per run chunk covers every origin that needs a control (`probe_dispatch.control_reads`). `NEVER_LOCAL`: no scanner means `ScannerUnavailable` (the chunk waits and stays due); a control read that could not be made keeps the finding tagged `unscreened-same-body`, never as one that was checked; titles that could not be read keep the titles already held |
| `wpscan_scan.detect` | the WordPress probe: `/`, `/wp-login.php`, `/wp-json/`, `/readme.html`, the upgrade directory | moved: `http_probe` with probe `wordpress-detect` (one task per chunk of hosts; a host's second web base is asked in a second round only when the first was not WordPress). `NEVER_LOCAL`: with no scanner able to take it, `ScannerUnavailable` is caught by `run_wpscan`, which records nothing for the sites (they stay due, never `not_wordpress`), still scans the sites that already show a sign of WordPress, and reports `probe_waiting`; a probe the scanner reported an error for is `failed` and asked again at the next scan |

### D. Pure code shared by both sides (becomes the library)

`fingerprint.py` (pure), `cms.py`, `versions.py`, `soft404.py`, nmap and nuclei parsers, nuclei flag builders, scan policy
constants (`-etags dos`, UDP port list, probe ports), `heavy_process.py` (the supervised runner).

Status (phase 6). The library (`cvengine_scanner`, hevnsnt/cvENGINE-sentinel#34) holds all of the above except `heavy_process.py`, which
ran processes and stayed on the server until phase 8, when it was deleted with the last local runs. The server pins the library in `web/requirements.txt` and no longer has its own
`cveFeed/fingerprint.py`, `cms.py`, `versions.py`, `soft404.py` or `cvengine/nmap_service.py`; `port_inventory.parse_xml` is the library's reader,
re-exported under its old name. Two parts stay on the server because they are not pure:
- reading a page's scripts (`cveFeed/js_libraries.py`: `script_sources`, `from_script_urls`, `from_script_body`). It fetches files, and it
  hands what it read to the library's `fingerprint.from_response` as `from_scripts` pairs;
- the CMS version evidence a probe stored (`cveFeed/cms_evidence.py`: `attested`, `superseded`). It reads `ProbeObservation` rows and
  applies the library's `cms.disproven` to them.

The flag builders and policy constants are the library's too (`cvengine_scanner.flags`), and the server has no copies of them:
- the nuclei run (`nuclei_flags`, with `-etags dos` always, `NUCLEI_SEVERITIES`, `NUCLEI_DEFAULT_PORTS`, `host_of`);
- the nmap fingerprint and full-port flags, the reviewed NSE scripts and `reviewed_scripts`, `EXTRA_PORTS` and `TOP_PORTS`;
- the UDP sweep (`udp_nmap_flags`, `UDP_PORTS`), `port_argument`, `CLOSED_PROBE_PORTS`, `MAX_OPEN_PER_IP`;
- the version probe's per-service scripts (`probe_nmap_flags`) and `KERNEL_MARKERS`.

A server module still names a constant where its own callers read it (`udp_scan.DEFAULT_PORTS`).
Each of those names is an import of the library's value, never a copy.

### E. Stays on the server

Correlation, triage, validation, the CVE feeds (`intel.py`, `distro_sync.py`), the work conductor and its fairness rules,
bug-bounty gates, exclusions and range safety, tenancy, persistence, reports (`report_pdf.py`), integrations (runZero, Tailscale
API, mail, bounty), and the passive third-party lookups (`ctmonitor.py` for crt.sh and Cert Spotter, `archive_urls.py` for the Internet Archive),
which send nothing to the target and need no vantage point.

### Open items from the inventory

- `cveFeed/templategen.py` ran nuclei to validate AI-written templates and to test approved ones: done, the `nuclei_validate` kind (contract
  version 3, in `NEVER_LOCAL`; the project's own Sentinels take it when there is no built-in scanner, contract 4); the local runners, the maintainer's loopback-fixture approval of a draft
  (`approve_reviewed_template`) and the signed-in template run were deleted with the local nuclei paths (T8). The template refresh, the nuclei
  binary, the server's template library and the approved bundle it packed for Sentinels are gone too (contract 11): the Sentinel builds the approved
  set from its own baked templates and its library's template index, an installed template's test names its path and hash, and the server reads
  the index for what it needs to know. The server also looks no target name up any more: the Sentinel that runs the work judges every address a
  name resolves to (an outside task says `external`, so an internal Sentinel holds it to public space), and the TLS audit and OpenVAS name a stored
  address. `tests/test_no_local_tools.py` fails a server-side lookup and a scan tool in the server image.
- `cvengine/tasks.py` starts no subprocess any more (the legacy `run_command` and its `geoiplookup` caller are gone); the memory gate (`heavy_job`) and its per-tool `heavy.<kind>` settings are removed as well.
- Anything run from `fullscan`, `probes` and `route_auth` that today shares Redis claims or ledgers with the server needs those
  claims moved to the server side of the contract (the server takes the claim, the task carries the answer).

## Target shape

- **Scanner library** (`cvengine_scanner`, in the Sentinel repo, pip-installable): runners, parsers, flags, policy constants, the
  scope floor, the contract schema and fixtures. cvENGINE pins it by commit sha (`web/requirements.txt`) and imports what it needs (policy constants to build
  targets, fixtures in tests). One copy.
- **Scanner service**: the Sentinel image, published to a registry with an SBOM and build provenance, amd64 and arm64: `main` is the newest build of the Sentinel's main branch, `sha-<12>` each build.
  It contains the tools, the daemon and the library. It does not contain the GVM stack, git, Go or a docker socket.
- **Built-in scanner**: a compose service with `restart: unless-stopped`, a healthcheck, a memory limit, `NET_RAW`, automatic
  enrollment at instance scope from a bootstrap secret in a shared volume, `self_update` off, and re-enrollment when its token
  expires. External Sentinels enroll the way they do today. Built, on by default (see "The built-in scanner's enrollment" below).
- **Transport**: HTTP pull for the built-in as well, with the same token, validation and trust model. A second channel would
  be a second code path. Latency is cut inside the one path: a Redis notify wakes the long poll and the dispatcher in place of
  polling every half second, and the long-poll waiter cap is lifted for the built-in token (built: the instance cap, and a Sentinel's token is never counted against its user's cap; the notify is built too, see "Asynchronous stages" below).
- **Parsing**: the scanner turns tool output into normalized facts and the server validates them (`clean_result`), for every
  kind. The raw-XML exception for UDP goes away, and the server stops parsing hostile XML in its own process.
- **Policy**: the server decides what to scan (conductor, bounty gate, exclusions, internal ranges, SSRF). The scanner keeps its
  own floor and enforces the scope policy carried in the task on every hop.
- **Probes**: a probe stage is one task for a batch of hosts, carrying a scope policy (exclusion list, in-scope domains, range
  floor). The scanner enforces it on every hop and reports the hosts it touched. Today each hop asks the database.
- **bbot**: a streamed job type. Partial results are posted as the run goes, screenshots travel as blobs, and the server
  can stop it. It does not fit "one result per task".
  - *Built (server side):* the `bbot_discovery` kind, contract version 3, with `$defs/partials` (the batches) and `$defs/scope_policy` (what the
    scanner may touch). `POST /api/v1/sentinel/tasks/<id>/partial` (`agentapi.sentinel_stream.report_partial`) takes numbered batches once and in
    order, holds them to the task's scope and stores them as `SentinelPartial` rows; `sentinel_stream.dispatch_stream` (the discovery stage) reads
    them in order and persists each through `cveFeed.discovery`'s own flush, then the final result closes the run. A stop of the scan ends the task
    at its next batch (409). `run_discovery` hands the run to a Sentinel that declares the kind; the kind is in `NEVER_LOCAL`, so with none able to take it
    the scan waits (`ScannerUnavailable`) and the target stays due. A project's bbot module keys go by reference (`secret_ref` `bbotkeys:<project id>`) to the built-in
    scanner and to the instance's own Sentinels that report `bbot_keys` (instance setting and per-Sentinel opt-out permitting), read once through the secure
    read; one gate, `sentinel_stream.key_delivery_decision` (see [SENTINELS.md](SENTINELS.md#discovery-api-keys-on-your-sentinels)). See [AGENT-API.md](AGENT-API.md) ("Streamed work").
- **Signed-in work**: the built-in fetches a stored credential through a single-use read tied to one task, written to the audit
  log. The credential is never in a task row. An external Sentinel is offered a signed-in task only when the sign-in's owner (an App
  Admin or the organization's admin) switched **Also send it to my external Sentinels** on for it (`allow_external_sentinels`), the
  Sentinel reports `secret_read_external`, was enrolled by an App Admin or that organization's admin, and covers the project; one gate,
  `agentapi/signin_delivery.decision`, answers for every place that offers, counts or reads such a task, and each delivery is audited as
  `sentinel.signin.delivered` ([SENTINELS.md](SENTINELS.md#stored-sign-ins-on-external-sentinels)).
  - *Built (server side, dormant):* `POST /api/v1/sentinel/tasks/<id>/secret` (`agentapi.sentinel_broker.read_secret`). The task
    carries `secret_ref` (an `AuthCredential` reference) and `secret_read_at`. Only the built-in agent, for its own claimed or
    running task, may call it. An atomic update of `secret_read_at` is won before anything is decrypted, so it answers once
    (409 after). Every call is audited as `sentinel.secret.read`. The broker leaves a `secret_ref` task out of next-task, queue and
    capacity for every other Sentinel. Rate limited.
  - *Built (dispatch and client):* the signed-in nuclei pass (`cveFeed.auth_nuclei.run_authenticated`) sends one task per credential and
    chunk with `secret_ref` set (`sentinel_dispatch.signed_in_stream`), offered only to a built-in scanner whose image reports the
    `secret_read` feature (`SentinelEff.reads_secrets`); the task the scanner receives says `signed_in: true`. The client reads the credential
    once, runs nuclei with a 0600 secrets file on a memory file system (`-sf`, `-dr`), wipes it and redacts any echo (cvENGINE-sentinel
    `client/signed_in.py`); any other Sentinel refuses such a task. Without such a scanner the pass waits: nuclei has no local path. The signed-in CVE template check is the `nuclei_validate` kind, built-in scanner only.
- **Updates**: the built-in scanner runs the image the release pins by digest (`scanner.lock.json`, the default of docker-compose.yml), published from the same
  Sentinel commit the server's scanner library is installed from. The owner decision of 2026-11-08 (follow the moving tag `main` so a Sentinel fix needs no
  re-pin) was reversed by the security review (S5, signed off by the owner): whoever could push to the Sentinel's `main` reached web, celery and the scanner at
  the next update with no review here. A Sentinel fix now reaches an install with the cvENGINE update whose pull request ran `scripts/scanner_lock.py bump`. The
  update scripts pull the pinned image, start it and keep it only once it is healthy and checked in with a contract version the server accepts, else put the
  previous image back. The built-in never updates itself from inside; the host does. The version check still compares against GitHub's head of the Sentinel's
  main branch (`agentapi.sentinel_version`) and shows how far behind the pin is. An operator who wants another image sets `CVENGINE_SCANNER_IMAGE` to a digest or tag.
- **Contract**: the file gains a `targets` half (server to scanner) next to `results`, a `contract_version` declared at
  registration and heartbeat, and a minimum contract version per kind. The server supports the current and previous
  contract for external Sentinels and sends a kind only to a Sentinel that can run it.

## Phases (strangler, never a big bang)

0. Result contract, fixtures and tests. Done in PR 276.
1. This inventory, kept current as work lands.
2. Publish the Sentinel image with an SBOM. Add the `targets` half and `contract_version` to the contract. Done. The image: the Sentinel repository's `publish.yml` pushes `ghcr.io/hevnsnt/cvengine-sentinel` for amd64 and arm64 with an SBOM and provenance on every push to `main` and every tag, prints the digest, and checks the image has no git, Go, GVM stack or docker socket; WPScan and its gems are installed from a lockfile with checksums and nothing is updated at build time. cvENGINE follows its `main` tag, with `scanner.lock.json` (`scripts/scanner_lock.py`) as the known-good floor. The contract: the `targets` half, `contract_version` declared at registration and heartbeat, `kind_since` and `min_supported_contract_version`, and the server offers a kind only to a Sentinel whose version can run it. The Sentinel client sends `info.contract_version` (2) and runs the `waf` kind (hevnsnt/cvENGINE-sentinel#25, #28: it asks a server for `waf` only when the server's contract has it, so a 1.3 server is unaffected). Contract version 2 adds the `waf` kind (schema, fixtures, a server-side `persist_waf_result`), offered only to a Sentinel that declares 2; the wafw00f stage dispatches it since 1.4. Contract version 3 adds `nmap_full`, `nmap_verify`, `node2shell`, `rdp_shot`, `db_probe`, `path_probe` and `nuclei_validate` (section B); the frozen fixtures of version 2 are in `tests/fixtures/sentinel_results/v2/`.
3. The built-in scanner service in compose, enrolled automatically, shown in system status. Done, on by default (`CVENGINE_BUILTIN_SCANNER=0` turns it off and revokes it): a default compose service on the image the release pins by digest, on a network of its own (`scanner_network`, shared only with web), with a health check on its heartbeats and a watchdog that restarts it; it reads its enrollment from the shared volume and re-enrolls by itself when its token is refused; `install.sh`, `make up`, `scripts/update.sh`, the web updater and `apply-update.sh` pull the pinned image, start it once the server answers and roll back to the previous image when it is not healthy and checked in ([UPDATES.md](UPDATES.md#the-built-in-scanner)); the upgrade rehearsal checks it comes up and enrolls. System status carries `scanning.builtin_scanner` and the Sentinels page marks its card Built-in.
4. Make waiting non-fatal before any fallback is deleted. Done. A stage whose kind may not run here and that no scanner took waits
   (`resources.ScannerUnavailable`): nothing is marked failed or recorded, the strip on every page says the scanner is offline, and the
   hosts of a scan or host run during which a stage waited are queued again as a deferred re-test (`cveFeed.scanner_wait`, due
   `CVENGINE_SCANNER_REQUEUE_MINUTES` later and held back while a scanner is still missing), so a scanner restart costs a delay, never a
   failed scan. It is a derived state, not the pause: the conductor keeps starting scans, and their stages wait for a scanner.
5. Move one kind at a time off this server, then delete its local path. Done in 1.4: every contract kind is in `sentinel_dispatch.NEVER_LOCAL` (the
   internal `discover` kind is Sentinel-only by design), `CVENGINE_LOCAL_FALLBACK` is ignored, and the fallback telemetry that gated the deletions
   (`agentapi.ScannerFallback`, `manage.py scanner_fallbacks`) is gone with the paths it watched.
6. Extract the shared library and delete the server's copies of the parsers and flags. The library is done (hevnsnt/cvENGINE-sentinel#34),
   and the server imports it for the fingerprint readers, the nmap parser, and the scan flags and policy constants (section D). The
   result contract has one source of truth, the library (T7): the server holds no copy and reads it from the library it installs, pinned by
   commit sha in `web/requirements.txt`.
7. Probes and bbot: the scope-policy task and the streamed job type, then move them. bbot: the streamed job type and its scope policy are built (see
   **bbot** above); the local run is deleted (T8).
   Probes in progress: contract version 3 has the scope policy
   for probe tasks (`$defs/probe_scope`: the names a task may ask, what is excluded, the server's address rules), computed by
   `cveFeed.probe_scope` when a task is built and enforced by the scanner (`cvengine_scanner.probes.policy`) at every hop, redirects and script
   reads included, which reports the hosts it touched and the hops it refused. Moved: the version and identity probes (`http_probe`), the
   discovery and retire-check lookups (`dns_resolve`), the zombie check (`alive_check`), the cloud storage checks (`bucket_check`), the virtual host and subdirectory application checks (`vhost_probe`, `subdir_probe`), the supplier posture checks (`supplier_check`), the anonymous web route check (`route_probe`), the TLS and mail hygiene sweep (`hygiene_check`), the dangling-DNS ratings (`dangling_dns_check`), with the pure readers they share (`versions`, `fingerprint`, `cms`, `wp_core`, `js_libraries`, `soft404`,
   `sensitive`) copied into the library. The route check's signed-in half moved too (`route_probe_signed`, built-in scanner only), and so did the screenshots (`web_screenshot`), the secret scan (`secrets_scan`), the SSH inspection (`ssh_probe`), the validation page reads (`page_read`) and the name and certificate reads (`identity_check`), with the Java runtime reads (`java_runtime`) and the version source reads (`version_read`, `version_digest` and `version_rows`), and since contract version 14 the connected source scan (`source_scan`): 41 kinds in all.
8. Drop the scan tools, Go and bbot from the server image. Done: `web/Dockerfile` builds nuclei in a throwaway stage and carries nothing else of the scan tools.

Exposed secrets (Kingfisher as the Sentinel kind `secrets_scan`, with a project inventory) is built on top of these phases; its design is in [SECRETS-PLAN.md](SECRETS-PLAN.md).

### Fallback telemetry (removed)

Step 5 used to delete a local path only after telemetry showed no fallbacks: `sentinel_dispatch._no_local` wrote a row to `agentapi.ScannerFallback` whenever
`CVENGINE_LOCAL_FALLBACK` let a kind run here, `manage.py scanner_fallbacks` printed the counts and the system status carried
`scanning.scanner.fallbacks` with a `ready_to_delete` gate. With every local path deleted there is nothing left to count: the model, its weekly prune, the
command, the status block, the reviewer's `local_share` check, the per-hour fallback caps (`CVENGINE_LOCAL_FALLBACK_NMAP_PER_HOUR`,
`CVENGINE_LOCAL_FALLBACK_NAABU_PER_HOUR`) and the fallback warning of the egress status are removed (migration `agentapi.0019_drop_scanner_fallback`
drops the table). `sentinel_dispatch._no_local` now only raises `ScannerUnavailable`.

## Work no scan asked for (the work planner)

A Sentinel task is created by a Celery job that waits for it and files its result; the dispatch (`agentapi/sentinel_dispatch.py`) has no queue of its own. Every producer was therefore a scan stage, a host assessment or a sweep, and capacity that none of them used sat idle. The work planner (`cveFeed/work_planner.py`, [PIPELINE.md](PIPELINE.md#the-work-planner)) is one more producer, and the only one that starts from what is *due* rather than from a scan: it measures the Sentinels (`sentinel_broker.planner_capacity`), and while slots are idle it queues batches of due `ssh_probe` and `secrets_scan` units through the same stage entry points (`ssh_scan.run_for_hosts`, `secrets_scan.run_for_hosts`) on its own `planner_queue`. It adds no task kind and does not touch the contract: a Sentinel sees an ordinary `ssh_probe` or `secrets_scan` task, with priority 0 (`PLANNER_PRIORITY`), the lowest, so claims still go to validation, smoke and scan stages first. Scanning stays on Sentinels only; a kind nobody can take is not planned and its units stay due. A Sentinel that cannot run a kind (capability, policy, "Paused after repeated failures", contract version) is no capacity for it.

## Risks

1. The scanner becomes a hard dependency. Addressed: a health check on its heartbeats, a watchdog restart, the status line and strip, non-fatal waiting with re-queueing (phase 4), a rollback of a new image that does not heartbeat, and the default taking kinds off the server only once the built-in scanner has enrolled (a host whose image never came up keeps scanning locally). `CVENGINE_LOCAL_FALLBACK=all` is the escape hatch.
2. The kinds list is longer than the eight that exist (section B). Deleting a local path before its kind exists breaks it.
3. Version coupling: two updaters must not exist. Addressed: the built-in scanner's self-update is forced off, and the server's update scripts and the Scanner update replace its image (the one the release pins), gated by the contract version the server reads (`web/agentapi/sentinel_contract.py`: a scanner below the floor is offered nothing, a newer one keeps the kinds this server knows). The image moves only by a reviewed pin bump in this repository, and the rails are: the update keeps a new image only once it is healthy and checked in, the previous image is the rollback, and `CVENGINE_SCANNER_IMAGE` holds a version.
4. The image was not reproducible (it installed WPScan and updated it at build time). Addressed: WPScan and its gems come from a lockfile with checksums, nothing is updated at build time, and the image is published with an SBOM and build provenance (a digest per build, which the lock records for the floor).
5. Per-task overhead at 10,000 hosts: testssl, UDP and WPScan are one task per target, each with rows and an activity line.
   Batch them in contract version 2.
6. Egress proxy, Tailscale and `CVENGINE_ALLOW_PRIVATE_TARGETS` lab installs applied to local scans and not to dispatched ones. Addressed:
   the Tailscale sidecar's route and the host network and macvlan overlays belong to the built-in scanner's own network namespace, and its settings reply carries `vantage` (`sentinel_settings.builtin_vantage`: the proxies, the bypass list, whether private
   addresses go through the proxy, and the private ranges the server may scan), derived at every reply, stored nowhere and sent to the
   built-in scanner alone, which applies it to nuclei, WPScan, testssl.sh, wafw00f and its scope floor. An external Sentinel ignores it. Its
   nmap OS guesses are judged as this server's own (they cross the same path). (The warning that an image too old to apply them would scan from the wrong network, `vantage_warnings`, is gone with the local fallback it described.)

   The scanner has a network of its own (`scanner_network`, shared only with web; it once shared celery's namespace). Every scan leaves from
   it, the server's containers carry no scan traffic and need no scanning privileges or networking, and the scanner reaches the server
   (`http://web:8000`) and nothing else of the stack: not Redis, not PostgreSQL. The Tailscale sidecar joins the scanner's namespace and the
   host network and macvlan overlays move the scanner, so a tailnet route or a LAN address is the scanner's alone. What it costs: recreating
   the scanner leaves the sidecar in a dead namespace, so `scripts/scanner.sh` puts it back after every scanner start
   (`cvengine_scanner_sidecar`); recreating celery or web touches neither.
7. Server tests that exercise scanning need a fake scanner. Addressed by `web/tests/fake_scanner.py`: a real built-in Sentinel that
   serves tasks through the broker (contract fixtures by default; fail, timeout, idle and offline on request), with
   `assert_ran_nowhere_locally(self, kind)` and `LocalFallback('none')`. A delete PR proves its kind with the pattern in
   `web/tests/test_fake_scanner.py`: real stage entry point, fake serving the result, assert what was stored and that no local runner
   ran; then the fake offline, where the stage waits and the target stays due.

## Single-box install

Add about 3 GB of memory (`SCANNER_MEM_LIMIT`; 1 GB on a host under about 7 GB, [DEPLOYMENT.md](DEPLOYMENT.md#memory)) and 1.5 GB of disk. If the scanner is offline, the work that needs it waits with a strip on every page, is never marked failed, and is queued again for when it is back.
Air-gapped installs get a release bundle with both image tarballs, the CVE seed and the template bundle, with the version
check off for the built-in.

## The built-in scanner is the last resort

External Sentinels take all scanning first. The built-in scanner is the path of last resort, the one a task takes when no external Sentinel is there for it. A task is routed like this (`sentinel_broker._claim`, `_left_to_externals`, `builtin_fallback_for`):

1. A Sentinel asks for work and the server offers it the queued tasks it is eligible for: its scope, its kinds (not denied by its capability policy, not cooling off after failures, a contract version that has the kind), its host and internal-network rules, a free slot and room under its per-kind cap.
2. When the built-in scanner asks, a task that an external Sentinel could run is **left alone**. An external counts when it is active, heard from within the live window (3 minutes), in scope of the project and host, has the kind enabled, and is not updating itself. Its free slots are not asked: a full external frees one soon, and the grace below ends the wait if it does not.
3. The built-in scanner takes the task anyway in three cases:
   - **No external is there for it**: none exists, none is live, none has the kind on, none covers the project or the address (a Sentinel outside a private network never counts for work inside it). It takes the task at once, as before.
   - **The task has waited longer than the grace**, `CVENGINE_BUILTIN_FALLBACK_SECONDS` (default `120`, `0` = at once, the old behavior): the externals are live and eligible but full or not claiming.
   - **Only the built-in scanner can run the kind** (`BUILTIN_KINDS` while it is in use: `path_probe`, `nuclei_validate`, `route_probe_signed`; `route_probe_signed` always), signed-in work and secret validation: no external is offered them, so none is there for them.
4. An administrator who sets the built-in scanner to **prefer** a kind (its capability policy) lifts the wait for that kind. Per-kind prefer between external Sentinels, and least-loaded balancing between them, work as before; the built-in scanner takes no part in either: an external is never held back for it, and once its own grace is over it takes the task without the prefer and balance holds.

The grace never costs a stage its task. A dispatching stage waits for a Sentinel to claim its task for the claim window (`CVENGINE_SENTINEL_CLAIM_TIMEOUT`, 120 s); while the built-in scanner stands back, the stage's claim window is the grace plus one claim window, and never more than its queue budget (`CVENGINE_SENTINEL_QUEUE_TIMEOUT`, 300 s). The grace itself is cut to the queue budget less 10 seconds (with a claim window you saved: less that window and two seconds), so the built-in scanner always has a window left to take the task before the stage gives up (a budget too small for any grace means no grace). OpenVAS tasks have no stage waiting and keep the whole grace, below their one hour in the queue.

What the rest of the server says follows the same rule. `capacity_state` (what a stage asks before it hands work over) counts only the external Sentinels' slots while one is there for the kind, so a full external is `busy` (the stage queues and the built-in scanner takes the task after the grace) and not `free` because the built-in scanner has room. It reports `externals` and `fallback_seconds`. Every list that names Sentinels (the reasons a kind has nowhere to go, the Sentinels page) names the built-in scanner last. The Sentinels page marks its card **Built-in, last resort**, explains the rule in a sentence and counts the tasks the built-in scanner and the external Sentinels finished in the last 24 hours (`GET sentinels/live`, `routing`).

## The built-in scanner's enrollment (server half, built)

It is on unless `CVENGINE_BUILTIN_SCANNER=0` (which makes the next run revoke the scanner's token and remove any blob), and `scanner` is a default compose service. The server
(`agentapi/builtin_scanner.py`, run every five minutes by `ensure_builtin_scanner`, or by hand with `manage.py ensure_builtin_scanner`) keeps one
instance-wide enrollment ready, owned by the oldest App Admin, valid 24 hours and renewed when under two hours are left, and writes it as a
provisioning blob to `/var/lib/cvengine-scanner/blob` (mode 0600, handed to uid 10001) on the `scanner_bootstrap` volume that only celery (writes) and
the scanner (reads, read-only) mount. The scanner redeems it through the ordinary bootstrap call; the server forces the name "CVEngine Scanner", removes the
file at its next run, and writes a new blob if the scanner is later lost (token revoked or expired). `web` is added to `ALLOWED_HOSTS` only while the
setting or the AI reviewer is on, because both reach the server as `http://web:8000` (`CVENGINE_SCANNER_SERVER_URL` overrides; the host network overlay sets
`http://127.0.0.1:8000`). Celery writes the first blob at start-up instead of waiting for beat, and the installer writes it right after the admin account
exists. The scanner reads the blob from the file itself (`CVENGINE_SENTINEL_BLOB_FILE`) and waits for it with no token; when the server refuses its token
later it forgets it and enrolls again with the next blob, never trying a spent one twice. The image is the digest `scanner.lock.json` pins
(`CVENGINE_SCANNER_IMAGE` holds another; `make scanner-build` builds the pinned commit from source).

It is shown in System status as `scanning.builtin_scanner` (`builtin_scanner.status()`: `enabled`, `enrolled`, `live`, `agent_id`, `name`,
`last_seen`; just `{'enabled': False}` while the switch is off), with a `problems` line for an App Admin when it is on and not enrolled ten minutes after the
server wrote its enrollment, or enrolled and not heard from for three minutes. Every Sentinel row of the Sentinels page and the agent list carries `builtin`;
the card of the built-in scanner shows a Built-in chip and no Update now button. The steps to try it are in [BUILTIN-SCANNER.md](BUILTIN-SCANNER.md).

## `CVENGINE_LOCAL_FALLBACK` (ignored since 1.4)

No kind runs on this server: `sentinel_dispatch.NEVER_LOCAL` holds every contract kind (`discover`, the internal ranges, is Sentinel-only by design), so
the variable has nothing left to allow. It used to be `all`, `none` or a comma list of the kinds that may run here when no scanner took them. It is
read nowhere now: a value in `.env` changes nothing, nothing warns about it, and it can be removed. A stage that needs a scanner raises
`resources.ScannerUnavailable` (a `MemoryBusy`) where it used to run the tool locally. Every stage that can see it waits: it records
nothing in the ledger (not `failed`, not `done`, so the target stays due and its claim is released; the one exception is the nmap fast scan,
which marks `done` an address a Sentinel already fingerprinted in full, so only the rest stay due, an address a Sentinel finished without a host row
or without every port naabu found among them: it is never fingerprinted here), the stage is not marked failed, and its activity line says "no scanner could take this work (<kind>)", never that memory was short. That covers the nmap
fast scan, the naabu sweep, the nuclei light, targeted and weekly deep passes, WPScan, testssl,
UDP, the web probes, the checks that read a target (certificates, DNS, pages, buckets, suppliers) and the kinds of contract version 3: wafw00f, node2shell, the RDP screenshot and the database check (the stage returns `skipped`), the
background full sweep (the address is swept later, with no back-off), the nmap probe (counted as held), the path check (no verdict) and the
template check (no AI template is written, an approved template's test reports the hosts as not tested). Only `ScannerUnavailable` is caught that way (nothing else raises a `MemoryBusy` now that the memory gate is gone), and a stopped scan (`ScanAborted`) is handled as before. When no Sentinel is live at all
for a project the wrapper raises before the stage body starts, so the pipeline catches it at the wrapper
(`discovery._waiting_for_scanner`, `run_wpscan`). Signed-in nuclei passes follow the same rule, through the built-in scanner's secure read. The hosts of a run during which a stage waited are queued again (`cveFeed.scanner_wait`).

The built-in scanner is sent this server's egress proxy and private-target setting (`sentinel_settings.builtin_vantage`), so its scans honor the server's own settings (risk 6). The older warning that an image without the `vantage` feature would ignore them (`scanning.scanner.vantage`) went with the policy it described.


### The "scanner offline" reading

Waiting is visible, not a pause. `agentapi/scanner_state.py` derives, from the Sentinels' own heartbeats and with nothing written, which kinds
are waiting: every kind (`waiting_kinds()`, none but `discover` runs here) for which no live, active Sentinel on the instance declares
the capability right now. It is cached for 15 seconds, and until the built-in scanner has enrolled for the first time it is empty and costs no query (a fresh install's stages wait all the same). `state()` adds `never_seen`: the
waiting kinds for which no Sentinel that could run them has ever registered, in any status (revoked and suspended ones count as seen), a `problems` line in the system status for an App Admin. OpenVAS is an opt-in add-on that is off by default, so its absence is not said (`OPTIONAL_KINDS`): it is left out of `kinds`, `never_seen` and every sentence until an `openvas` task is queued or a project or organization has switched the add-on on (and the instance switch is on); an OpenVAS scanner that registered and went offline is always said.

It is shown as a `scanning.scanner` block in the system status, a note ("Scanner offline: ... Nothing has failed; it resumes automatically when a scanner
reconnects.") and, for an App Admin, the never-seen sentence, and as a strip on every page (`static/cve/scannerbar.js`, `/cve/api/scanner`) with a
color and wording of its own, never the scanning pause's. The sweeps that run on their own schedules and would dispatch, raise, catch and log an
activity line every tick (the testssl sweep, the UDP sweep, the WPScan quick pass) return `{'skipped': 'no scanner is online for <kind>; the targets stay
due'}` before doing any of that. The WPScan quick pass asks again at the same attempt, so a returning scanner finds it and its tries are not spent.
It never writes `ScanControl`, never stops a running scan and never holds back local work: the CVE feed, the discovery start (the run is on a Sentinel, so the
conductor goes on starting it and only records `scanner_waiting` with its round), the internal-range Sentinel-only path are untouched. The OpenVAS tick already waits for a Sentinel only. A kind a Sentinel keeps failing (`failing_kinds`) is withheld from it
for a cool-off and so also reads as waiting.

A kind can also wait because it is **turned off**, not because a scanner is gone: a live Sentinel has it and its capability policy (the administrator's, the instance default of its class, or its own machine) denies it. `state()` then carries `disabled` (only when not empty): the waiting kinds that a live Sentinel has and denies, with no other active Sentinel that has them offline. The banner splits the two: "Scanner offline: ..." is only for kinds really waiting for a scanner (the `offline` sentence of `messages()`), and "OpenVAS is turned off on every Sentinel that has it. Nothing has failed; the work stays due until one is turned back on" (`disabled_message`, also in `messages`) for the others; a sweep's skipped text says the same. `waiting_kinds()` is still every waiting kind, so the sweeps stay off both.

**Why a kind has nowhere to go (`sentinel_broker.explain_none`, `NONE_REASONS`).** In the order a reader should act on them: `disabled`, `offline`, `withheld`, `inactive`, `outdated` (hard reasons: a Sentinel has the kind and something keeps it from taking it), then `busy`, `builtin`, `limited` and `never`. `busy` is back-pressure, not a fault: a live, enabled Sentinel has the kind and every slot it may use is taken, so the work waits its turn ("every Sentinel that can run bbot discovery is busy right now (johnny 5 of 5, other 5 of 5); this waits its turn and is asked again"; the names and loads are for administrators, and `public` is the same sentence without them, which is what a project member's activity line carries). `builtin` is work that reads a stored key or sign-in, so only the built-in scanner may run it while none is live. `limited` is a live Sentinel that declares the kind but whose own limits leave it out. `never` is said only when no Sentinel that covers the project lists the kind ("no Sentinel that covers this lists bbot discovery ...; they offer nmap, dns resolve"), and then names what the live ones do offer.

**Waiting is not failing.** `ScannerUnavailable.waiting` is true when the work only waited for a slot (`busy`, or a task nobody claimed in time while a Sentinel was live). Such work is recorded as an activity line with the status `waiting` (amber), never `failed`: `Discovery of example.com is waiting for a free Sentinel; it is asked again` (the scan record still reads "waiting for a scanner" and the target stays due, as before), `DNS lookups for example.com are waiting for a free Sentinel; ...`, and the dispatch line above, one per scan with a repeat count (`activity.settle_waiting`). The reviewer's `scan_errors` check counts `failed` lines only, so back-pressure is not counted there; the slot-waits are counted apart as `sentinel_waiting` (a note). A missing scanner (`disabled`, `offline`, ...) and every real failure stay red. When every live Sentinel slot is taken and at least `BACKLOG_MIN` (20) tasks are queued, `sentinel_broker.backlog()` gives one sentence, shown once above the activity feed (`/cve/api/activity` returns it as `backlog`; numbers only, no Sentinel names): "Your Sentinels are all busy: 1,300 checks are waiting. They are working through them."

### The capability policy

`agentapi/sentinel_policy.py` is the per-Sentinel, per-kind policy: `allow` (the default for a declared kind), `deny` (what `disabled_kinds` always meant) or `prefer`, and a per-kind `max_concurrent`. It lives in `Agent.managed_settings['kinds']` (the same `{value, at, by}` envelope as every managed setting, so last write wins and each change is audited with the map before and after) and, for kinds a Sentinel has no policy for, in `SentinelDefaults.builtin_kinds` (shipped as OpenVAS denied) and `external_kinds`. Resolution per Sentinel and kind: the machine's veto (`disabled_kinds` it reported; the server cannot lift it), the Sentinel's own policy, the instance default of its class (built-in or external), allow. Only a kind the Sentinel declares can be allowed or preferred (`409` otherwise).

`sentinel_broker.effective_capabilities` leaves out every denied kind, so `_claimable`, `refusal`, `capacity_state` and `eligible_sentinels` need no other rule. `_try_claim` then orders: deny, the per-kind cap (a queued task whose kind is at its cap for this Sentinel is skipped, a later task of another kind may be taken), then prefer (a task younger than `prefer_defer_for(kind)`, which is `CVENGINE_SENTINEL_PREFER_DEFER_SECONDS` (default 60, a ceiling) and for every kind but OpenVAS at most the stage claim window less two seconds so a preference never costs a stage its Sentinel, is held back from a Sentinel that does not prefer its kind while another live Sentinel that does is in scope, not updating and has room). `capacity_state` counts the slots of a kind as the sum over the eligible Sentinels of the smaller of their free slots and their headroom under the cap. With `why=True`, a `none` carries `reason` (`disabled`, `offline`, `withheld`, `inactive`, `outdated` or `never`) and a sentence naming each Sentinel that has the kind, which `dispatch_or_none` and the stages pass into the stage message. The OpenVAS tick logs one line per tick naming the state instead of passing silently over a project. The wire format to a Sentinel is unchanged: `settings.disabled_kinds` in the registration and heartbeat replies is derived from the policy (every denied kind), so a client that predates the policy keeps honoring it. After prefer, `_try_claim` balances: a task younger than `balance_defer_for(kind)` (`CVENGINE_SENTINEL_BALANCE_DEFER_SECONDS`, default 60; the same stage-window rule as `prefer_defer_for`, `_stage_window`: at most the claim window less two seconds for every kind but OpenVAS) is passed over by a Sentinel that holds tasks while `_lighter_elsewhere` finds another live Sentinel with a strictly lower `held / max_concurrent` that `_can_take` the task (live, not updating, free slot, per-kind cap, and the same `refusal` as `_preferred_elsewhere`: scope, hosts, credential, internal network, capability). The candidates (`_peers`) and what they hold are read once per `(project, kind)` for one pass (one query for the Sentinels, one for their tasks), with the rights shared with the prefer check, and the answer is memoised like the prefer answer, so a pass over many queued tasks does not query per task; a Sentinel that holds nothing skips the check altogether. A Sentinel that prefers the kind is never held back (prefer wins), the built-in scanner is a symmetric peer (signed-in work is refused to the others by `refusal`), and `CVENGINE_SENTINEL_BALANCE=0` is the kill switch. `activity_metrics` (the last hour's utilization, finished tasks and queue wait of each Sentinel and kind, and the queue depth by kind) feeds `GET sentinels/live` (`load` per Sentinel, `kinds`) and the system status (`sentinels.load`).

## An update does not wait for Sentinel work

Built. The approval updater (`scripts/apply-update.sh`) counts only work that runs on this server: a scan with an open `SentinelTask` or an open `StageRun` is waiting on a Sentinel and is left out of the drain count, so the update settles for at most 30 seconds (60 hard cap) and rebuilds while Sentinels keep their tasks. The state this needs is on the one `ScanControl` row: `update_started_at` (set when the update's pause is requested, once per update), `update_ended_at` and `update_grace_until` (set when the pause is released, `CVENGINE_UPDATE_GRACE_SECONDS` after it). `scan_control.in_update_grace()` is true from the start of the window until the grace ends (an open window older than 6 hours is not held for ever), and while it is true `sentinel_broker.reap_expired`, `_end_unreported` and the lease check of `report_result` do not expire anything, `extend_leases` takes up a lapsed lease, and `_claim` hands out no work during the pause itself (`scan_control.update_hold()`). The waits of a `StageRun` are restored with the outage taken out (`_Dispatch.restore` adds `scan_control.outage_overlap` to its deadlines once, recorded as `outage_credit`), and an update's pause no longer cancels a stage's chunk tasks (`sentinel_dispatch._stopped` asks for an operator's pause only).

`agentapi/sentinel_adopt.py` is the other half. `report_result` calls it, inside the row lock that moves a task to `done`, when `orphaned(task)` holds: no open stage run lists the task, and either its scan is closed or an update ran after the task was claimed (a stage that blocked in its worker died with it). A late result for a task the reaper had already expired is taken the same way when the reporting Sentinel is the one that claimed it (its claim audit row). `ADOPTERS` maps a kind to the function the stage itself uses: `nmap` to `port_inventory.persist_inventory` and the `nmap-fast` ledger service, `naabu` to `port_stage.persist_open_ports` and the `naabu` service, the three nuclei kinds to `save_vulnerability` (tagged `unscreened-same-body`, the stage's own tag for a result whose catch-all control read could not be made; the ledger is left alone so the hosts are due again at their time), and `bbot_discovery` to the discovery stage's `_flush` for the batches the Sentinel posted, then the `bbot` ledger service. Everything else keeps its result on the task row. An adopter that raises is logged and the task still ends `done` with its result; a second delivery finds the task `done` and answers `duplicate`. The audit log gets `sentinel.task.adopt` per task and the activity feed one line per project and update (*Adopted N results a Sentinel held during the update*).

The Sentinel's side is a spool on disk (`client/spool.py` in the Sentinel repository): a result that cannot be delivered after a few quick tries is written atomically, delivered oldest first with a backoff capped at 60 seconds for `CVENGINE_SENTINEL_SPOOL_HOURS` (default 6), before the first heartbeat after a start or reconnect, and counted in the heartbeat's optional `info.spool` for the Sentinels page. Nothing in the contract or its version changes, and there is no new task kind.

## Asynchronous stages (queue Q4)

Built. A stage that hands work to a Sentinel no longer holds its Celery worker while the Sentinel works. Before this, the stage created the
`SentinelTask` and polled it every half second until it was reported or a budget ran out, so the scans in flight were capped by the number of
workers. Now the stage writes its waits to an `agentapi.StageRun` row and returns; the worker takes other work. When the last task of the run
ends (reported done or failed, expired, canceled, released), a completion callback continues the stage from where it stopped, persists the
results as before, and goes on with the next stage. `CVENGINE_ASYNC_STAGES=0` brings back the blocking wait.

**What waits this way.** Every stage that blocked: the nmap fast scan (its naabu sweep and its nmap fingerprint are two waits), the nuclei
technology and AI-targeted passes, WPScan (in the pipeline and the quick pass), the weekly deep nuclei pass, the testssl.sh sweep, the UDP sweep,
an internal scan and an internal range's discovery. Their entry points are `discovery._run_pipeline` and `run_host_pipeline` (adapters `pipeline`
and `pipeline.host`, which also serve host assessments and re-tests through continuations), `internal_scan.run` (`pipeline.internal`),
`internal_discovery.discover_range` (`internal.discover`), `tls_audit.sweep_all` (`sweep.testssl`), `udp_scan.run` (`sweep.udp`),
`tasks.weekly_deep_nuclei` (`nuclei.weekly`) and `wpscan_scan.run_quick` (`wpscan.quick`). OpenVAS never blocked (each tick polls its task);
its task is now watched (`stage_runs.watch`, adapter `openvas.import`), so a report is imported as soon as it arrives instead of at the next tick. A bbot discovery on a Sentinel (`sentinel_stream.dispatch_stream`, a streamed task) still waits in its worker, because it stores each batch as it arrives; moving it to a run is the `watch` pattern below, with the batches stored by the callback.

**How a stage is continued: replay.** A stage is unchanged code that calls `dispatch_or_none` or `dispatch_many`. Inside a run those calls are
keyed by kind and target (`stage_runs.task_key`; a WPScan token and the nuclei template policy are left out of the key). The first pass that
asks for a key creates the task and stops (`stage_runs.Suspend`, a `BaseException`, so a stage's own `except Exception` never takes it for a
failure). The callback runs the same stage again; this time the call finds its task over and ends it exactly as the blocking wait did:

- the same activity line is closed (`Sentinel X checked in nmap work for ...`; or, when no slot freed up or no Sentinel claimed it, one amber `waiting` line per scan, `nmap work for example.com is waiting for a free Sentinel slot; the targets stay due until a scanner can take the work`, which counts up (`x3`) instead of repeating and is never a failure);
- `_no_local` makes the same decision: `ScannerUnavailable` (the stage says it waits, records nothing in the ledger, releases its claim);
- `dispatch_many` keeps its window (the free slots, the stage's share, `CVENGINE_STAGE_PARALLEL`), refills it when any chunk ends, stops
  sending when a chunk goes unclaimed or the last Sentinel leaves, and yields nothing until every chunk is over, so a stage never handles a
  chunk's result twice. A nuclei pass sends all its targets in one call when it runs this way, so its findings and counts are saved once.

What a stage does before its waits is done again on each pass, so it must be safe to repeat. The ledger makes the scan stages so (a naabu sweep
that was recorded is not run again). For the rest the engine keeps what an earlier pass did: a pipeline stage that finished returns the result
it had and its `ScanActivity` row is not made twice (`discovery._stage`); `stage_runs.once(name, fn)` keeps a step that must not repeat (the AI
targeting plan, an inter-stage carry-forward, the internal scan's address row); an activity line an earlier pass wrote is not written again;
a fallback row is written once per decision; and a Redis claim taken inside a pass (the ledger's, a sweep's, the discovery lock of the target)
belongs to the run and is held, not released, while the run waits, then taken back by the next pass.

**The budgets.** The claim budget (120 s), the queue budget for a busy fleet, the completion budget counted from the claim, the reap of a Sentinel
that stopped heartbeating, the last Sentinel leaving and a stop of the scan (which cancels fanned-out chunks, as before) are kept by
`stage_runs.drive`: a Celery countdown at the moment the next budget ends, at least once a minute, on `cve_feed_queue`. A stop of a scan
(`resources.request_abort`) drives its runs at once.

**Restarts.** Nothing lives only in a worker. `stage_runs.tick` (beat, every minute, `stage_runs_tick`, and the 15-minute `reap_stuck_jobs`)
drives a waiting run whose deadline passed without a drive, queues again the callback of a ready run that never started, and makes ready again a
run whose pass lost its worker (its lease, renewed every minute while a pass works, ran out); that callback replays the stage. The orphan reaper
(`reaper.expire_orphaned_running`) leaves a scan or host assessment alone while a run carries it. During an update, old workers' blocking waits
finish as before; the new table is new, so nothing old writes to it. The callback, the drive and the tick are exempt from the pause gate: they
finish work already in flight, as a blocked worker did.

**Wake-ups (`agentapi.sentinel_notify`).** A queued task (any creator: a `post_save` hook) pushes a token on
`cvengine:sentinel:wake:agent:<id>` of every live Sentinel that could take it; a claimed or ended task pushes one on
`cvengine:sentinel:wake:task:<id>` and, when it ended, on the agent key of the Sentinel whose slot it freed. The long poll (`next_task`) and the
blocking dispatcher wait with `BLPOP` on those keys instead of sleeping one second or half a second. Each wait still wakes by itself after the
safety interval (`CVENGINE_SENTINEL_WAKE_POLL_SECONDS`, default 5); a long poll whose task is held back for a preferring or less loaded
Sentinel looks again after one second, as before, since that task becomes free by time alone. Without Redis the waits sleep as before. A reported
result wakes its `StageRun` directly: `task_ended` queues the callback in the same request.

**Metrics.** `stage_runs.metrics()`: `waiting` and `waiting_by_kind` (the stage a pipeline waits in, such as `nmap_scan`, or the adapter for a
sweep), `oldest_wait_seconds`, `ready`, `callback_latency_p50_seconds` and `_p95_seconds` (last task ended to callback started, last hour),
`slots_freed` (the workers the waiting runs would hold if they blocked: one each), `freed_seconds_1h` and `resumed_1h`. They are in the system
status (`sentinels.stage_runs`, and a `problems` line when a stage has waited four hours) and in `GET sentinels/live` (`stage_runs`, over the
caller's projects), shown as a line under the summary of the Sentinels page.

### Writing an adapter for a new kind

A new stage (the WAF fingerprint, `nmap_full`, the probe kinds, `secrets_scan`) gets all of this by calling `dispatch_or_none` or
`dispatch_many` from a stage that is entered through `stage_runs.run`. The adapter is three things:

```python
from agentapi import stage_runs

def run_for_scan(scan_id, runner=None):
    if runner is not None:                       # a test's seam: no StageRun, the stage waits in its worker
        return _run(scan_id, runner)
    return stage_runs.run('waf.scan', {'scan_id': scan_id},       # JSON only: ids and flags, never a credential
                          first=lambda: _run(scan_id, None), scan=scan_id)

def _resume(context):                            # the completion callback: the same work, from the context
    return _run(context['scan_id'], None)

stage_runs.adapter('waf.scan', queue='discovery_queue')(_resume)  # the queue the work belongs on
```

and the module goes in `stage_runs.ADAPTER_MODULES`, so a worker that did not import it can still run its callback. Inside a pipeline stage
(`discovery._run_stages`) nothing more is needed: the `pipeline` adapter replays the pipeline and `_stage` keeps the finished stages. A caller
that does something with the result passes `then=('<continuation>', {args})` and registers it with `@stage_runs.continuation`; `run` returns
`stage_runs.is_waiting(result)` while it waits. Code before the dispatch must be safe to repeat: use the ledger, `stage_runs.once`, and
`stage_runs.remember` / `recall` for a sweep's place in its list (see `tls_audit.sweep`). A job that creates its own tasks (a streamed bbot job)
uses `stage_runs.watch(adapter, task_ids, context)` to be called back when they end.



## The Sentinel watchdog and the Sentinels page

A Sentinel runs its own watchdog (Sentinel repository, `docs/WATCHDOG.md`): a thread that stops a hung tool (no CPU and no bytes for 15 to 30 minutes) or one past
its hard deadline, lets work that waited for memory behind long runs start inside a bounded overcommit while real free memory allows it, kills tool processes
left behind by a finished task, restarts a stuck heartbeat thread, ends a stuck process so its container restarts, and stops taking work on a full disk. It
reports itself in the heartbeat's optional `info.watchdog` (last tick, actions in the last hour, kills, overcommit, up to eight recent actions); a server that
does not know the field would drop it, this one stores it clipped (`agentapi.sentinel_settings.clean_watchdog`, never refused) and the Sentinel's detail carries
`watchdog` (`watchdog_view`): its recent actions in plain words, whether it still ticks, and `problem`.

A Sentinel that waits for memory is applying back-pressure on purpose (a memory budget stops two long nuclei runs and a third from exhausting a small host). The
Sentinels page therefore draws that wait as one amber line ("Waiting for memory, 8 min: nuclei (light), ... held by nuclei (deep) on umbrella (13 min)") and turns it
red only after `WAIT_RED_SECONDS` (20 minutes, `web/static/cve/sentinel-settings.js`): longer than the watchdog should ever allow, which means the Sentinel is
old, has its watchdog off, or really lacks memory. The result contract is not touched.

**Hook for the server-side watchdog.** `sentinel_settings.watchdog_problem(agent)` returns a sentence when a live Sentinel's watchdog has not ticked for 180
seconds (while its heartbeats arrive) or has stopped three or more tasks in the last hour, else `None`. The server watchdog (`cveFeed/watchdog.py`,
[WATCHDOG.md](WATCHDOG.md)) calls it for each live Sentinel on every pass and keeps one administrator notice, `watchdog_sentinels`, while any has a problem;
the notice resolves itself when none has. It changes nothing on the Sentinel.
