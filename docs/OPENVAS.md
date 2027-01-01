# OpenVAS (Greenbone)

OpenVAS is an optional second vulnerability scanner. **A Sentinel runs it** (kind `openvas`, `sentinel_dispatch.NEVER_LOCAL`): the Sentinel's own Greenbone Community Edition stack scans, and cvENGINE hands it a task and imports what it reports back, as findings and CVE evidence. **This server never talks GMP to gvmd and never runs a scan**; there is no local path and `CVENGINE_LOCAL_FALLBACK` cannot bring one back. It is **off by default and costs nothing while it is off**: no scheduled work and no task. Turning it on is one decision for the whole instance (an App Admin), and then the organizations choose what is scanned. The `openvas` compose profile in `docker-compose.yml` and the host scripts that start it (`make openvas-up`, `scripts/openvas-sync.sh`) are no longer used by the application: the web container no longer asks the host to start them.

OpenVAS finds what nuclei and nmap do not: it runs tens of thousands of network vulnerability tests (version checks, protocol-level checks, default credentials, weak configuration) against every port of a host. It is slow, it is heavy, and its version-based results are often wrong about backported fixes, which is why cvENGINE only treats the high-confidence ones as confirmed (see Results).

## What you need

The Sentinel that runs it needs the Greenbone stack (gvmd, its PostgreSQL, Redis, the scanner and the feed data) and declares the `openvas` capability only while that stack can scan (the Sentinel repo's README and `client/openvas.py` say how: the feed must be loaded, its login made, the scan configuration verified). Greenbone's container guide gives no hardware figures; the Sentinel host needs roughly 4 GB of memory once loaded, 2 vCPUs, about 60 GB of disk for the first synchronization, and hours for that first synchronization. This server holds no GMP login and keeps no memory or disk floor for it.

## Turn it on

An **App Admin** opens **Administration > OpenVAS** (or the Settings tab) and presses **Switch on**. That enables the sweep's beat entry; nothing is started on this host. Then App Admins and Org Admins tick the organizations or projects to scan. Hosts are handed to a Sentinel that declares `openvas` for the project (the page lists each Sentinel as ready, or says why not). With no such Sentinel the hosts simply stay due.

Who can do what: only an **App Admin** switches the add-on on or off for the instance (the choices are kept when it is off). While it is off nobody can choose anything, and an Org Admin is told an App Admin has to switch it on first. Once it is on, an App Admin sees every organization and an **Org Admin** sees only the organizations they administer and those organizations' projects. Members and auditors see nothing. Every choice is in the audit log.

A run an earlier version started against this server's own gvmd (no Sentinel task) is closed as failed at the next step and marks no host failed: the hosts stay due and go to a Sentinel. The old in-stack containers are removed by the update ([below](#images-pins-and-updating)); their data volumes stay until you remove them.

## What gets scanned

OpenVAS is slow (about 4% an hour on one host with the safest settings, so one host takes between half a day and a day) and intrusive, so it is spent **only where it matters**, and only in the projects someone opted in (a project, or a whole organization):

- **Fire or Smoke only.** A host is scanned only while its heat is Fire or Smoke (the color on the host card: a CVE match rated hot, or an open finding rated medium or above). Clean, Ice and Unscanned hosts are never scanned. The order is Fire before Smoke, then the host with the most fire reasons, then the most smoke reasons, then the one that has waited longest. OpenVAS is a confirmer, so a CVE match counts here at the heat it would have once proven (`threat.validation_heat`): a host whose only reason is a known-exploited CVE whose version is not proven shows Smoke on its card but is Fire for OpenVAS. Under the KEV heat policy (the default, `CVENGINE_HEAT_POLICY=kev`) a CVE that is neither on the KEV nor exploited is ice however high its CVSS or EPSS, so **a host whose only CVEs are ice no longer qualifies** (before the policy, a high or critical CVSS was enough), whether they are CVE matches or scanner findings that name the CVE (a scanner finding with CVE ids follows the CVE rule: hot is Fire here, not hot is Ice); an open scanner finding that names no CVE, rated medium or above, still makes a host qualify. `CVENGINE_HEAT_POLICY=legacy` restores the old selection (see [Fire, smoke, and ice](FIRE-SMOKE-ICE.md#from-the-feed-to-your-hosts)). The heat the queue and the host's Checks line name is that one.
- **Automatic.** Nobody has to list anything: a host that turns Fire or Smoke becomes due by itself, and one that cools to Clean leaves the queue. The old "every name the project's scans found" fallback (`CVENGINE_OPENVAS_AUTO_HOSTS`) is gone.
- **Listed and forced.** `hosts` on `openvas/projects/{id}` still adds hosts someone named, but the heat gate still applies to them. `forced_hosts` (a subset the administrator marks) lifts only the heat gate, for a host to be scanned whatever its color. Forcing never lifts the ownership refusals below.
- **One host per task**, with a time budget per host (`CVENGINE_OPENVAS_MAX_HOURS`, 24). When the budget runs out the task is stopped and **what it found so far is kept** (a partial scan: the findings are stored, nothing an earlier scan found is closed by it, and the host counts as scanned). A task that found nothing before the budget ran out is a failure like any other.
- **Why a host is or is not due is shown**: `GET openvas/projects/{id}/queue` (Settings), the Sentinels page (`openvas` in `GET sentinels/live`: the run, the hosts due next in order, and the hosts that are not due with the reason) and the host's check coverage say, in plain words, "not Fire or Smoke (clean)", "a CDN edge", "a third-party platform (Atlassian Cloud) shared with other customers", "a documentation address range", "this cvENGINE server", "scanned 3 days ago", and so on. Above the collapsed **Not due** list the Sentinels page shows one summary line such as `33 not due: 20 not Fire or Smoke, 8 scanned this week, 5 on shared platforms`. The server groups the per-host reasons into fixed categories (`QUEUE_REASONS` in `cveFeed/openvas_scan.py`; a reason it does not know is counted as `for other reasons`) and counts every host, not only the rows the list shows (`not_due_summary` and `not_due_groups` in `openvas`; `counts` are exact too). The per-host list is unchanged.

Every host, chosen or not, is vetted at every sweep:

- each name must be a host of that project (another project's host is never scanned);
- hosts excluded for the organization or archived are dropped (`cveFeed.exclusions`), as is any host whose stored address is one a scanner may not be pointed at (`scannable_hosts`, the newest stored address: the server looks no name up, and the Sentinel judges the address again);
- GVM is given the **numeric address** that was vetted, never a name, so a name re-pointed after it was stored cannot redirect the scan;
- **tailnet addresses (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) are never given to OpenVAS**, even for a project with a connected tailnet. The scanner containers have no Tailscale interface, so the packets would leave by the Docker host's default route.
- **shared infrastructure is never given to OpenVAS**: a name or address recorded as a CDN edge or a vendor's shared front (Microsoft 365 autodiscover and device enrollment, Google Workspace, a PaaS such as Netlify or Heroku, `cveFeed.hosting`), and any other name recorded on such an address. These are other customers' machines, not the project's to test;
- **documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and this instance's own address are refused**: its own address is `CVENGINE_SELF_ADDRESSES` (which the installer and every update write) and the older `CVENGINE_OWN_ADDRESSES` (comma separated, for an instance behind a CDN, NAT or a load balancer), plus what `DOMAIN_NAME` resolves to, except an address inside a CDN's shared edge range: a name behind Cloudflare resolves to addresses that front many other sites, so they are not taken for this server;
- a task that fails for want of a working scanner (a Sentinel that stopped answering, its gvmd not reachable or not answering, its feed still syncing, a login or scan configuration problem) **marks no host failed** at first: the hosts are tried again at the next step. A task that fails after the scan ran marks its hosts failed, and they are asked again after three days;
- **one host, many names**: GVM scans the address, so when a host is scanned every other name of the project that has that address is counted as scanned too, and is not scanned again at the next step;
- **a result set cut at the cap** (5000 results, highest severity first) is imported as a partial scan: what it found is kept and nothing earlier is closed by it;
- a task whose report names **no scanned host** is **inconclusive**, not a scan: no host is stamped as scanned, the run says "OpenVAS ran but reported no scanned host", the host's reason says the same, and it is asked again after three days;
- the global pause is honored, projects take turns (the one scanned longest ago goes first), and the project's hosts are visited once a week each (`CVENGINE_TTL_OPENVAS`, hours; a host that failed waits three days, `CVENGINE_TTL_OPENVAS_FAILED`).

The sweep runs on its own queue (`openvas_queue`), every 15 minutes. Each step is small: import the running task's report, or hand the next due batch of at most `CVENGINE_OPENVAS_MAX_HOSTS` hosts (default 1, at most 16) to a Sentinel as **one task for one project**. **One GVM task runs at a time**, enforced by a database constraint (`OpenvasRun`). While scanning is paused the step starts nothing, and when an App Admin pauses everything it expires the running Sentinel task (an expired task marks no host failed).

**How results are read.** The Sentinel reads its gvmd's report (`client/openvas.py`) and sends back the results, the addresses gvmd scanned and the counts. The server cleans and bounds every field (`sentinel_broker`), then imports it: a result for an address the task did not name is ignored, and results gvmd left without their CVE references (a stale NVT cache, greenbone/gvmd#3220) make the run partial, so nothing earlier is closed and the hosts are asked again after three days.

**The activity feed.** A run shows as one line from start to end, "OpenVAS run 12 on www.example.com (Sentinel task 7)", which ends "finished after 1 h 23 min" (or failed, and why); the import adds a line with what it found under the same name.


## The scan configuration, and what it leaves out

The task uses a configuration the Sentinel builds in GVM, **"cvengine-sentinel scan of tests that do not attack"**. It starts from the built-in "Full and fast", and the Sentinel chooses its tests one by one at every scan. The scanner preference `safe_checks` is on. When the owner allows logins and writes it uses a second one, `cvengine-sentinel safe scan`, the name earlier releases gave theirs.

**The rule: a test that can attack and was not read in full does not run.** Greenbone files every test under a category. The Sentinel asks GVM for it and leaves out every test that is filed as an attack, mixed attack, destructive attack, denial, kill host or flood. It also leaves out every test whose category is unknown.

Left out as well:

- **Denial of Service**: tests that crash or hang the service they probe. A vulnerability scan that takes a customer's service down is an incident, not a finding.
- **Brute force attacks**: password guessing, which locks accounts out and is a different act from checking for a known vulnerability.
- **The ports of industrial and building controllers** (TCP 102, 502, 1911, 1962, 2404, 4911, 5094, 9600, 20000 and 44818, UDP 3671, 9600, 44818 and 47808): the data of a service detection can hang a fragile controller. The target's port list has none of them. `CVENGINE_NMAP_INDUSTRIAL_SCRIPTS=1` puts them back. A finding on one of these ports from an earlier scan stays open.
- **SNMP**, the family and UDP port 161. Reading SNMP takes a community name, and the default ones are passwords. Every other test that reads SNMP needs the name that worked, so none of them asks. Lost: products and versions only SNMP shows. A finding about such a product stays open.
- **Default Accounts**, which signs in with the passwords vendors ship, and **439 tests by number**, whatever their category: 174 sign in with a known or made-up name or password, 228 write to the target, change it or run a command on it, 37 can crash a service. Examples: 1.3.6.1.4.1.25623.1.0.10498 writes a file to a web server and then tries to delete it, 1.3.6.1.4.1.25623.1.0.140054 changes the time servers of a modem, and 1.3.6.1.4.1.25623.1.0.900816 resets the password of the administrator of an old WordPress. The list is `client/openvas_left_out.py` in the Sentinel repository. Greenbone's own two options against known passwords ("Disable brute force checks" and "Disable default account checks", test 1.3.6.1.4.1.25623.1.0.103697) are set as well.
- **The "Local Security Checks" families**: they judge the packages a login lists, and no scan has a login.

**What each switch brings back.**

| Switch | Brings back | Still out |
| --- | --- | --- |
| `CVENGINE_OPENVAS_LOGINS_AND_WRITES=1` | attack and mixed attack tests, tests of unknown category, Default Accounts, the 439, the local checks. Greenbone's two options against known passwords are no longer set | Denial of Service, Brute force attacks, and every test filed as destructive attack, denial, kill host or flood, because `safe_checks` stays on. SNMP and the controller ports |
| `CVENGINE_SNMP_PUBLIC=1` | UDP 161 and the SNMP family, asked with the community name `public` only | the list of other default community names: Greenbone's option against password guessing stops it. It is tried only when both of these switches are on |
| `CVENGINE_NMAP_INDUSTRIAL_SCRIPTS=1` | the ports of industrial and building controllers | everything else above |

The scanner's own default is to run every test another one depends on, also one the configuration leaves out. cvENGINE switches that off (`auto_enable_dependencies`).

**No scan starts unless all of this can be read back from GVM**, the families and the single tests included. The scan then fails and says what is wrong.

**What is lost.** Of the 95,109 tests in Greenbone's public feed of 2026-12-31, 29,568 run. 59,414 of the others are local checks, which find nothing without a login. About 3,700 are tests that attack. So OpenVAS no longer proves a flaw by trying it. It reports what versions and settings show. It says nothing about PostgreSQL and Redis, because their detections try a default password, nothing it would read from an SSH banner, because its SSH detection tries a made-up name and password on every server, and nothing that only SNMP shows. cvENGINE still reads SSH versions with nmap and its own SSH inspection.

**When an earlier finding closes.** The task names the tests of the findings stored for its hosts, and the Sentinel answers which of them ran and could still speak, and why the others could not. Only the finding of a test that could speak closes when a complete scan does not report it again. The host page says why another one stays, and names a switch only when it helps:

| Why it stays | What helps |
| --- | --- |
| Its test was left out, or needs what a left-out test finds | `CVENGINE_OPENVAS_LOGINS_AND_WRITES` |
| Its product is read on a port of an industrial or building controller | `CVENGINE_NMAP_INDUSTRIAL_SCRIPTS` |
| It is about the host as a whole, and SNMP may have named the product. This holds also when no SNMP agent was ever seen: the UDP sweep asks with `public` only, so a device with another name is unknown to it | `CVENGINE_SNMP_PUBLIC` and `CVENGINE_OPENVAS_LOGINS_AND_WRITES` together |
| Greenbone changed its test after the Sentinel was made. The test ran, but nobody has looked at what it needs now | a newer Sentinel, no switch |
| Its test is for Windows, and nothing recognized the system of a scanned host | no switch |
| Its test is not in the feed any more, or what it needs is not known | no switch |

**Nothing else closes such a finding. Once it is fixed, a person must close it.** Expect more of them over time: in December 2026 Greenbone changed 723 of the 22,464 running tests that name a CVE. For the same reason a scan that left tests out takes nothing off the software list of a host (Host Details): it only adds and updates.

**Which Sentinel.** The Sentinel must know contract 16 and say `openvas_reads_only`. An older one cannot leave these parts out, or cannot say which tests answered, so it is given no OpenVAS work until all three switches are on. The hosts stay due, and the Sentinel's card and the host's check coverage say why.

**What cannot be promised.** OpenVAS runs Greenbone's tests, tens of thousands of them, and Greenbone changes them every day.

- The rule trusts the category Greenbone gives a test. A test filed as "gather information" that signs in or writes still runs, unless it is one of the 439.
- An AI model made the list of 439, not a person: it searched the 95,109 tests of the feed by pattern and read the lines that build the requests of what it found. Reviews found misses twice. After that it read the 1,114 running tests that send something themselves, half of them only by the addresses they ask for. There can be more. A test Greenbone adds later is not on it.
- Which test needs another is worked out from a copy of the feed (`scripts/openvas_reach_lists.py` in the Sentinel repository). It cannot see an entry whose name a test puts together only while it runs, one a test reads without declaring it, or a host SNMP called Windows and something else calls another system now. In such a case a finding can close although its test could not speak.
- Some tests put a made-up name into a login form, which a server can log or count.
- Tests still sign in to FTP as `anonymous`, and to Windows shares without a name. Both are public access by design.
- Any scan of this size sends unusual requests. A fragile service can fail on one that is harmless elsewhere.

So OpenVAS is the one tool here that is not free of risk with every switch off. It stays off until an administrator switches it on. Do not point it at a host that must not be disturbed.

cvENGINE never alters the built-in configuration. Neither a new family nor a new test joins its own without the check above.

## Results

Only results that name a CVE are imported. For each result cvENGINE keeps its host, port, NVT OID, name, CVSS score, threat, quality of detection, the NVT's summary, impact and solution, its reference URLs and the result text.

| | |
| --- | --- |
| **Dedupe key** | host, port and NVT OID: one `ProbeObservation` (probe `openvas`), one Vulnerability row and one match per key, however many scans report it |
| **Finding** | a Vulnerability, source `openvas`, template id `openvas:<OID>`, CVE ids, references, solution as remediation, the result text as extracted result. Severity from the CVSS score: 9.0 and up critical, 7.0 high, 4.0 medium, above 0 low |
| **Evidence** | a `CVEMatch` (source `openvas`) for each CVE the catalog knows (not rejected, not local only), with the OID, QoD and result text |
| **Hard evidence** | only a result of a **hard type** (`remote_active`, `remote_vul`, `remote_app`, `exploit`, `package`, `registry`: the check ran against the service or read the installed package; QoD 95 or more when gvmd gives no type). QoD 80 is `remote_banner` or `executable_version`, a version read from a banner or a binary, and a backport defeats it, so it is not hard evidence: `template_result` is `vulnerable`, version in range, confidence 0.95. A lower one ("version possibly affected", a banner that a backport may defeat) is stored with its QoD, tagged `qod-unconfirmed`, with no template result, an unknown version range and confidence at most 0.5, so it can never confirm a finding. A **behavior check** is not hard evidence for its CVEs either, whatever its type: an NVT that identified no product and no version, whose CVEs name more than one vendor ("HTTP Debugging Methods (TRACE/TRACK) Enabled" lists Solaris, IIS and HP advisories and only reports that TRACE is enabled). Its QoD is about the behavior, not whether each vendor's CVE applies to this host, so those matches are stored like an unconfirmed result (`evidence.generic_check`), the AI judges whether the product runs on the host, and the scanner finding itself stays a confirmed finding. A **policy check** is not hard evidence for its CVEs either: a protocol, cipher or end-of-life detection ("SSL/TLS: Deprecated TLSv1.0 and TLSv1.1 Protocol Detection" lists BEAST and FREAK; its QoD 98 is the quality of "TLS 1.0 is offered"), or one whose detected CPE is a protocol's (`cpe:/a:ietf:...`, whose version is the protocol's and is not stored as the match's). Its matches carry `evidence.reference_check`. When a check names a fixed version past the installed one, the triage prompt says so, so a CVE record narrower than the vendor's fix does not win silently |
| **Resolved** | a result that a later **complete** scan of the host no longer reports is resolved, if the Sentinel says that its test ran and could speak ([when an earlier finding closes](#the-scan-configuration-and-what-it-leaves-out)): the Vulnerability is closed, the match is marked no longer matched and, unless a person already works it, not affected. A host the scan could not reach (no result, not in the report's host list) resolves nothing and is asked again in three days |
| **New scans** | a scan stores hosts again, so after correlation the findings are carried onto the new host row from the stored observations, newest 21 days; a decision a person made on an earlier copy follows it |
| **Host Details** | the OS and application CPEs gvmd's detection recorded for each scanned host (a Sentinel's `host_details`, Sentinel 1.5.0): every application CPE becomes a first-party version reading of the host (probe `vsrc:openvas`, per port when the detail names one), matched against the CVE feed like the port scan's readings. It is a second, independent software inventory, read by OpenVAS's own detection; a later scan with all three switches on whose details no longer list a CPE drops its reading |
| **Not imported** | results with no CVE reference (default credentials, weak ciphers, exposed services) are counted ("n results without a CVE not imported") but not stored; results for an address that was not in the batch are ignored |

An NVT's text is third-party text. It is stripped of control characters, clipped (the result at 2,000 characters, the summary, insight, impact and solution at 1,500 each, the description built from them at 6,000) and stored as plain text. Nothing marks it safe for HTML; the pages and reports escape it, and the settings page builds its DOM with `textContent`.

## Where a due batch runs

A due batch runs on **a Sentinel that declares the `openvas` capability** for the project (a Sentinel declares it only while its own GVM stack can scan; a light-profile Sentinel never does). cvENGINE hands it one task with the vetted host set (numeric addresses), this instance's own excluded-family list (so a Sentinel never uses a copy that is out of date) and its preferences. A target inside a network a project declared internal is a batch of its own, never mixed with the external one, and only a Sentinel inside that network (capability `network:internal`) can take it. With no eligible Sentinel the batch stays due; the page says why (`disabled`, `offline`, `withheld`, `inactive`, `never`). This server never runs OpenVAS itself, with or without `CVENGINE_LOCAL_FALLBACK`.

**Printers.** OpenVAS's service detection sends data to every open port of the target's port list, and a printer prints what reaches its raw print ports. Two layers keep a scan off them. The Sentinel scans every target with a port list of its own, `cvengine-sentinel IANA TCP and UDP without print, industrial and SNMP ports` (Greenbone's "All IANA assigned TCP and UDP" without 515 and 9100 to 9107 in either protocol, and without the ports above; the name changes with the switches that put ports back), built once from the built-in list and checked before each scan; a list that names a print port stops the scan instead. UDP is in the list so the IKE, NTP, DNS and other UDP tests run. The port list is used rather than leaving NVT families out of the scan configuration: the probes that reach every open port are service detection's (`find_service` and the tests after it), which a scan needs to find any service, so no family can be dropped to spare a printer. Second, a host whose fingerprint showed a printer is never put in a batch: the sweep's explanation says `a printer (...): OpenVAS is not run on printers`, and naming the host by hand does not lift it.

Only one GVM task runs at a time. See [AGENT-API.md](AGENT-API.md#sentinels-scan-stage-agents) and [ARCHITECTURE.md](ARCHITECTURE.md#sentinels).

## Settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `CVENGINE_OPENVAS_MAX_HOSTS` | `1` | Hosts in one task (1 to 16). A larger value is held to 16 with a warning in the log: a Sentinel refuses an OpenVAS task of more hosts |
| `CVENGINE_OPENVAS_MAX_HOURS` | `24` | The time budget per host (a task of n hosts gets n times this). A task running longer is stopped and keeps what it found |
| `CVENGINE_OPENVAS_MAX_CHECKS` | `4` | NVTs run at a time against a host (1 to 10; Greenbone's default is 4). At 2 a host takes about a day, at 4 about half that; lower is gentler on the target |
| `CVENGINE_SELF_ADDRESSES`, `CVENGINE_OWN_ADDRESSES` | written by the installer and every update; none | Addresses of this instance OpenVAS must never scan, besides what `DOMAIN_NAME` resolves to (a shared CDN edge address excepted) |
| `CVENGINE_TTL_OPENVAS`, `CVENGINE_TTL_OPENVAS_FAILED` | `168`, `72` hours | How long a scanned host, and a failed one, stays fresh |

**Sentinel only.** The old **Sentinel only** switch is gone from the pages and is no longer read: OpenVAS always runs on a Sentinel.

## Images, pins and updating

**Which stack scans.** The Greenbone stack that scans is the one in the **Sentinel repository's** `docker-compose.yml` (the `openvas` profile of a Full Sentinel: `COMPOSE_PROFILES=openvas` in the Sentinel's `.env`). Its program images are pinned by version on `ghcr.io/greenbone`, where Greenbone tags every release and keeps the old tags (Sentinel 1.5.1): gvmd 26.45.0, openvas-scanner 23.53.1 (with openvasd and the notus service), pg-gvm and pg-gvm-migrator 22.6.19 and redis-server v1.1.2, the same images by digest that the community registry served as `stable` when they were pinned. A run can be reproduced and the About page names the version; a new Greenbone release is taken on purpose by moving the tags. ospd-openvas (22.10.6 today) and gpg-data have no version tag anywhere Greenbone publishes, so those two still follow `stable`. Nothing is pinned by digest, because Greenbone deletes the old images behind its moving tags. Every Sentinel update pulls the program images and recreates the ones that changed. The feed data images follow Greenbone's moving `community` tag on purpose, so the vulnerability definitions keep updating. The Sentinel's `scripts/greenbone-tags.sh` checks that every tag exists and refuses a moving tag on `ghcr.io/greenbone`. The GMP client, `python-gvm`, is pinned in the Sentinel's `requirements.txt`. Read the Sentinel repository for how its images are updated and its software bill of materials. Software list with versions and licenses: the About page and THIRD-PARTY.md.

**Where the images come from.** OpenVAS components are downloaded directly from Greenbone and are licensed to you by Greenbone and its contributors. Every Greenbone image and the Community Feed data are pulled by the Sentinel from Greenbone's registries (ghcr.io/greenbone for the version-pinned programs, registry.community.greenbone.net for the rest), at install, at each update and at the daily feed refresh. Neither this server nor any other cvENGINE host stores, mirrors or relays them, and the Sentinel never builds or changes them. Each Sentinel keeps an append-only record of which Greenbone image ran, at which version and license, and since when (greenbone-images.json in its checkout, one dated line per install, update and feed refresh).

**This server carries no Greenbone stack.** Its `docker-compose.yml` used to define the same 15 `openvas-*` services under an `openvas` profile (`make openvas-up`), which the application had stopped using once OpenVAS moved to a Sentinel. They are gone, with `python-gvm` from the server image. On an install that still had them running, the update (and `make up`) stops and removes those containers and the `openvas_network` (`scripts/retire-openvas.sh`). Their **data volumes are kept** (the feeds and the gvmd database, about 60 GB); the update prints the one command that removes them:

```
docker volume ls -q --filter label=com.docker.compose.project=<project> | grep '_openvas_' | xargs -r docker volume rm
```

`<project>` is the Compose project name, usually the name of the checkout's directory. `COMPOSE_PROFILES=openvas` left in `.env` is harmless and can be removed.

## Design: authenticated scans through the customer's own Sentinel

Status: a design, not built. OpenVAS today scans without credentials, so it reads what a service says over the network and misses what only the
host knows: the installed package versions (Greenbone's Notus local checks, QoD 97, which also handle distribution backports), the Windows
registry and patch level, and local configuration. Authenticated scanning is the largest gain in true positives OpenVAS has left. The design below
keeps every credential on the customer's own Sentinel; the cvENGINE server never receives, stores or relays one.

**Where the credentials live.** On the customer's Sentinel, in a file under its state directory (`CVENGINE_SENTINEL_STATE_DIR`, mode 0600, owned by
the Sentinel's user), the same way the Sentinel already keeps its own GMP login (`client/openvas.py` `credentials_path`). The customer writes them
with a local command on the Sentinel host (`python3 -m client.openvas_creds add --name linux-fleet --type ssh-key --user scan --key-file ...`), never
through the web interface, so the value never crosses the network to cvENGINE. Supported kinds are the ones GMP takes: SSH with a key or a password
(Linux, BSD, network devices; Notus), SMB with a password (Windows; registry and file checks), ESXi with a password, and SNMPv3. Each entry has a
name and a list of address ranges it applies to; the file may also hold a per-range `elevate` setting (sudo for SSH).

**What the server knows.** Only names and coverage: the Sentinel reports in its heartbeat, under `info.features`, `openvas_credentials: [{name,
type, ranges}]` (no user, no secret). The server shows them on the Sentinel's page and in a host's check coverage ("OpenVAS authenticated as
linux-fleet"), and may prefer that Sentinel for hosts inside those ranges. A project setting can require an authenticated scan for a host range, so
the batch waits for a Sentinel that has a matching credential instead of running unauthenticated.

**How a scan uses them.** When the Sentinel builds the GVM target for a batch (`client/openvas.py`), it picks the entries whose ranges hold the
target address, creates each as a GVM credential (`create_credential`: `CREDENTIAL_TYPE` username plus password, username plus SSH key, or SNMP), and
attaches them to the target (`ssh_credential_id` with its port, `smb_credential_id`, `esxi_credential_id`, `snmp_credential_id`). The credential and
the target are deleted from gvmd when the task ends, like the task itself, so gvmd holds a credential only while a scan uses it. The scan
configuration stays "cvENGINE safe scan" (no Denial of Service or Brute force families, `safe_checks` on): logging in with the customer's own
account is not a brute force, and gvmd's local checks only read.

**What comes back.** The same results as today plus the local checks' results (Notus, QoD 97, type `package`, which the import already reads as
hard evidence) and richer Host Details (installed packages as CPEs, which the `vsrc:openvas` readings store). The result says, per host, whether a
login succeeded (gvmd's "Authenticated Scan / LSC Info Consolidation" log result): a host whose login failed is reported as scanned without
credentials, so the customer sees a wrong key instead of a silently thinner scan.

**Boundaries kept.** The do-not-scan gate, the exclusions and the bug bounty gate apply before a batch is built, as now; a credential never
widens what may be scanned. A Sentinel never sends a credential to an address outside the entry's ranges. Hosted cvengine.live runs the same
design, since the credentials stay with the customer's Sentinel.

**What it needs.** Sentinel: the credential file and its local command, `create_credential` and the target ids in `client/openvas.py`, the heartbeat
feature, the login-state reading, tests against a local gvmd with a test SSH host. Server: the feature in the Sentinel pages and the check coverage,
the project setting and the dispatch preference, and nothing that stores a secret.

## Licenses

OpenVAS components are downloaded directly from Greenbone and are licensed to you by Greenbone and its contributors. The add-on runs Greenbone's software as separate containers on the Sentinel, which talks to it over a socket with a client library; nothing of it is linked into the cvENGINE server. gvmd and ospd-openvas are AGPL-3.0-or-later, openvas-scanner GPL-2.0 (its Rust parts GPL-2.0-or-later), pg-gvm GPL-3.0. [python-gvm](https://github.com/greenbone/python-gvm) is GPL-3.0-or-later, which fits cvENGINE's GPL-3.0; it brings `paramiko` (LGPL-2.1), `PyNaCl` and `bcrypt` (Apache-2.0), `invoke` (BSD) and `h2`, `hpack` and `hyperframe` (MIT) as dependencies. The feed content has its own terms, which the data containers print when they start; read them before offering cvENGINE to others as a service. See THIRD-PARTY.md.

## Not verified against a real GVM

The GMP client (the scan configuration, the target and task, the report reading) is the Sentinel's (`client/openvas.py`), and its tests (`client/tests/test_openvas.py` and `test_openvas_gmp.py` in the Sentinel repo) run against a scripted gvmd that speaks GMP in the documented XML formats. **No Greenbone container was started when this was written** (no container runtime was available), so these are unconfirmed until someone runs them against a real gvmd:

- the exact shape of `get_feeds` and `get_configs` (family `nvt_count`, the `safe_checks` preference) on gvmd 22.x, and whether `currently_syncing` is present while a feed loads. The shapes of `get_results`, `get_reports` (with and without `details`, `result_hosts_only`, `first` and `rows`) and `modify_user`'s refusal were read from gvmd's source (v22.7.0 and v26.43.0, which speaks GMP 22.7) after issue #394, and the fake gvmd answers in them. `get_tasks`' `last_report` differs between the two: v22.7.0 (like every gvmd 22.4 to 24.x) counts results as `hole`, `info`, `log`, `warning` and `false_positive` only, and `critical`, `high`, `medium` and `low` first appear in v25.0.0, with the old names kept as deprecated duplicates. The fake gvmd prints the v22.7.0 names by default and the v25 shape when a test asks for it; they are still not checked against a running gvmd;
- that rebuilding the configuration with `modify_config` family selection leaves exactly the families intended and that the scanner skips the right NVTs under `safe_checks` (the verification after the build is the safeguard: it fails closed);
- the built-in ids (`daba56c8-...` Full and fast, `08b69003-...` OpenVAS Default, `33d0cd82-...` All IANA assigned TCP) and the task preferences `max_checks` and `max_hosts`;
- that a report host gvmd finished always has an end time (a host with a start and no end does not count as scanned);
- that a read-only mount of the socket volume connects on every Docker storage driver.

`docker compose config` accepts the file with and without the profile; that is all that was checked of the compose wiring.

## Troubleshooting

| Settings says | Meaning |
| --- | --- |
| No scan can start yet: the vulnerability tests are not loaded | The feed is still loading; wait |
| OpenVAS ran but reported no scanned host | The Sentinel's gvmd finished a task that names no scanned host. Nothing is marked scanned; the hosts are asked again after three days. Read the task and its report on the Sentinel's own GVM stack |
| gvmd sent N result(s) without their CVE references: its NVT cache is out of date | gvmd 26.35 and later reload the NVT cache that GMP answers are built from only in their periodic-jobs process, so after the first feed load (and for NVTs a later feed sync adds) results come with their CERT-Bund and DFN-CERT references but none of their CVEs, until gvmd restarts ([greenbone/gvmd#3220](https://github.com/greenbone/gvmd/issues/3220)). cvENGINE imports such a run as partial (nothing an earlier scan found is closed), keeps the GVM task, asks for the hosts again in three days and asks the host's watcher to restart `openvas-gvmd` (at most once in six hours; `web/.openvas-log` says when). Without the watcher (Docker Desktop, `make openvas-up` by hand) run `docker compose restart openvas-gvmd` yourself. A Sentinel's run says "the Sentinel's gvmd": restart `openvas-gvmd` on the Sentinel's host |
| the scan configuration is not safe | Someone edited "cvENGINE safe scan" in GVM: delete it there and cvENGINE rebuilds it |
