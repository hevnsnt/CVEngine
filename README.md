<p align="center">
  <img src="docs/images/cvengine-logo.png" alt="cvENGINE" width="420">
</p>

<h3 align="center">The most advanced external assessment platform.</h3>

<p align="center">Discover the assets you expose and map them in a Shodan-style inventory.</p>

<p align="center">Assess each host with industry-standard scanners and fix what matters first.</p>

<p align="center">
  <a href="CHANGELOG.md"><img alt="Release 1.5.6.4" src="https://img.shields.io/badge/release-1.5.6.4-2ea44f"></a>
  <a href="LICENSE"><img alt="License GPL-3.0" src="https://img.shields.io/badge/license-GPL--3.0-blue"></a>
  <img alt="Self-hosted with Docker Compose" src="https://img.shields.io/badge/self--hosted-Docker%20Compose-blue">
</p>

<p align="center">
  <img src="docs/images/cvengine-tour-1.5.3.gif" alt="A 53-second tour of cvENGINE on fictional demo companies: the Overview with its Hosts with open findings tile and Live discovery card, the All-projects graph where every project is a constellation (click one for its hottest hosts), one constellation per domain inside a project and a dive in host by host, Shodan-style search typed on the Hosts page, CVE matches landing on the constellations while a scan runs (smoke turning to fire), the Findings list in risk order with the request and response that proved a reproduced CVE, the Secrets page where an exposed key checked live is fire with what it can reach and a Copy button and the list exports as SARIF or JSON, the Crypto readiness page with every TLS and SSH service broken today, classical only or post-quantum ready and its CycloneDX CBOM export, and the Sentinels page with one Sentinel on the internet and two inside the network" width="880">
</p>

<p align="center"><sub>cvENGINE 1.5.3 on demo data.</sub></p>

---

**cvENGINE watches the CVE feeds around the clock and shows you, with proof, which new CVEs actually reach your hosts.**

### Hosted option

Run it yourself for free with the [installer](#install-in-minutes), or let [cvengine.live](https://cvengine.live/?utm_source=github&utm_medium=readme&utm_campaign=oss) run it for you: the same engine on your own private server, updated for you. **Free for 15 days, no card needed.** After that, plans start at $49 a month.

### Every new CVE, checked against your hosts

1. **Watch the feeds.** New CVEs and fresh exploitation news arrive all day from the sources that matter.
2. **Find who is exposed.** Each CVE is matched to the hosts that run the affected product and version.
3. **Write the check.** When no vetted check exists, your AI drafts a read-only one that cvENGINE validates first.
4. **Prove it on your hosts.** A Sentinel reproduces each match with a read-only check and keeps the evidence.
5. **Cut the noise.** AI reviews the evidence, so what is real rises and likely false positives sink.

**Bring your own AI:** Anthropic, OpenAI or OpenRouter on your own key, or fully local with Ollama, LM Studio or vLLM. It is off until you switch it on, and it never closes a finding a check proved. Without a model, cvENGINE still discovers, scans, matches and validates.

<details>
<summary><b>How it works, exactly</b></summary>

- **Feeds.** The [cve.now](https://cve.now) feed is read every 30 minutes. CISA KEV, ENISA EUVD, FIRST EPSS, Exploit-DB, Metasploit and, with a key, VulnCheck KEV are read every hour, so a CVE that becomes exploited turns hot within the hour. [tl;drCVE](https://tldrcve.com)'s plain-English write-ups are read daily and shown on the CVEs you match.
- **Matching.** A CVE becomes a match only when a host runs the same product at a version inside a bounded affected range. A product seen with no version never makes a match.
- **Checks the AI writes.** For hot CVEs, within a daily budget, the AI reads the advisory and records how to detect it. When no vetted Nuclei template exists it can draft a read-only one, which runs on a host only after the system validated it: syntax and a harmless loopback control on a Sentinel, an offline test against an affected and a fixed response, and a second AI pass. This ships off: an administrator switches on **Validate AI-written checks automatically**.
- **Proof.** Every five minutes up to 20 matches, fire first, are reproduced on a Sentinel with one of six read-only checks: a vetted Nuclei template, `nmap -sV` on the one port, a version banner request, the credential-less database check, a version and identity probe, or a JavaScript library read. The exact command and result are kept. A check that does not reproduce a finding never lowers it.
- **Triage.** CVE matches, scanner findings, open databases, open admin routes, routes exposing credentials and hygiene findings of medium severity or worse are rated confirmed, likely, needs validation, likely false positive or not applicable, within daily caps (by default 500 per project and 2,000 in all).
- **AI reviewer.** Once you switch it on, it reads each open finding once, up to 300 a day by default, and records whether it is real. It closes a high-confidence false positive by default (you can turn that off), and only when the finding has no hard evidence and no person has worked it.
- **Rules before AI.** A CVE match whose fix the distribution backported, a server banner read from the CDN edge, or a version-only match cvENGINE's own check did not reproduce closes as a false positive by rule, with the reason, and reopens by itself if the rule stops holding. A match whose CVE gives no affected range waits in a **Needs review** queue instead of being counted.
- **Floors.** Hard evidence sets a floor the model cannot go below: a template hit, a database that answered or a validation hit is confirmed, and a version inside the affected range is at least needs validation. The model alone can never confirm a finding.
- **Your AI, your controls.** For triage and review the model sees structured evidence with host names redacted, it has no tools, and the server checks every answer before it counts. Redaction covers host names, not everything: internal IP addresses, other internal host names and file paths that appear inside banners or page titles are sent as they are, and request paths are sent on purpose as evidence. With a cloud provider that text leaves your network; with a local model (Ollama, LM Studio, vLLM) it does not. The AI jobs have daily caps, and the usage page shows calls, tokens and cost estimates. The AI reviewer, AI-written checks and auto-fire (AI confirmation and tests as soon as a new hot CVE lands) each ship switched off.

More in [Pipeline](docs/PIPELINE.md#triage-and-validation), [CVE intelligence](docs/PIPELINE.md#cve-intelligence) and [AI reviewer](docs/AI-REVIEWER.md).

</details>

### Know everything you expose

cvENGINE is a self-hosted external attack surface and vulnerability assessment platform. Give it your domains and it keeps discovering the subdomains, addresses and certificates you expose, in a searchable, Shodan-style inventory of every host, port, service, technology and certificate. Forgotten and shadow assets come to light, and new hosts, opened ports and version changes land on a timeline as soon as a scan sees them. Every host is assessed with industry-standard open-source scanners, and [Situations](docs/SITUATIONS.md) ranks what to fix first: proof before likelihood, known exploited before severity alone.

## What you get

| | |
| --- | --- |
| **Scan from wherever you need** | You choose where scanning happens: on your server, with the built-in scanner that ships with every install in its own container; on remote [Sentinels](docs/SENTINELS.md) you place anywhere, in other clouds or regions or inside private networks to reach internal assets; or both. Add Sentinels to scale out. |
| **AI that cuts false positives** | The new AI reviewer, in its own boxed-in container, reads each open finding once (up to a daily cap) and records whether it is real, and AI-written checks are validated by the system before they run, also on your own Sentinels. Both stay off until you switch them on. |
| **Set up in the browser** | `install.sh` is a thin bootstrap. A [setup wizard](docs/DEPLOYMENT.md#setup-wizard) takes your organization, project and first domain, and discovery starts at once. |
| **What needs you, ranked** | [Situations](docs/SITUATIONS.md) lists the hosts that need a person, most urgent first. Findings a check reproduced show their proof first, and a finding marked fixed is checked again. |
| **Exposed secrets and SSH** | A project secrets inventory fed by Kingfisher and TruffleHog. Every exposed key is checked live with its provider (read-only) and mapped to what it can reach: broad access is Fire, a locked-down or dead key closes as a false positive, and the full key is on the finding with a Copy button. Export the list as SARIF or JSON. SSH inspection with sshamble checks host keys against a known-bad list and tries the pre-login bypasses, never with a credential of yours. |
| **You hold the switches** | The AI reviewer, AI-written checks and anything else that costs money stay off until an administrator says yes. Checks that find real exposure (exposed keys checked live, vendor default logins, out-of-band callbacks) are on by default, each with an off switch. API tokens and AI agents may turn a switch off, never on. |
| **Runs itself** | A [watchdog](docs/WATCHDOG.md) repairs stuck workers, auto-tuning checks every change it makes and undoes what hurt, and you can publish through a [Cloudflare Tunnel](docs/HOSTING-ONLINE.md) with no inbound port. |

### New in 1.5.6.4

- **Scan work waits longer for a scanner, and a finding stays open when nobody looked.** A scanner that does not ask for work for a minute no longer costs a scan that stage, and an open CVE match is no longer listed as resolved because the technology pass did not run ([upgrade notes](docs/UPGRADE.md#upgrading-from-1563-to-1564)).

### New in 1.5.6.3

- **A check can no longer name its own host or port.** Every step of a check goes to the host being checked ([upgrade notes](docs/UPGRADE.md#upgrading-from-1562-to-1563)).

### New in 1.5.6.2

- **A check the AI wrote runs only if it reads one plain page.** Anything more waits until its exact text has been judged ([upgrade notes](docs/UPGRADE.md#upgrading-from-1561-to-1562)).

### New in 1.5.6.1

- **Scans no longer run checks that change something on a host.** Checks that set a password, upload a file or wipe data wait until the owner of the server allows them ([what it costs](docs/UPGRADE.md#upgrading-from-156-to-1561)).

### New in 1.5.6

- **An idle CVE feed worker gives its memory back.** Scans no longer stay paused because a feed worker kept the memory of a large parse.
- **The health document says when scanning is paused,** why and since when.

### New in 1.5.5

- **A check for the exploited FortiWeb flaw.** The built-in scanner finds CVE-2026-142383 (Fortinet FortiWeb), on CISA KEV since 2026-12-16, and can now carry single reviewed upstream templates between releases.
- **Newer secret scanning and scan tools.** Kingfisher 2.25.0, bbot 3.1.1, TruffleHog 3.101.0 and others; update the server before the Sentinels.

### New in 1.5.4.2

- **Name a review policy for the AI.** A server, organization or project can tell the AI stages what counts as enough evidence.
- **The operating system rules a CVE out.** A Windows-only flaw no longer matches a host that cvENGINE is sure runs Linux, and reopens if that changes.
- **A model names a CVE's precondition once.** The engine then applies it to every host, and closes nothing until a second model agrees.
- **Narrow version ranges are widened.** The CISA ADP container and NVD widen a range that was too narrow, checked again weekly.
- **Fewer missed appliances.** MiCollab builds, Barracuda Email Security Gateway and Cisco ASA labels reach their CVEs.
- **One open row per finding.** A reused scanner finding moves to the new scan instead of leaving a duplicate.

### New in 1.5.4.1

- **A finding keeps one identity across rescans.** Each CVE match has a stable key and says whether it is new, changed, unchanged or resolved since the host's previous scan, so a mark you made stays on the finding ([AGENT-API.md](docs/AGENT-API.md)).
- **Every host says how sure cvENGINE is that it is yours.** A high, medium or low attribution with the signals behind it, in the host list, the host search and the MCP tools ([ATTRIBUTION.md](docs/ATTRIBUTION.md)).
- **The known exploited lists are told apart.** CISA KEV, VulnCheck KEV and ENISA EUVD are named separately in the API and the reports ([AGENT-API.md](docs/AGENT-API.md)).
- **Open-ended version ranges no longer flag a patched host.** A host past the fix the advisory names shows as needs validation, with the reason ([PIPELINE.md](docs/PIPELINE.md)).
- **A Top 10 to fix panel in SOC mode.** The side panel takes turns between Scanning now and the ten findings to fix first, in the weekly email's order ([FRONTEND.md](docs/FRONTEND.md)).
- **KEV and critical CVEs on hosts with no version.** A vendor-built product the host shows without a version gets its exploited and critical CVEs as likely rows, never as confirmed ([FIRE-SMOKE-ICE.md](docs/FIRE-SMOKE-ICE.md)).
- **The AI usage page shows the AI pipeline.** What waits, what was answered and what is stuck, for each AI job kind ([AI-USAGE.md](docs/AI-USAGE.md)).

### New in 1.5.4

- **Servers share the detection records AI already wrote.** A daily fetch of the published check bank fills the CVEs a server has no record for, so a new server starts with thousands of checks already written; every line is validated again on import, and `CVENGINE_CHECK_BANK=0` switches it off ([CHECK-BANK.md](docs/CHECK-BANK.md)).
- **CVE guidance keeps pace with its daily limit.** AI background work gets a fair share of the queue, and the AI reviewer runs eight jobs side by side ([AI-USAGE.md](docs/AI-USAGE.md)).

### New in 1.5.3.4

- **Every threat card names its CVEs, and every host is a link.** One row per CVE with a plain sentence of what it is and the hosts it is open on; host names and addresses across the app, the weekly email and the PDF report open the host's page ([FRONTEND.md](docs/FRONTEND.md)).
- **Likely matches are counted and can be closed.** A match whose version cannot be read from outside counts as a Likely CVE on the host page, never as confirmed, and can be marked fixed, false positive or accepted risk.
- **Scans on large servers no longer slow down when many hosts are checked.** The do-not-scan list is read once per task, not once per host ([PIPELINE.md](docs/PIPELINE.md)).

### New in 1.5.3.3

- **A weekly email that says what needs you.** It opens with one sentence and a short numbered list in the order to act, each item saying what it is, why it matters, what to do first and how sure cvENGINE is; settings are grouped under one fix, and a finding on a vendor's platform is asked about, not counted ([EMAIL.md](docs/EMAIL.md)).
- **IIS and ASP.NET servers matched to their Windows and .NET flaws.** HTTP.sys CVEs such as IIS2BLEED (CVE-2026-145705) and .NET Framework CVEs such as NemesIIS (CVE-2026-142748) now reach the hosts that answer through IIS or state ASP.NET, with Microsoft 365 names left out ([PIPELINE.md](docs/PIPELINE.md#windows-httpsys-from-the-web-server)).
- **Each CVE says how cvENGINE checks it**, WordPress sites say when their plugins were not checked (with a reminder to add a WPScan token), and Administration, People shows what each person can see.

### New in 1.5.3.2

- **Post-quantum readiness on the Overview.** One count per state for your internet-facing TLS terminators, with the hosts of each state and why it matters ([CRYPTO-READINESS.md](docs/CRYPTO-READINESS.md#where-it-shows)). The Hygiene, Longest unfixed and Riskiest hosts rows are gone from the Overview; the Hygiene and Hosts pages keep the full lists.
- **The AI finding review keeps up.** It runs beside a busy job queue, does not review a host's findings again for a new screenshot, and slows down for a rate limited provider instead of stopping ([AI-REVIEWER.md](docs/AI-REVIEWER.md#finding-review-in-detail)).

### New in 1.5.3.1

- **Emergency emails only for an actual emergency.** A dangling DNS record no longer sends one: it stays a proven finding on the Overview and in the weekly email. An emergency email goes out only for a live credential with broad access, a reproduced CVE that is known exploited or has a public exploit, and a database open without a login ([REPORTING.md](docs/REPORTING.md#what-counts-as-an-emergency)).

### New in 1.5.3

- **Crypto readiness.** A new Findings tab says, for every TLS terminator and SSH server, whether its cryptography is broken today, classical only or ready for post-quantum key exchange, measured from the group the server really picks for a browser, and exports a CycloneDX cryptographic bill of materials.
- **Reports that list only what affects you.** This week's most important vulnerabilities, on the Overview and in the weekly email, names only the KEV additions and critical CVEs your own hosts are exposed to, hosts first.
- **Notices that tell the truth.** The Overview's notices count only real failures, add up, say plainly what is paused and when it resumes, a server at its host limit says what waits and who can raise it instead of reporting failures, and error messages read as sentences instead of codes.
- **Emergency emails only for an actual emergency.** A confirmed, non-hygiene, immediate risk; the email names the action and opens on the finding.
- **Move a project to another organization** from Administration, Projects, in one step with one confirm.
- **Leaner AI.** A finding is no longer asked about again and again, each stage asks an OpenAI reasoning model for the effort it needs, prompts reuse the provider's cache, and the AI usage page shows spend against your limits.
- **A signed feed mirror.** One signed copy of the threat intelligence files and the CVE catalog seed for every install you run, or for an install with no internet access.
- **Deleting a large project or organization** answers at once and finishes in the background without holding up the Sentinels.

### New in 1.5.2

- **tl;drCVE write-ups.** A matched CVE that [tl;drCVE](https://tldrcve.com) covers shows its plain-English verdict, scare level and who is affected, and AI triage reads it as a hint.
- **Connected sources on your own Sentinels.** A connected source with a credential is read by any of your Sentinels of result contract 14 or later, not only the built-in scanner.
- **All projects keeps to one organization.** Choosing an organization and then All projects shows only that organization on every page.

### New in 1.5.1

- **One risk order everywhere.** The weekly email, the PDF report and Situations rank findings the same way, a host ranks by its single worst finding, the Overview's Fix first box opens each one directly, and a CVE cvENGINE reproduced on a host is Fire even when it is not on the KEV list. The email names each host and finding behind its counts, and its totals add up.
- **Exposed keys, triaged.** Every exposed credential is checked live and mapped to what it can reach; broad access is Fire and emails you, locked-down keys close as false positives, and the secrets list exports as SARIF or JSON.
- **Connected sources.** Connect GitHub, GitLab, Bitbucket, Azure Repos, Gitea, Hugging Face, container registries, Jira, Confluence, S3, Google Cloud Storage or Azure Blob storage read-only, and the secrets scan reads them on a Sentinel and checks every key it finds.
- **Fewer false positives.** Distribution backports, CDN edge banners and matches our own check did not reproduce close by rule, unclear matches wait in a review queue, and registry packages are no longer read against product versions.
- **More proof and more checks.** Findings keep the request and response that proved them, nuclei runs its out-of-band checks, discovery runs more of bbot by default, and new network checks cover SSH pre-login bypasses, industrial and medical ports, open DNS resolvers, certificate authorities and third-party scripts.
- **For teams.** Single sign-on through any OpenID Connect provider, API keys limited to findings work, alerts for proven exposures, audit log retention, signed release images, and a switch that turns bug bounty off for an install.


- **Internal networks, done right.** An internal Sentinel scans only the ranges you declared, the new **Internal network** page shows those hosts by name (`printer-2 (192.168.1.71)`), and printers are scanned gently: no tool ever sends data to a raw print port.
- **Never scans itself.** The server's own names and origin addresses are excluded for every project, found by the installer and every update, even behind Cloudflare.
- **Hardened server.** The containers run Python 3.14.11 as a non-root account, the server uses a least-privilege database role, and `make rotate-secrets` and `make restore-check` cover secrets and backups.
- **AI spend you can cap.** A monthly or daily dollar budget, and a cheaper bulk model for the high-volume stages.
- **Safer updates.** The update checks the proxy configuration before it changes anything and puts the previous version back when it fails.

Upgrading from 1.5.2 or 1.5.1? Press Update; [nothing has to be done by hand](docs/1.5-OPERATOR-NOTES.md#updating-from-152-to-153). Upgrading from 1.5.0? Press Update, then read [what 1.5.1 turns on](docs/1.5-OPERATOR-NOTES.md#updating-from-150-to-151). Upgrading from 1.4.2? Read the [1.5 operator notes](docs/1.5-OPERATOR-NOTES.md) and [upgrading to 1.5.0](docs/UPGRADE.md#upgrading-to-150) first: back up, check free disk, clear hand edits in the checkout, and update your Sentinels afterwards. Every change is in the [changelog](CHANGELOG.md).

## From domain to verdict

```mermaid
flowchart LR
    T(["Your domain, IP,<br/>range or URL"]) --> D["1 Discover<br/>subdomains, IPs,<br/>certificates"]
    D --> I["2 Inventory<br/>ports, services, versions,<br/>technologies, screenshots"]
    I --> A["3 Assess<br/>templates, TLS, WordPress,<br/>secrets, SSH, exposures"]
    A --> P["4 Prioritise<br/>exploited CVEs, proof,<br/>AI review you control"]
```

1. **Discover.** Point cvENGINE at a domain and it finds the subdomains, addresses and certificates that belong to you, keeps watching certificate transparency, and repeats a deep sweep every week.
2. **Inventory.** Every host, open port, service, product version, technology, certificate and front page goes into one inventory you can [search like Shodan](docs/SEARCH.md): `port:3389 -host:vpn`, `tech:"apache tomcat" sev:high`. New hosts, opened ports and version changes land on a timeline.
3. **Assess.** Each host is tested with industry-standard scanners and cvENGINE's own read-only checks, and a CVE is matched to a host only when the product is the same and its version falls inside the affected range.
4. **Prioritize.** Every CVE is rated [fire, smoke or ice](docs/FIRE-SMOKE-ICE.md) from real exploitation data, each host gets a 0 to 100 score, and AI triage, when you switch it on, sorts findings into confirmed, likely or needs validation. The AI never closes a finding a check proved.

Scanning runs where you choose: in the built-in scanner on your server, on [Sentinels](docs/SENTINELS.md) you place elsewhere, or both. The [pipeline](docs/PIPELINE.md) describes every stage.

## The tools behind it

cvENGINE runs the best open-source security tools. The scanner image pins each tool it installs to an exact version, and the pins are checked before every release. The About page of your install lists them with their versions, and [THIRD-PARTY.md](THIRD-PARTY.md) gives each license.

| Stage | Tool | What cvENGINE uses it for |
| --- | --- | --- |
| **Discovery** | [bbot](https://github.com/blacklanternsecurity/bbot) | Subdomain, address and asset discovery, streamed into the inventory as it runs |
| | [baddns](https://github.com/blacklanternsecurity/baddns) | Dangling DNS and subdomain takeover candidates, run inside bbot |
| | [crt.sh](https://crt.sh) | Certificate transparency lookups that catch new names between scans |
| | [Cert Spotter](https://sslmate.com/ct_search_api/) | The second certificate transparency source, asked when crt.sh cannot answer |
| **Inventory and fingerprinting** | [naabu](https://github.com/projectdiscovery/naabu) | A sweep of all 65,535 TCP ports of each address |
| | [Nmap](https://nmap.org) | Service, version and OS fingerprints, reviewed scripts, and a slow UDP exposure scan |
| | [Nuclei](https://github.com/projectdiscovery/nuclei) | A technology pass that names what each web host runs |
| | [fingerprintx](https://github.com/praetorian-inc/fingerprintx) | Names the service on ports that are not web ports, run inside bbot |
| | [wafw00f](https://github.com/EnableSecurity/wafw00f) | Names the web application firewall in front of a site |
| | [Playwright](https://playwright.dev) with headless Chromium | Screenshots of every web page a host serves |
| | [gowitness](https://github.com/sensepost/gowitness) | Front-page screenshots during discovery, installed by bbot |
| | [aardwolf](https://github.com/skelsec/aardwolf) | The login-screen screenshot of an RDP server that allows it without credentials |
| **Assessment** | [Nuclei](https://github.com/projectdiscovery/nuclei) and [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | The read-only part of the community template library, AI-targeted passes and per-CVE checks, and, when the owner of the server allows checks that change a host, the rest of it with vendor default logins and the out-of-band templates that prove blind flaws by a callback ([interactsh](https://github.com/projectdiscovery/interactsh), your own server or ProjectDiscovery's public one); denial-of-service templates are left out |
| | [testssl.sh](https://github.com/testssl/testssl.sh) | Protocols, ciphers and the named TLS vulnerabilities on every TLS port |
| | [WPScan](https://github.com/wpscanteam/wpscan) | WordPress core, plugin and theme vulnerabilities (add a [wpscan.com](https://wpscan.com/) token for its vulnerability data) |
| | [Kingfisher](https://github.com/mongodb/kingfisher) | API keys, tokens and private keys your pages and scripts serve, each checked live with its provider's read-only validator and kept in a Secrets inventory |
| | [TruffleHog](https://github.com/trufflesecurity/trufflehog) | Secrets in the code repositories and images discovery downloads, run inside bbot |
| | [sshamble](https://github.com/runZeroInc/sshamble) | SSH handshake and host keys, checked against the [badkeys](https://badkeys.info) blocklist, and the pre-login authentication bypass checks; it never sends a credential of yours |
| | [node2shell detector](https://github.com/assetnote/node2shell-scanner) | Assetnote's read-only check for CVE-2026-111497 on fingerprinted runtimes |
| | cvENGINE's own checks | Exposed databases, public and dangling cloud storage (S3, Google Cloud Storage, Azure Blob), web routes and their sign-in state, version probes, and DNS and email hygiene based on [MailFail](https://github.com/ACK-J/MailFail) |
| **Exploitation intelligence** | [cve.now](https://cve.now), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [ENISA EUVD](https://euvd.enisa.europa.eu/), [VulnCheck KEV](https://vulncheck.com), [FIRST EPSS](https://www.first.org/epss/), [Exploit-DB](https://gitlab.com/exploit-database/exploitdb), [Metasploit](https://github.com/rapid7/metasploit-framework), [tl;drCVE](https://tldrcve.com) (CC BY 4.0), [CVE List V5](https://github.com/CVEProject/cvelistV5), [OSV](https://osv.dev), [Debian security tracker](https://security-tracker.debian.org), [Red Hat Security Data](https://access.redhat.com/security/data) | Which CVEs are exploited today, and which fixes a distribution backported |
| **Optional add-ons** | [OpenVAS](https://greenbone.github.io/docs/latest/) (Greenbone Community Edition) | A second network vulnerability scanner on a Sentinel, for your hottest hosts. Off by default ([OpenVAS](docs/OPENVAS.md)) |
| | [Tailscale](https://github.com/tailscale/tailscale) | Optional: join a tailnet, import and scan its devices, and check its configuration ([Tailscale](docs/TAILSCALE.md)) |
| | [runZero](https://www.runzero.com) | Optional: a scheduled sync of runZero's asset data with your own token ([Configuration](docs/CONFIGURATION.md#runzero)) |
| | bbot's keyed sources | Optional: Shodan, Censys, VirusTotal, SecurityTrails, GitHub, Chaos and more, with your own API keys ([Configuration](docs/CONFIGURATION.md#api-keys)) |
| **AI (bring your own, off until you choose)** | [Anthropic](https://www.anthropic.com), [OpenAI](https://openai.com), [OpenRouter](https://openrouter.ai), [Ollama](https://github.com/ollama/ollama), [LM Studio](https://lmstudio.ai), [vLLM](https://github.com/vllm-project/vllm) | Finding triage, Nuclei targeting and the [AI reviewer](docs/AI-REVIEWER.md) in its own container. Without a model cvENGINE still discovers, scans and matches |
| | [Model Context Protocol](https://modelcontextprotocol.io) | An MCP server and a REST API for your own agents ([Agent API](docs/AGENT-API.md)) |

cvENGINE uses the Nmap Security Scanner to perform its tasks ([nmap.org](https://nmap.org)). WPScan, Shodan InternetDB, the Internet Archive lookups, Cloudflare Radar Zero Wire and Cert Spotter without a key are free only for testing your own systems or for non-commercial use; a hosted service that sells cvENGINE sets `CVENGINE_HOSTED_LICENSE_SAFE=1` to turn them off ([Configuration](docs/CONFIGURATION.md#hosted-license-safe-mode)).

## Install in minutes

You need a Linux server (Debian or Ubuntu is easiest) with at least 4 GB of RAM (8 GB for comfort) and 20 GB of free disk.

```bash
git clone https://github.com/hevnsnt/CVEngine.git
cd CVEngine
sudo ./install.sh
```

The installer adds what is missing, generates every secret, creates the HTTPS certificate, starts cvENGINE with its built-in scanner, and prints the address and where your generated admin password is. Sign in and the setup wizard does the rest. Automation can pass `--sentinels=internal|both|external` and `-n`. OpenVAS is never installed by it. Your browser warns about the private certificate until you trust `secrets/certs/ca.crt`.

A public name with a trusted certificate, a Cloudflare Tunnel, Mac and Windows: see [Deployment](docs/DEPLOYMENT.md) and [Hosting online](docs/HOSTING-ONLINE.md).

Prefer not to run it yourself? See [Hosted option](#hosted-option).

## Safe by design

- **Bounded checks.** No password lists. Nuclei's default-login and brute-force templates try a product's vendor default logins (an App Admin can turn them off), a found key is checked only with its provider's read-only validator and never in a bug bounty project, and denial-of-service templates are excluded.
- **You draw the lines.** Loopback, link-local and cloud metadata addresses are never scanned, nor is the cvENGINE server itself, and each organization keeps a list of [addresses we must never scan](docs/1.4-OPERATOR-NOTES.md#addresses-we-must-never-scan) that holds whatever name leads there. Printers are scanned gently.
- **You hold the switches.** AI validation, the AI reviewer, OpenVAS and anything else that costs money start off.
- **Locked down.** Organization data is isolated, stored secrets are encrypted, and access is guarded by two-step sign-in or single sign-on through your OpenID Connect provider, an IP allowlist, API keys limited to what an integration needs, and an audit log with a retention you set. Release images are signed.

Only scan systems you own or are authorized to test.

## Documentation

| Doc | What it covers |
| --- | --- |
| [Deployment](docs/DEPLOYMENT.md) and [Hosting online](docs/HOSTING-ONLINE.md) | Install, HTTPS, Cloudflare, backups, small hosts |
| [Updates](docs/UPDATES.md), [Upgrade](docs/UPGRADE.md) and [1.5 operator notes](docs/1.5-OPERATOR-NOTES.md) | Staying current, and what 1.5.0, 1.5.1, 1.5.2, 1.5.3, 1.5.3.1, 1.5.3.2, 1.5.3.3, 1.5.3.4, 1.5.4, 1.5.4.1, 1.5.4.2, 1.5.5, 1.5.6 and 1.5.6.1 change for an operator ([1.4 notes](docs/1.4-OPERATOR-NOTES.md)) |
| [Sentinels](docs/SENTINELS.md) and [Built-in scanner](docs/BUILTIN-SCANNER.md) | Where every scan runs, scaling out and scanning private networks |
| [Pipeline](docs/PIPELINE.md) and [Architecture](docs/ARCHITECTURE.md) | How it works, stage by stage |
| [Search](docs/SEARCH.md), [Situations](docs/SITUATIONS.md) and [Fire, smoke, and ice](docs/FIRE-SMOKE-ICE.md) | Finding what matters, and how CVEs are rated |
| [Configuration](docs/CONFIGURATION.md) | Every setting |
| [AI reviewer](docs/AI-REVIEWER.md), [AI usage](docs/AI-USAGE.md) and [Secrets](docs/SECRETS-PLAN.md) | The boxed-in reviewer, AI cost, and the exposed-secrets inventory |
| [OpenVAS](docs/OPENVAS.md) and [Tailscale](docs/TAILSCALE.md) | The optional add-ons |
| [Tenancy](docs/TENANCY.md), [Agent API](docs/AGENT-API.md) and [Host inventory](docs/HOST-INVENTORY.md) | Teams and roles, the REST API and MCP, and hosts reporting their own packages |
| [Bug bounty](docs/BUG-BOUNTY.md), [Watchdog](docs/WATCHDOG.md) and [Front end](docs/FRONTEND.md) | The bounty workbench, self-repair, and the interface |

## Contributing and security

Issues and pull requests are welcome: see [CONTRIBUTING](.github/CONTRIBUTING.md). Please report vulnerabilities privately through the repository's **Security** tab, as the [security policy](.github/SECURITY.md) explains.

## Credits and license

cvENGINE is a fork of [reNgine](https://github.com/yogeshojha/rengine) 2.x by Yogesh Ojha and its contributors, and builds on the projects above. The Sentinel client lives in [hevnsnt/cvENGINE-sentinel](https://github.com/hevnsnt/cvENGINE-sentinel). Thanks to our beta testers, above all [camstork](https://github.com/camstork), whose careful reports shaped 1.3. See the [changelog](CHANGELOG.md), [contributors](CONTRIBUTORS.md), and [third-party software](THIRD-PARTY.md).

"Shodan-style" describes the kind of search; cvENGINE is not affiliated with Shodan.

Released under the GPL-3.0. See [LICENSE](LICENSE).

[![M8ven Score](https://m8ven.ai/badge/mcp/hevnsnt-cvengine-s24yvi?v=8392a4bdbfdb1665e05d1484542cfff0)](https://m8ven.ai/mcp/hevnsnt-cvengine-s24yvi?s=readme)
