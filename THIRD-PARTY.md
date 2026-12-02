# Third-party software

cvENGINE is a fork of [reNgine](https://github.com/yogeshojha/rengine) 2.x, released under the GPL-3.0 (see [LICENSE](LICENSE), [CONTRIBUTORS.md](CONTRIBUTORS.md)). It stands on the projects below. Each keeps its own license, and the license on its page applies.

cvENGINE uses the Nmap Security Scanner to perform its tasks ([nmap.org](https://nmap.org)).

Some tools and data sources below are free only for testing your own systems or for non-commercial use: WPScan and its vulnerability database, Shodan InternetDB, the Internet Archive, Cloudflare Radar Zero Wire and Cert Spotter without a key. A hosted service that sells cvENGINE sets `CVENGINE_HOSTED_LICENSE_SAFE=1`, which turns all of them off ([Configuration](docs/CONFIGURATION.md#hosted-license-safe-mode)).

## Scanners and tools

| Project | License | Used for |
| --- | --- | --- |
| [bbot](https://github.com/blacklanternsecurity/bbot) | AGPL-3.0 | Subdomain and asset discovery, run as a separate process on the Sentinel (its own virtual environment, pinned in the Sentinel image); the server image has none |
| bbot's dependencies [blastdns](https://github.com/blacklanternsecurity/blastdns), [blasthttp](https://github.com/blacklanternsecurity/blasthttp), [asndb](https://github.com/blacklanternsecurity/asndb), [radixtarget](https://github.com/blacklanternsecurity/radixtarget), [cloudcheck](https://github.com/blacklanternsecurity/cloudcheck), [baddns](https://github.com/blacklanternsecurity/baddns) and [badsecrets](https://github.com/blacklanternsecurity/badsecrets) | AGPL-3.0 (blastdns, asndb and radixtarget AGPL-3.0-or-later; baddns and badsecrets say GPL-3.0 in their package metadata but ship the AGPL-3.0 text, which is what applies); bbot's other dependencies are GPL, LGPL or permissive, and wordninja states no license | Installed with bbot in its own virtual environment on the Sentinel, run unmodified as part of that separate program, never imported by cvENGINE |
| [nuclei](https://github.com/projectdiscovery/nuclei) | MIT | Vulnerability scanning and CVE tests |
| [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | MIT | The community template library |
| [nmap](https://github.com/nmap/nmap) | [Nmap Public Source License](https://nmap.org/npsl/) | Service and OS fingerprinting and the UDP exposure sweep. Pinned to one release with its checksum: on amd64 the official release package from nmap.org is unpacked, on arm64 (where nmap.org publishes no binary) the release tarball is compiled |
| [naabu](https://github.com/projectdiscovery/naabu) | MIT | Full-port discovery ahead of nmap |
| [Playwright](https://github.com/microsoft/playwright-python) and its [Chromium](https://www.chromium.org/) (the `--only-shell` headless build Playwright downloads) | Apache-2.0 (Playwright); Chromium is under its own licenses (BSD-3-Clause and the licenses of what it bundles) | The browser behind the screenshots of every host's web pages. It is installed in the **Sentinel image** (the cvENGINE-sentinel repository pins it and checks it), not in this one: the server runs no browser (`web/cveFeed/web_shot.py` only queues pages and stores what a Sentinel returns) |
| Docker's [default seccomp profile](https://github.com/moby/profiles/blob/9ee3204f0d0cfa19ca2c6a7b0fcf5a2b353954ae/seccomp/default.json) (moby/profiles commit `9ee3204f` of 2026-11-10, vendored unchanged as `config/seccomp/moby-default.json`, SHA-256 `3320527d4568265ac97a077609b1bfd4cfd0d789eeb9239b7e094b1526675406`), and `config/seccomp/playwright-chromium.json`, which is that file plus the user namespace rule of Playwright's [seccomp profile](https://github.com/microsoft/playwright/blob/v1.64.1/utils/docker/seccomp_profile.json) (`clone`, `setns` and `unshare`) | Apache-2.0 (Docker's default profile and Playwright) | Applied to the built-in `scanner` container (the Sentinel image runs the browser there) so Chromium's sandbox can start (docs/PIPELINE.md, "Web screenshots"). `web/tests/test_compose.py` checks that the profile keeps every rule of the vendored default |
| [gowitness](https://github.com/sensepost/gowitness) | GPL-3.0 | Front-page screenshots taken during a bbot discovery, installed by bbot (with a Chromium that bbot downloads alongside it, under its own licenses) and used in the default and deep discovery modes; the host page falls back to them where the browser has taken none |
| [MailFail](https://github.com/ACK-J/MailFail) | AGPL-3.0 | Source of the email-security checks, re-implemented server side with credit |
| [wafw00f](https://github.com/EnableSecurity/wafw00f) | BSD-3-Clause | Names the web application firewall in front of a web host |
| [Kingfisher](https://github.com/mongodb/kingfisher) by MongoDB, with its rule bundle (rules imported from Betterleaks, Gitleaks and Veles; their notices ship in the archive) and the [Vectorscan](https://github.com/VectorCamp/vectorscan) engine it links | Apache-2.0 (Vectorscan BSD-3-Clause) | Secret detection in the scanner image only (the Sentinel kind `secrets_scan`, docs/SECRETS-PLAN.md): the release tarball pinned by sha256 per architecture, with its build attestation verified in CI, and its `NOTICE` files kept under `/usr/share/doc/kingfisher/` (Apache-2.0 section 4(d): "Copyright 2025-2026 MongoDB, Inc", with the attributions for Nosey Parker, Praetorian Security and the rules it imports). The server image has none |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | AGPL-3.0 (run as a separate program, never linked) | Secrets in what a bbot discovery downloads (pages, code repositories, container images, API collections), each confirmed against its issuer; built from source in the Sentinel image |
| [fingerprintx](https://github.com/praetorian-inc/fingerprintx) | Apache-2.0 | Names the service on an open port that is not a web port during a bbot discovery; built from source in the Sentinel image |
| [sshamble](https://github.com/runZeroInc/sshamble) by runZero | BSD-2-Clause (Copyright (c) 2024, runZero, Inc; it also carries a modified copy of [golang/crypto](https://github.com/golang/crypto) under the Go BSD 3-clause license) | SSH inspection in the Sentinel image only (the Sentinel kind `ssh_probe`): the release tarball per architecture, pinned by sha256, with its `LICENSE.md` kept at `/usr/share/doc/sshamble/LICENSE.md`. Only `sshamble scan` with the one fixed check `badkeys-blocklist` is ever run (the client refuses any other command line): it reads the server's own handshake (banner, host keys, algorithms, offered authentication methods) and compares the host keys with the badkeys blocklist. Nothing submits a credential or tries to log in. The server image has none |
| [badkeys.info](https://badkeys.info) blocklist data (from the [badkeys](https://github.com/badkeys/badkeys) project) | The badkeys software is MIT (Copyright Hanno Böck); the license of the blocklist data itself is not stated where it is downloaded and is recorded here as **unknown** | The known-weak SSH host keys sshamble checks against. Not baked into the image: the Sentinel downloads it daily with `sshamble badkeys-update` into its own state volume (off with `CVENGINE_BADKEYS_REFRESH=0` for an air-gapped Sentinel, which then reports "not checked") |
| [cvengine-scanner](https://github.com/hevnsnt/cvENGINE-sentinel) (the scanner library) | GPL-3.0-only (the Sentinel repository's declared license) | The scan policy, parsers and the result contract the server shares with every Sentinel; `web/requirements.txt` pins it to a full commit sha |
| The Sentinel image's Python libraries (`requests`, `python-gvm`, `xmltodict`, `h11`, `aardwolf`, `Pillow`, `redis`, `playwright`, `PyMySQL`, `pymongo`, `dnspython`, `cryptography`, `tldextract`) | MIT, Apache-2.0, BSD-3-Clause, ISC, GPL-3.0-or-later (python-gvm) and MIT-CMU (Pillow), each under its own license (read from the package metadata) | The Sentinel client's dependencies, pinned in the Sentinel repository's `requirements.txt` (PyMySQL and pymongo speak the one credential-less database greeting of `db_probe`; Pillow and aardwolf the RDP screenshot) |
| [WPScan](https://github.com/wpscanteam/wpscan) | [WPScan Public Source License](https://github.com/wpscanteam/wpscan/blob/master/LICENSE) (free for testing your own systems and for pentesters; a commercial license is needed for managed or hosted use, so `CVENGINE_HOSTED_LICENSE_SAFE=1` turns it off) | WordPress vulnerability scanning |
| [testssl.sh](https://github.com/testssl/testssl.sh) | GPL-2.0 (run as a separate program, never linked) | Tests the TLS configuration of every TLS port: protocols, ciphers, forward secrecy and the named TLS vulnerabilities |
| [Tailscale](https://github.com/tailscale/tailscale) (the `tailscale/tailscale` container image) | BSD-3-Clause | The optional `tailscale` compose service that joins a tailnet so scans can reach it; read through its local status API |
| [Greenbone Community Edition](https://greenbone.github.io/docs/latest/): [gvmd](https://github.com/greenbone/gvmd) (with its library [gvm-libs](https://github.com/greenbone/gvm-libs), GPL-2.0-or-later) | AGPL-3.0-or-later | The vulnerability manager of the `openvas` profile of a Sentinel (the Sentinel repository's compose file; this server runs none of it); the Sentinel drives it over GMP. Every Greenbone component runs as a separate container (images from `ghcr.io/greenbone`, pinned by version, and `registry.community.greenbone.net`), never linked into the cvENGINE image |
| [ospd-openvas](https://github.com/greenbone/ospd-openvas) | AGPL-3.0-or-later | The scanner wrapper of the `openvas` profile; the only container there with `NET_RAW` and `NET_ADMIN` |
| [openvas-scanner](https://github.com/greenbone/openvas-scanner) | GPL-2.0 (its Rust parts GPL-2.0-or-later) | The scan engine and the notus service of the `openvas` profile |
| [pg-gvm](https://github.com/greenbone/pg-gvm) | GPL-3.0 | The PostgreSQL database image of the `openvas` profile (PostgreSQL itself is under the PostgreSQL License) |
| Redis, in Greenbone's `redis-server` image | The license of the Redis version Greenbone ships (check it in the image before redistributing) | The scanner's cache in the `openvas` profile; a separate container |
| Greenbone Community Feed data (`vulnerability-tests`, `notus-data`, `scap-data`, `cert-bund-data`, `dfn-cert-data`, `data-objects`, `report-formats` images, and `gpg-data`, the signing keys) | ODbL-1.0 for the feed as a database ([Greenbone's ODbL page](https://www.greenbone.net/en/gcf-odbl-license/)); the vulnerability tests GPL-2.0-only, GPL-2.0-or-later or GPL-3.0-only (each file's header decides); the gvmd data objects and report formats AGPL-3.0 | Vulnerability tests and advisory data for the `openvas` profile. The data images follow a moving tag on purpose (the definitions must keep updating), so what they contain changes without a cvENGINE release; `gpg-data` follows Greenbone's `stable` tag |
| [python-gvm](https://github.com/greenbone/python-gvm) (in the Sentinel image, pinned in the Sentinel `requirements.txt`; the server image no longer installs it) | GPL-3.0-or-later (its dependencies: `httpx` and `httpcore` BSD-3-Clause, `lxml` BSD-3-Clause, `paramiko` LGPL-2.1, `PyNaCl` and `bcrypt` Apache-2.0, `invoke` BSD-2-Clause, `h2`, `hpack` and `hyperframe` MIT) | The GMP client library behind the OpenVAS add-on; installed in the cvENGINE image (it is linked, which is why its license must fit the GPL-3.0) |
| [aardwolf](https://github.com/skelsec/aardwolf) | MIT | The headless RDP client behind the login-screen screenshot, in the Sentinel image (pinned in the Sentinel `requirements.txt`; the server image no longer installs it) |
| [node2shell-scanner](https://github.com/assetnote/node2shell-scanner) by Assetnote | MIT | Read-only detection of CVE-2026-111497; vendored (trimmed to its detection core) as `client/vendor/node2shell.py` in the Sentinel repository ([cvENGINE-sentinel](https://github.com/hevnsnt/cvENGINE-sentinel)), with the exact source commit in that file's header; the server's `web/cveFeed/node2shell_scan.py` only queues the work |

## Greenbone Community Edition and the Community Feed

The optional OpenVAS add-on runs Greenbone Community Edition (gvmd and ospd-openvas, AGPL-3.0-or-later; openvas-scanner, GPL-2.0; pg-gvm, GPL-3.0) as separate containers on a Sentinel, from the images Greenbone publishes at `ghcr.io/greenbone` (the programs, pinned by version: gvmd 26.43.0, openvas-scanner 23.52.14, pg-gvm 22.6.19, redis-server v1.1.2) and `registry.community.greenbone.net` (ospd-openvas and the feed data), unmodified. Nothing of it is linked into cvENGINE: the Sentinel talks to gvmd over GMP. Each Sentinel records the version, license and registry digest of every Greenbone image it runs at each install, update and feed refresh (`greenbone-images.json`, written by the Sentinel's `scripts/greenbone-record.sh`). Source: [github.com/greenbone](https://github.com/greenbone). cvENGINE uses OpenVAS; Greenbone and OpenVAS did not make, approve or certify cvENGINE.

The vulnerability tests come from the Greenbone Community Feed. Every finding, report and export that holds an OpenVAS result carries this notice:

> Contains information from OPENVAS COMMUNITY FEED (GCF, https://www.greenbone.net/en/gcf-odbl-license/) which is made available here under the Open Database License (ODbL, https://opendatacommons.org/licenses/odbl/odbl-10.txt).

cvENGINE uses only the Community Feed, never a Greenbone Enterprise Feed or trial key, and never hands out the feed, a feed file or a database built from it: a finding holds only what a test reported about one of your own hosts.

## Data sources

| Source | Used for |
| --- | --- |
| [cve.now](https://cve.now) | The CVE feed |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (CC0) | Known exploited vulnerabilities |
| [ENISA EUVD](https://euvd.enisa.europa.eu) | European exploited vulnerabilities |
| [VulnCheck KEV](https://vulncheck.com) | Exploitation data, with a free community key |
| [FIRST EPSS](https://www.first.org/epss/) | Exploit prediction scores |
| [Fox-IT citrix-netscaler-triage](https://github.com/fox-it/citrix-netscaler-triage) (Apache-2.0; the NetScaler version table of `scan-citrix-netscaler-version.py` at commit `d12affac`, converted to JSON with its "unknown" rows left out, in `web/cveFeed/data/edge_fingerprints.json`, which keeps the source, the licence and a citation per entry) | The NetScaler build a `rdx_en.json.gz` timestamp or a login page `?v=` value names (`cveFeed.edge_builds`) |
| [Bishop Fox panos-scanner](https://github.com/noperator/panos-scanner) (MIT, Copyright 2020 @noperator; `version-table.txt` at commit `6f58127f`, its notice kept in `web/cveFeed/data/edge_fingerprints.json`) | The PAN-OS releases a GlobalProtect static file's build date can be (`cveFeed.edge_builds`) |
| [Exploit-DB](https://gitlab.com/exploit-database/exploitdb) (GPL-2.0 or later) | Public exploit references |
| [Metasploit Framework](https://github.com/rapid7/metasploit-framework) (BSD-3-Clause) | Exploit module references |
| [tl;drCVE](https://tldrcve.com) (content [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), credit tldrcve.com; code MIT, [streichsbaer/tldrcve](https://github.com/streichsbaer/tldrcve)) | Plain-English write-ups of CVEs drawing attention: the TL;DR, verdict, scare level, affected conditions and first fixed versions shown on a matched CVE, and a hint for AI triage. Shortened: the check commands the pages carry are left out. Each place that shows it names tl;drCVE and links the page and the license |
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | CVE records |
| [OSV](https://osv.dev) (Apache-2.0 code) and [Debian security tracker](https://security-tracker.debian.org) | Distribution fix data for backport detection |
| [Red Hat Security Data API](https://access.redhat.com/security/data) (CC BY 4.0) | RHEL fix states, fixed builds and advisories for backport detection |
| [crt.sh](https://crt.sh) | Certificate transparency lookups |
| [Cert Spotter](https://sslmate.com/certspotter/) by SSLMate | The second certificate transparency source, asked when crt.sh cannot answer (its API without a key is for personal or evaluation use; off with `CVENGINE_CT_FALLBACK=0` or `CVENGINE_HOSTED_LICENSE_SAFE=1`) |
| [Shodan InternetDB](https://internetdb.shodan.io) | Open ports and CPEs of an address, through bbot's `shodan_idb` module in discovery (free for non-commercial use only; left out with `CVENGINE_HOSTED_LICENSE_SAFE=1`) |
| [Cloudflare Radar Zero Wire](https://radar.cloudflare.com/zero-wire) (CC BY-NC 4.0) | Vulnerability briefings named in email reports (switched on the Reporting page; off with `CVENGINE_HOSTED_LICENSE_SAFE=1`) |
| [IANA RDAP bootstrap](https://data.iana.org/rdap/dns.json) and the registries it names | Registry lookups for the hygiene and dangling-domain checks |
| [cvENGINE CVE seed](https://github.com/hevnsnt/CVEngine/releases/tag/cve-seed) | The pre-built CVE catalog a new install downloads and verifies on first start |
| [GitHub API](https://docs.github.com/rest) | The in-app update check |
| [badkeys.info](https://badkeys.info) | Known-weak SSH host keys, downloaded by the Sentinel (see sshamble above) |
| [nuclei-templates releases](https://github.com/projectdiscovery/nuclei-templates/releases) | The reviewer's check for a release newer than the one the Sentinels pin |
| [Greenbone Community Feed](https://www.greenbone.net/en/gcf-odbl-license/) (ODbL-1.0) | The OpenVAS add-on's vulnerability tests, from `registry.community.greenbone.net`. See [Greenbone Community Edition and the Community Feed](#greenbone-community-edition-and-the-community-feed) |
| [HackerOne API](https://api.hackerone.com) | Submitting a report you wrote, with your own API token |
| Slack, Discord, Telegram and Lark webhooks | Notifications to the webhook or bot you configure |
| [Internet Archive CDX index](https://web.archive.org) | Saved URLs, as passive evidence of what a host once ran (access granted for scholarship and research; off with `CVENGINE_ARCHIVE_LOOKUP=0` or `CVENGINE_HOSTED_LICENSE_SAFE=1`) |
| [Tailscale API](https://tailscale.com/api) and [security bulletins](https://tailscale.com/security-bulletins) | Read-only access to your own tailnet with your own credentials, and the fixed versions the Tailscale checks use |
| [Tailworm](https://tailworm.com/) (an October 2026 security assessment of Tailscale and headscale, unconfirmed by the vendor) | Guidance behind the SSH, tag-owner and Funnel policy checks; referenced, nothing copied |
| [wpscan.com API](https://wpscan.com/) | WordPress vulnerability data for WPScan, with your own token (use in a service needs a WPScan Enterprise plan; never sent with `CVENGINE_HOSTED_LICENSE_SAFE=1`) |
| [runZero Export API](https://help.runzero.com/docs/exporting-asset-data/) | Asset inventory (OS, hardware, tags, CVE reports) read with your own Export API token from `console.runzero.com`; no runZero code is bundled |
| [bounty-targets-data](https://github.com/arkadiyt/bounty-targets-data) (MIT) | Public scope of bug bounty programs, read at run time |
| [Bugcrowd Vulnerability Rating Taxonomy](https://github.com/bugcrowd/vulnerability-rating-taxonomy) (Apache-2.0) | Bundled as `web/cveFeed/data/vrt.json` for report categories and priority |
| [Rapid7 Recog](https://github.com/rapid7/recog) (BSD-2-Clause, Copyright (c) 2014-2015, Rapid7; its `LICENSE` and `COPYING` kept beside the data) | Eleven of its XML fingerprint databases, vendored unchanged in `web/cveFeed/data/recog/` at commit `f1191e24332c51d6a3d98457f64fba8dec340784` (`manifest.json` holds the SHA-256 of each file; `scripts/update_recog.py` refreshes them), read on the server over stored banners for the product, version and CPE they state (`cveFeed.recog`). No Recog code is included |

## AI back ends

cvENGINE talks to [Anthropic](https://www.anthropic.com), [OpenAI](https://openai.com), and [OpenRouter](https://openrouter.ai) over their APIs, and to self-hosted [Ollama](https://github.com/ollama/ollama) (MIT) [vLLM](https://github.com/vllm-project/vllm) (Apache-2.0) and [LM Studio](https://lmstudio.ai) servers (cvENGINE only calls their HTTP APIs; no LM Studio code is included). Agents connect through the [Model Context Protocol](https://modelcontextprotocol.io).

## Front end

| Project | License | Files |
| --- | --- | --- |
| [Geist and Geist Mono](https://github.com/vercel/geist-font) | SIL Open Font License 1.1 | `web/static/cve/geist.woff2`, `geist-mono.woff2`; license text in `web/static/cve/OFL.txt` |
| [VivaGraphJS](https://github.com/anvaka/VivaGraphJS) | BSD-3-Clause | `web/static/cve/vivagraph.min.js`; notice in `web/static/cve/VIVAGRAPH-LICENSE.txt` |
| [CMSeeK](https://github.com/Tuhinshubhra/CMSeeK) | GPL-3.0 | Not run and not copied: its per-CMS version routines (the generator tag, version headers, and the files Drupal, Joomla and Magento state a release in) were the reference for the version sources in `cvengine_scanner/cms.py` (the scanner library, hevnsnt/cvENGINE-sentinel) and the version probes in `web/cveFeed/probes.py` |
| [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) | MIT | `web/static/mfa/qrcode.js`, license header kept in the file |
| [DejaVu Sans](https://dejavu-fonts.github.io) (Debian `fonts-dejavu-core`) | Bitstream Vera license with public-domain DejaVu changes | Installed in the image; the PDF reports are set in it |
| [pypdf](https://github.com/py-pdf/pypdf) | BSD-3-Clause | A pinned Python requirement (`web/requirements.txt`); the tests use it to read the generated report PDFs back, the application does not import it |

## Platform

| Project | License | Where |
| --- | --- | --- |
| [Ubuntu](https://ubuntu.com) 26.04 | Free software, each package under its own license (the per-package copyright files were not read for this list) | The base of the server and Sentinel images (`web/Dockerfile`, the Sentinel `Dockerfile`) |
| [Django](https://github.com/django/django) 5.2, [Celery](https://github.com/celery/celery) 5.6, [Gunicorn](https://github.com/benoitc/gunicorn) 26 and gevent, [WeasyPrint](https://github.com/Kozea/WeasyPrint) 70 | BSD-3-Clause, BSD-3-Clause, MIT, BSD-3-Clause (WeasyPrint's PyPI classifier) | The server application, pinned in `web/requirements.txt` |
| [PostgreSQL](https://www.postgresql.org) 18 | PostgreSQL License | The `postgres:18-alpine` compose image |
| [Redis](https://github.com/redis/redis) | The compose image `redis:alpine` is a moving tag. Redis 8 and later is RSALv2, SSPLv1 or AGPLv3 at your option; Redis 7.2 and earlier is BSD-3-Clause. Check the version you pulled | The Celery broker, cache and locks. cvENGINE links no Redis code: it talks to a separate container |
| [nginx](https://github.com/nginx/nginx) | BSD-2-Clause | The `nginx:alpine` compose image, the TLS reverse proxy |
| [Anthropic SDK](https://github.com/anthropics/anthropic-sdk-python) 2.3.0 and its pinned dependencies | Apache-2.0 (SDK) and MIT, BSD-3-Clause, Apache-2.0, PSF-2.0 for the rest, per their package metadata | The AI reviewer image only (`reviewer/requirements.txt`) |

The libraries in `web/requirements.txt` are installed from PyPI under their own licenses. Which tools run in which image, with their versions and licenses, is also on the About page of every install (`web/cveFeed/software.py`).
