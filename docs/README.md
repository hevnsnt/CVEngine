# Documentation

Start with the [project README](../README.md) for what cvENGINE is and how to install it.

## Using cvENGINE

| Document                               | What it covers                                                                                                                                                                            |
| -------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [FRONTEND.md](FRONTEND.md)             | The interface: design system, the left rail, every page and route, the Overview (formerly Live) dashboard, Hosts, Findings, Suppliers, Sentinels, Settings, PDF reports, the rebuilding page, themes, and keyboard shortcuts |
| [SITUATIONS.md](SITUATIONS.md)         | The Situations page: what needs you, one host at a time, ranked, with a plain narrative, how the rank is decided, and the REST and MCP that give an agent the same answer |
| [REPORTING.md](REPORTING.md)           | The Reporting page: findings and hosts reports of a project or an organization as PDF or CSV, who may ask for what, and the REST and MCP routes                           |
| [EMAIL.md](EMAIL.md)                   | The weekly and monthly email: what needs you first, how each item is described, what counts as confirmed, settings, ownership checks and New in cvENGINE |
| [NOTIFICATIONS.md](NOTIFICATIONS.md)   | Emergency emails: who gets an email when a CVE turns fire on a project's host, the defaults, the hold, the summary and the hourly limit, and how to turn them off |
| [SEARCH.md](SEARCH.md)                 | Shodan-style search over your inventory: filters, examples, the Shodan equivalents, and saved searches with alerts                                                                        |
| [FIRE-SMOKE-ICE.md](FIRE-SMOKE-ICE.md) | How cvENGINE rates every CVE and why                                                                                                                                                      |
| [SECRETS.md](SECRETS.md)               | Exposed secrets: how every found credential is checked, what makes one Fire, what closes as a false positive, the stored value and the one-time re-check |
| [BUG-BOUNTY.md](BUG-BOUNTY.md)         | The bug bounty page: who may use it, program scope, reports, and submission                                                                                                               |
| [AI-USAGE.md](AI-USAGE.md)             | AI model usage, tokens, and cost estimates                                                                                                                                                |
| [AI-DATA.md](AI-DATA.md)               | What each AI job sends, what MCP agents can read, how to send nothing                                                                                                                     |

## How it works

| Document                           | What it covers                                                                                     |
| ---------------------------------- | -------------------------------------------------------------------------------------------------- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Services, stack, main models, Sentinels, where AI is used, and the code layout                     |
| [PIPELINE.md](PIPELINE.md)         | How a target becomes findings: stages, triage, changes, CVE intelligence, schedules                |
| [CVE-INTAKE.md](CVE-INTAKE.md)     | How a new CVE becomes guidance, which CVEs an outside scan can decide, and what is never a finding |
| [CHECK-BANK.md](CHECK-BANK.md)     | The shared check bank: detection records one server's AI model wrote, exported and checked for use by other servers |

## Scanning from your own networks, and more sources

| Document                               | What it covers                                                                                                                                                                                                         |
| -------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [SENTINELS.md](SENTINELS.md)           | Sentinels: scaling scans across machines, and scanning private networks                                                                                                                                            |
| [BUILTIN-SCANNER.md](BUILTIN-SCANNER.md) | The built-in scanner: the scanner every install starts, what runs in it, how it enrolls, why it is the last resort, and how to check it                                                                              |
| [SCANNER-ARCHITECTURE.md](SCANNER-ARCHITECTURE.md) | The 1.4 design: one scanner for cvENGINE, the kinds of the result contract, asynchronous stages, the scanner-offline reading and what each phase moved |
| [AI-REVIEWER.md](AI-REVIEWER.md) | The AI reviewer: its own locked-down container that reviews every open finding once and checks operations, and how it resists prompt injection |
| [WATCHDOG.md](WATCHDOG.md) | The outer watchdog: a process outside the workers that restarts a missing or hung lane, lifts a starved discovery pool, feeds idle Sentinels, stands down during an update, checks that each fix worked and tells you when it could not |
| [SECRETS-PLAN.md](SECRETS-PLAN.md) | The 1.4 exposed-secrets design: a project secrets inventory built on the Kingfisher detector, run by the Sentinel, with severity rules, gated read-only validation |
| [OPENVAS.md](OPENVAS.md)               | The optional OpenVAS (Greenbone) scanner: the compose profile, the hardware floor and resource guard, which hosts it scans and how, the safe scan configuration, how results become findings, and what is not verified |
| [TAILSCALE.md](TAILSCALE.md)           | Attaching a tailnet: the scanner's node, device import and auto-scan, the Tailscale checks, and how tailnet addresses are allowed                                                                                      |
| [HOST-INVENTORY.md](HOST-INVENTORY.md) | Hosts reporting about themselves: the Linux, macOS and Windows scripts, what they collect, the report format, how it finds its host, and the local CVEs it makes decidable                                             |

## Installing and running

| Document                               | What it covers                                                                                                         |
| -------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| [DEPLOYMENT.md](DEPLOYMENT.md)         | Ports, HTTPS, proxies and client addresses, AI models, database roles, who the containers run as, backups and restore checks, dev stack, factory reset, uninstall |
| [HOSTING-ONLINE.md](HOSTING-ONLINE.md) | Putting an install on the Internet under a real name: DNS, Let's Encrypt, Cloudflare, a Cloudflare Tunnel with no inbound port, your own proxy                   |
| [CONFIGURATION.md](CONFIGURATION.md)   | Every environment variable: memory, workers, scan windows, Sentinels, AI limits, feeds, retention, PDF reports, access |
| [OIDC.md](OIDC.md)                     | Single sign-on with Google, Microsoft Entra ID, Okta or any OpenID Connect provider: setup, the checks, account linking, the break-glass sign-in |
| [UPDATES.md](UPDATES.md)               | Automatic deployment, in-app approval, and the manual updater                                                          |
| [UPGRADE.md](UPGRADE.md)               | Moving an older install to the current release: the 1.4.2 to 1.5.0 notes, rolling back, and the older notes             |
| [1.5-OPERATOR-NOTES.md](1.5-OPERATOR-NOTES.md) | What an operator must know when updating to 1.5.0: before you update, what the update does, the host proxy step, scanning changes, new settings |
| [1.4-OPERATOR-NOTES.md](1.4-OPERATOR-NOTES.md) | What an operator had to know when upgrading to 1.4: new settings, the do-not-scan list, upgrade and rollback, AI model choice |

## Access and integration

| Document                     | What it covers                                                                          |
| ---------------------------- | --------------------------------------------------------------------------------------- |
| [TENANCY.md](TENANCY.md)     | Organizations, projects, roles, and two-step sign-in                                    |
| [AGENT-API.md](AGENT-API.md) | REST and MCP interface for agents, including Sentinels, saved searches, and PDF reports |

## Comparison and project

| Document                                 | What it covers                                                                               |
| ---------------------------------------- | -------------------------------------------------------------------------------------------- |
| [COMPARISON.md](COMPARISON.md)           | cvENGINE and ProjectDiscovery, feature by feature, including where ProjectDiscovery is ahead |
| [../CHANGELOG.md](../CHANGELOG.md)       | What changed                                                                                 |
| [../CONTRIBUTORS.md](../CONTRIBUTORS.md) | Credits, including the reNgine contributors                                                  |
| [../THIRD-PARTY.md](../THIRD-PARTY.md)   | Third-party software and licenses                                                            |
