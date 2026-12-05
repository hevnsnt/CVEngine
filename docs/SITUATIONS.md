# Situations

The **Situations** page answers one question: *what needs me?* It lists your hosts that have something open on them that needs a person, most urgent first, one host a row, each with a short plain account of what is wrong and what to do first. When nothing needs you, it says so.

The Overview's **Fix first** list is the first rows of this same ranking (the same order, narrative and first actions), with the hosts of one project that share a first action folded into one row ([FRONTEND.md](FRONTEND.md)).

It is a tab of the **Overview** (Overview, Situations), so the left rail keeps its nine entries and Overview stays the current one. The same answer, in the same order and words, is available to agents: `GET projects/{slug}/situations` and the MCP tools `list_situations` and `get_situation` ([AGENT-API.md](AGENT-API.md)).

Everything here is computed from numbers cvENGINE already has. A situation never defines a second meaning of a number: heat is [fire, smoke and ice](FIRE-SMOKE-ICE.md) (including a heat a person set by hand), proof is the "Proven on this host" card of a finding, and what is closed is what the Findings page calls closed.

## What a situation is

One **host** of a project together with everything open on it that needs a person. Five tiers, worst first (the rank rule below says how a host with several is ordered):

| Tier | What is in it |
| --- | --- |
| **Proven** | A CVE match or scanner finding that one of cvENGINE's own checks reproduced (the validation hit behind the "Proven on this host" card), a **CVE a template check confirmed on the host** (reproduced is Fire: a CVE match whose template hit showed the flaw, a scanner finding that names a CVE and is its own proof such as a nuclei CVE template that kept the response, a TLS audit result that names a CVE and was confirmed), and an exposure cvENGINE **observed directly** rather than inferred from a version: a **database that answered without credentials**, a **dangling DNS record or storage reference anyone can claim** (rated high or critical; for a DNS record, by cvENGINE's own check), a **bucket or Firebase database that lists or reads anonymously** (whatever its severity: a bucket whose owner cvENGINE only guessed is rated medium, and its title says the ownership is not confirmed, as context rather than a lower rank), and a **secret validation showed live** (rated high or critical). The weekly email's top findings and the findings PDF use the same tiers and the same order (`situations.finding_tier`, `situations.hygiene_tier`, `report_data.risk_order_key`). |
| **Likely** | A CVE match or scanner finding that shows fire or smoke, that no check has proven yet, and that the AI reviewer has not called a false positive. |
| **Hygiene, high** | The slips that cost something now, and an exposed secret: an **expired certificate**, a certificate that **expires within 7 days**, a **mail domain anyone can spoof**, and an **exposed secret** that counts and that no validation has shown live. |
| **Exposed** | A dangling DNS record nobody is known to be able to claim, or an open admin or cleartext service (Telnet, FTP, rlogin and the like, or a tailnet admin port). |
| **Minor** | Everything else still open: the rest of hygiene (certificates that expire in a week or more, SPF and DMARC that are set but weak, TLS) and findings or CVE matches that show ice. |

How high hygiene is read from the data (`cveFeed/situations.py`):

- *Certificates*: the `tls_expired` and `tls_expiring` checks at high severity or worse. That is how the hygiene sweep rates a certificate that has expired or has under 7 days left; the hygiene rating lowers an expired certificate of a development host and one served by a vendor's own endpoint, and those stay **Minor**, as do certificates with a week or more left.
- *Spoofable mail*: `dmarc_missing` at high severity (the domain receives mail and has no DMARC record), or `spf_allow_all` (an SPF record that ends in `+all` and so authorizes every sender). A DMARC policy of `p=none`, a soft-fail or neutral SPF and a missing SPF with a DMARC policy in place are **Minor**.
- *Dangling DNS*: a dangling-NS or dangling-CNAME finding that cvENGINE's own dangling-DNS check rated high or critical, which means its target is one anyone can claim ([the rating](PIPELINE.md)), is **Proven**: the check observed it (its note is on the finding). A stale record nobody can claim, and one the discovery tool rated high that the check has not rated yet, stays **Exposed**.
- *Secrets*: every exposed secret that counts is at least this high; one whose validation showed it live, rated high or critical, is **Proven**.

What is proven by direct observation is read in `situations._observed_q` (scanner findings), `_observed_hygiene_q` (`bkt_listing`, `bkt_firebase_read`, `bkt_takeover`) and `_secrets` (status `live`).

Not part of a situation: findings that are fixed, an accepted risk or a false positive; CVE matches the AI ruled out; scanner findings the scans no longer see; informational findings; secrets that are public by design, accepted, revoked or false positives.

The sets are the Overview's own (`counts.exposed_matches`, `counts.actionable_findings`, `counts.actionable_hygiene`), so **every host the Overview counts as exposed has a situation**. A host with only hygiene findings also has one, though the Overview does not call it exposed.

A heat set by hand is respected: setting a finding to ice moves it to **Minor** even if a check proved it, and setting it to fire or smoke makes it at least **Likely**. A finding the AI reviewer called a false positive with high confidence, which the server did not close because somebody worked it (or it is a critical scanner finding, or closing is switched off), is **Minor**, not likely, until the reviewer's newest verdict says otherwise. A verdict the server refused for the evidence (hard evidence, a floor, or text aimed at an AI in it) or that the model was not sure of (low or medium confidence) never moves a finding, and neither does a finding a retest reopened (it reproduced): the ranking does not follow a model the server itself did not believe. A verdict from the AI's review of a whole host follows the same rule, and a false positive that an earlier real verdict on the same evidence held ("contradicts the earlier verdict on this state") never demotes either.

**One host** is what the Hosts page calls one host: names that resolve to exactly the same addresses are one situation, named the way the Hosts page names it. The other names are `also_known_as`. Every finding is put under its host by one shared answer (`cveFeed.host_resolver`): a certificate or TLS finding that names an endpoint (`mail.example.com:443`) is the host's, an alias is the host it is folded into, and a name with two current rows (a scanned one and a scanless one from certificate transparency, or the same name under two targets) is still the one host the Hosts page lists. A scanner finding stays on the host record of the scan that first reported it while later scans keep seeing it, so it counts on its host by name, as the Findings page counts it, not only when it sits on the current scan's copy. A name that was a host and is gone from the current inventory (missed by two full scans for long enough, the rule that closes its findings, see [PIPELINE.md](PIPELINE.md)) has no situation; its findings close by themselves and reopen when it is back. A name only absent for now (one full scan did not see it, its target is still scanning, or it is a target's own name) keeps its situation, because its findings are still open and the Findings page, the heat line and the email count them. A name that never was a host (an email domain, say) is its own situation, and its link opens its first finding.

## The rank rule

Position 1 is the first thing to look at. A host is ranked by its **single worst finding**, judged on that finding's own evidence, severity and KEV listing. Two findings are never combined: a host with a proven weak cipher and a version-only CVE on the KEV ranks as that KEV CVE, not as "proven and known exploited". The same order is used by the Situations page, the Overview's Fix first box, the weekly email and the findings PDF. A situation sorts by these, in order:

1. **Urgency** of that finding, the first of: a proven exploitable flaw or an exposure observed directly (a CVE a check reproduced, an open database, a takeover, a public bucket, a live secret); a likely CVE on the KEV; proven configuration hygiene (weak or export ciphers, an old TLS or SSL version, renegotiation, the Lucky Thirteen, BREACH and similar preconditions, HTTP TRACE) together with high hygiene; any other likely finding; exposed; minor. A proven weak cipher still says Proven, and ranks with hygiene below a likely KEV CVE.
2. **Severity** of that finding (a CVE by its CVSS band, as the Findings list bands it).
3. **Known exploited**: that finding's own CVE is on the KEV list, yes before no. A CVE match reads its CVE; a scanner finding reads the CVEs it names.
4. **Internet-facing** before inside a declared internal network.
5. **Business criticality** as a person set it on the host (`HostProfile.criticality`, `set_host_profile`): critical, high, medium, then low; a host with none set ranks as medium.
6. **How many** of its findings share that urgency, more first.
7. **Age**: the oldest open item first.
8. The host name, then the project, so the order is total and the same data always gives the same list.

Each row says why in one short phrase about that one finding, `rank_reason`: `Proven by a check, known exploited, internet-facing`, `Likely real, internal`, `Proven configuration weakness, internet-facing`, `Lower priority only, internet-facing`, with `, critical criticality host` (or high, or low) added when a person set one and `, heat set by you` added when a person set that finding's heat. Each row also carries `criticality`.

## The narrative

Each situation has two to four plain sentences, built by code from the data (not by an AI model): what the host is, what is proven or likely and how, what is exposed, and what to do first. The same data gives the same text, and the list row and the detail say the same thing. Three examples from the scale fixture (5,000 hosts, [Timings](#timings)):

> h201.t9.example.com is an internet-facing web server running Postfix. A check reproduced CVE-2099-90200 and 1 more on it (nuclei check, 2026-11-09), and it is on the known-exploited list. It also has 1 exposed item. Do this first: Update Postfix (fixes CVE-2099-90200).

> h5.t5.example.com is an internet-facing web server running Node.js. Nothing is proven yet, but 5 findings look real, the first being CORS misconfiguration. Do this first: Fix CORS misconfiguration.

> h0.t0.example.com is an internet-facing web server running OpenSSH. It exposes a secret that anyone can read. Do this first: Revoke the exposed secret and issue a new one.

Text that came from a scan (a banner, a finding name) is cut to one line of plain text with control, invisible and direction-changing characters removed, and a banner is told only when it looks like a product name (`nginx/1.18.0 (Ubuntu)`). A hostile string can therefore neither break the page nor talk to an agent that reads the narrative. The page draws every field with `textContent`, and a finding's link is used only when it points at one of the existing panes.

To keep the words the same in a row (which carries 12 findings) and in the detail (up to 200), they are built from the counts and the first five items only.

## The page

`/cve/<project>/situations/` (and `/cve/_all/situations/`). One row per host, two lines: the rank, the host, the counts (`2 proven`, `1 likely`, `1 high hygiene`, `3 exposed`, `4 minor`) and an **internal** badge; then the headline and the first action. Click a row (or press Enter on it) to open it in place: the narrative, why it ranks there, and its findings, each linking to the pane that already shows it (Findings, Hygiene, Secrets), with **Open the host**. A host with more findings than a row carries offers **Show all**.

- **Search** matches any name of a host. **Filters, Show** keeps the situations whose worst tier is at least proven, likely, high hygiene or exposed. A link can preselect it with `?tier=proven`, `likely`, `hygiene` or `exposure`: the Overview's **Needs attention** tile opens `?tier=hygiene`, the hosts it counts.
- **Load more** pages on, 30 rows at a time, like the other lists.
- Three different empty states, from the server's `state`, never from the rows: **Nothing needs you** (hosts were scanned and nothing open needs a person; not drawn while the list is still loading), **Nothing has been scanned yet** (no host has been scanned: add a target), and, when a search or filter matches nothing, a plain line saying so.

## REST and MCP

`GET /api/v1/projects/{slug}/situations` and the MCP tool `list_situations`:

| Parameter | Meaning |
| --- | --- |
| `q` | Part of a host name (any name of the host). |
| `tier` | `all` (default), `exposure`, `hygiene`, `likely` or `proven`: keep situations whose worst tier is at least that (by number: proven, likely, high hygiene, exposure, minor). |
| `page`, `page_size` | As the other lists (`page_size=0` for the numbers alone). |

The answer: `count` (situations after `q` and `tier`), `situations` (all of them), `hosts` (hosts in the project's inventory), `state` (`attention`, `clear` or `unscanned`), `last_scan_at` (set when `state` is `clear`), `page`, `page_size` and `results`. `_all` ranks across the projects you can see; each row names its project.

Each row of `results` has:

| Field | Meaning |
| --- | --- |
| `rank` | Position in the whole ordered list (not in the page). |
| `project`, `project_name` | The project the host belongs to. |
| `host`, `also_known_as`, `host_id`, `host_link`, `internal` | The host as the Hosts page names it, its other names, its host row id (null for a name with no scanned record), the Hosts page link that opens it (for a name with no scanned record, the link of its first finding), and whether it is inside a declared internal network. |
| `headline` | One short line: `Proven: CVE-2099-1 and 2 more`. |
| `rank_reason` | Why it is where it is, one short phrase. |
| `criticality` | The business criticality a person set on the host (critical, high, medium, low or unknown): ranks hosts inside a lead. |
| `counts` | `{proven, likely, hygiene, exposure, minor}`: items open in each tier. |
| `lead` | The tier of the finding that decides the row's rank (see the rank rule): `proven`, `likely`, `hygiene`, `exposure` or `minor`. A host with a known-exploited likely finding and an expired certificate leads with `likely`; one with the certificate and only other likely findings leads with `hygiene`; one with a proven weak cipher and a likely KEV CVE leads with `likely`. |
| `first_action` | What to do first, one phrase. |
| `fix` | The lead finding as a list shows it: `{kind, id, label, text, text_full, link}`. `label` is a short action ("Update nginx", "Disable 3DES and IDEA", "Make the bucket private"), `text` one sentence naming the finding without the host the row names (cut at a word boundary, `text_full` whole), `link` the page that opens exactly that finding. Null when the row has no finding. The Overview's Fix first lines and the weekly email's Needs you now hosts link here. |
| `narrative` | The two to four sentences. |
| `oldest` | When the oldest open item was first seen. |
| `findings`, `findings_total`, `findings_truncated` | The top findings (12 in the list, up to 200 in the detail) and how many there are in all. Each has `kind` (`match`, `vulnerability`, `hygiene` or `secret`), `id`, `title`, `tier`, `severity`, `heat`, `known_exploited`, `set_by_you`, `first_seen`, `proof` (`{check, at}` when a check reproduced it) and `link` (the page that opens it: a CVE match, scanner finding or hygiene finding on the Findings page by its anchor, a secret on the Secrets page). A bucket title found by a name guess is listed without its ownership hedge, which the finding itself shows as a note. |

`GET /api/v1/projects/{slug}/situations/{host}` and `get_situation` return one row with up to 200 findings: the same text, rank and counts as the list. 404 when nothing open on that host needs a person, or the host is not in the project. A host name needs one project, so `_all` is a 400 there. Everything is scoped to the projects the token's user can see.

## How it is computed

`cveFeed/situations.py`. Set-based: one pass reads each source once (CVE matches, scanner findings, hygiene findings, secrets: one query each), and the same rows give each host's counts and the first 12 items its list row shows; two queries give the hosts (the same collapse the Hosts page uses) and one small query reads which findings the AI reviewer demotes. A list page reads no items of its own; the detail of one host reads its items (one windowed query per source). The number of queries does not depend on the number of hosts or findings (`tests/test_situations.py` and `tests/test_situations_fast.py` pin it). Nothing is stored: there is no table and no migration, so the page is always as current as the findings.

### Timings

Measured on a throwaway database built by `manage.py seed_scale_fixture --hosts 5000 --secrets 200`, with 12,000 scanner findings and 30 proven or exposed hosts added: 5,000 host names (4,596 hosts after the Hosts page's collapse), 42,024 scanner findings, 10,000 CVE matches and 2,475 hygiene findings (54,499 findings), 4,560 situations. One local Postgres, the API through the Django test client:

| Request | Time | Queries |
| --- | --- | --- |
| list, first page of 50, first request of a process | about 1.1 s | 21 |
| list, first page of 50 (30 rows: the same) | about 0.46 s | 18 |
| list, page 20 of 50 | about 0.49 s | 17 |
| list, a search | about 0.39 s | 17 |
| list, the counts alone (`page_size=0`) | about 0.38 s | 12 |
| one situation | about 0.40 s | 18 |

The page makes one request per screen and does not poll.
