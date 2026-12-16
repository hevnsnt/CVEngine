# Product name mappings written by AI, checked by rules

A CVE record names its product the way the vendor or the CVE numbering authority spells it. Microsoft names release lines ("Windows 10
Version 1809", "Windows Server 2019 (Server Core installation)", "Microsoft Exchange Server Subscription Edition RTM"), F5 names module
lists ("BIG-IP (LTM, AAM, APM, ASM)"). A scan stores what the host itself says: "Microsoft IIS httpd", "Microsoft Exchange smtpd", "BigIP".
The matcher (`cveFeed.correlation`) connects the two only through the name rules and the hand table `web/cveFeed/data/product_aliases.json`,
so a CVE whose product nobody has written into the hand table never reaches the hosts that run it.

The alias author closes that gap without a person curating every name. For each CVE product name that no rule reaches, it asks the bulk AI
model which names a scan would report for that product. A fixed set of rules (the acceptor) decides whether the answer may be used. The model
never decides anything on its own: a name it proposes is used only when every rule below passes.

Code: `web/cveFeed/alias_author.py` (vocabulary, acceptor, Windows routing), tests in `web/tests/test_alias_author.py`.

## Windows release lines

A Windows release name is never sent to the model. The Windows path already decides those CVEs from what the host itself says:

* `cveFeed.windows_builds` reads the release an NTLM challenge or an SMB answer states (`Product_Version: 10.0.17763` is Windows Server 2019 or
  Windows 10 Version 1809) and raises the network reachable KEV and critical CVEs that name that release, patch level unknown.
* `cveFeed.httpsys` reads the IIS or HTTP Server API banner, takes the Windows family the IIS version ships with, and raises the CVEs whose
  own words name HTTP.sys.

The author recognizes a release name with `windows_builds.release_named` (the names in `data/windows_builds.json`, with the "(Server Core
installation)" suffix and the "for x64-based Systems" platform ignored) and records it as `windows_path`. A model answer cannot add anything
there that the release reading does not already know better, and an alias from "Windows Server 2019" to "Microsoft IIS httpd" would put every
Windows CVE on every IIS host without the reachability and KEV rules of the Windows path.

## The question

One question per unmapped CVE product name, that is a distinct (vendor, product) pair of the catalog that no name rule, no hand alias and no
runtime or technology mapping reaches from any name in the vocabulary. The question holds the vendor and product exactly as the records spell
them, how many CVEs name it (KEV and last 30 days), and up to 40 names this server has observed for that vendor. It holds no host, address,
domain or project. The model answers with one JSON object:

```json
{"vendor": "Microsoft", "product": "Microsoft Exchange Server Subscription Edition RTM", "confidence": 0.85,
 "aliases": [{"name": "Microsoft Exchange smtpd", "kind": "service_banner", "vendor": "Microsoft", "match": "product_only",
              "why": "the SMTP greeting of an Exchange server; it states no build"}]}
```

`kind` is one of `technology`, `service_banner`, `http_server`, `cpe_product`. `match` is `product_only` (the observed name says the product
runs, not its patch level) or `version` (the observed version is the product's own version). An empty `aliases` list means no scan can see the
product.

## The acceptor

`alias_author.accept` decides each answer. It refuses the whole answer when any one name fails a hard rule, because a model that invents one
name is not trusted for the others.

Refused (`rejected`):

* the answer is not the schema above, or it is about another product than the one asked;
* a name is not in the vocabulary, that is not a name the scanner can report. The vocabulary is built from the Recog fingerprints shipped
  in `web/cveFeed/data/recog` (their fixed `service.product` and `service.vendor`), the names of the hand table, and every technology name and
  port product name stored on this server's hosts. Operating system names are left out, because the matcher never matches a system by name;
* a name is generic: a protocol, a category or a system (`http`, `web server`, `linux`, `windows`, `ssl`, `login page`), correlation's own
  generic words, or a vendor name alone ("Apache" for Apache Axis2);
* a name is another vendor's: the answer gives it another vendor, the fingerprints or a stored CPE know it as another vendor's, it starts with
  another vendor's name ("Cisco ASA" for an F5 product), or the hand table holds it to other vendors;
* a name is another product of the CVE catalog ("nginx" for BIG-IP, although F5 makes both).

Held for a person (`held`, never used until an administrator approves it):

* the confidence is below 0.6;
* the CVE record names no vendor, so the vendor rule cannot be checked;
* the accepted names would reach more than 50 hosts of this server's inventory (counted from the stored technologies and port products).

Left out of an answer without refusing it: a name the hand rules already connect to the product (`redundant` when none is left), and a name
the hand table maps to another product of the same vendor (the person's entry decides what the name means).

Stored with every decision: the vendor and product, a sha256 of the two (`product_hash`), the status and reasons, the names kept and dropped,
the confidence, the host count, the model, and the prompt version (`alias-1`).

## How a mapping is used

An accepted mapping is read beside the hand table, and the hand table wins on any conflict: a name the hand table already maps keeps the hand
meaning. A host that shows an accepted name gets a likely row for each KEV CVE, critical CVE, or high severity CVE with a public exploit of
the mapped product, with the patch level unknown: never confirmed, never fire, never an emergency, counted with the host's likely CVEs and
closable like any match. A version on the observed name is never compared with the CVE's ranges through an AI mapping, whatever `match` says,
because no rule can check that two products number their releases the same way. A name on a vendor's own service (`hosting.vendor_front`) gets
none. The row says that the name mapping was written by AI and checked by rules, and the CVE page says the same under How cvENGINE checks it.

## Storage and administration

Every decision is one row of the `cveFeed_productalias` table (`ProductAlias`, migration `cveFeed` 0210), keyed by `product_hash`. The matcher
reads only the rows that are `accepted` and `enabled` (`correlation.load_ai_aliases`): once per correlation pass, and again only when a row
changed (a cache version moves on every save or delete), so a host costs no query for them. A row without a vendor is never read, and a name the
hand table maps or restricts is never read from a row.

A match made through a mapping is a row of source `product` with `evidence.name_mapping` set to `ai` and `evidence.alias_id` naming the row. The
match explanation says that a name mapping written by AI and checked by rules reads the scanned name as the CVE's product, and the CVE page says
the same under How cvENGINE checks it. Disabling a mapping closes its open rows on the next pass, as the product being gone does; a row a person
already worked (fixed, false positive, accepted risk) keeps its status.

Settings, AI model shows how many mappings are in use, held and refused, and lists the newest held and refused ones with their reasons. An
administrator approves a held mapping, edits a mapping's names or disables one under Administration, Product name mappings (the Django
administration at `/admin/cveFeed/productalias/`); the person's name is kept on the row, an edited row's source becomes `admin`, and the
matcher reads the change on its next pass.

## The author

`alias_author.run` is queued by every CVE guidance run (`author_cve_detections`, every 30 minutes) as its own task, `author_product_aliases`,
which is time boxed (the walk over the catalog stops after two minutes and the task after ten). A run asks nothing when no AI provider is
configured, when the daily cap is 0, or when an AI dollar limit is reached. Otherwise it queues up to 50 questions, within the day's cap, as AI
jobs of the kind `alias_mapping` on the bulk model. That kind is check writing work: it draws on the share of the daily AI dollars and of each
hand-out reserved for writing checks (Settings, AI model, Reserved for writing checks), and the daily and monthly limits stay hard stops.

The names asked first are the most valuable: vendors that show on this server's hosts, then names with KEV CVEs, then names with more CVEs
that can become likely rows, then CVEs of the last 30 days, then all CVEs. A name whose vendor shows on no host and that has no KEV CVE is
never asked.

A name is asked only when at least one of its CVEs is one the matcher lists as a likely row (`match_policy.unversioned_cve`: on the KEV list,
CVSS 9.0 or more, or CVSS 7.0 or more with a public exploit). A mapping is read only for those CVEs, so a name whose CVEs are all below that
gate can never produce a row, and asking about it would only cost money. This leaves out most names of desktop software with moderate
CVEs. A client product with a KEV or critical CVE (a browser, for example) still passes the gate and is asked once; the model is told to
answer with an empty list for a product no scan can see, and that answer is stored as `no_alias`, so it is not asked again.

`CVENGINE_ALIAS_ALL_NAMES=1` in the `.env` file widens the questions to every unmapped name whose vendor shows on a host or that has a KEV
CVE, as before this gate. Settings, AI model says which of the two is in force. Widening raises the number of names asked once and the cost
in proportion; the estimate below shows both. A name is asked once; a failed question is
asked again on a later run, at most three times.

The cap is Settings, AI model, Product name mappings asked per day (`alias_names_per_day`, default 300, 0 turns the author off). An agent token
may lower it but never raise it.

An answer is decided by the acceptor as soon as it arrives. An answer outside the schema is sent back once with why, like a detection record;
the second answer counts. An accepted mapping marks the CVEs that name the product for re-correlation, so the next re-correlation run matches the
hosts that show the names. A mapping an administrator edited is never replaced by the model.

## Before a first run on a server

`python3 manage.py author_product_aliases --estimate` counts the names a run would ask and what asking each once would cost at the bulk
model's rate on the AI usage page (a top-tier price when no rate is entered), without asking the model. Its first line gives the count and
the price for every unmapped name and for only the names whose CVEs can become likely rows, then which one is in force. `--queue` asks now, the same as one
scheduled run. A question is about 1,400 input tokens (the system prompt is cached for an hour between runs) and 250 output tokens.

## Shared with other servers

Accepted mappings travel in the shared check bank as alias lines ([CHECK-BANK.md](CHECK-BANK.md#name-mappings-in-the-bank)). The export
carries only this server's own accepted, enabled and untouched mappings with public product names. The import decides each one again with
the acceptor against this server's own vocabulary, inventory and catalog; an accepted one is stored with source `bank` and model
`bank:<model>`, one wider than the host cap is held, any other is refused and not stored. A mapping from the bank counts as decided: the
author does not ask about it, and a question already queued for it is expired. A person's mapping and this server's own answers always win.
