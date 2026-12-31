# Shared check bank

cvENGINE writes a detection record for every CVE (docs/CVE-INTAKE.md): the rules write one for free, and the configured AI model adds the
checks and plain language guidance the rules cannot know, within a daily budget (docs/AI-USAGE.md). The same CVE gets the same record on
every server, so a record one server's model already wrote can save every other server the cost of writing it again. The check bank is a
file of such records.

## What a bank file holds

`detection-bank.jsonl.gz` is a gzip of JSON lines. Line 1 is the header (`format`, `kind: cvengine-detection-bank`, when it was written).
Every other line is one record:

* `cve_id`, `source` (always `ai`), `model` (the provider and model that wrote it), `schema_version` (the detection schema it was written
  under), `written_at`;
* `content_hash`: the sha256 of the CVE description, CVSS vector and affected products the model read. A server whose own copy of the CVE
  hashes differently does not use the record, because the CVE changed between the two;
* `strategy`: the record itself, validated. The rendered commands and the validation profile are not carried (the importing server
  computes them), and neither is the model's revision note.

A line with `"type": "alias"` is a product name mapping instead (see [Name mappings in the bank](#name-mappings-in-the-bank)). A line
with no `type` is a detection record, as in every file written before name mappings. Detection lines come first. A line of a type a
server's release does not know is counted and skipped, never an error.

`detection-bank.jsonl.gz.manifest.json` beside it carries the count, the size, the sha256, the records per model, and how many records were
left out and why (never the text).

## Exporting a server's records

```
docker compose exec web python3 manage.py export_check_bank --out /tmp/detection-bank.jsonl.gz
```

The export only reads; nothing in the database changes. It writes a record only when all of these hold:

* the AI model of this server wrote it (`source` `ai` with a model named), so rules records, records a person wrote (`manual`) and records
  that came from a seed file or a bank are never exported;
* no administrator steered it: a CVE with guidance or a strategy in the audit log (`cve.detection.update`), or a record that ever had a
  guidance question, is left out (`guided`);
* the CVE has not changed since the model read it (`stale` otherwise);
* the CVE is not local only;
* the record passes the same validation as a model answer (`invalid` otherwise);
* the strict scrub of the CVE seed (`cveFeed.seed_scrub`) finds nothing of this server in it: its organizations, projects, domains, host
  names and addresses, private addresses, internal paths, or anything that looks like a secret (`scrub:<reason>` otherwise).

## Importing the bank

Every server fetches the published bank once a day, in the 30 minute detection authoring task, before the model is asked for anything
(`CVENGINE_CHECK_BANK`, on by default; `CVENGINE_CHECK_BANK_URL` for another location). The manifest is read first, and the file is only
downloaded when its sha256 differs from the one already imported. The download must match the manifest's size and sha256.

Nothing in the file is trusted. Each line is:

1. validated exactly as a model answer is (`detection.validate_strategy`: allowed keys only, `safety` must be `read_only`, every check one
   of the fixed kinds with allowlisted parameters, read only HTTP methods, no commands, length caps), with any check that fails dropped
   on its own, and its commands and validation profile rendered here;
2. scanned with this server's own strict scrub; a line naming this server is not used;
3. used only when this server's copy of the CVE has the same `content_hash` (a changed CVE is not filled) and is not local only.

A record a person wrote, or a record this server's own model wrote, always wins. A bank line fills only a CVE with no record, a rules
record, or a model record of unknown origin (one an older seed file brought in without naming its model). An imported record is stored
with `ai_model` set to `bank:<model>`: the authoring pass counts it as written and does not ask the model for it, an authoring question
already queued for it is expired, and the next rules pass merges this server's own rules checks into it. When the CVE changes later, the
usual revision pass treats it like any record the model wrote.

A run stops after 90 seconds and the next run resumes from a durable cursor, so a large file never holds the authoring task. Running the
same file again writes nothing.

By hand:

```
docker compose exec web python3 manage.py import_check_bank                       # the published bank, now
docker compose exec web python3 manage.py import_check_bank --file bank.jsonl.gz   # a local file, bank.jsonl.gz.manifest.json beside it
```

## Where an imported record shows

* The CVE page's "How cvENGINE checks it" section says "Written by AI on a shared bank, checked on import." for a record that came from
  the bank.
* Settings > AI model counts them in the CVE guidance line, and, when the AI usage page has a price for the model this server uses, says
  about how much they saved: the cost of this server's own detection answers of the last 30 days divided by their number, times the bank
  records. Without a price, no figure is shown.

## Name mappings in the bank

The bank also carries the product name mappings the AI model wrote and the rules accepted (docs/ALIAS-AUTHOR.md), so one server's answer
saves every other server the question. One line per CVE product name:

* `type` (`alias`), `vendor` and `product` exactly as the CVE records spell them, `product_hash` (the sha256 of the two, which must match);
* `aliases`: the names a scan reports, each with its `kind` and `match`. The model's reasons are never carried;
* `confidence`, `model`, `prompt_version` and `written_at`.

The export (`export_check_bank`, alias lines after the detection records; `--no-aliases` leaves them out) only reads, and writes a mapping
only when all of these hold:

* this server's own model wrote it and the rules accepted it (`accepted`), so held, refused, unanswered and bank mappings never leave;
* it is enabled and no administrator approved or edited it (a disabled or edited mapping stays home);
* every name is a public product name: a name of the shipped fingerprints or the hand table, or a name that carries a word of the CVE's
  vendor or product ("Microsoft Exchange smtpd" for Exchange Server). Any other stored name may be something a customer named, so the
  mapping is left out (`private_name`);
* the strict scrub finds nothing of this server in it (`scrub:<reason>` otherwise).

The manifest counts the mappings (`aliases`, `alias_models`) and the ones left out by reason (`alias_skipped`).

On import nothing in an alias line is trusted. Every field is checked (`alias_invalid` otherwise), the line is scanned with this server's
own scrub, and the mapping is decided again by the same acceptor that decides a model answer (`alias_author.accept`), against this server's
own scanner vocabulary, its own inventory and its own CVE catalog:

* a product no CVE on this server names is skipped (`alias_unknown_product`);
* a name this server's scanner cannot report, a generic name, another vendor's name or another product's name refuses the mapping, and it
  is not stored (`alias_refused`): this server's own model may still be asked, and a later bank may fit once the inventory grows;
* a mapping that would reach more hosts of this server's inventory than the cap (50), or below the confidence floor, is stored as held for
  a person and never read by the matcher until an administrator approves it;
* an accepted mapping is stored with source `bank` and model `bank:<the model that wrote it>`, and the CVEs that name the product are marked
  for re-correlation.

A mapping a person approved, edited or disabled, and one this server's own model already answered, always win (`alias_local_wins`); the
hand table always wins inside the acceptor and the matcher. A bank mapping fills only a name with no row, a question still queued or failed,
or an earlier bank mapping. The author does not ask about a name the bank decided, and a question already queued for it is expired before
it is sent. Running another file with the same mapping writes nothing (`alias_already`). Alias lines are read in the same time boxed run
and from the same cursor as detection lines.

Settings, AI model says how many name mappings in use came from the shared bank.

A server on a release from before name mappings (1.5.4) reads only detection lines: an alias line has no `cve_id` and no `source`, so
that release counts it as invalid and goes on, and imports the detection records of the same file as before.

## Checks from outside that ship with a release

The published bank holds what a model wrote about each CVE. For the internet-facing products of the CISA KEV list, cvENGINE also ships what an answer
that changes nothing can say (`web/cveFeed/data/outside_checks.json`, read by `cveFeed/outside_checks.py`). It covers BIG-IP, Tomcat, Apache HTTP
Server, Confluence, .NET Framework, HTTP.sys, IIS, OpenSSH, nginx, Exchange, NetScaler, PAN-OS, FortiOS, FortiWeb, Ivanti Connect Secure and vCenter.
`proof.decide` reads it for every match of these CVEs. An entry says:

* **What can rule a host out.** `read` names a read cvENGINE already makes (an error page, a manifest, the build time in a static file). `fixed`
  holds the first fixed build of each release branch, or `only` the vendor's whole list of affected releases. A build at or past the fix of its own
  branch is ruled out. A build below it proves nothing: it stays a version in range. A branch that is not listed is left undecided. So is a build of
  another product with a like name (FortiProxy is not FortiOS, Oracle HTTP Server is not Apache), and a version that is not understood to its last
  letter (`11.1.201` is how an Azure image names PAN-OS 11.1.2-h1).
* **What can prove the flaw.** `installed` means the pinned templates already hold a read-only check. `template` names a read-only check written
  for this bank (`outside_templates.json`), with the answer of an affected and of a fixed host. `basis` says whether those answers were recorded from
  a running server (`live`) or written from a public source (`published`).
* **Why nothing can.** `why` is the reason no read-only answer proves the flaw, in one sentence. The finding shows it with `on_host`: what a person
  on the host runs, which only reads.

A check written for this bank is an AI-written check like any other. It is stored as a draft when a host matches its CVE, it uses no AI call to write,
and it runs on no host until it has passed every gate. No gate runs until a person turns on **Validate AI-written checks automatically** in Settings,
AI model. A draft that was refused, expired or retired is not stored again.

**Checks only the owner can allow.** Two kinds of check go further than a read and are off as shipped: the draft for CVE-2020-5902, which reads a file of
the device through the flaw itself, and every check that sends the PAN-OS header `X-PAN-AUTHCHECK` (the installed ones for CVE-2024-0012, CVE-2024-9474 and
CVE-2025-0108). `CVENGINE_ALLOW_OWNER_HELD_CHECKS=1` allows them. A draft still has to pass its gates. The flag covers the checks this server picks for a
CVE. A template sweep is chosen by tag on the Sentinel, which takes no list of single templates to leave out, so a sweep of a Palo Alto host can still run
the two read-only ones (CVE-2024-0012 and CVE-2025-0108).

To add an entry, add its fixtures too: `tests/test_outside_checks.py` runs the read on both builds and the template on both answers.

## Building the published bank

`manage.py build_detection_bank --out detection-bank.jsonl.gz EXPORT [EXPORT ...]` merges exports from several servers (each with its
manifest beside it) without a database: every line is validated again and scanned for secrets, internal paths and private addresses, and
one record is kept per CVE (the higher schema, then the newer write). Alias lines are checked and scanned the same way and one mapping is
kept per product (the higher confidence, then the lower model name, so the result does not depend on the order of the inputs). The manifest
says how many lines of each type were read, invalid, scrubbed, duplicated and in conflict, and how many name mappings the bank holds.

The `Detection bank` workflow (`.github/workflows/detection-bank.yml`) runs the same build on GitHub, started by hand only. It reads the
exports attached to a release (`inputs_tag`), writes the count of detection records and name mappings to the run summary, and keeps the
result as a run artifact for review. Only with `publish` set does it write a
signed build provenance attestation for the file and upload the file and its manifest to the `detection-bank` release that servers fetch.
Anyone can check where a published file came from:

```
gh attestation verify detection-bank.jsonl.gz --repo hevnsnt/CVEngine
```

Servers do not depend on the attestation for safety: every line is validated again on import, as above.
