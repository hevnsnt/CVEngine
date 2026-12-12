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

## Building the published bank

`manage.py build_detection_bank --out detection-bank.jsonl.gz EXPORT [EXPORT ...]` merges exports from several servers (each with its
manifest beside it) without a database: every line is validated again and scanned for secrets, internal paths and private addresses, and
one record is kept per CVE (the higher schema, then the newer write). The manifest says how many lines were read, invalid, scrubbed,
duplicated and in conflict.

The `Detection bank` workflow (`.github/workflows/detection-bank.yml`) runs the same build on GitHub, started by hand only. It reads the
exports attached to a release (`inputs_tag`) and keeps the result as a run artifact for review. Only with `publish` set does it write a
signed build provenance attestation for the file and upload the file and its manifest to the `detection-bank` release that servers fetch.
Anyone can check where a published file came from:

```
gh attestation verify detection-bank.jsonl.gz --repo hevnsnt/CVEngine
```

Servers do not depend on the attestation for safety: every line is validated again on import, as above.
