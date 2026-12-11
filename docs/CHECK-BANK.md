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
