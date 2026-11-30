# Exposed secrets

The Secrets page lists the API keys, tokens and private keys a project's pages and scripts serve, one row per secret however many places serve
it. This page says how a found credential is checked, triaged and shown. The design history is in [SECRETS-PLAN.md](SECRETS-PLAN.md); the
roadmap for connected sources (code, issue trackers, storage) is in KINGFISHER-PLAN.md (pull request #970).

## How a found credential is triaged

Every credential a secrets scan finds is checked with Kingfisher's own read-only validator, by default, for every project
(`cveFeed/secrets_validation.py`). There is no project switch and no attestation. The one exception is a project with a bug bounty
engagement: its targets are a third party's, so found credentials are never used there.

- **Where it runs.** Any Sentinel that runs the secrets scan validates: the task carries `validate: true`, and the Sentinel runs Kingfisher once
  with its validators on (contract 12). A credential the provider confirms active is also mapped (Kingfisher's blast radius map) and comes back
  with its access summary: the provider, the account and identity it belongs to, how many permissions it holds at each level (admin, privilege
  escalation, risky, read only) with up to ten names per level, how many resources it reaches, Kingfisher's capability risk and the token's
  scopes. Resource names are never sent.
- **Hygiene.** One validation request a second per scan, ten seconds, no retry, strict TLS, never an internal address. A host is validated when
  it serves a secret no check has answered yet, and otherwise at most once every seven days (`CVENGINE_TTL_SECRETS_VALIDATE`). Each request and
  each answer is in the audit log (`secrets.validation.requested`, `secrets.validation.result`: project, secret ID, provider, rule, outcome, who
  asked). An outcome is kept only from a Kingfisher version a person reviewed (`web/cveFeed/data/secrets_validation_allowlist.json`), and a
  custom rule never validates.

The result decides the priority (`cveFeed/secret_triage.py`):

- **Active with broad access is Fire** (critical): admin or privilege escalation permissions, risky permissions (writes or reads of sensitive
  data), Kingfisher's capability risk high or critical, or a Google API key with no restriction that reaches a billable API. It goes out through
  the emergency email ([NOTIFICATIONS.md](NOTIFICATIONS.md)) once, when it turns Fire.
- **Any other active credential is high** (smoke).
- **A restricted or unusable credential is closed as a false positive**, with the reason in its note: the provider no longer accepts it (revoked
  or expired), a Google API key limited to its owner's referrer, address or app, a token past its own expiry claim, or a publishable key (a
  browser key meant to be embedded, such as Stripe `pk_` or Mapbox `pk.`) that has no check. It is never shown in the open list, counted,
  scored, put in Situations or emailed, and it stays in the closed list (Show secrets that are: Closed) as history. A later check that finds it
  active and unrestricted opens it again. A person's own decision is never changed.

See [FIRE-SMOKE-ICE.md](FIRE-SMOKE-ICE.md#exposed-secrets) for the heat table.

## The value and where it was found

The full value is stored encrypted at rest with the field key (`SecretFinding.value`, the same encryption as the other stored secrets). Anyone
who can see the finding sees it on the secret's page with a Copy button, to hand to the team that owns the credential, and gets it from
`GET projects/{slug}/secrets/{id}` and the MCP tool `get_secret` (`value`). Each read of a value is written to the audit log (`secrets.reveal`).
The page also shows each place it was found: the URL, the line, and a short stretch of the text around it with the key highlighted.

The list, emails, reports and exports show the masked value (`AIza…x7Qz`) and a link to the finding, never the value. A secret found before
values were kept takes its value at its next sighting.

## After the update: the one-time re-check

The update runs the step `recheck_secrets` once (`cveFeed/upgrade_backfills.py`, by itself when a worker starts; `python3 manage.py
recheck_secrets` shows what it would do, `--apply` does it):

1. every stored secret is triaged again from what is already known: credentials the provider no longer accepts, Google API keys a check found
   restricted, expired tokens and publishable keys with nothing to check close as false positives, and the others are re-rated and their hosts
   rescored;
2. every host that still serves an open secret is queued for a validating secrets scan on any Sentinel, 25 hosts a task, one task a minute. That
   check stores each value, maps the access of an active credential, and closes what checks as restricted, such as a Google API key limited to
   the customer's own web addresses.

Its summary line is in the activity feed.
