# Kingfisher, used fully: live secrets as Fire, access mapping, and code and storage targets

Status: **plan for the owner to read**. Phase A is built (see "Phase A as built" at the end); phases B, C and D are design only. This document
extends [SECRETS-PLAN.md](SECRETS-PLAN.md) (the 1.4 inventory, the `secrets_scan` Sentinel kind and the three validation locks) and does not
repeat it. It follows the legal view of 2026-11-29 (counsel's draft "Kingfisher: validation, access mapping and connected accounts"; a copy is
kept outside the repository with the owner's records). Counsel's view is not legal advice to anyone else, and each legal gate below is a setting the
owner can turn on or off.

Sources read for this plan: `mongodb/kingfisher` release **v2.20.0** (published 2026-11-22, the newest release on the day of writing; earlier
releases v2.19.1 2026-11-17, v2.18.1, v2.17.0, v2.16.0), its README, `docs/USAGE.md`, `docs/INTEGRATIONS.md`, `docs/BLAST_RADIUS.md`,
`docs/ALERTS.md` and `CHANGELOG.md` at the `v2.20.0` tag, and the `--help` text of the v2.20.0 linux x64 release binary (sha256 checked against
its `CHECKSUM.txt`; only `--help` and `--version` were run). cvENGINE: `hevnsnt/CVEngine` develop at `86158455` (Kingfisher 2.20.0 accepted
beside 2.19.1, PR #969) and `hevnsnt/cvENGINE-sentinel` main at `d0b145e` (v1.5.0).

---

## 1. What Kingfisher 2.20.0 offers

### 1.1 Commands

`kingfisher --help` (2.20.0) lists: `scan`, `rules`, `validate` (validate one known secret against a rule's validator), `revoke`,
`blast-radius` (alias `access-map`), `view` (local report viewer), `config` (write a `kingfisher.yaml`), `update`. Global flags that matter to
cvENGINE: `--tls-mode strict|lax|off` (default strict), `--allow-internal-ips`, `--enable-rule-internal-ips`, `--enable-internal-ips-for GLOB`
(new in 2.20.0), `--no-update-check`, `--self-update`, `--endpoint PROVIDER=URL` (github, gitlab, gitea, jira, jira-cloud, confluence,
artifactory), `--config FILE` (never auto-discovered), `--user-agent-suffix`.

### 1.2 Rules and validators

- The bundle holds **503 rules** (README, 2.20.0); 502 load at the default medium confidence (`betterleaks.generic-api-key` is low only).
  Rules come mainly from the Betterleaks catalogue, plus selected Google Veles detectors and a few first-party rules. Custom rules load from
  YAML or Betterleaks TOML with `--rules-path`.
- Validation is **on by default** in Kingfisher (`--no-validate` turns it off). Outcomes, machine names from USAGE.md: `verified_active`,
  `assumed`, `locally_derived`, `invalid_material`, `verified_inactive`, `unavailable`, `skipped`, `not_attempted`. cvENGINE already keeps
  exactly these eight (`secrets_catalog.OUTCOMES`).
- Validation knobs: `--validation-timeout` (default 10 s), `--validation-retries` (0 to 5, default 1), `--validation-rps` (global),
  `--validation-rps-rule RULE=RPS` (per rule), `--max-validation-response-length` (default 2048), `--skip-aws-account` and
  `--skip-aws-account-file` (AWS accounts never validated), `--validation-filter all|active|actionable`, `--only-valid`.
- Validators refuse loopback, private and link-local addresses unless one of the internal-IP flags is given (SSRF guard, on by default).
- 2.20.0 added crypto helpers for custom rules (ECDH, ECDSA, AES-GCM, HKDF, PBKDF2, Ed25519, SHA-384/512), bounded per program, and
  `scan --preview` (shows inputs, filters, rules and internal-IP grants without fetching, validating or writing).

### 1.3 Blast radius (identity, permissions and reachable resources)

- `scan --blast-radius` maps every validated, supported credential; `kingfisher blast-radius <provider> [credential_file]` maps one credential
  from a JSON file. **43 providers** are in the Apache-2.0 release: AWS (principal, policies, groups, visible resources, role-assumption paths,
  bounded Bedrock discovery), GCP (service account, project, folder and org IAM, bindings, impersonation paths, Google API-key probe allow-list),
  Azure and Entra and Graph (ARM RBAC), Alibaba, GitHub, GitLab, Bitbucket, Gitea, Hugging Face, Slack, Salesforce, OpenAI, Anthropic, Postgres,
  MongoDB, MySQL, Buildkite, Harness, Teams, monday.com, Asana, Pinecone, DigitalOcean, Terraform Cloud and others.
- Output: `provider_metadata.authorization_evidence` with `principal`, `policies`, `paths`, `role_impacts`, `hierarchy`, `probes`
  (read-only methods and their outcome), `limitations`, and an `assessment` (capability categories such as "Metadata read" and "Sensitive data
  read", coverage `unknown|partial|recorded`). Caps: 4096 capability records and 1000 resources per identity, 256 permissions per resource.
  Condition values and provider response bodies are not included.
- Scope expansion is opt-in: `--aws-region` (up to 8), `--gcp-project` (up to 7 more). No role is assumed and no service account is
  impersonated. There is **no overall time budget** across the mapping phase; a hard bound has to come from the caller's process timeout.
- "Last used" lookups (2.20.0) need separate **audit credentials** for several providers (GitHub audit token, OpenAI and Anthropic admin keys).
  cvENGINE would never pass those.
- Kingfisher's own wording: mapping "makes authorized requests"; use it "only where you are authorized to inspect the target account".

### 1.4 Sources and their flags (from each subcommand's `--help`)

Common to every source: rule selection (`--rule`, `--exclude-rule`, `--rules-path`), `--confidence`, `--no-validate`, the validation knobs
above, `--blast-radius`, `--path-prefix`, `--skip-path-prefix`, `--file-extension`, `--skip-file-extension`, `--max-file-size` (MB, default
256), `--exclude GLOB`, `--no-extract-archives`, `--extraction-depth` (default 2), `--no-binary`, `--no-dedup`, `--redact`, `--jobs` (default 24),
`--git-history full|none`, `--since-commit`, `--since-hours`, `--branch`, `--repo-artifacts`, `--git-repo-timeout` (default 1800 s),
`--audit-log FILE`, `--baseline-file`, `--skip-word`, `--skip-regex`, `--no-limits`, `--no-timeouts`.

| Source | Command and its own flags | Credential (environment) | Read-only scope cvENGINE would ask for |
|---|---|---|---|
| Files, archives, local Git | `scan PATH...` (tar, zip family, asar, HWP, EGG, SQLite, PDF text, .pyc); `--staged`, `--git-history` | none | n/a |
| Remote Git URL | `scan https://host/org/repo.git` | the host's token below | as below |
| GitHub | `scan github --organization O / --user U [--include-gists] [--public-events --event-lookback-hours N] [--github-exclude o/r] [--repo-type source\|fork\|all] [--all-organizations] [--list-only] [--api-url]` | `KF_GITHUB_TOKEN`, or a GitHub App: `KF_GITHUB_APP_ID`, `KF_GITHUB_APP_INSTALLATION_ID`, `KF_GITHUB_APP_PRIVATE_KEY[_PATH]` | App with Contents: read, Metadata: read (fine-grained PAT with the same) |
| GitLab | `scan gitlab --group G [--include-subgroups] / --user U [--include-snippets] [--gitlab-exclude] [--repo-type all\|owner\|member] [--all-groups] [--list-only] [--api-url]` | `KF_GITLAB_TOKEN` | `read_api`, `read_repository` |
| Azure Repos | `scan azure --azure-organization O / --azure-project O/P [--all-projects] [--azure-exclude O/P/R] [--repo-type] [--list-only] [--base-url]` | `KF_AZURE_TOKEN` or `KF_AZURE_PAT`, `KF_AZURE_USERNAME` | Code (Read) |
| Bitbucket | `scan bitbucket --workspace W / --project P / --user U [--include-snippets] [--bitbucket-exclude] [--all-workspaces] [--repo-type] [--list-only] [--api-url]` | `KF_BITBUCKET_TOKEN` (app passwords are disabled from 2026-06-09) | `read:repository`, `read:workspace` |
| Gitea | `scan gitea --organization O / --user U [--gitea-exclude] [--all-organizations] [--repo-type] [--list-only] [--api-url]` | `KF_GITEA_TOKEN`, `KF_GITEA_USERNAME` | `read:repository`, `read:organization` |
| Hugging Face | `scan huggingface --huggingface-organization O / --huggingface-user U / --huggingface-model / -dataset / -space / -bucket [--huggingface-exclude] [--object-cache-dir] [--list-only]` | `KF_HUGGINGFACE_TOKEN`, `KF_HUGGINGFACE_USERNAME` | a read token |
| Docker / OCI | `scan docker IMAGE... / --archive image.tar` | `KF_DOCKER_TOKEN` (`user:pass` or bearer), else the Docker keychain | pull only |
| Jira | `scan jira --url U --jql Q [--skip-project K] [--max-results N (100)] [--all] [--include-comments] [--include-changelog]` | `KF_JIRA_TOKEN`, `KF_JIRA_USER` (Cloud) | `read:jira-work` |
| Confluence | `scan confluence --url U --cql Q [--max-results N (100)] [--all]` | `KF_CONFLUENCE_TOKEN`, `KF_CONFLUENCE_USER` | `read:confluence-content.all` |
| AWS S3 | `scan s3 BUCKET [--prefix] [--role-arn] [--profile] [--object-cache-dir]` | `KF_AWS_KEY`, `KF_AWS_SECRET`, `KF_AWS_SESSION_TOKEN`; none for a public bucket | `s3:ListBucket` on the prefixes, `s3:GetObject` on the objects |
| Google Cloud Storage | `scan gcs BUCKET [--prefix] [--service-account FILE] [--object-cache-dir]` | a service-account file or Application Default Credentials (no `KF_` variable) | `roles/storage.objectViewer` on the bucket |
| Azure Blob | `scan azure-blob CONTAINER_URL [--object-cache-dir]` | one of `KF_AZURE_STORAGE_SAS`, `KF_AZURE_STORAGE_KEY` (+ `KF_AZURE_STORAGE_ACCOUNT`), `KF_AZURE_STORAGE_TOKEN`; none for a public container | a container SAS with `sp=rl` only |
| Slack, Teams, Postman | `scan slack QUERY`, `scan teams QUERY`, `scan postman --workspace / --collection / --environment / --all` | `KF_SLACK_TOKEN`, `KF_TEAMS_TOKEN`, `KF_POSTMAN_TOKEN` | not in this plan (the owner did not list them) |

Rate limits (INTEGRATIONS.md and USAGE.md): GitHub reads retry 5xx, 429 and rate-limited 403 up to three times, honour `Retry-After` and
`X-RateLimit-Reset`, wait at most `KF_GITHUB_MAX_RETRY_WAIT_SECS` (default 120 s) per request, and never retry authentication errors. Jira and
Confluence retry a rate limit at most three times with a numeric `Retry-After`. Anonymous GitHub and GitLab clones are rate limited quickly; a token
raises the limit. Storage sources list before they download, apply the path selection before download, and resume from `--object-cache-dir`.

### 1.5 Output formats

`--format pretty|json|jsonl|bson|toon|sarif|html` (2.20.0 marks SARIF 2.1.0 stable; TOON is "optimized for LLMs and agents"; html is a standalone
audit report). Structured formats keep the full blast-radius evidence. `kingfisher view` reads Kingfisher JSON/JSONL, SARIF, Gitleaks and
TruffleHog reports. `--alert-webhook` posts a summary to Slack, Teams, Discord, Mattermost, Google Chat or a generic JSON hook; cvENGINE would not
use it (alerts come from cvENGINE, which knows the project's people and settings).

### 1.6 Revocation

`kingfisher revoke` exists for supported providers. cvENGINE never calls it: the Sentinel refuses any argv containing `revoke` or
`self-update` (`cvengine_scanner.secrets.check_argv`), and that stays.

## 2. What cvENGINE uses today, and the gaps

Used today (develop `86158455`, Sentinel v1.5.0):

- **Detection** of HTTP bodies only: the `secrets_scan` Sentinel kind fetches up to 20 known URLs per host, 8 same-origin scripts and their source
  maps, and runs `kingfisher scan DIR --no-validate --no-update-check --no-dedup --git-history none --no-extract-archives --no-binary ...` on them.
- **Inventory**: `SecretFinding` (one row per project and value, keyed HMAC fingerprint, mask, class P/S/I, severity, status) and
  `SecretOccurrence` (URL, line, masked context). Nuclei token templates, bbot badsecrets and the route check feed the same rows.
- **Validation**: off by default, three locks (project opt-in with attestation by an Org Admin or App Admin; never in a bug bounty project and
  `Gate.refusal` per host; a reviewed allow-list of 7 rules with sha256 of each validator block, on reviewed Kingfisher versions 2.19.1 and
  2.20.0). Built-in scanner only, a second pass with `--validation-rps 1 --validation-timeout 10 --validation-retries 0 --tls-mode strict`, at
  most once per host per 7 days. Outcome kept only for an allow-listed rule on a task told to validate, run by the named version.
- **Scoring**: a host scores its worst counting secret (server secret 25 points, medium 10, low or browser key 5).

Gaps against what the owner asked for:

| # | Gap |
|---|---|
| K1 | A validated live key is rated critical, but **secrets have no heat**: a host's fire, smoke or ice comes only from CVE matches and scanner findings, so a host whose only problem is a live AWS key reads as clean in lists, the map and the host card. |
| K2 | **No alert** for a live key: the emergency email path knows only CVE fire events. |
| K3 | An untested secret has no visible verdict: nothing says "found, not tested, rotate it". |
| K4 | The allow-list includes the **Google API key**, a publishable browser key; counsel says never validate publishable keys. |
| K5 | Validation repeats every 7 days for the same host, so one credential can be sent to its provider many times. No per-provider kill switch. The audit line of a result does not name the provider. |
| K6 | **No identity or permission mapping** (blast radius), by design in 1.4. |
| K7 | **Only web bodies are scanned**: no repositories, Git history, containers, archives, issue trackers, wikis or buckets, and no way to add such a target or store its token. |
| K8 | Findings attach only to a host and URL; there is no repository, image or bucket as the place a secret lives. |
| K9 | **No SARIF or JSON export** of the inventory. |

## 3. Phase A: live secrets become Fire, with evidence and an alert (built)

Inside the existing safety line: Kingfisher's own read-only validators, on the customer's own in-scope hosts, from the built-in scanner only.

**A1. Heat.** A secret now carries a heat of its own, shown wherever a host's heat is (host card and its reasons, host lists and their heat
chips, the attack-surface map):

| Secret | Heat | Words on the host |
|---|---|---|
| Validated active (`live`), server secret or credential | **Fire** | "Live credential: <kind> <mask>, validated active by Kingfisher <rule> on <date>, found at <URL> line <n>" |
| Validated active, browser key (P) | not validated any more (A3); an older outcome keeps its catalogue level | |
| Not tested (validation off, rule not allow-listed, provider switched off, or a publishable key), server secret or credential | **Smoke** | "Found, not tested. Rotate it." |
| Not tested, browser key or identifier | **Ice** | "Found, not tested. Rotate it." |
| Validated inactive or invalid | Ice | "The provider no longer accepts it. Rotate and remove it anyway." |
| Inconclusive (timeout, rate limit) | as not tested | "Found, not tested. Rotate it." |
| A person's decision (public by design, accepted, revoked, false positive) or no live occurrence | none | |

The evidence shown is the rule ID, where it was found (URL and line), the validator outcome and when it was checked, and the mask. The value is
never shown, stored, logged or sent anywhere.

**A2. Validation setting.** One project setting, **"Test found credentials with the service that issued them"**, separate from every scope
setting, off by default. The default is one named constant, `secrets_validation.DEFAULT_ON = False`, which the owner can flip; a project where
nobody has decided follows it, and a person's on or off always wins. Switching on still needs an Org Admin or App Admin and the attestation; a bug
bounty project never validates. Counsel's checkbox A wording (section 7) replaces the attestation text when the owner approves it.

**A3. Small allow-list, never publishable keys.** `betterleaks.gcp-api-key` leaves the list. Any rule whose catalogue class is P (Google and
Firebase browser keys, Stripe `pk_`, Mapbox `pk.`, Algolia search keys, Sentry DSNs, reCAPTCHA site keys, OAuth client IDs) is refused by code,
whatever the list says, and a test fails if a P rule is ever listed. The list is AWS key pair (STS GetCallerIdentity), GitHub PAT (`GET /user`),
GitLab PAT (`GET .../personal_access_tokens/self`), Slack bot and user tokens (`auth.test`), SendGrid (`GET /v3/scopes`).

**A4. One call per credential, a kill switch per provider, a call log.**

- A host is validated only while it serves an allow-listed secret that was never validated, and the pass loads only the rules of those secrets.
  A secret validated once is not sent again on a schedule. A person's "Validate now" is the only re-check. The Sentinel's pass already makes one
  try (`--validation-retries 0`) at one request a second, and Kingfisher checks each distinct value once per run.
- Residual, stated plainly: if one host serves a validated and an unvalidated secret of the same rule, the pass sends both. Exact per-value
  exclusion needs the Sentinel to drop already-checked values by a keyed tag (a Sentinel change, A6).
- Instance settings, one per provider, **on** by default, under Settings, configMaxxing, "Secret checks": `secrets_check_aws`,
  `secrets_check_github`, `secrets_check_gitlab`, `secrets_check_slack`, `secrets_check_sendgrid`. 0 removes that provider's rules from every
  validating pass at once. An API token may switch one off, never on.
- Every result writes `secrets.validation.result` with project, secret ID, mask, provider, rule, outcome, time and who asked (the person who
  pressed "Validate now", or the person who switched the project on).

**A5. Emergency email.** When a secret turns live (it was not live before), one `EmergencyAlert` of kind `secret` is recorded for its project
and goes through the existing path (hold, digest, hourly limit, unsubscribe, per-project switch). It names the kind, the hosts and the time
checked, links to the Secrets page, and never carries a value or a mask.

**A6 (not built, Sentinel).** Exact once-per-value validation: the task carries the keyed tags of values already validated, and the Sentinel's
validating pass skips them with `--skip-regex` of the literal value. Needs a Sentinel release, which the owner gates.

Effort: about 1,400 lines with tests on the server (built); A6 about 300 lines in the Sentinel.

## 4. Phase B: identity and permission mapping (design)

Counsel's conditions are the design. Each is a gate in code, in this order:

1. **Instance switch** `secrets_access_map` (off). The owner turns mapping on or off for the whole server.
2. **Declared accounts.** A project lists the accounts it owns: AWS account IDs, GCP project numbers and organization IDs, Azure tenant IDs, GitHub
   and GitLab organizations and user names, Slack workspace IDs, email domains. Each declaration records who, when and the full IP. New model
   `DeclaredAccount(project, provider, identifier, declared_by, declared_at, ip)`.
3. **Second opt-in.** Checkbox B (section 7), shown only after A is on and at least one account is declared, Org Admin or App Admin only,
   recorded like A.
4. **Identity first and only.** For a live, allow-listed credential, the validator's identity answer (AWS `GetCallerIdentity` account and ARN,
   GitHub login and orgs, GitLab user, Slack team ID) is the only call until it matches a declared account. Kingfisher's validator metadata
   carries it; the Sentinel returns the identity fields only, allow-listed per provider.
5. **No match: stop.** The secret is marked **"Belongs to another party"**, nothing more is called, and the page says to rotate it or tell the
   issuer.
6. **Match: map, read-only and bounded.** A separate built-in-scanner task `secrets_access_map` runs `kingfisher blast-radius <provider> FILE`
   (the credential written to a task temp file, removed when the task ends) with `--no-update-check`, no `--aws-region` or `--gcp-project`
   expansion unless the declared accounts name them, never audit credentials, a 120 s process limit (Kingfisher has no overall budget), one
   mapping per credential per 30 days. The Sentinel refuses any argv that is not `blast-radius` for an allow-listed provider (AWS, GCP, GitHub,
   GitLab, Slack first).
7. **Short retention.** `AccessMap(secret, identity, summary JSON, capability categories, resource count, mapped_at, expires_at)`, encrypted,
   deleted after 30 days (counsel: short fixed period; the number is the owner's), shown only to the project's own members, never to the AI,
   never in exports except the project's own export, excluded from report emails.
8. **Fire stays Fire**; the map adds "can read: S3 objects in 4 buckets" style lines (from `assessment`, never resource names beyond counts in
   emails).

Self-hosted: the same gates, plus counsel's warning on screen. Hosted: mapping only for verified accounts (step 4); never for unverified ones.

Effort: server about 1,800 lines (models, gates, task, page, REST and MCP, tests); Sentinel about 500 (task kind, argv guard, file lifecycle,
identity extraction per provider, tests with recorded Kingfisher output).

## 5. Phase C: code and storage targets (design)

### 5.1 What a user adds

A **connected source** of one kind: `github`, `gitlab`, `azure_repos`, `bitbucket`, `gitea`, `huggingface`, `docker` (registry and image
names, or an uploaded `docker save` archive), `jira`, `confluence`, `s3`, `gcs`, `azure_blob`, `git_url` (one repository with its history) and
`archive` (an uploaded file). UI: a "Code and storage" tab under the project's Targets page with an "Add source" dialog: kind, then the
kind's fields (organization or group, repositories to exclude, bucket and prefix, JQL or CQL, image names), then the connection (section 5.2),
then checkbox C. API: `POST /cve/api/projects/<slug>/sources/` and MCP `add_source`, `list_sources`, `remove_source`, `scan_source`; the token
field is write-only on both and never returned.

### 5.2 Connection and token storage

- **Prefer provider connections**: a cvENGINE GitHub App (Contents: read, Metadata: read; installation tokens minted per task, one hour), GitLab
  and Bitbucket and Atlassian OAuth apps with read scopes, an AWS role the customer creates with an external ID (cvENGINE assumes it per task),
  a GCP service account the customer grants `objectViewer` through workload identity federation, an Azure container SAS with `sp=rl` and an
  expiry. A pasted token is the fallback, read-only scopes only.
- **Stored** encrypted (`EncryptedTextField`, the field key), write-only, with its scope list as the provider reports it, its expiry, and only a
  masked value plus where it came from on screen. Before saving, one call reads the token's own scopes (GitHub `X-OAuth-Scopes` or the App's
  permissions, GitLab `personal_access_tokens/self`, AWS `GetCallerIdentity` plus a dry list) and **refuses a token with write scope**.
- **Deleted** on disconnect, on expiry, and when the source is removed. Counsel's checkbox C is recorded per connection with the account
  identity the provider returns, the user, time, full IP, wording and its version.
- A token reaches a Sentinel only through the existing secure read (`agentapi/signin_delivery.decision`), once per task, built-in scanner by
  default; an external Sentinel only when the project sends it signed-in work.

### 5.3 Which scanner runs it

A new Sentinel kind `source_scan` runs `kingfisher scan <kind> ... --format json --no-update-check --no-dedup --no-validate` (the
detection pass, as today; `--redact` is not passed because the server needs the value once for its fingerprint, then drops it), and a
validating pass under phase A's rules. Per kind, a
fixed argv builder with only the flags in 1.4, caps (`--max-file-size 8`, `--repo-clone-limit 200`, `--git-repo-timeout 1800`, `--max-results`
for Jira and Confluence, a 4 GB object budget for storage, `--object-cache-dir` in the task temp), and `--list-only` first so the server can show
and confirm what will be read. Server policy: a source is scanned weekly (`CVENGINE_TTL_SOURCE_SCAN`), one task per source at a time, one
`source_scan` per Sentinel at a time; GitHub pacing uses `KF_GITHUB_MAX_RETRY_WAIT_SECS=300`. Git history is `full` on the first scan and
`--since-commit <last scanned head>` after.

### 5.4 Scope rules

The user asserts ownership of each source the way a domain is asserted, through checkbox C, and the provider's own answer (the org the App is
installed on, the account the role belongs to) is recorded beside it. A public repository or bucket that the user does not own cannot be added
on the hosted service. Contributor repositories (`--include-contributors`), `--all-organizations`, `--all-groups`, `--all-workspaces` and
`--public-events` are never passed. A secret found in a source is validated only under phase A's rules and the source's own project setting.

### 5.5 Where findings attach

`SecretOccurrence` gains `source FK null` (to the connected source), `locator` (repository path, commit, file and line; image digest and layer;
bucket and key; issue key and field), and `host` becomes optional. The Secrets page groups by place (host, repository, image, bucket). A
source has no heat of its own; a live secret in a source is Fire on the Sources tab and in the project's counts, and emails like A5.

### 5.6 Export

`GET /cve/api/projects/<slug>/secrets/export?format=sarif|json` and MCP `export_secrets`: SARIF 2.1.0 (one `result` per occurrence,
`ruleId`, `locations` with the repository URI and line, `properties` with class, status, validation outcome and checked-at; masked value only)
and cvENGINE JSON. Kingfisher's own reports are never passed through, because they hold the value.

Effort: about 6,500 lines over several PRs (models and API 1,500; UI 1,500; connections and token handling 1,500; Sentinel kind and argv
builders 1,500; export 500), plus counsel's text before it ships hosted.

## 6. Phase D: data model, API, MCP, UI, tests, effort

| Phase | Models and migrations | API and MCP | UI | Tests | Effort |
|---|---|---|---|---|---|
| A (built) | `ProjectSettings.secrets_validation` kept; no new column (an unset project is one with no decision time). `EmergencyAlert` kind `secret` (no schema change) | `secrets/validation` reports the default and the providers switched off; agent lower-only rules for the five provider switches | heat reasons and chips; "Found, not tested. Rotate it."; Settings card "Secret checks" | heat (Python and SQL paths agree), allow-list refuses P rules, kill switch, once-per-credential planning, emergency event once per secret, call log fields | 1,400 lines |
| A6 | none | task field `validated_tags` | none | Sentinel skip test | 300 lines (Sentinel) |
| B | `DeclaredAccount`, `AccessMap`, `ProjectSettings.secrets_access_map(_by,_at,_attestation,_ip)`; `SecretFinding.owner_match` | REST and MCP `declared_accounts`, `request_access_map`, `get_access_map` | Accounts section on the project's settings; map panel in the secret panel | gate order (identity only until match; stop on no match), retention purge, Sentinel argv guard | 2,300 lines |
| C | `SourceConnection`, `SourceAuthorization`, `SecretOccurrence.source/locator`, nullable host | sources CRUD (token write-only), `scan_source`, `export_secrets` | Code and storage tab, Add source dialog, Sources column on Secrets | token scope refusal, delete on disconnect, per-kind argv, SARIF schema | 6,500 lines |

Every new page and route goes into the guard tables (CSRF, query ceilings, tenancy, settings bridge, nav reachability, docs parity).

## 7. Dependencies: counsel's drafted wording (needed before anything ships hosted)

From counsel's draft of 2026-11-29, to be placed by the owner. Each one is a dependency of the hosted service, not of self-hosted builds:

1. **Checkbox A** (project setting, validation, unticked by default): "I want cvENGINE to test whether credentials it finds on my in-scope assets
   are active, by sending each one to the service that issued it. I confirm that I am authorized to do this for credentials issued to my
   organization, and that cvENGINE will not test credentials that it cannot match to my organization. I am responsible for the terms of those
   services."
2. **Checkbox B** (access mapping, shown only after A and declared accounts): "I want cvENGINE to look up the identity, permissions and reachable
   resources of credentials that are active and that belong to the accounts I declared above. I confirm I am authorized to inspect those
   accounts. cvENGINE makes read-only calls and stops if a credential belongs to a different account."
3. **Checkbox C** (per connected account): "I am an administrator of [account or organization name and ID], or I am authorized by its owner, to
   connect it to cvENGINE. I authorize cvENGINE to read its content with the token I provide, to scan it for secrets, and to keep only the
   findings. I confirm that I have the right to let cvENGINE process the content, including personal data and third-party material that it
   contains."
4. Each record keeps user, time, full IP, exact wording, legal version and account identity.
5. **Terms**, new section "Connected accounts and secret checks"; **AUP** sentence; **Privacy Policy** bullets in sections 1, 2, 4 and 6
   (credential test results kept 90 days); **Sub-processors** line "Services you connect"; **Security page** only once storage and deletion are
   built as described; **UI warning** beside checkbox B and on the self-hosted mapping option.

Counsel's open points that block hosted: provider terms per allow-listed provider, Kingfisher's licence text read in full (Apache-2.0 per its
README), insurer cover for customer source code and credentials, and platform terms for service accounts and PATs.

Note on checkbox A: its promise "will not test credentials that it cannot match to my organization" is only true once phase B's identity match
runs **before** validation results are used. Phase A validates a credential to learn whether it is live; the identity in the answer is not yet
compared with declared accounts. Until B, the attestation text stays the current one, and the owner decides whether A's wording waits for B.

## 8. Decisions for the owner

1. **DEFAULT_ON** stays `False` (counsel). Flip it only after the hosted wording is placed.
2. Whether checkbox A's wording replaces the attestation now or with phase B (section 7 note).
3. Whether "Validate now" (a person's re-check) is allowed under "one call per credential". Built: allowed, logged with the person's name.
4. Access-map retention period (counsel: short and fixed; plan proposes 30 days).
5. Whether to register a cvENGINE GitHub App and OAuth apps (Atlassian, GitLab, Bitbucket) for phase C, which needs accounts the owner holds.
6. Whether phase C sources may run on external Sentinels or only on the built-in scanner (plan: built-in by default).

## Phase A as built

See the CHANGELOG and the pull requests named there. Files: `cveFeed/secrets_validation.py` (default constant, P refusal, provider switches,
once-per-credential plan), `cveFeed/secret_heat.py` (heat and evidence), `agentapi/services.py` and `cveFeed/views.py` (heat on host
surfaces), `cveFeed/emergency_email.py` (kind `secret`), `cveFeed/tunables.py` (Secret checks card), `cveFeed/data/secrets_validation_allowlist.json`
(Google API key removed).
