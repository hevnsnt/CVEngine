# Kingfisher, used fully: credential triage (built) and connected sources (design for the owner)

Status: **credential triage is built** (section 3, shipped with the credential exposure triage pull request; how it works for users is in
[SECRETS.md](SECRETS.md)). **Connected sources** (section 4: GitHub, GitLab, Azure Repos, Bitbucket, Gitea, Hugging Face, Docker, Jira,
Confluence, S3, GCS, Azure Blob) is a **design for the owner to review**; nothing of it is built. This document extends
[SECRETS-PLAN.md](SECRETS-PLAN.md) (the 1.4 inventory and the `secrets_scan` Sentinel kind) and does not repeat it.

The owner's stance decides the design: cvENGINE is run by defenders against their own organisation's internet-facing systems, so an exposed
credential found there is checked, its reach mapped and its value kept, by default, with engineering hygiene only (encryption at rest, a rate
limit, a log of every check), and no opt-in ticks, confirmations or "not tested" default states. Counsel's draft of 2026-11-29 is kept in
section 6 as information for the owner, not as gates in the code.

Sources read for this plan: `mongodb/kingfisher` release **v2.20.0** (published 2026-11-22; earlier releases v2.19.1 2026-11-17, v2.18.1,
v2.17.0, v2.16.0), its README, `docs/USAGE.md`, `docs/INTEGRATIONS.md`, `docs/BLAST_RADIUS.md`, `docs/ALERTS.md` and `CHANGELOG.md` at the
`v2.20.0` tag, `src/reporter.rs` (the `access_map` entry of a JSON report) at v2.19.1 and v2.20.0, the synthetic investigation report
`docs/viewer/investigation-demo.json`, and the `--help` text of the v2.19.1 and v2.20.0 linux x64 release binaries.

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

## 2. What cvENGINE used before, and the gaps the triage closes

Before (develop `86158455`, Sentinel v1.5.0): detection of HTTP bodies only (the `secrets_scan` kind), the inventory (`SecretFinding`,
`SecretOccurrence`) with the value never stored, and validation off by default behind a project switch with an attestation, the built-in
scanner only, a reviewed allow-list of 7 rules, once per host per 7 days. A host's heat ignored secrets, nothing alerted on a live key, a dead
or restricted key still counted, and nobody could copy a value to hand to its owner.

| # | Gap | Now |
|---|---|---|
| K1 | Secrets had no heat | Active with broad access is Fire, other active is smoke (section 3) |
| K2 | No alert for a live key | Fire goes out through the emergency email (masked value and a link) |
| K3 | An untested secret had no verdict | Every secret is checked by default; the rest say "Not confirmed by its provider yet" |
| K4 | Publishable and restricted keys counted | Closed as false positives, kept in history |
| K5 | Built-in scanner only, a project switch, one host a week | Any Sentinel, no switch, a host when it serves an unanswered secret or once a week |
| K6 | No identity or permission mapping | Kingfisher's access summary on every active credential |
| K7, K8 | Web bodies only; findings attach to a host | Section 4 (design) |
| K9 | No SARIF or JSON export | Section 4.6 (design) |

## 3. Credential triage (built)

- **Checked by default, on any Sentinel.** Every project except a bug bounty one; no switch, no attestation. A `secrets_scan` task carries
  `validate: true` and any Sentinel that takes the kind runs Kingfisher once with its validators on (contract 12, Sentinel pull request #147)
  for every rule that has a validator. An outcome is kept only from a reviewed Kingfisher version; a custom rule never validates.
- **Access summary.** The validating pass runs `--blast-radius`; each credential validated active comes back with `access`: provider,
  account, identity, access type, permission counts per Kingfisher level (admin, privilege escalation, risky, read only) with up to ten names
  per level, the number of resources it reaches (never their names), Kingfisher's capability risk and the token's scopes. `--aws-region`,
  `--gcp-project` and the standalone `blast-radius` command are refused, so the map never widens beyond the credential's own default scope.
- **Priority** (`cveFeed/secret_triage.py`): active with broad access (admin or privilege escalation, risky permissions, capability risk high
  or critical, or an unrestricted Google API key that reaches a billable API) is **Fire**, rated critical, and emailed once; any other active
  credential is **high**; a restricted or unusable one (revoked or expired, a Google API key limited to its owner's referrer, address or app, an
  expired token, a publishable key with nothing to check) is **closed as a false positive**: never shown in the open list, counted, scored, put
  in Situations or emailed, kept in history with the reason. A person's decision is never changed; a later check that finds a closed key active
  and unrestricted reopens it.
- **The value.** Stored encrypted at rest (`SecretFinding.value`, the field key), shown with a Copy button to anyone who can see the finding,
  with the URL, line and the text around it with the key highlighted; returned by `GET .../secrets/{id}` and `get_secret`, each read audited
  (`secrets.reveal`). Emails, reports and exports show the mask and a link to the finding.
- **Hygiene.** One validation request a second per scan, no retry, strict TLS, no internal address; every request and answer is in the audit log
  with project, secret ID, provider, rule, outcome and who asked.
- **After the update.** The update step `recheck_secrets` runs once: it closes what is already known to be restricted or unusable, re-rates the
  rest, and queues a validating scan of every host that still serves an open secret (25 hosts a task, one a minute), which stores each value,
  maps active credentials and closes the restricted ones (for one owner's server, about 100 Google API keys).

## 4. Connected sources (design for the owner to review)

### 4.1 What a user adds

A **connected source** of one kind: `github`, `gitlab`, `azure_repos`, `bitbucket`, `gitea`, `huggingface`, `docker` (registry and image
names, or an uploaded `docker save` archive), `jira`, `confluence`, `s3`, `gcs`, `azure_blob`, `git_url` (one repository with its history) and
`archive` (an uploaded file). UI: a "Code and storage" tab under the project's Targets page with an "Add source" dialog: kind, then the
kind's fields (organization or group, repositories to exclude, bucket and prefix, JQL or CQL, image names), then the connection (section 4.2),
then the account identity the provider returns, shown for the person to confirm it is theirs. API: `POST /cve/api/projects/<slug>/sources/`
and MCP `add_source`, `list_sources`, `remove_source`, `scan_source`; the token field is write-only on both and never returned.

### 4.2 Connection and token storage

- **Prefer provider connections**: a cvENGINE GitHub App (Contents: read, Metadata: read; installation tokens minted per task, one hour), GitLab
  and Bitbucket and Atlassian OAuth apps with read scopes, an AWS role the customer creates with an external ID (cvENGINE assumes it per task),
  a GCP service account the customer grants `objectViewer` through workload identity federation, an Azure container SAS with `sp=rl` and an
  expiry. A pasted token is the fallback, read-only scopes only.
- **Stored** encrypted (`EncryptedTextField`, the field key), write-only, with its scope list as the provider reports it, its expiry, and only a
  masked value plus where it came from on screen. Before saving, one call reads the token's own scopes (GitHub `X-OAuth-Scopes` or the App's
  permissions, GitLab `personal_access_tokens/self`, AWS `GetCallerIdentity` plus a dry list) and **refuses a token with write scope**.
- **Deleted** on disconnect, on expiry, and when the source is removed. The connection records the account identity the provider returns, the
  user and the time.
- A token reaches a Sentinel only through the existing secure read (`agentapi/signin_delivery.decision`), once per task, on any Sentinel of the
  project that reads one (section 7 asks the owner to confirm).

### 4.3 Which scanner runs it

A new Sentinel kind `source_scan` runs `kingfisher scan <kind> ... --format json --no-update-check --no-dedup` in one pass with Kingfisher's
validators and `--blast-radius` on, as the `secrets_scan` kind does since contract 12 (`--redact` is not passed: the server fingerprints the
value and stores it encrypted), and files what it finds under the triage of section 3. Per kind, a fixed argv builder with only the flags in 1.4, caps (`--max-file-size 8`, `--repo-clone-limit 200`, `--git-repo-timeout 1800`, `--max-results`
for Jira and Confluence, a 4 GB object budget for storage, `--object-cache-dir` in the task temp), and `--list-only` first so the server can show
and confirm what will be read. Server policy: a source is scanned weekly (`CVENGINE_TTL_SOURCE_SCAN`), one task per source at a time, one
`source_scan` per Sentinel at a time; GitHub pacing uses `KF_GITHUB_MAX_RETRY_WAIT_SECS=300`. Git history is `full` on the first scan and
`--since-commit <last scanned head>` after.

### 4.4 Scope rules

The user adds each source the way a domain is added, and the provider's own answer (the org the App is installed on, the account the role
belongs to) is recorded beside it. A public repository or bucket that the user does not own cannot be added
on the hosted service. Contributor repositories (`--include-contributors`), `--all-organizations`, `--all-groups`, `--all-workspaces` and
`--public-events` are never passed. A secret found in a source is checked and triaged as in section 3.

### 4.5 Where findings attach

`SecretOccurrence` gains `source FK null` (to the connected source), `locator` (repository path, commit, file and line; image digest and layer;
bucket and key; issue key and field), and `host` becomes optional. The Secrets page groups by place (host, repository, image, bucket). A
source has no heat of its own; an active credential with broad access in a source is Fire on the Sources tab and in the project's counts, and
emails like section 3; a restricted one closes as a false positive.

### 4.6 Export

`GET /cve/api/projects/<slug>/secrets/export?format=sarif|json` and MCP `export_secrets`: SARIF 2.1.0 (one `result` per occurrence,
`ruleId`, `locations` with the repository URI and line, `properties` with class, status, validation outcome, permission level and checked-at;
the masked value and a link to the finding, as every export) and cvENGINE JSON. Kingfisher's own reports are never passed through, because
they hold the value.

Effort: about 6,500 lines over several PRs (models and API 1,500; UI 1,500; connections and token handling 1,500; Sentinel kind and argv
builders 1,500; export 500), plus the owner's choices in section 7.

## 5. Data model, API, MCP, UI and effort

| Part | Models and migrations | API and MCP | UI | Tests | Effort |
|---|---|---|---|---|---|
| Triage (built) | `SecretFinding.value` (encrypted, nullable) and `access` (`cveFeed` 0200); `EmergencyAlert` kind `secret` | `GET .../secrets/{id}` and `get_secret` carry `value`, `access`, `snippet`; `PUT .../secrets/settings` answers 410 | value with Copy, access, highlighted snippet; "Checks: on" | `tests/test_secret_triage.py` and the secrets modules; Sentinel contract 12 tests | about 1,500 lines server, 300 Sentinel |
| Connected sources | `SourceConnection`, `SecretOccurrence.source/locator`, nullable host | sources CRUD (token write-only), `scan_source`, `export_secrets` | Code and storage tab, Add source dialog, Sources column on Secrets | token scope refusal, delete on disconnect, per-kind argv, SARIF schema | 6,500 lines |

Every new page and route goes into the guard tables (CSRF, query ceilings, tenancy, settings bridge, nav reachability, docs parity).

## 6. Counsel's draft of 2026-11-29 (information for the owner)

Counsel's draft wording, kept as information. None of it is a gate in the code: the owner decided that checks and access mapping are on by
default and that no tick or confirmation stands in front of them. The owner may still use the wording in the terms of a hosted service:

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

Note: checkbox A's promise "will not test credentials that it cannot match to my organization" does not describe the built behaviour, which
checks every credential found on the customer's own in-scope hosts and records the identity it belongs to on the finding.

## 7. Decisions for the owner (connected sources)

1. Whether to register a cvENGINE GitHub App and OAuth apps (Atlassian, GitLab, Bitbucket) for connected sources, which needs accounts the
   owner holds; a pasted read-only token is the fallback.
2. Whether connected sources run on any Sentinel (as the triage does) or on the built-in scanner by default (the plan: any Sentinel of the
   project, since a token reaches a Sentinel through the existing secure read).
3. The scan cadence of a source (the plan: weekly, `CVENGINE_TTL_SOURCE_SCAN`) and the first full Git history scan.
4. Whether the SARIF and JSON export (4.6) ships first, ahead of the sources themselves.
