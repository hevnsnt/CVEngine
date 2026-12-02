# Connected sources

A connected source is a place outside the project's hosts that the secrets scan reads: a code host, an issue tracker, a model hub, a container
registry or a storage bucket. Each connection belongs to the customer. Nothing is registered centrally: a GitHub App is created by the customer
from their own server and owned by their organization, an AWS role lives in their own account, and every token or key is theirs.

Sources are added on the Targets page, **Code and storage** tab, with **Add source**, over REST (`projects/{slug}/sources`) or over MCP
(`add_source`). Secrets found in a source are checked with their provider and triaged exactly like the secrets found on hosts
([SECRETS.md](SECRETS.md)), and listed on the Secrets page under the repository, image or bucket they are in.

## Kinds and how each connects

| Kind | Connects with | Fields | Write check |
| --- | --- | --- | --- |
| `github` | A GitHub App you create from this server (Contents: read, Metadata: read) | organization, repositories to leave out | GitHub's own report of the app's and the installation's permissions: any permission other than read is refused |
| `gitlab` | A personal, group or project access token | group, base URL (self-managed), projects to leave out | `GET /api/v4/personal_access_tokens/self`: any scope that is not a `read_` scope is refused (`api`, `write_repository`, `sudo` and the rest) |
| `bitbucket` | An access token, or an API token with your account email | workspace, repositories to leave out | The `X-OAuth-Scopes` Bitbucket answers with: any write, admin or delete scope, `webhook` or `pipeline:variable` is refused |
| `azure_repos` | A personal access token | organization, project, repositories to leave out | Azure DevOps does not report a token's scopes; the source says "Not reported by the provider" |
| `gitea` | An access token | base URL, organization or user, repositories to leave out | The Gitea API's own token endpoint, `token` (newer Gitea and Forgejo): `all` or any `write:` scope is refused; an older server that does not answer is shown as not reported |
| `huggingface` | An access token | user or organization | `whoami-v2`: a `write` role, and any fine-grained permission that writes or manages, is refused |
| `docker` | A registry token or password | image names, registry address, user name | The registry's token service is asked for pull and push on the first image; a credential granted push or delete is refused |
| `jira` | An API token with its account email | site, account email, JQL | `mypermissions`: an account that can create, edit, delete or comment on issues, or administer, is refused |
| `confluence` | An API token with its account email | site, account email, CQL | The operations the account holds on up to ten spaces: anything other than read is refused |
| `s3` | A role in your AWS account, made from the CloudFormation template this server gives, with an external ID | bucket, prefix, region | The template grants list and read on the bucket only, and `iam:SimulatePrincipalPolicy` so the scan can prove it holds no write access |
| `gcs` | A service account JSON key (grant it Storage Object Viewer on the bucket) | bucket, prefix | A read-only Cloud Storage access token is minted from the key, then `testPermissions` on the bucket: create, delete, update or IAM permissions are refused |
| `azure_blob` | A container SAS URL | prefix | The SAS `sp` must hold only `r` and `l`, and it must have an expiry (`se`); a list request confirms it works |
| `git_url` | Nothing: one public repository, read anonymously | the repository's `https` address | No credential |
| `archive` | A file you upload after adding the source (an export of a repository, a `docker save` file, a zip or tarball; at most 256 MB) | none | No credential |

The check runs once, before anything is stored. A refused credential is not stored, and the refusal is written to the audit log
(`sources.refused`) without the credential.

## GitHub: your own GitHub App

1. **Add source**, kind GitHub, your organization (or your personal account). **Create the GitHub App** posts a manifest to GitHub, which
   shows you the app before it is created: private, owned by your organization, no webhook, Contents read and Metadata read.
2. GitHub sends the browser back to this server (`.../sources/github-app/created`), which exchanges GitHub's one-time code for the app's ID and
   private key and stores them encrypted.
3. The browser goes on to install the app; you choose every repository or some. GitHub sends the browser back
   (`.../sources/github-app/installed`), the server asks GitHub with the app's own key where it is installed and what it may do, and the
   installation becomes a source.
4. For each scan the server mints an installation token that lasts an hour and is limited to reading contents and metadata.

Each step is tied to the person and the project that started it by a one-time state that lasts an hour. The app's addresses come from
`CVENGINE_PUBLIC_API_URL` when it is set, otherwise from the address the page was opened on.

## Amazon S3: a role in your account

Adding an S3 source returns a CloudFormation template and an external ID made for that source. The template creates a role that trusts the
identity the scanner runs as (`TrustedPrincipalArn`) only with that external ID, may list the bucket and read its objects (under the prefix
when one is given), and may ask IAM what it may do itself. Create the stack, then give the source its `RoleArn` output (`POST
.../sources/{id}/role`, or in the dialog). `GET .../sources/{id}/aws-template` returns the template again. The source waits in the state
"Waiting for the role" until the first scan assumes the role.

## What is stored, and when it is deleted

- `SourceConnection`: the kind and its fields, the credential (`secret`, encrypted at rest with the field key, write-only: no read returns it,
  only its mask), the identity and scopes the provider reported, the expiry, the state, who connected it and when.
- `GitHubAppRegistration`: the app's ID, name, owner and permissions; its private key, client secret and webhook secret encrypted at rest.
- The credential is deleted when a person disconnects the source (**Disconnect**, `POST .../sources/{id}/disconnect`: the source and its
  history stay), removes it (**Remove**, `DELETE .../sources/{id}`, `remove_source`) or when its expiry passes (the beat task
  `expire_source_tokens`, schedule `cvengine-source-token-expiry`, every 15 minutes, and on every read of the credential). A GitHub App that no
  connected installation uses any more loses its private key and secrets the same way.
- Secrets already found in a removed source stay in the inventory with the place they were found.

Every add, refusal, role, disconnect, removal and scan request is written to the audit log (`sources.*`), never with a credential.

## Where a secret in a source is

A place a secret was seen (`SecretOccurrence`) carries `source_connection` (the source, empty for a host) and `locator`: the repository,
commit, file and line in a code host or Git repository; the image and the path inside it in a registry; the bucket and key in storage; the
issue key in Jira; the page in Confluence; the archive and the path inside it for an upload. Its `host` is empty and its `url` is the place's own address (the file at the commit and line, the issue, `s3://`,
`gs://` or the blob URL without its SAS).

The Secrets page groups its rows by place: each host, repository, image or bucket, hosts first, with a secret found in two places listed under
both. `?source={id}` (the count on the Code and storage tab links there) narrows it to one source, and `GET .../secrets?source={id}` does the
same over the API.

## API and MCP

| What | REST | MCP |
| --- | --- | --- |
| list, with every kind and its fields | `GET projects/{slug}/sources` | `list_sources` |
| one source | `GET projects/{slug}/sources/{id}` | |
| add (a write role, 201) | `POST projects/{slug}/sources` `{kind, label?, the kind's fields, token or sas_url or key or role_arn}` | `add_source` |
| remove | `DELETE projects/{slug}/sources/{id}` | `remove_source` |
| disconnect | `POST projects/{slug}/sources/{id}/disconnect` | |
| scan now (202: `task_id`, or `waiting` and why) | `POST projects/{slug}/sources/{id}/scan` | `scan_source` |
| upload an archive (201) | `POST projects/{slug}/sources/{id}/upload` (the file as the body) | |
| S3 role | `POST .../sources/{id}/role` `{role_arn}`, `GET .../sources/{id}/aws-template?trusted_principal=` | |
| GitHub App | `POST projects/{slug}/sources/github-app` `{organization, account_type}` and the callbacks `GET .../github-app/created`, `GET .../github-app/installed` | |

No read returns a credential, over either. A failed provider check answers 400 with the provider's reason; a refused write scope adds
`refused: "write_scope"`.

## Uploaded archives

An `archive` source takes its file after it is added: **Upload archive** on its row, or `POST projects/{slug}/sources/{id}/upload` with the file
as the body (`Content-Type: application/octet-stream`, `X-File-Name` naming it, at most 256 MB). The file is kept in the scan results volume
under `source_uploads/`, readable by the web process only, replaced by the next upload and deleted with the source. The Sentinel that runs the
scan fetches it from `GET sentinel/tasks/{id}/upload` while it holds the task, and checks it against the task's `upload.sha256`.

## Scans

A source is read by a Sentinel that takes the `source_scan` kind (Sentinel result contract 14), with Kingfisher in one pass: its validators
and `--blast-radius` on, so every credential found is checked with its provider and the reach of an active one is mapped, as for hosts. A
project with a bug bounty engagement reads without validating. The scanned content is never kept, only the secrets found in it.

- **When.** **Scan now** (`POST .../sources/{id}/scan`, `scan_source`) hands the source to a Sentinel at once when one is there and answers
  with its `task_id`; otherwise it answers `waiting` with the reason, and the source goes as soon as a Sentinel can take it. Every source is
  also read again once its last scan is older than seven days (`CVENGINE_TTL_SOURCE_SCAN`, in hours). The beat task `expire_source_tokens`
  hands the sources that are due to a Sentinel every 15 minutes. One task per source at a time; a run may take up to four hours.
- **Which Sentinel.** Any Sentinel that takes source scans and whose scope and capability policy cover the project: the built-in scanner, or
  a remote Sentinel of result contract 14 or later. A source that needs a credential goes the same way (`agentapi/source_delivery.py`, the one
  gate for it, checked wherever the task is offered, claimed, counted or read): the source must still hold its credential, belong to the task's
  project and be unexpired, and the Sentinel must be usable with a sentinel token that is not read only. Only an admin of the project, its
  organization or the instance can enroll a Sentinel, so one whose scope reaches the project was put there by someone who may connect its
  sources. A public repository or an uploaded archive needs no credential.
- **The credential** never travels in the task. The Sentinel reads it once through the single-use secure read (`POST
  sentinel/tasks/{id}/secret`, answered `{source_credential: {...}}`): for GitHub an installation token minted for that task, for S3 a one-hour
  session of the role, otherwise the stored read-only token, SAS or key. The Sentinel keeps it in memory for that one run. Each read is
  audited (`sentinel.secret.read`, `sentinel.source_credential.delivered`), never with the value; a refused read names the gate's reason
  (`source_client_outdated`, `source_no_credential`, `source_expired`, `source_gone`, `source_wrong_project`).
- **Git history.** A `git_url` source reads the whole history the first time, then only the commits after the head the last read reached; a
  rewritten history is read in full again.
- **What comes back.** Each secret goes through the same filing as on hosts: fingerprinted, masked, stored encrypted, validated and access
  mapped, triaged (a restricted or dead credential closes as a false positive, an active one with broad access is Fire and sends the emergency
  email). Its occurrence carries the source and the locator. A complete read retires the places of the source that no longer hold a secret.
- **On the source.** `scan` on each source says whether a task is running, why it waits, the last outcome and its reason, and how many secrets
  the last read found; the Code and storage tab shows it in one line.
