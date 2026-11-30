# Notifications

cvENGINE tells people about urgent findings in two ways: the chat channels under Settings, Notifications (Slack, Discord, Telegram, Lark), set once
for the whole server, and the emergency emails described here, which go to each project's own people.

## Emergency emails

An emergency email goes out when a CVE turns fire on a host of a project ([FIRE-SMOKE-ICE.md](FIRE-SMOKE-ICE.md)): the CVE is on the CISA KEV list or
has a known exploit, and the flaw is proven on the host. The events are the same ones the chat channels page as fire (`web/cveFeed/notify.py`):

| Event | When |
| --- | --- |
| New fire match | A scan or a feed sync made a new match that is fire on the host. |
| Confirmed | Evidence (a distribution listing, a version read from the component) turned a match that was smoke into fire. |
| Turned fire | A CVE already proven on a host joined the KEV list or gained a known exploit. |
| Template hit | A template test confirmed the host vulnerable, for a CVE that is fire under the heat policy. |

A match a person re-rated to fire by hand is not emailed: the person who raised it already knows.

Each match is announced once per heat rule, the same claim the chat pages use, so a rescan, a heat policy switch or an update never emails a backlog,
and a match that was already announced is never emailed again.

A credential that its check just found active with broad access (Fire, [SECRETS.md](SECRETS.md)) on one of a project's hosts is an emergency
event too (kind `secret`): the email names the kind of credential, its masked value and the hosts, says to rotate it, and links to the finding
(the Secrets page with that secret open, where the full value is). It never carries the value, and a credential turns Fire once, so it is
emailed once. An active credential without broad access, and one closed as a restricted or unusable false positive, is never emailed.

### What the email says

One email names one project's CVEs (most severe first), why they are urgent (on the KEV list, a known exploit, proven on the host), the first five
affected hosts and a count of the rest, and one button that opens the project's CVE matches (filtered to the CVE when there is one). Every message
has a plain-text part, the List-Unsubscribe headers and a footer that says why it was sent.

### Who gets it

- The project's people: its members and the members of its organization, active, with an email address on their account.
- On a project with no people of its own, the App Admins, so a server one person runs still hears about its hosts.
- Up to 10 extra addresses set for the project (an on-call list, for example).

A person turns their emergency emails off (or back on) under **My account, Emergency emails**, or with the unsubscribe link of any emergency email;
that choice covers every project. An extra address's unsubscribe link takes it off that project's list; someone with write access to the project can
add it back, after confirming that it unsubscribed.

### Defaults and limits

| Setting | Default |
| --- | --- |
| Emergency emails of a project | On, for every project, new and existing |
| A person's emergency emails | On |
| Extra addresses | None |
| Hold before sending | 2 minutes without a new event in the project, at most 10 minutes after the first |
| Summary | More than 3 events waiting in one project go as one summary email |
| Hourly limit | 4 emails per project per hour; anything beyond waits and goes as one summary |
| Addresses per email | 50 |

Nothing is sent while outgoing mail is off (**Settings, Email**); events from that time are marked skipped and are not sent later, so turning mail on
never releases an old backlog. A send that reached nobody because the mail server could not be reached is tried again, twice at most. Events are
kept 30 days.

### Where to change it

- **Reporting, Email reports**, with a project selected: the project's switch and its extra addresses (a write role in the project).
- `PUT /api/v1/projects/{slug}/settings` with `{emergency_email: {enabled, recipients, confirm_opted_out}}`, or the MCP tool `set_project_settings`
  ([AGENT-API.md](AGENT-API.md)). An API key or an agent may switch the emails off and remove an address, never switch them on or add one.
- **My account, Emergency emails**: each person's own choice.

### How it works

`cveFeed.notify` hands each page's claimed matches to `cveFeed.emergency_email.record`, which writes one `EmergencyAlert` row per project and never
sends. The beat task `send_emergency_emails` (schedule `cvengine-emergency-emails`, every minute, on the report queue) applies the hold, the summary
rule and the hourly limit, claims the rows it sends, and sends one message per address through the server's outgoing mail (`cveFeed.mailer`).

Browser notifications for these events are not part of this: the existing desktop notifications under My account cover scans only.
