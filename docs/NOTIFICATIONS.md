# Notifications

cvENGINE tells people about urgent findings in two ways: the chat channels under Settings, Notifications (Slack, Discord, Telegram, Lark), set once
for the whole server, and the emergency emails described here, which go to each project's own people.

## Emergency emails

An emergency email goes out when a CVE turns fire on a host of a project ([FIRE-SMOKE-ICE.md](FIRE-SMOKE-ICE.md)): the CVE is on the CISA KEV list or
has a known exploit, and the flaw is proven on the host. It also goes out when a check proves a high-risk exposure that is not a CVE. The events are
the same ones the chat channels page (`web/cveFeed/notify.py`, `web/cveFeed/exposure_alerts.py`):

| Event | When |
| --- | --- |
| New fire match | A scan or a feed sync made a new match that is fire on the host. |
| Confirmed | Evidence (a distribution listing, a version read from the component) turned a match that was smoke into fire. |
| Turned fire | A CVE already proven on a host joined the KEV list or gained a known exploit. |
| Template hit | A template test confirmed the host vulnerable, for a CVE that is fire under the heat policy. |
| Open database | A check logged in to a database without credentials (`db_exposure`). |
| Takeover | A dangling DNS record points at a target anyone can claim (the dangling DNS check rated it high or critical), or a storage bucket name a host refers to is not registered (`bkt_takeover`). |
| Public bucket | A bucket lists its objects to anyone and some names look like backups, dumps or keys (`bkt_listing` at critical), or a Firebase database anyone can read carries the project's name (`bkt_firebase_read`). |
| Admin service | Telnet or the r-services answer on a public address, or remote administration answers on a tailnet address (`cleartext_telnet`, `cleartext_rservices`, `ts_remote_admin_exposed`, each at high). Cleartext FTP is a file service and stays in the lists only. |

A match a person re-rated to fire by hand is not emailed: the person who raised it already knows.

Each match is announced once per heat rule, the same claim the chat pages use, so a rescan, a heat policy switch or an update never emails a backlog,
and a match that was already announced is never emailed again.

An exposure is announced once per finding (`ExposureAnnounced`). Only an actionable finding is announced: open, not closed, not dismissed by triage,
not on an archived host. When a server first runs this, every exposure already open is marked as announced without a message, so the alerts are
about what is new. The exposures are read every minute, at the start of each emergency email run, and one minute's new exposures go out as one chat
message and one emergency email event per project and kind.

A credential that its check just found active with broad access (Fire, [SECRETS.md](SECRETS.md)) on one of a project's hosts is an emergency
event too (kind `secret`): the email names the kind of credential, its masked value and the hosts, says to rotate it, and links to the finding
(the Secrets page with that secret open, where the full value is). It never carries the value, and a credential turns Fire once, so it is
emailed once. An active credential without broad access, and one closed as a restricted or unusable false positive, is never emailed.

### What the email says

One email names one project's CVEs (most severe first) or exposure findings, why they are urgent (on the KEV list, a known exploit, proven on the
host, the exposure itself), the first five affected hosts and a count of the rest, and one button that opens exactly what the email counts: the
project's Findings list filtered to the event's own matches and findings (`?alert=`), a summary to those of all its events. Each "and N more" links
there too. Every match and finding of an event is stored, however many there are. Every message has a plain-text part, the List-Unsubscribe headers
and a footer that says why it was sent.

### Links to exactly what an alert names

Every chat message about fire matches, template hits and exposures names up to five findings, counts the rest and ends with
`All N in cvENGINE: <link>`. The link, like the email's, opens the Findings list filtered to exactly the findings the alert counts, with every
status shown and one row per host, so the page counts what the alert counted. A message about one project opens that project; one about several
opens the all-projects view. The findings behind a link are stored as an `AlertLink` row (ids only, never text) and kept 90 days; an older link
opens an empty list that says so. The filter only narrows the reader's own list: a link never shows a finding of a project its reader cannot see.
Agents can read the same set with `list_findings` and its `alert` argument ([AGENT-API.md](AGENT-API.md)).

The same rule holds for every line that names a few of a list. A host score line such as "12 CVE matches with unknown affected versions (CVE-a,
CVE-b, CVE-c)" opens the Findings list holding exactly those 12 (`?ids=match-1,match-2,...`, at most 200 findings in one link), a Fix first row that
names three of its hosts opens the Hosts page listing all of them (`?names=`), and in the weekly and monthly email each "+N more" (hosts under a
vulnerability, hosts of a top finding, new hosts, more findings of a kind on a host) links to the full set. A set too large for one link opens the
broader list it belongs to.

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

`cveFeed.notify` hands each page's claimed matches to `cveFeed.emergency_email.record`, which writes one `EmergencyAlert` row per project (with its
`AlertLink`) and never sends. `cveFeed.exposure_alerts.sweep` claims new exposures and hands them to `emergency_email.record_exposures` the same
way. The beat task `send_emergency_emails` (schedule `cvengine-emergency-emails`, every minute, on the report queue) runs the exposure sweep, then applies the hold, the summary
rule and the hourly limit, claims the rows it sends, and sends one message per address through the server's outgoing mail (`cveFeed.mailer`).

Browser notifications for these events are not part of this: the existing desktop notifications under My account cover scans only.
