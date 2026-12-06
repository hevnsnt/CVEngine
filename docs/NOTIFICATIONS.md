# Notifications

cvENGINE tells people about urgent findings in two ways: the chat channels under Settings, Notifications (Slack, Discord, Telegram, Lark), set once
for the whole server, and the emergency emails described here, which go to each project's own people.

## Emergency emails

An emergency email is the loudest thing cvENGINE does, so it goes out only for an actual emergency: a finding that is confirmed by hard evidence,
is not a hygiene finding, and is a real, immediate risk to the company. The rule is in one place (`web/cveFeed/emergency_rule.py`) and is written
out in plain words in [REPORTING.md](REPORTING.md#what-counts-as-an-emergency). Everything else goes to the front page and the weekly report.

The events below are where candidates come from (`web/cveFeed/notify.py`, `web/cveFeed/exposure_alerts.py`, `web/cveFeed/secrets_scan.py`); each
finding of an event is checked again against the rule right before the email goes out:

| Event | Where it comes from | Emailed when |
| --- | --- | --- |
| New fire match, Confirmed, Turned fire, Template hit | A CVE match the heat pages claimed | A check reproduced the CVE on the host (a validation hit, or a template that showed the flaw) and the CVE is on the CISA KEV list or has a public exploit. A version match alone never is. |
| Open database | A check logged in to a database without credentials (`db_exposure`) | Always, while it stays open. |
| Live credential | A credential its check found active with broad access | Always, while it stays live. |

A dangling DNS record (a dangling NS delegation, a dangling CNAME or a dangling storage reference) never sends one, whatever its rating: it shows a
name that could be claimed, not a takeover that happened, so it is listed on the front page and in the weekly report instead, as a proven finding
when the check rated it claimable ([REPORTING.md](REPORTING.md#what-counts-as-an-emergency)). An event an older release recorded for one is skipped with that reason.

Hygiene findings never send an emergency email, whatever their heat: cleartext services and open admin ports (Telnet, FTP, the r-services),
storage buckets, certificates, headers, mail records and the many-port note stay on the front page and in the weekly report. A finding the AI
reviewer disputes (a high-confidence false positive), one a person dismissed or closed, and a match a person re-rated to fire by hand are never
emailed.

**One verification pass.** A finding that may still be confirmed (a fire CVE match whose validation has not run yet) keeps its email waiting for at
most one hour. Confirmed in that time, it is sent; still unconfirmed, it is dropped with the reason "not confirmed within one verification pass"
and stays on the front page. A finding that closed or was dismissed before the email went out is left out, and an email left with nothing to name
is not sent.

**Once per finding, once an hour.** Each finding is in at most one emergency email, ever. A project gets at most one emergency email an hour:
whatever becomes due in that hour goes out together as one combined email.

An exposure is claimed once per finding (`ExposureAnnounced`), and only once the rule calls it an emergency. When a server first runs this, every
exposure already open is marked as announced without a message, so the alerts are about what is new. The exposures are read every minute, at the
start of each emergency email run.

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

The subject and the preview line say what happened and what to do ("Emergency: an open database on 1 host in Acme: close the database to the
internet now"), and the body repeats the action as **What to do**. An email about one finding opens the list on that finding (`#match-12`). The
link works for a reader who is signed out: the sign-in page keeps the address, query included, and opens it after sign-in, two-step sign-in too.
A reader who opens an old email sees, at the top of the list, each finding it named that has closed since, when and why ("Closed 4 hours later: a
later check no longer found it."), read by the Findings list's `alert_closed` (`cveFeed.alert_links.closed_since`).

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
way. The beat task `send_emergency_emails` (schedule `cvengine-emergency-emails`, every minute, on the report queue) runs the exposure sweep, then
checks each waiting event's findings against `emergency_rule.items` (`emergency_email.gate`: send, wait one verification pass, or skip with the reason
stored on the event), narrows an event to the findings that still qualify, applies the hold and the hourly limit, records every named finding as
emailed (`ExposureAnnounced` rows with the sources `mail:match`, `mail:vuln` and `mail:secret`), and sends one message per address through the
server's outgoing mail (`cveFeed.mailer`).

Browser notifications for these events are not part of this: the existing desktop notifications under My account cover scans only.
