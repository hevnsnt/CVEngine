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
and it runs on no host until it has passed every gate. The gates run while **Validate AI-written checks automatically** is on in Settings,
AI model, which it is as shipped. A draft that was refused, expired or retired is not stored again.

**All five checks written for this bank do not run today** (CVE-2020-5902, CVE-2021-41773, CVE-2021-42013, CVE-2024-55591 and CVE-2025-64446). Each climbs a path, encodes
one or sends a parameter, and only the cvENGINE maintainers can allow an exact text like that, in a release ([the rule](AI-REVIEWER.md#what-a-check-nobody-judged-may-send)). No draft is stored for them,
and a finding names what to run on the host instead.

**Checks only the owner can allow.** This rule covers the installed nuclei templates and the checks that are written, by the AI model or by a person. An installed
template that changes something on a host, may change something, or was not judged yet does not run by itself. A request that can crash or stop a service counts as a change. These checks are off as shipped, whatever the Settings page allows:

* the draft for CVE-2020-5902, which reads a file of the device through the flaw itself (the maintainers must also allow its text in a release, which this switch does not replace);
* every check that sends the PAN-OS header `X-PAN-AUTHCHECK`: the installed ones for CVE-2024-0012, CVE-2024-9474 and CVE-2025-0108;
* the installed templates in the table below, and any written check that sends the same request;
* every installed template that can do more than read and was not judged yet;
* every installed template that names only reads, sends a query, a body, a cookie or a header of its own, and was not read yet;
* every installed template that tries a key or a token with the company that issued it, whether it found the key on a page or was given a list. cvENGINE
  does check a found key with its provider, but in the secrets scan: with reviewed read-only validators, one request a second, an audit log, and never for a bug bounty
  project. A template would repeat that check without those limits and without the log. [SECRETS.md](SECRETS.md) has both, and says which check reports the leaked key.

The same behavior gets the same verdict: a template that opens a signed-in session, or that makes a server write its memory to a file, is held.

`CVENGINE_ALLOW_OWNER_HELD_CHECKS=1` allows the first three. The last three need `CVENGINE_ALLOW_UNJUDGED_CHECKS=1` as well, which does nothing alone. A draft
still has to pass its gates, and an installed template still has to pass the template policy. While a check is held, the finding says so and says what the check
would do, or that it was not judged yet. The finding stays undecided: a held check rules nothing out and proves nothing.

**Who judged them.** The build of this release did, with an AI model that read the text of each template. No person reviewed the verdicts, and none was
tested against a real product. They are in
`web/cveFeed/data/template_judgments.json`, each with one sentence of why and the SHA-256 of the text that was judged. When a new release changes the text of a
template, its verdict no longer counts. In nuclei-templates v10.5.4:

| Verdict | Templates | Runs by itself |
| --- | --- | --- |
| Changes something, or can crash the service | 231 | No |
| Unsure | 260 | No |
| Changes nothing | 2,627 | Yes |
| Changes nothing, but signs in on the host, or is let in with a default key of the product (68 of these, and 3 more without a verdict). Held by `web/cveFeed/data/template_logins.json` | 71 | No, until `CVENGINE_TEMPLATE_LOGINS=1` |
| Not judged yet, and can do more than read | 4,658 | No |
| No verdict: names only reads, but sends something of its own or tries a key | 482 | No |
| Not read: it names only GET and HEAD requests, DNS questions or TLS handshakes, or is on the scanner's own list for ports that are not web | 6,305 | Yes |

The last row is a rule about methods, not a verdict. A GET request can change something too. None of the web templates among these 6,305 sends a
query, a body, a cookie or an unusual header: they ask for a plain address. One that looks harmless and is not may remain. Of the templates that are not judged
yet, 2,639 are web templates that send another method. Most of the others
(files, cloud, code, workflows) run in no pass anyway. All templates in the `http` folder that send another method and are for a known exploited CVE
were judged, except the one for CVE-2019-2725, which the Sentinel refuses to run at all.

<!-- held templates: start (scripts/refresh_template_judgments.py --docs) -->

| Template | What it does |
| --- | --- |
| CNVD-2017-06001 | It calls the function that clears temporary files of a record. Not certain, so it is held. |
| CNVD-2022-86535 | It writes a log file onto the server. |
| CNVD-2023-72138 | It creates an administrator account. |
| CNVD-2024-33023 | It calls the function that marks a report as deleted. Not certain, so it is held. |
| CVE-2012-3153 | It has the server make a report, which it keeps in its cache. |
| CVE-2013-2287 | It calls the page that turns off a notice of a plugin. Not certain, so it is held. |
| CVE-2013-4625 | It calls the page that deletes the installer files of the site. |
| CVE-2013-4982 | It opens a signed-in session on an affected device. Not certain, so it is held. |
| CVE-2014-3206 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2014-4513 | It hands in a message to the chat of the site, which may send a mail. Not certain, so it is held. |
| CVE-2014-4536 | It calls the test page that stops a mailing for a contact. Not certain, so it is held. |
| CVE-2015-1427 | It stores a new document in the search server. |
| CVE-2015-1503 | It calls the page that packs style files, which may keep the packed copy. Not certain, so it is held. |
| CVE-2015-3306 | It copies a file into the web folder. |
| CVE-2015-4694 | It calls the download of a packed file, which may delete the file once it is sent. Not certain, so it is held. |
| CVE-2015-5471 | It calls the download of a temporary file, which may delete the file once it is sent. Not certain, so it is held. |
| CVE-2015-8562 | It has the site store a crafted session, which runs code when it is read. Not certain, so it is held. |
| CVE-2015-9415 | It has the site fetch a picture and keep it in its cache folder. |
| CVE-2016-1000154 | It calls the page that deletes a plugin. Not certain, so it is held. |
| CVE-2016-10033 | It asks for a password reset of an account, which stores a reset key and sends a mail. |
| CVE-2016-10134 | It opens a graph with a setting that the server stores for the guest user. Not certain, so it is held. |
| CVE-2016-10960 | It writes PHP code into the configuration file of the plugin. |
| CVE-2016-15043 | It has the site fetch a file and store it under a name that ends in .php. |
| CVE-2016-1555 | It submits the form that writes the board data of the access point and runs wget. |
| CVE-2016-3088 | It writes a file to the file server of the broker. |
| CVE-2016-7552 | It deletes a configuration file of the appliance. |
| CVE-2017-12615 | It writes a JSP file into the web folder. |
| CVE-2017-12617 | It writes a JSP file into the web folder. |
| CVE-2017-12794 | It calls the page that creates a user. Not certain, so it is held. |
| CVE-2017-15944 | It writes into the session store of the firewall, so that a session counts as signed in. |
| CVE-2017-16562 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2017-17562 | It calls 65 programs by name, some of which apply settings, such as set_new_config. Not certain, so it is held. |
| CVE-2017-18598 | It has the site fetch a picture, which it may keep. Not certain, so it is held. |
| CVE-2017-18638 | It asks the server to send a mail to a made-up address. Not certain, so it is held. |
| CVE-2017-3881 | It overruns the memory of the device, which can restart it. |
| CVE-2017-5638 | It empties a protection list of the application, which stays empty until the application restarts. |
| CVE-2017-7615 | It signs in as the first user and has the site store a token for changing that account. |
| CVE-2017-9288 | It has the site send a test report to its error service. Not certain, so it is held. |
| CVE-2017-9791 | It empties a protection list of the application, which stays empty until the application restarts. |
| CVE-2017-9805 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2018-0171 | It has the switch copy its settings to where they can be fetched. Not certain, so it is held. |
| CVE-2018-1000600 | It calls the function that creates a stored token, with an address outside. Not certain, so it is held. |
| CVE-2018-10562 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2018-11133 | It calls the page that runs a report. Not certain, so it is held. |
| CVE-2018-11776 | It empties a protection list of the application, which stays empty until the application restarts. |
| CVE-2018-12675 | It calls the command that sets the snapshot settings of the camera. Not certain, so it is held. |
| CVE-2018-1273 | It posts a form to the account page, and the application may store what it was sent. Not certain, so it is held. |
| CVE-2018-14933 | It calls the command that writes the upload folder setting of the recorder. |
| CVE-2018-15917 | It sets a made-up language for its visit, which the site keeps and shows again. Not certain, so it is held. |
| CVE-2018-15961 | It uploads a JSP file to the server. |
| CVE-2018-16716 | It calls the program that deletes the file it has shown, with the list of accounts of the server as that file. |
| CVE-2018-17173 | It creates a pipe file on the device and starts a shell on it. |
| CVE-2018-17431 | It turns off the SSH service of the firewall. |
| CVE-2018-18084 | It calls the page that adds a favorite, which may store one. Not certain, so it is held. |
| CVE-2018-18925 | It uses a session name outside the folder of sessions, where the server may create a file. Not certain, so it is held. |
| CVE-2018-19127 | It has the site write a script file into the cache of its templates. |
| CVE-2018-19410 | It creates a user account. |
| CVE-2018-6882 | It sends a mail into a mailbox of the server. |
| CVE-2018-7314 | It calls the page that confirms an entry of the site. Not certain, so it is held. |
| CVE-2018-7602 | It signs in and walks the form that cancels an account. Not certain, so it is held. |
| CVE-2019-0193 | It starts a data import on the search server. Not certain, so it is held. |
| CVE-2019-10068 | It runs a command that writes a program file on the server. |
| CVE-2019-10232 | It runs the script that unlocks tasks. Not certain, so it is held. |
| CVE-2019-11580 | It installs a plugin on the server. |
| CVE-2019-12593 | It calls the page that packs style files, which may keep the packed copy. Not certain, so it is held. |
| CVE-2019-12987 | It stores a storage setting on the appliance and runs wget. |
| CVE-2019-12988 | It stores proxy settings on the appliance and runs wget. |
| CVE-2019-13462 | It calls the function that moves a widget on the page of a user. Not certain, so it is held. |
| CVE-2019-15774 | It changes a setting of the site. |
| CVE-2019-16920 | It posts to the page that applies settings of the router, which may store what it was sent. Not certain, so it is held. |
| CVE-2019-17233 | It imports a made-up question into the site. |
| CVE-2019-17382 | It opens dashboards as the guest user, for whom the server stores the last one opened. Not certain, so it is held. |
| CVE-2019-17558 | It changes the configuration of the search core. |
| CVE-2019-19006 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2019-3398 | It uploads a JSP file to the server. |
| CVE-2019-5127 | It writes the output of a command into the web folder. |
| CVE-2019-5128 | It writes the output of a command into the web folder. |
| CVE-2019-5129 | It writes the output of a command into the web folder. |
| CVE-2019-5544 | It sends an oversized request that overruns the memory of the service and can crash it. |
| CVE-2019-7139 | It calls the function that stores the products a visitor looked at. Not certain, so it is held. |
| CVE-2019-7192 | It has the device set up a slideshow of the sample album, which the device stores. |
| CVE-2019-7194 | It writes a PHP file into the web folder of the device. |
| CVE-2019-7195 | It has the device set up a slideshow of an album, which the device stores. |
| CVE-2019-7256 | It writes a copy of the account file into the web folder and leaves it there. |
| CVE-2020-0796 | It sends a packet with a false size to the flaw, which can crash the server. Not certain, so it is held. |
| CVE-2020-10189 | It uploads a file to the server and has it loaded. |
| CVE-2020-10199 | It signs in with the default password and asks to create a repository group. |
| CVE-2020-10221 | It asks to create a template file on the server. |
| CVE-2020-10987 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2020-11455 | It calls the download that deletes the file it has sent, with the list of accounts of the server as that file. |
| CVE-2020-11978 | It switches a workflow on and starts a run of it. |
| CVE-2020-12641 | It saves a new configuration file for the mail client. |
| CVE-2020-13167 | It writes a file into the web folder. |
| CVE-2020-13925 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2020-15129 | It asks for the front page with a made-up address in a header, which a cache can keep for other visitors. Not certain, so it is held. |
| CVE-2020-15415 | It uploads an empty configuration file to the router, which may store it. Not certain, so it is held. |
| CVE-2020-15568 | It writes a file into the web folder. |
| CVE-2020-16846 | It makes the server create a key file with a made-up name. |
| CVE-2020-17463 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2020-17506 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2020-1956 | It asks to migrate a data cube with a made-up name. Not certain, so it is held. |
| CVE-2020-20601 | It has the site compile a page of its own making, which stays as a file in the cache. |
| CVE-2020-20627 | It stores new payment keys in the settings of the site. |
| CVE-2020-21998 | It switches a group of devices of the home on. |
| CVE-2020-22840 | It calls the address that counts a click in a mailing. Not certain, so it is held. |
| CVE-2020-24550 | It calls the address that counts a click on a search result. Not certain, so it is held. |
| CVE-2020-25213 | It uploads a file into the plugin folder. |
| CVE-2020-25223 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2020-25506 | It posts to the page that sets the time server, which may store what it was sent. Not certain, so it is held. |
| CVE-2020-26919 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2020-26948 | It has the server fetch a picture from outside, which it may keep in its cache. Not certain, so it is held. |
| CVE-2020-27866 | It turns on the debug mode of the router. |
| CVE-2020-28188 | It calls the page that makes a table of events, which may be stored as a file. Not certain, so it is held. |
| CVE-2020-29583 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2020-35476 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2020-36333 | It wipes the WordPress database. |
| CVE-2020-36365 | It calls the page that empties the cache of the shop. |
| CVE-2020-4427 | It hands the server a made-up session id for the administrator, which an affected server keeps. Not certain, so it is held. |
| CVE-2020-5722 | It asks the phone system to send a password mail. Not certain, so it is held. |
| CVE-2020-5766 | It calls the function that updates a counter. Not certain, so it is held. |
| CVE-2020-5902 | It creates a command alias on the device, saves a file and deletes the alias. |
| CVE-2020-6287 | It creates an administrator account. |
| CVE-2020-7247 | It runs wget on the host, which leaves the fetched page there, and hands in a mail. |
| CVE-2020-8193 | It opens an administrator session on the appliance. |
| CVE-2020-8657 | It creates an administrator account. |
| CVE-2021-1497 | It asks to change the password of the root account. |
| CVE-2021-1498 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2021-20038 | It overruns a buffer, which can stop the service. Not certain, so it is held. |
| CVE-2021-21315 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2021-22005 | It hands the telemetry service data that it stores in a file. |
| CVE-2021-22017 | It registers a collection agent on the server. |
| CVE-2021-22053 | It downloads a file onto a Windows server. |
| CVE-2021-22502 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2021-22873 | It calls the address that counts the views of an advertisement. Not certain, so it is held. |
| CVE-2021-22986 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2021-23394 | It creates a file with PHP code on the server. |
| CVE-2021-24288 | It subscribes an address to the mailing list. |
| CVE-2021-24364 | It asks for the weather of a place, which the site may keep. Not certain, so it is held. |
| CVE-2021-24827 | It calls the function that subscribes to a topic. Not certain, so it is held. |
| CVE-2021-24987 | It asks for the share counts of an address of its own, which the site may keep. Not certain, so it is held. |
| CVE-2021-25033 | It calls the address that counts a click in a mailing. Not certain, so it is held. |
| CVE-2021-25296 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2021-25297 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2021-25298 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2021-27358 | It creates a snapshot of a dashboard. |
| CVE-2021-27905 | It tells the search server to copy its index from an address outside. Not certain, so it is held. |
| CVE-2021-29490 | It has the server fetch a page and keep it in its picture cache. |
| CVE-2021-30116 | It asks for the installer of the agent, which the server may build on the spot. Not certain, so it is held. |
| CVE-2021-3110 | It has the database wait once for every record, which can hold it up for long. Not certain, so it is held. |
| CVE-2021-31249 | It applies settings of the device. |
| CVE-2021-31250 | It applies network settings of the device. |
| CVE-2021-3129 | It empties and rewrites the log file of the application. |
| CVE-2021-31589 | It sends the form that changes a password, without an account. Not certain, so it is held. |
| CVE-2021-31755 | It sends new wireless settings to the router. |
| CVE-2021-3199 | It writes a text file onto the server. |
| CVE-2021-32305 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2021-32648 | It sets a new password for the administrator. |
| CVE-2021-32819 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2021-33044 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2021-33045 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2021-33544 | It creates a certificate on the camera. |
| CVE-2021-34427 | It writes a script file into the web folder. |
| CVE-2021-35395 | It starts a wireless pairing on the router and runs whatever the callback server answers. |
| CVE-2021-3577 | It sets the time zone of the camera and runs wget. |
| CVE-2021-36260 | It writes a file into the web folder of the camera. |
| CVE-2021-36380 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2021-37833 | It opens the page that makes page files for the site. Not certain, so it is held. |
| CVE-2021-39165 | It has the database wait once for every record, which can hold it up for long. Not certain, so it is held. |
| CVE-2021-40539 | It uploads two files, one of them a JSP file, and runs them. |
| CVE-2021-40870 | It writes a script into the web folder and runs it. |
| CVE-2021-41460 | It calls the page that deletes goods from a cart. Not certain, so it is held. |
| CVE-2021-41749 | It asks for the front page with a made-up host name, which a cache can keep for other visitors. Not certain, so it is held. |
| CVE-2021-42887 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2021-43421 | It creates a file on the server. |
| CVE-2021-44139 | It registers a made-up machine with the server. |
| CVE-2021-44528 | It asks for the front page with a made-up host name, which a cache can keep for other visitors. Not certain, so it is held. |
| CVE-2021-46379 | It calls a form of the router that also picks which radio the settings pages work on. Not certain, so it is held. |
| CVE-2022-0271 | It marks a made-up notice of a plugin as read, which the site may store. Not certain, so it is held. |
| CVE-2022-0412 | It calls the function that removes a product from a wish list. Not certain, so it is held. |
| CVE-2022-0434 | It calls the counter of page views. Not certain, so it is held. |
| CVE-2022-0651 | It adds a visit to the statistics of the site. |
| CVE-2022-0693 | It calls the function that removes conditions of a post. Not certain, so it is held. |
| CVE-2022-1906 | It writes a line into the log of the plugin. |
| CVE-2022-21587 | It uploads an archive that puts a JSP file on the server. |
| CVE-2022-22536 | It leaves a second request in the connection to the server behind, which can mix up the answers of other visitors. Not certain, so it is held. |
| CVE-2022-22947 | It adds a route to the gateway, reloads it and deletes the route. |
| CVE-2022-22965 | It changes a setting of the running application server. |
| CVE-2022-22965 | It changes the configuration address of the running web application. |
| CVE-2022-23131 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2022-23134 | It opens the last step of the installer, which can write the configuration of the site. Not certain, so it is held. |
| CVE-2022-2383 | It overwrites the stored end date of a sign-in token of the site. |
| CVE-2022-23881 | It downloads a file onto the server. |
| CVE-2022-24086 | It puts a product into a cart and places an order in the shop. |
| CVE-2022-24112 | It adds a route that runs a command to the gateway. |
| CVE-2022-24181 | It asks for a page with a made-up host name, which a cache can keep for other visitors. Not certain, so it is held. |
| CVE-2022-24706 | It signs in with the default cookie and runs a command, and it also connects to port 9100, where a printer prints what arrives. |
| CVE-2022-2486 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2022-2488 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2022-24900 | It calls the function that changes a setting. Not certain, so it is held. |
| CVE-2022-25082 | It writes the output of a command into the web folder of the router. |
| CVE-2022-25148 | It adds a visit to the statistics of the site. |
| CVE-2022-25149 | It adds a visit to the statistics of the site. |
| CVE-2022-25226 | It opens a session on an affected server without a sign-in. Not certain, so it is held. |
| CVE-2022-25369 | It creates an administrator account. |
| CVE-2022-2552 | It opens the first step of the installer of a site copy, which can write files of its own. Not certain, so it is held. |
| CVE-2022-26138 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2022-26352 | It uploads a JSP file to the server. |
| CVE-2022-27593 | It asks the storage server to combine files, which may write one. Not certain, so it is held. |
| CVE-2022-28032 | It calls the page that deletes a page of the site. |
| CVE-2022-28033 | It calls the page that changes the picture of a user. |
| CVE-2022-29078 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2022-29303 | It asks the device to send a mail from its mail settings page, which may store the address. Not certain, so it is held. |
| CVE-2022-29349 | It has the server fetch a page, which it may keep in the folder of its previews. Not certain, so it is held. |
| CVE-2022-29464 | It uploads a JSP file to the server. |
| CVE-2022-30525 | It calls the command that sets a network port, which may store what it was sent. Not certain, so it is held. |
| CVE-2022-31798 | It hands in a made-up card number. Not certain, so it is held. |
| CVE-2022-33965 | It adds a visit to the statistics of the site. |
| CVE-2022-37042 | It unpacks an archive with a JSP file on the mail server. |
| CVE-2022-42149 | It has the server fetch a page from outside and keep it in the folder of its previews. |
| CVE-2022-42475 | It overruns a buffer and takes the device to be affected when it stops answering. |
| CVE-2022-4305 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2022-4320 | It marks a hint of a plugin as read, which the site may store. Not certain, so it is held. |
| CVE-2022-47986 | It hands the file transfer server a new package, which may be stored. Not certain, so it is held. |
| CVE-2023-0448 | It calls the function that takes the answers of a survey. Not certain, so it is held. |
| CVE-2023-0600 | It adds a visit to the statistics of the site. |
| CVE-2023-1389 | It writes the country setting of the router. |
| CVE-2023-20887 | It asks the server to create a support bundle, which can remove older ones. Not certain, so it is held. |
| CVE-2023-22515 | It sets the server back to the setup state and creates an administrator. |
| CVE-2023-22518 | It hands the server a broken backup to restore, and a restore replaces all content. Not certain, so it is held. |
| CVE-2023-22952 | It uploads a file with PHP code to the server. |
| CVE-2023-23492 | It calls the page that starts the change of a forgotten password. Not certain, so it is held. |
| CVE-2023-24489 | It uploads a web page file to the server. |
| CVE-2023-25280 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2023-26802 | It writes a file into the web folder. |
| CVE-2023-27159 | It has the server fetch a picture, which it may keep in its cache. Not certain, so it is held. |
| CVE-2023-2732 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2023-27350 | It switches scripts on for a printer and saves a script that runs a command. |
| CVE-2023-27351 | It creates a user account. |
| CVE-2023-27638 | It has the database wait once for every record, which can hold it up for long. Not certain, so it is held. |
| CVE-2023-28787 | It has the database wait once for every record, which can hold it up for long. Not certain, so it is held. |
| CVE-2023-29827 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2023-30258 | It calls the page that creates an empty file with the name it is given. |
| CVE-2023-3077 | It has the database wait once for every record, which can hold it up for long. Not certain, so it is held. |
| CVE-2023-31446 | It changes the address of a queue in the settings of the device. |
| CVE-2023-33246 | It changes the settings of the broker. |
| CVE-2023-34020 | It puts off a notice of a plugin on the site. |
| CVE-2023-34192 | It calls the page that saves a draft. Not certain, so it is held. |
| CVE-2023-34362 | It writes into the database of the server and signs a made-up user in. |
| CVE-2023-34993 | It asks to delete a progress file with a made-up name. Not certain, so it is held. |
| CVE-2023-35155 | It asks the wiki to mail a page to a made-up address. Not certain, so it is held. |
| CVE-2023-35156 | It opens the page that deletes a theme. Not certain, so it is held. |
| CVE-2023-35161 | It opens the page that deletes an application. Not certain, so it is held. |
| CVE-2023-3519 | It repeats an element many times to overrun a buffer, which can restart the service. Not certain, so it is held. |
| CVE-2023-36284 | It calls the page that deletes a line of an order. Not certain, so it is held. |
| CVE-2023-36844 | It uploads two files to the firewall. |
| CVE-2023-41265 | It sends a broken request behind its own and opens an anonymous session. Not certain, so it is held. |
| CVE-2023-41266 | It opens an anonymous session on an affected server. Not certain, so it is held. |
| CVE-2023-42793 | It deletes and creates an access token of the administrator and changes a server setting. |
| CVE-2023-4521 | It starts a ping on the server that may not end by itself. Not certain, so it is held. |
| CVE-2023-46574 | It calls the firmware upload command of the router. Not certain, so it is held. |
| CVE-2023-46747 | It creates an administrator account and sets its password. |
| CVE-2023-47246 | It unpacks a file into the web folder of the server. |
| CVE-2023-48788 | It registers a made-up client with the server. Not certain, so it is held. |
| CVE-2023-5203 | It opens a page with a database wait in its address, which the visit counter of the site may store. Not certain, so it is held. |
| CVE-2023-52163 | It calls the command that sets the time server, which may store what it was sent. Not certain, so it is held. |
| CVE-2023-54419 | It has the host run a command. |
| CVE-2023-5991 | It calls the download that deletes the file it has sent, with the list of accounts of the server as that file. |
| CVE-2023-6019 | It has a profile of a running process made, which may stay as a file. Not certain, so it is held. |
| CVE-2023-6549 | It sends a very long host name to overrun a buffer, which can restart the appliance. Not certain, so it is held. |
| CVE-2023-7028 | It asks for a password reset, which stores a reset key and sends mails. |
| CVE-2024-10781 | It installs a plugin on the site. |
| CVE-2024-10914 | It calls the command that adds a user. Not certain, so it is held. |
| CVE-2024-10915 | It calls the command that adds a user. Not certain, so it is held. |
| CVE-2024-11238 | It deletes the folder that holds the icon of the site. |
| CVE-2024-11680 | It changes the title of the site and sets it back. |
| CVE-2024-1212 | It switches the API of the load balancer on. |
| CVE-2024-13985 | It starts a ping on the server that may not end by itself. Not certain, so it is held. |
| CVE-2024-2621 | It calls the page that sets a new password. Not certain, so it is held. |
| CVE-2024-27348 | It starts a ping on the server that keeps running after the check. |
| CVE-2024-29824 | It switches a command function of the database server on. |
| CVE-2024-29972 | It turns on the remote support access of the storage server. |
| CVE-2024-29973 | It calls the command that sets up a session, which may store what it was sent. Not certain, so it is held. |
| CVE-2024-3400 | It writes a file on the firewall. |
| CVE-2024-3605 | It has the database wait once for every record, which can hold it up for long. Not certain, so it is held. |
| CVE-2024-36412 | It calls the page that stores the answer to an invitation. Not certain, so it is held. |
| CVE-2024-4257 | It calls the page that deletes a study. Not certain, so it is held. |
| CVE-2024-4295 | It confirms a subscription to a mailing list. |
| CVE-2024-43360 | It has the database wait once for every record, which can hold it up for long. Not certain, so it is held. |
| CVE-2024-4358 | It registers an administrator account. |
| CVE-2024-45195 | It writes an export file into the web folder. |
| CVE-2024-45519 | It hands in a mail that the server delivers. |
| CVE-2024-4885 | It asks for a test report that the server may store as a file. Not certain, so it is held. |
| CVE-2024-50340 | It starts the site in development mode, which can write a cache for that mode. Not certain, so it is held. |
| CVE-2024-5057 | It has the database wait once for every record, which can hold it up for long. Not certain, so it is held. |
| CVE-2024-51211 | It calls the page that resets a user. Not certain, so it is held. |
| CVE-2024-5276 | It adds an administrator to the database. |
| CVE-2024-53704 | It takes over the session of a user who is signed in. Not certain, so it is held. |
| CVE-2024-55956 | It uploads files that the server runs by itself. |
| CVE-2024-57241 | It calls a download counter, which may store a row for the link it is given. Not certain, so it is held. |
| CVE-2024-5910 | It resets the administrator password of an affected server. |
| CVE-2024-6205 | It calls the page that takes the result of a payment. Not certain, so it is held. |
| CVE-2024-6265 | It has the database wait once for every record, which can hold it up for long. Not certain, so it is held. |
| CVE-2024-6670 | It writes a new administrator password into the database. |
| CVE-2024-7029 | It calls the command that sets the light of the camera. Not certain, so it is held. |
| CVE-2024-7120 | It writes a file into the web folder. |
| CVE-2024-7399 | It uploads a JSP file to the server. |
| CVE-2024-7593 | It creates an administrator account. |
| CVE-2024-7714 | It removes the stored key of the plugin, which stops working. |
| CVE-2024-8503 | It adds a row to the report log of the server. |
| CVE-2024-9186 | It calls the address that counts a click in a mailing. Not certain, so it is held. |
| CVE-2024-9465 | It creates a table in the database. |
| CVE-2024-9474 | It creates a session of an administrator on the firewall and runs a command. |
| CVE-2024-9935 | It calls the download of a made document, which may delete the file once it is sent. Not certain, so it is held. |
| CVE-2024-9989 | It signs in as the administrator or registers the name. Not certain, so it is held. |
| CVE-2025-0107 | It starts a job on the server. |
| CVE-2025-0674 | It sets a new password on the device. |
| CVE-2025-11953 | It asks the development server to open an address of a made-up kind on its computer. Not certain, so it is held. |
| CVE-2025-12841 | It replaces the payment account of the shop with made-up keys. |
| CVE-2025-13390 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2025-14726 | It asks the site for a token, which it may make and store. Not certain, so it is held. |
| CVE-2025-20281 | It calls the command that switches a tunnel on, which may change its settings. Not certain, so it is held. |
| CVE-2025-24813 | It writes a session file on the server. |
| CVE-2025-29306 | It has the site compile a page of its own making, which may stay as a file in the cache. Not certain, so it is held. |
| CVE-2025-29635 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2025-31161 | It has the server sign in a session it made up. Not certain, so it is held. |
| CVE-2025-31324 | It uploads an archive, which the server may keep. Not certain, so it is held. |
| CVE-2025-32778 | It has the site take a picture of a page, which it may keep. Not certain, so it is held. |
| CVE-2025-34028 | It has the server fetch a package from outside and store it in a folder of its own. |
| CVE-2025-34030 | It runs wget on the host, which can leave the fetched page there as a file. Not certain, so it is held. |
| CVE-2025-34033 | It signs in with the default password and calls the ping test. Not certain, so it is held. |
| CVE-2025-4009 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2025-4396 | It has the database wait once for every record, which can hold it up for long. Not certain, so it is held. |
| CVE-2025-4632 | It uploads a file into the web folder. |
| CVE-2025-47812 | It stores a command in a session file of the server and has it run. |
| CVE-2025-47813 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2025-48703 | It asks to change the permissions of a file in a home folder. Not certain, so it is held. |
| CVE-2025-48927 | It has the server write its whole memory to a file, which stops the server meanwhile. |
| CVE-2025-49113 | It signs in, stores an object in the session and writes a script file. |
| CVE-2025-50578 | It asks for the front page with a made-up host name, which a cache can keep for other visitors. Not certain, so it is held. |
| CVE-2025-52691 | It uploads a file to the server. |
| CVE-2025-52970 | It creates and fills tables in the database of the firewall. |
| CVE-2025-54236 | It uploads a file to the shop. |
| CVE-2025-54726 | It has the database wait once for every record, which can hold it up for long. Not certain, so it is held. |
| CVE-2025-57819 | It adds a scheduled job to the database, which writes a PHP file, and deletes the job. |
| CVE-2025-57822 | It can leave an answer in a cache under an address of its own. Not certain, so it is held. |
| CVE-2025-59287 | It registers a made-up computer and stores an event for it. |
| CVE-2025-5947 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2025-60021 | It has the server write a profile of its memory to a file and runs curl on the host. Not certain, so it is held. |
| CVE-2025-6204 | It creates a user account and uploads a script file. |
| CVE-2025-6205 | It creates a user account. |
| CVE-2025-62593 | It submits a job to the cluster. |
| CVE-2025-6403 | It calls the page that deletes a student. Not certain, so it is held. |
| CVE-2025-64446 | It creates an administrator account. |
| CVE-2025-64525 | It asks for the front page with a made-up host name, which a cache can keep for other visitors. Not certain, so it is held. |
| CVE-2025-66472 | It opens the page that deletes an application. Not certain, so it is held. |
| CVE-2025-68613 | It creates, runs and deletes a workflow. |
| CVE-2025-71243 | It has the site work out a page with code of its own, which the page cache may keep. Not certain, so it is held. |
| CVE-2026-0257 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2026-0770 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2026-100397 | It has the server issue a token and signs in with it. Not certain, so it is held. |
| CVE-2026-100519 | It has the site make a document, which may stay as a file. Not certain, so it is held. |
| CVE-2026-104798 | It has the host call a function that the request names. |
| CVE-2026-105134 | It creates a receiver account and uploads a web shell. |
| CVE-2026-109618 | It sends a request made to crash an affected server. Not certain, so it is held. |
| CVE-2026-110447 | It asks for the state of the document server, which can start that server when it is not running. Not certain, so it is held. |
| CVE-2026-110706 | It makes the site fetch its mail and publish it as posts. |
| CVE-2026-111497 | It sends a large packed request that puts pressure on the memory of the server. Not certain, so it is held. |
| CVE-2026-114713 | It has the server send a line of its own to the linked servers. Not certain, so it is held. |
| CVE-2026-116207 | It has the database wait once for every record, which can hold it up for long. Not certain, so it is held. |
| CVE-2026-116606 | It sets a new password for the administrator. |
| CVE-2026-120597 | It calls the page that takes the result of a payment. Not certain, so it is held. |
| CVE-2026-123349 | It calls an address that starts a workflow when one exists there. Not certain, so it is held. |
| CVE-2026-123903 | It signs in to the directory of the server as an administrator without a password, which can open a session. Not certain, so it is held. |
| CVE-2026-126752 | It creates and starts a job on the server. |
| CVE-2026-1277 | It marks two notices of a plugin as read on the site. |
| CVE-2026-129243 | It creates a stored query and drops it again. |
| CVE-2026-13001 | It has the site fetch a file and store it in the cache folder. |
| CVE-2026-132165 | It asks the product installer to continue with chosen settings. Not certain, so it is held. |
| CVE-2026-133968 | It writes a text file onto the server. |
| CVE-2026-147791 | It has the host evaluate an expression sent in the address. |
| CVE-2026-157914 | It sends a password value to an administration interface. Not certain, so it is held. |
| CVE-2026-1603 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2026-18072 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2026-19490 | It picks a branch inside the appliance by the length of a value, and the template says that this can crash and reboot it. Not certain, so it is held. |
| CVE-2026-22777 | It writes a line into the configuration file. |
| CVE-2026-23550 | It opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2026-23760 | It sets a new password for the administrator. |
| CVE-2026-24423 | It asks the server to connect to another hub, which may store the address. Not certain, so it is held. |
| CVE-2026-27174 | It runs a line in the console of the site, which may keep what was run. Not certain, so it is held. |
| CVE-2026-27175 | It names the shutdown command of the home server. Not certain, so it is held. |
| CVE-2026-27176 | It sends the home automation server a command, which may be stored. Not certain, so it is held. |
| CVE-2026-29058 | It has the encoder make a picture, which may stay in its folder. Not certain, so it is held. |
| CVE-2026-29178 | It has the picture server fetch a picture, which it may keep. Not certain, so it is held. |
| CVE-2026-3018 | It calls the page that ends a newsletter subscription. Not certain, so it is held. |
| CVE-2026-34197 | It removes and adds a network connector of the broker. |
| CVE-2026-39743 | It calls the function that chooses a membership. Not certain, so it is held. |
| CVE-2026-39808 | It writes a file into the web folder of the device. |
| CVE-2026-41940 | It writes an administrator session into the session file of the server. |
| CVE-2026-42016 | It has the server issue an administrator token. |
| CVE-2026-42018 | It opens a signed-in session on an affected server, though only an anonymous one. Not certain, so it is held. |
| CVE-2026-42796 | It adds a plugin address to the configuration of the server. |
| CVE-2026-45247 | It calls the page that counts visits and runs curl and echo there. Not certain, so it is held. |
| CVE-2026-4631 | It writes a file into the web folder. |
| CVE-2026-46364 | It has the site store an entry of its own and puts a database wait into the statement that deletes old ones. |
| CVE-2026-48282 | It writes a text file into the web folder. |
| CVE-2026-48356 | It creates a cart in the shop and uploads a file with it. |
| CVE-2026-48558 | It signs in with a forged token, which can create an account. Not certain, so it is held. |
| CVE-2026-48907 | It uploads a PHP file to the site. |
| CVE-2026-48908 | It uploads a package of files that stay in the web folder. |
| CVE-2026-48909 | It writes a script file into the web folder through a cookie. |
| CVE-2026-48939 | It uploads a file to the site. |
| CVE-2026-49772 | It has the database wait once for every record, which can hold it up for long. Not certain, so it is held. |
| CVE-2026-50751 | It opens a VPN negotiation with a forged certificate, which can open a session. Not certain, so it is held. |
| CVE-2026-52715 | It has the database wait once for every record, which can hold it up for long. Not certain, so it is held. |
| CVE-2026-52881 | It sends settings to a step of the installer, which may store them. Not certain, so it is held. |
| CVE-2026-55040 | It signs in with a forged token, which can add a user to the list of the site. Not certain, so it is held. |
| CVE-2026-55087 | It asks for a page with a marker in a header, which a cache can keep for other visitors. Not certain, so it is held. |
| CVE-2026-55450 | It uploads a file with a name that is too long. Not certain, so it is held. |
| CVE-2026-56290 | It uploads a file to the site. |
| CVE-2026-56291 | It uploads a file to the site. |
| CVE-2026-60004 | It registers an account, creates a repository and commits a script. |
| CVE-2026-63077 | It registers a build agent and writes a file on the server. |
| CVE-2026-64849 | It creates a webhook, fires it and deletes it. |
| CVE-2026-6854 | It has the database wait once for every record, which can hold it up for long. Not certain, so it is held. |
| CVE-2026-6875 | It replaces functions of the script engine of the server. Not certain, so it is held. |
| CVE-2026-71362 | It creates a customer account in the shop. |
| CVE-2026-75650 | It creates a cart and writes code into a log file of the shop. |
| CVE-2026-82329 | It registers a made-up service with the access server. |
| CVE-2026-90774 | It uploads a file to the server. |
| CVE-2026-9198 | It has the server issue a sign-in token, which opens a signed-in session on an affected server. Not certain, so it is held. |
| CVE-2026-93616 | It asks the management server to open a session, which an affected server may do. Not certain, so it is held. |
| CVE-2026-96652 | It registers a made-up player with the media server. Not certain, so it is held. |
| CVE-2026-96654 | It registers a made-up player with the media server. Not certain, so it is held. |
| CVE-2026-96656 | It changes a setting of the media server and writes a text file. |
| acti-web-configurator-default-login | It signs in with a default password, which opens a signed-in session on an affected server. Not certain, so it is held. |
| aem-cached-pages | It empties the page cache of the site. |
| akamai-s3-cache-poisoning | It can leave an answer in a cache under an address of its own. Not certain, so it is held. |
| arcade-php-sqli | It calls the page that stores a comment on a score. Not certain, so it is held. |
| aspnuke-openredirect | It follows a stored link by its number, which may count the click. Not certain, so it is held. |
| cache-poisoning-fuzz | It can leave answers in a cache under addresses of its own. Not certain, so it is held. |
| cache-poisoning-xss | It can leave an answer with a script in a cache under an address of its own. Not certain, so it is held. |
| cache-poisoning | It can leave an answer in a cache under an address of its own. Not certain, so it is held. |
| cacti-weathermap-file-write | It writes a configuration file into the plugin folder. |
| cdn-cache-poisoning | It can leave an answer in a cache under an address of its own. Not certain, so it is held. |
| chanjet-tplus-unauth-passreset | It calls the function that sets a new password, without a password. Not certain, so it is held. |
| dedecms-openredirect | It calls a download counter, which may store a row for the link it is given. Not certain, so it is held. |
| dedecms-rce | It leaves a cache file on the server that runs the command it is sent. |
| dify-ssrf-remote-upload | It has the server fetch a file and keep it. |
| duomicms-sql-injection | It calls the page that adds a favorite, which may store one. Not certain, so it is held. |
| gitlab-rce | It uploads a picture, which the server may keep. Not certain, so it is held. |
| hiboss-rce | It copies the account file of the server into the web folder. |
| idocview-2word-fileupload | It has the server make a document, which stays in its folder. |
| idocview-lfi | It stores a copy of a file as a document. |
| jeeplus-cms-resetpassword-sqli | It calls the page that resets a password. Not certain, so it is held. |
| knr-widget-xss | It saves the sort order of the authors in a widget. |
| magicflow-lfi | It calls a download with the mark that deletes the file once it is sent, with the list of accounts of the server as that file. |
| monitorix-exposure | It has the server delete its graph pictures and draw new ones. |
| newsletter-open-redirect | It calls the page that confirms a subscription. Not certain, so it is held. |
| next-js-cache-poisoning | It can leave an answer in a cache under an address of its own. Not certain, so it is held. |
| nextjs-middleware-cache | It can leave an answer in a cache under an address of its own. Not certain, so it is held. |
| nextjs-rsc-cache | It can leave an answer in a cache under an address of its own. Not certain, so it is held. |
| nocodb-public-registration-enabled | It registers an account. |
| nsfocus-auth-bypass | It opens a signed-in session on an affected server. Not certain, so it is held. |
| oob-header-based-interaction | It asks for the front page with a made-up host name in its headers, which a cache can keep for other visitors. Not certain, so it is held. |
| opensns-rce | It runs a planned task of the site, which may write a log of its own. Not certain, so it is held. |
| panabit-ixcache-rce | It signs in with the default password and calls the page that sets the clock. Not certain, so it is held. |
| pmb-directory-traversal | It calls the page that sends a picture, which may delete the file once it is sent. Not certain, so it is held. |
| pmb-local-file-disclosure | It calls the page that sends a picture, which may delete the file once it is sent. Not certain, so it is held. |
| pmb-sqli | It calls the function that saves a storage entry. Not certain, so it is held. |
| raisecom-rce | It writes a file into the web folder. |
| ruijie-nmc-sync-rce | It writes a file into the web folder and deletes it. |
| sangfor-edr-auth-bypass | It opens a signed-in session on an affected server. Not certain, so it is held. |
| sassy-social-share | It asks for the share counts of an address of its own, which the site may keep. Not certain, so it is held. |
| springboot-actuators-jolokia-xxe | It resets the logging of the application by loading a configuration from an address that does not answer. |
| springboot-heapdump | It has the server write its whole memory to a file, which stops the server meanwhile. |
| sslvpn-client-rce | It writes a file into the web folder. |
| symfony-conflicting-misconfig | It asks for the front page with a made-up host name, which a cache can keep for other visitors. Not certain, so it is held. |
| tamronos-user-creation | It creates a user account. |
| teamcity-guest-login-enabled | It opens a session as the guest user. Not certain, so it is held. |
| theia-lfi-to-rce | It has the server prepare a download, which may leave a file behind. Not certain, so it is held. |
| thinkcmf-lfi | It has the site compile one of its text files as a page, which stays in the cache. |
| thinkcmf-rce | It writes a PHP file into the web folder. |
| thinkphp6-arbitrary-write | It writes a session file with a name that ends in .php into the web folder. |
| timekeeper-default-login | It opens a signed-in session on an affected server. Not certain, so it is held. |
| tongda-auth-bypass | It opens a signed-in session on an affected server. Not certain, so it is held. |
| topsec-topacm-rce | It writes a file into the web folder. |
| tplink-wR940n-default-login | It signs in with the default password, which opens a session on the router. Not certain, so it is held. |
| umbraco-base-ssrf | It has the server fetch a page, which it may keep in its cache. Not certain, so it is held. |
| w3c-total-cache-ssrf | It has the site pack a file, which it may keep in its cache. Not certain, so it is held. |
| weaver-ebridge-lfi | It stores a copy of a file on the server. |
| weaver-group-xml-sqli | It writes a script file into the web folder through the database. |
| wordpress-wp-cron | It starts the scheduled jobs of the site. |
| wp-flagem-xss | It calls the page that flags a comment. Not certain, so it is held. |
| wp-woocommerce-email-verification | It activates an account and signs in to it. |
| yonyou-u8-crm-tb-sqli | It calls the page that deletes a setting, with a number that does not exist. Not certain, so it is held. |
| zcms-v3-sqli | It calls the page that deletes a channel, with a made-up number. Not certain, so it is held. |
| zero-spam-sql-injection | It sends a database wait as the address of the visitor, which the site may store. Not certain, so it is held. |

<!-- held templates: end -->

**How a pass leaves them out.** A check of one CVE names its template, and a held one is refused by the server before anything is sent and again when a task is
handed out. In a pass by tag or severity (light, targeted, weekly, signed in) the Sentinel picks the templates. What it is told depends on its age:

* A Sentinel that knows contract 16 is told which templates that can write may run and which paths to leave out. It builds that set and runs nothing else. The server also
  names each path to leave out by its SHA-256, so a newer release on the Sentinel that moves a template to another path does not run it.
* An older Sentinel cannot be told that. It gets the read-only set only, with tags that no held template has. The Sentinels page says that it is too old for the
  full set. As long as one live Sentinel that can take a pass knows contract 16, the pass is made for that one and waits for it.
* A shared scanner that says `read_only_templates` runs the read-only set whatever it is told. The server treats it like an older one, so nothing is read from its
  silence about the other templates.

Web templates each pass selects in nuclei-templates v10.5.4 with the settings as shipped, and the known exploited CVEs (CISA's list of 2026-12-30) they are for:

| Pass | With nothing held | Contract 16 Sentinel | Older Sentinel |
| --- | --- | --- | --- |
| Weekly and signed in | 12,248 (543 known exploited) | 8,598 (335) | 5,925 (112) |
| Targeted, high and critical | 4,724 (503) | 2,264 (306) | 1,374 (96) |
| Check of one CVE, built-in scanner, known exploited | 544 | 336 | does not apply |

The templates that sign in are counted as held here. `CVENGINE_TEMPLATE_LOGINS=1` brings back 70 web templates and 19 known exploited CVEs, among them CVE-2022-1388
(F5 BIG-IP), CVE-2024-3272 and CVE-2024-3273 (D-Link), CVE-2024-20439 (Cisco), CVE-2025-61882 (Oracle E-Business Suite) and CVE-2023-27524 (Apache Superset).

This table counts web templates only. For 36 more known exploited CVEs the release has only a template that speaks another protocol (the `network` and `javascript`
folders). The passes run one of them, for CVE-2021-35211, because it is on the scanner's own list for ports that are not web. The other 35 are not covered by any pass:
10 were judged to change nothing, 7 change something, 6 are unsure and 12 were not judged yet. A finding for such a CVE says when its check is held.

Ports that are not web get no such template, and go in tasks of their own with the tags that were asked for. The templates are read from this server's template
index, so keep Sentinels on the release that belongs to the server.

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
