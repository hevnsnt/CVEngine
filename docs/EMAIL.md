# The weekly and monthly email

The email report (set up on the Reporting page, [REPORTING.md](REPORTING.md#email-reports)) is the one place many readers meet cvENGINE each week. It answers one question first, what needs me, and every line after that either asks for an action or shows the reader what cvENGINE did for them. The findings PDF opens with the same brief, built by the same code, so the two always carry the same items and counts.

## What it says, in order

1. **One sentence of what needs you**, from the brief's own count: *2 things need you this week.* followed by one line saying how many hosts they are on and how many are confirmed and likely. A quiet week is one calm sentence: *Nothing needs you this week.* When only settings are open: *Nothing urgent this week.* and how many settings to tidy up. The subject ends with the same count (*: 2 things need you*), so the subject, the headline and the list never disagree.
2. **The numbered list** of what needs you, in the order to act: confirmed items first, then likely ones, each ordered by the Situations rank rule (a known-exploited CVE before a plain one, the more severe first). Five items at most, then *And N more in cvENGINE* with what those are by kind (*4 likely, version based and 1 confirmed*), linking to Situations. Each item is at most three short lines:
   - what it is, naming the host (*shop.example.test runs nginx 1.31.1, which has a known security flaw (CVE-2099-42530).*);
   - why it matters, in one plain sentence (the CVE's plain-English summary when there is one, *Attackers already exploit this flaw* for a known-exploited CVE, or the scanner finding's own first sentence);
   - what to do first, as a link straight to the finding (*Upgrade nginx on shop.example.test to 1.31.2 or later.*), then how sure cvENGINE is: *Confirmed by a template check on Dec 5*, *Observed directly by cvENGINE*, *Likely, version based: the version matches and the flaw itself was not tested*, or *Likely from a scanner sign that nothing has reproduced yet*.

   One item per real issue: the CVE matches of one product and version of a host are one item (one upgrade fixes them all: *which has 5 known security flaws, the worst CVE-...*), and a scanner finding about a CVE the host already matches joins that item instead of being listed again.
3. **Settings to tidy up**: weak ciphers, old TLS versions, TLS renegotiation, a certificate about to expire (*Renew the certificate on portal.example.test before Dec 13.*), a mail domain without DMARC. One line per fix, naming every host it covers, with one plain sentence of why. These are never called confirmed vulnerabilities and never counted in the headline.
4. **Check whether these are yours**: findings on a vendor's shared platform (a SaaS, PaaS, CDN or storage name) and buckets whose owner the bucket check only guessed. Each says why cvENGINE cannot tell it is the reader's and what to do either way (*If you use it, tell Atlassian Cloud; if not, mark the finding not applicable.*). Never counted.
5. **New this week that reaches your hosts**: the week's most important vulnerabilities ([REPORTING.md](REPORTING.md#the-most-important-vulnerabilities)) that the list above does not already name. Left out when there are none. Each host it names is a link to that host's page, each CVE a link to its page with the CVE's own title, and a Zero Wire item adds the briefing as a quiet link; the counts come from the same rows as the Overview's threat cards.
6. **Since last week**: what improved and what cvENGINE watched, in plain words. Real fixes (by your team, confirmed by a retest, found fixed by a later scan) are counted apart from findings no longer seen because their host was archived or went away, which are never called fixed. Then *cvENGINE watched 114 hosts in 8 projects and found 10 new ones: ...*.
7. **New in cvENGINE**, once after the server was updated (below).
8. The attachment line, a button into cvENGINE, and the footer (why you get it, unsubscribe, manage, when the counts were read). The Greenbone Community Feed notice is printed there when OpenVAS results are among the findings.

The email prints no tiles, no raw totals (*940 items are tracked*), no distinct-issue counts and no Fire, Smoke and Ice line: those figures stay on the Overview, the Findings page and the PDF.

## Which findings go where

The class of each finding is decided once (`cveFeed.situations.row_class`) and shared with the Overview's status sentence; the table is in [REPORTING.md](REPORTING.md#email-reports). In short, *confirmed* means a check reproduced the flaw or cvENGINE observed the exposure directly, on a name the company runs, and it is not a setting.

## New in cvENGINE

`web/cveFeed/whats_new.py` holds a short, hand-curated list of what each release brings that a security team would care about, one plain line each, every line backed by a CHANGELOG.md line that the comment above it quotes. It carries no version numbers in the text.

Each real email records the server version it was made by (`ReportDelivery.summary['version']`). When the next email of the same subscription is made by a different version, it shows a small *New in cvENGINE* box with the entries of the releases since then, newest first, at most four. The email after that shows none. The first email of a new subscription shows none. *Send test to me* and *Preview* read the same last real email and record nothing, so they show what the next real email will. The PDF attached to that email carries the same box.

## Look

Calm and single-column: the cvENGINE wordmark, one card, one headline sentence, the numbered list with generous spacing, then quieter sections with sentence-case headings. One accent color (the cvENGINE orange) marks the list numbers and the action links; everything else is ink and gray. Light and dark mode are both supported (`prefers-color-scheme`), the layout is email-safe tables with inline styles, and it reads at 390 px as well as at 600 px.

## Code and tests

`web/cveFeed/report_brief.py` (the brief), `web/cveFeed/report_digest.py` (the digest and the subject), `web/cveFeed/whats_new.py`, `web/cveFeed/templates/cveFeed/email/report_digest.html` and `.txt`, and the PDF's `web/cveFeed/templates/cveFeed/report.html`. Tests: `web/tests/test_report_brief.py` (the rules above on a week shaped like a real one), `web/tests/test_report_needs_now.py`, `web/tests/test_report_email_digest.py`.
