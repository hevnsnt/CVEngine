"""The emergency gate (cveFeed.emergency_rule, docs/REPORTING.md): an emergency email goes out only for a confirmed finding that is not hygiene and is
a real, immediate risk, the Overview marks the same findings, and the email opens on the finding after sign-in.

Each kind that could once page is held against a lookalike that must not: a host that answers on every port (a CDN edge or a tarpit), a firewall that
answers as FTP on random ports, a dangling record nobody checked (a parked domain, wildcard DNS), a credential that validated as locked down, a CVE
that only matches a version, a finding the AI reviewer disputes, and a finding that closed before the email went out.
"""
from datetime import timedelta
from urllib.parse import quote

from django.core.cache import cache
from django.test import Client
from django.utils import timezone

from cveFeed import emergency_email, emergency_rule, exposure_alerts, overview, situations
from cveFeed.models import CVEEntry, CVEMatch, EmergencyAlert, FindingReview, HygieneFinding, SecretFinding, SecretOccurrence, Triage
from startScan.models import Port
from tests import test_alert_links, test_hygiene_cleartext
from tests.test_hygiene_cleartext import open_checks, run

SF_HTTP_503 = ('SF-Port514-TCP:V=7.993%I=7%D=12/5%Time=6B1395B4%P=x86_64-redhat-linux-gnu%r(GetRequest,398,"HTTP/1\\.1\\x20503\\x20Service'
               '\\x20Unavailable\\r\\nContent-Type:\\x20text/html')  # what a CDN edge answered on 514: a web error page, not rsh
RSH_GREETING = '\\x01remshd: protocol failure'
CHECKED = 'baddns text\n\ncvENGINE check: the delegation is lame at a provider anyone can sign up to'


class ManyPortHostTests(test_hygiene_cleartext.Base):
    """A host that answers on every port: an open port there says nothing about the service, so only a real greeting on the service's own port counts."""

    def many_port_host(self, name, address, banner_514):
        sub, ip = self.host(name, address, (514, 'shell', {'banner': banner_514, 'extra': {'method': 'table'}}))
        for number in range(20000, 20130):  # the sweep kept 130 open ports: the many-port note's count
            ip.ports.add(Port.objects.create(number=number, service_name='unknown', state='open', protocol='tcp', extra={'method': 'table'}))
        return sub, ip

    def test_port_514_with_no_greeting_raises_nothing_and_the_host_is_one_quiet_note(self):
        self.many_port_host('edge.example.test', '8.8.4.1', SF_HTTP_503)
        run(self.domain)
        rows = open_checks(self.domain)
        self.assertNotIn(('edge.example.test', 'cleartext_rservices'), rows)
        note = rows[('edge.example.test', 'portflood_many_ports')]
        self.assertEqual(note.severity, 0)  # info
        self.assertIn('answers on every port, so open ports here are not trusted', note.title)
        self.assertEqual(exposure_alerts.sweep(), {})
        self.assertFalse(EmergencyAlert.objects.exists())

    def test_a_real_rsh_greeting_on_514_is_raised_as_verified_but_never_emailed(self):
        self.many_port_host('old.example.test', '8.8.4.2', RSH_GREETING)
        run(self.domain)
        row = open_checks(self.domain)[('old.example.test', 'cleartext_rservices')]
        self.assertTrue(row.evidence['verified'])
        self.assertEqual(row.evidence['identified'], 'banner')
        self.assertIn('Verified: the service answered with its own rlogin, rsh or rexec greeting on 514/tcp.', row.detail)
        exposure_alerts.baseline()
        self.assertEqual(exposure_alerts.sweep(), {})  # hygiene: front page and weekly report only
        self.assertFalse(EmergencyAlert.objects.exists())

    def test_an_open_finding_from_before_closes_with_a_plain_reason(self):
        sub, _ip = self.many_port_host('edge.example.test', '8.8.4.3', SF_HTTP_503)
        old = HygieneFinding.objects.create(domain=self.domain, host='edge.example.test', check_name='cleartext_rservices', severity=3,
                                            title='edge.example.test: rlogin, rsh or rexec is open (514/tcp)', evidence={'identified': 'banner'})
        run(self.domain)
        old.refresh_from_db()
        self.assertEqual(old.status, 'resolved')
        self.assertTrue(old.remediation_note.startswith('Closed automatically: this address answers on every port (131 open)'), old.remediation_note)
        from cveFeed.closure import closure_of
        note, _user, _when, automatic = closure_of('hygiene', old)
        self.assertTrue(automatic)
        self.assertIn('so an open port here is not trusted', note)

    def test_a_firewall_answering_as_ftp_on_random_ports_raises_nothing_and_closes_its_old_finding(self):
        ports = [(n, 'ftp', {'product': 'ProFTPD', 'version': '1.3.1'}) for n in (20, 666, 700, 1111, 1720, 2042, 3006, 3031, 3995, 5080)]
        self.host('gate.example.test', '8.8.4.4', *ports)
        old = HygieneFinding.objects.create(domain=self.domain, host='gate.example.test', check_name='cleartext_ftp', severity=3,
                                            title='gate.example.test: FTP is open (20/tcp, 666/tcp)', evidence={'identified': 'fingerprint'})
        run(self.domain)
        self.assertNotIn(('gate.example.test', 'cleartext_ftp'), open_checks(self.domain))
        old.refresh_from_db()
        self.assertEqual(old.status, 'resolved')
        self.assertIn('answers as FTP on 10 ports, which a real server does not do', old.remediation_note)

    def test_an_unrelated_normal_host_is_unchanged(self):
        self.host('router.example.test', '8.8.4.5', (23, 'telnet'), (21, 'ftp', {'banner': '220 Welcome'}), (80, 'http'))
        run(self.domain)
        rows = open_checks(self.domain)
        telnet, ftp = rows[('router.example.test', 'cleartext_telnet')], rows[('router.example.test', 'cleartext_ftp')]
        self.assertEqual((telnet.evidence['identified'], ftp.evidence['identified']), ('fingerprint', 'banner'))
        self.assertTrue(telnet.evidence['verified'] and ftp.evidence['verified'])
        self.assertNotIn(('router.example.test', 'portflood_many_ports'), rows)


class GateTests(test_alert_links.Base):
    """The email and the Overview on the same findings, through the one rule."""

    def setUp(self):
        super().setUp()
        cache.clear()  # the ranking is a shared snapshot
        self.addCleanup(cache.clear)

    def match(self, host, cve='CVE-2099-7101', kev=True, exploit=False, reproduced=True):
        entry = CVEEntry.objects.get_or_create(cve_id=cve, defaults=dict(cvss=9.8, kev=kev, exploit_db=exploit, published_at=timezone.now(), affected=[]))[0]
        return CVEMatch.objects.create(cve_entry=entry, subdomain=self.host(host), scan_history=self.scan, confidence=0.9, version_in_range=True,
                                       template_result='vulnerable' if reproduced else '')

    def send(self, later=timedelta(minutes=5)):
        EmergencyAlert.objects.filter(status='pending').update(created_at=timezone.now() - later)
        return emergency_email.send_due()

    def front(self):
        listing = situations.listing([self.project.pk])
        rows = {r['host']: r for r in listing['results']}
        fix = {r['title']: r for r in overview.fix_first_groups(listing['results'])}
        return rows, fix

    def test_a_reproduced_kev_cve_sends_once_and_the_front_page_marks_it(self):
        m = self.match('app.al.test')
        emergency_email.record('confirmed', [m.pk])
        self.assertEqual(self.send()['sent'], 1)
        rows, fix = self.front()
        self.assertEqual(rows['app.al.test']['emergency'], 'exploited_cve')
        self.assertEqual(fix['app.al.test']['emergency'], 'exploited_cve')
        self.assertEqual(rows['app.al.test']['findings'][0]['emergency'], 'exploited_cve')
        message = self.outbox.messages[0]
        self.assertIn(f'#match-{m.pk}', message.body)
        self.assertIn('patch or isolate the host now', message.subject)
        emergency_email.record('turned_hot', [m.pk])  # the same finding again, by another page
        self.assertEqual(self.send()['sent'], 0)
        self.assertEqual(EmergencyAlert.objects.latest('pk').detail, emergency_email.WHY_SKIPPED['emailed'])
        self.assertEqual(len(self.outbox.messages), 1)  # one email per finding, ever

    def test_the_email_and_the_overview_agree_on_one_fixture(self):
        sent = [self.match('kev.al.test', 'CVE-2099-7102').pk, self.match('exploit.al.test', 'CVE-2099-7103', kev=False, exploit=True).pk]
        guess = self.match('guess.al.test', 'CVE-2099-7104', reproduced=False).pk  # a version match on the KEV: likely, not confirmed
        plain = self.match('plain.al.test', 'CVE-2099-7105', kev=False).pk  # reproduced, but neither known exploited nor with an exploit
        ready, _waiting = emergency_rule.items([self.project.pk], matches=sent + [guess, plain])
        rows, _fix = self.front()
        marked = {r['findings'][0]['id'] for r in rows.values() if r['emergency']}
        self.assertEqual({pk for (_s, pk) in ready}, set(sent))
        self.assertEqual(marked, set(sent))
        self.assertEqual(rows['guess.al.test']['emergency'], '')

    def test_a_version_only_match_waits_one_pass_then_nothing_is_sent(self):
        m = self.match('guess.al.test', 'CVE-2099-7106', reproduced=False)
        emergency_email.record('new', [m.pk])
        self.assertEqual(self.send()['waiting'], 1)
        self.assertFalse(self.outbox.messages)
        out = self.send(later=emergency_rule.VERIFY_WAIT + timedelta(minutes=1))
        self.assertEqual((out['sent'], out['skipped']), (0, 1))
        self.assertEqual(EmergencyAlert.objects.get().detail, emergency_email.WHY_SKIPPED['unconfirmed'])

    def test_confirmed_within_the_pass_it_sends(self):
        m = self.match('soon.al.test', 'CVE-2099-7107', reproduced=False)
        emergency_email.record('new', [m.pk])
        self.assertEqual(self.send()['waiting'], 1)
        CVEMatch.objects.filter(pk=m.pk).update(template_result='vulnerable')  # the verification pass reproduced it
        self.assertEqual(self.send()['sent'], 1)

    def test_a_finding_that_closed_before_sending_sends_nothing(self):
        m = self.match('gone.al.test', 'CVE-2099-7108')
        emergency_email.record('confirmed', [m.pk])
        CVEMatch.objects.filter(pk=m.pk).update(remediation_status='fixed')
        out = self.send()
        self.assertEqual((out['sent'], out['skipped']), (0, 1))
        self.assertEqual(EmergencyAlert.objects.get().detail, emergency_email.WHY_SKIPPED['closed'])
        self.assertFalse(self.outbox.messages)

    def test_an_event_that_partly_closed_names_only_what_is_left(self):
        keep, gone = self.match('a.al.test', 'CVE-2099-7109'), self.match('b.al.test', 'CVE-2099-7110')
        emergency_email.record('confirmed', [keep.pk, gone.pk])
        CVEMatch.objects.filter(pk=gone.pk).update(remediation_status='fixed')
        self.assertEqual(self.send()['sent'], 1)
        body = self.outbox.messages[0].body
        self.assertIn('a.al.test', body)
        self.assertNotIn('b.al.test', body)
        self.assertNotIn('CVE-2099-7110', body)

    def test_a_finding_the_ai_reviewer_disputes_never_qualifies(self):
        m = self.match('disputed.al.test', 'CVE-2099-7111')
        triage = Triage.objects.create(project=self.project, domain=self.domain, host='disputed.al.test', kind='match', match=m, status='triaged')
        FindingReview.objects.create(triage=triage, project=self.project, review_key='d' * 40, verdict='false_positive', confidence='high', outcome='recorded')
        emergency_email.record('confirmed', [m.pk])
        self.assertEqual(self.send(later=emergency_rule.VERIFY_WAIT + timedelta(minutes=1))['sent'], 0)
        self.assertEqual(self.front()[0]['disputed.al.test']['emergency'], '')

    def test_an_unchecked_dangling_record_is_not_a_takeover_and_a_checked_one_is(self):
        exposure_alerts.baseline()
        parked = self.vuln(name='Dangling NS Records (NS records without SOA)', source='bbot', severity=3, host='parked.al.test')  # nobody checked it
        wildcard = self.vuln(name='Dangling CNAME Record', source='bbot', severity=2, host='wild.al.test', description=CHECKED.replace('lame', 'served'))
        claimable = self.vuln(name='Dangling CNAME Record', source='bbot', severity=3, host='claim.al.test', description=CHECKED)
        self.assertEqual(exposure_alerts.sweep(), {'takeover': 1})
        self.assertEqual(self.send()['sent'], 1)
        self.assertIn('claim.al.test', self.outbox.messages[0].body)
        rows, _fix = self.front()
        self.assertEqual(rows['claim.al.test']['emergency'], 'takeover')
        self.assertEqual((rows['parked.al.test']['emergency'], rows['parked.al.test']['lead']), ('', 'exposure'))
        self.assertNotIn('wild.al.test', [h for h, r in rows.items() if r['emergency']])
        self.assertTrue(parked and wildcard)

    def test_an_open_database_qualifies_and_a_lookalike_scanner_title_does_not(self):
        exposure_alerts.baseline()
        self.vuln(host='db.al.test')  # the check logged in without credentials
        self.vuln(name='Open MongoDB without authentication', source='nuclei', severity=4, host='look.al.test')  # a template's title, not the login check
        self.assertEqual(exposure_alerts.sweep(), {'db_exposure': 1})
        self.assertEqual(self.front()[0]['look.al.test']['emergency'], '')

    def test_a_live_secret_qualifies_and_a_locked_down_one_does_not(self):
        live = SecretFinding.objects.create(project=self.project, fingerprint='c' * 64, kind='aws_key', klass='S', masked='AKIA...LIVE', severity=4,
                                            provider='aws', status='live')
        locked = SecretFinding.objects.create(project=self.project, fingerprint='e' * 64, kind='aws_key', klass='S', masked='AKIA...LOCK', severity=4,
                                              provider='aws', status='restricted')
        for row, host in ((live, 'k1.al.test'), (locked, 'k2.al.test')):
            SecretOccurrence.objects.create(finding=row, project=self.project, host=host, url=f'https://{host}/a.js', source='kingfisher', rule_id='aws')
        ready, _waiting = emergency_rule.items([self.project.pk], secrets=[live.pk, locked.pk])
        self.assertEqual(ready, {('secret', live.pk): 'secret'})

    def test_hygiene_events_from_an_older_release_are_never_sent(self):
        hyg = self.hygiene('cleartext_rservices', 3, host='edge.al.test', title='edge.al.test: rlogin, rsh or rexec is open (514/tcp)')
        emergency_email.record_exposures('db_exposure', self.project.pk, [{'source': 'hygiene', 'id': hyg.pk, 'host': 'edge.al.test', 'label': hyg.title}])
        EmergencyAlert.objects.create(project=self.project, kind='admin', hosts=['edge.al.test'], labels=['x'], match_count=1, host_count=1)
        out = self.send()
        self.assertEqual((out['sent'], out['skipped']), (0, 2))
        self.assertEqual(set(EmergencyAlert.objects.values_list('detail', flat=True)), {emergency_email.WHY_SKIPPED['hygiene']})

    def test_the_page_of_an_old_email_says_what_closed_since_and_why(self):
        m = self.match('later.al.test', 'CVE-2099-7112')
        emergency_email.record('confirmed', [m.pk])
        event = EmergencyAlert.objects.get()
        CVEMatch.objects.filter(pk=m.pk).update(remediation_status='fixed', remediation_note='Closed automatically: a later scan read the fixed version.',
                                                remediation_updated_at=event.created_at + timedelta(hours=4, minutes=5))
        data, _rows = self.findings('al-web', alert=str(event.link_id), group='none')
        self.assertEqual([c['text'] for c in data['alert_closed']], ['Closed 4 hours later: a later scan read the fixed version.'])
        self.assertEqual(data['alert_closed'][0]['host'], 'later.al.test')


class SignInLinkTests(test_alert_links.Base):
    """The email's link goes through sign-in and still opens the finding: the target and its query survive the login redirect."""

    def test_a_signed_out_owner_lands_on_the_finding_after_signing_in(self):
        link = '/cve/al-web/vulns/?alert=15&status=all&group=none'
        client = Client()
        first = client.get(link)
        self.assertEqual(first.status_code, 302)
        self.assertIn('next=' + quote(link, safe='/'), first['Location'])
        login_page = first['Location']
        self.alice.set_password('a-long-test-password-1')
        self.alice.save()
        signed = client.post(login_page, {'username': 'al-alice', 'password': 'a-long-test-password-1'})
        self.assertEqual(signed.status_code, 302, getattr(signed, 'content', b'')[:300])
        self.assertEqual(signed['Location'], link)
        self.assertEqual(client.get(link).status_code, 200)


class RuleListTests(test_alert_links.Base):
    def test_the_qualifying_kinds_are_short_and_never_hygiene(self):
        self.assertEqual(set(emergency_rule.KINDS), {'secret', 'exploited_cve', 'takeover', 'open_database'})
        self.assertNotIn('hygiene', emergency_rule.SOURCES)
        self.assertIsNone(emergency_rule.kind_of('hygiene', {'tier': situations.PROVEN, 'check_name': 'bkt_listing'}))
