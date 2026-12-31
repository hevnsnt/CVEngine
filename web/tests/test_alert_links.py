"""Alerts that link to exactly what they name (cveFeed.alert_links) and emergency alerts for proven exposures (cveFeed.exposure_alerts).

An emergency email or a chat message names a few findings and counts the rest; its link opens the Findings list filtered to every finding it
counts, never the whole list, and every match of an event is stored (no cap at 20). An open database pages once, through the same email hold,
limits and unsubscribe as the CVE fire events; a dangling DNS record, a public bucket and an exposed admin service never page.
"""
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone

from agentapi.services import Ctx, list_findings
from cveFeed import alert_links, emergency_email, exposure_alerts, mailer, notify
from cveFeed.models import AlertLink, CVEEntry, CVEMatch, EmergencyAlert, ExposureAnnounced, HygieneFinding, SmtpSettings
from dashboard.models import Org, Project, ProjectMembership
from scanEngine.models import EngineType, Notification
from startScan.models import IpAddress, ScanHistory, Subdomain, Vulnerability
from targetApp.models import Domain
from tests.test_emergency_email import Outbox


class Base(TestCase):
    def setUp(self):
        now = timezone.now()
        self.org = Org.objects.create(name='AL', slug='al-org')
        self.project = Project.objects.create(name='Web', slug='al-web', insert_date=now, org=self.org)
        self.other = Project.objects.create(name='Other', slug='al-other', insert_date=now, org=self.org)
        self.alice = User.objects.create_user('al-alice', email='alice@example.com', password='x')
        ProjectMembership.objects.create(user=self.alice, project=self.project, role='user')
        self.admin = User.objects.create_superuser('al-admin', email='admin@example.com', password='x')
        self.engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)
        self.domain = Domain.objects.create(name='al.test', project=self.project, insert_date=now)
        self.other_domain = Domain.objects.create(name='al-other.test', project=self.other, insert_date=now)
        self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, scan_status=2, start_scan_date=now - timedelta(hours=1))
        self.other_scan = ScanHistory.objects.create(domain=self.other_domain, scan_type=self.engine, scan_status=2,
                                                     start_scan_date=now - timedelta(hours=1))
        SmtpSettings.objects.create(enabled=True, host='mail.example.com', from_address='cvengine@example.com')
        self.outbox = Outbox()
        self.sent = []
        patches = [mock.patch.object(mailer, 'send_many', self.outbox)]
        patches += [mock.patch(f'cvengine.common_func.{name}', side_effect=lambda text, n=name: self.sent.append(text))
                    for name in ('send_discord_message', 'send_slack_message', 'send_lark_message', 'send_telegram_message')]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        Notification.objects.all().delete()
        Notification.objects.create(send_to_slack=True, slack_hook_url='https://hooks.invalid/x', send_vuln_notif=True)

    def host(self, name, scan=None):
        scan = scan or self.scan
        sub, made = Subdomain.objects.get_or_create(scan_history=scan, target_domain=scan.domain, name=name)
        if made:  # a confirmation holds for the address the host has
            sub.ip_addresses.add(IpAddress.objects.create(address=f'192.0.2.{1 + sub.pk % 250}'))
        return sub

    def matches(self, count, cve='CVE-2099-7001', scan=None):
        entry = CVEEntry.objects.get_or_create(cve_id=cve, defaults=dict(cvss=9.8, kev=True, published_at=timezone.now(), affected=[]))[0]
        return [CVEMatch.objects.create(cve_entry=entry, subdomain=self.host(f'h{i}.al.test', scan), scan_history=scan or self.scan, confidence=0.9,
                                        version_in_range=True, template_result='vulnerable', evidence={'result': 'what the host answered'}).pk for i in range(count)]

    def vuln(self, name='Open MongoDB without authentication', source='db_exposure', severity=4, host='db.al.test', scan=None, **kw):
        sub = self.host(host, scan)
        return Vulnerability.objects.create(subdomain=sub, target_domain=sub.target_domain, scan_history=sub.scan_history, name=name, severity=severity,
                                            source=source, open_status=True, discovered_date=timezone.now(), **kw)

    def hygiene(self, check, severity, host='files.al.test', title='Bucket lists its objects', domain=None):
        return HygieneFinding.objects.create(domain=domain or self.domain, host=host, check_name=check, severity=severity, title=title)

    def findings(self, slug, **params):
        data = list_findings(Ctx(user=self.admin), slug, {'status': 'all', 'page_size': 500, **params})
        return data, sorted((r['type'], r['id']) for r in data['results'])


class LinkTests(Base):
    def test_an_event_stores_every_match_and_its_email_opens_exactly_them(self):
        ids = self.matches(26)  # more than the 20 an event used to keep
        unrelated = self.matches(3, cve='CVE-2099-7002')
        emergency_email.record('new', ids)
        event = EmergencyAlert.objects.get()
        self.assertEqual((len(event.hosts), event.host_count), (26, 26))
        self.assertEqual(sorted(AlertLink.objects.get(pk=event.link_id).match_ids), sorted(ids))
        words = emergency_email.content(self.project, [event])
        self.assertEqual(words['link'], f'{mailer.base_url()}/cve/al-web/vulns/?alert={event.link_id}&status=all&group=none')
        self.assertEqual(words['more_hosts'], 21)
        data, rows = self.findings('al-web', alert=str(event.link_id))
        self.assertEqual(rows, sorted(('cve', i) for i in ids))
        self.assertEqual(data['total'], 26)
        self.assertFalse(set(unrelated) & {i for _t, i in rows})

    def test_a_summary_links_to_the_findings_of_all_its_events(self):
        first, second = self.matches(2), self.matches(2, cve='CVE-2099-7003')
        emergency_email.record('new', first)
        emergency_email.record('confirmed', second)
        events = list(EmergencyAlert.objects.order_by('pk'))
        link = emergency_email.content(self.project, events)['link']
        self.assertIn(f'?alert={events[0].link_id},{events[1].link_id}&', link)
        _data, rows = self.findings('al-web', alert=f'{events[0].link_id},{events[1].link_id}')
        self.assertEqual(rows, sorted(('cve', i) for i in first + second))

    def test_a_summary_of_more_events_than_one_address_holds_gets_one_merged_link(self):
        for i in range(alert_links.MAX_IDS + 2):
            emergency_email.record('new', self.matches(1, cve=f'CVE-2099-71{i:02d}'))
        events = list(EmergencyAlert.objects.order_by('pk'))
        link = emergency_email.content(self.project, events)['link']
        merged = int(link.split('alert=')[1].split('&')[0])
        self.assertEqual(len(AlertLink.objects.get(pk=merged).match_ids), len(events))

    def test_an_alert_shows_nothing_of_a_project_the_view_is_not(self):
        theirs = self.matches(2, scan=self.other_scan)
        link = alert_links.create('new', self.other.pk, theirs)
        _data, rows = self.findings('al-web', alert=str(link.pk))
        self.assertEqual(rows, [])
        _data, rows = self.findings('al-other', alert=str(link.pk))
        self.assertEqual(len(rows), 2)

    def test_a_bad_or_expired_alert_id_shows_nothing(self):
        self.matches(2)
        self.assertEqual(self.findings('al-web', alert='nope')[1], [])
        self.assertEqual(self.findings('al-web', alert='999999')[1], [])
        link = alert_links.create('new', self.project.pk, self.matches(1, cve='CVE-2099-7004'))
        AlertLink.objects.filter(pk=link.pk).update(created_at=timezone.now() - timedelta(days=alert_links.KEEP_DAYS + 1))
        self.assertEqual(alert_links.prune(), 1)
        self.assertEqual(self.findings('al-web', alert=str(link.pk))[1], [])

    def test_an_event_from_before_the_links_keeps_the_old_address(self):
        event = EmergencyAlert.objects.create(project=self.project, kind='new', cve_ids=['CVE-2099-7001'], hosts=['a'], match_count=1, host_count=1)
        self.assertTrue(emergency_email.content(self.project, [event])['link'].endswith('/cve/al-web/matches/?cve=CVE-2099-7001'))


class ChatLinkTests(Base):
    def test_a_fire_page_ends_with_a_link_to_every_match_it_counts(self):
        ids = self.matches(12)
        self.assertTrue(notify.fire_matches(timezone.now() - timedelta(minutes=5), self.scan))
        text = self.sent[0]
        self.assertIn('and 7 more', text)
        self.assertIn('All 12 in cvENGINE: ', text)
        link_id = int(text.split('alert=')[1].split('&')[0])
        self.assertEqual(sorted(AlertLink.objects.get(pk=link_id).match_ids), sorted(ids))
        self.assertIn('/cve/al-web/vulns/?alert=', text)

    def test_a_page_across_projects_opens_the_all_projects_view_with_its_underscore_escaped(self):
        self.matches(1)
        self.matches(1, scan=self.other_scan)
        entry = CVEEntry.objects.get(cve_id='CVE-2099-7001')
        self.assertTrue(notify.fire_matches(timezone.now() - timedelta(minutes=5), cve_ids=[entry.pk]))  # a feed sync: every project
        text = self.sent[-1]
        self.assertIn('/cve/%5Fall/vulns/?alert=', text)
        self.assertNotIn('_', text.split('cvENGINE: ')[1])  # Telegram's Markdown reads an underscore as italics

    def test_no_link_is_stored_when_no_message_can_go_out(self):
        Notification.objects.update(send_vuln_notif=False)
        self.matches(3)
        notify.fire_matches(timezone.now() - timedelta(minutes=5), self.scan)
        self.assertFalse(AlertLink.objects.exclude(pk__in=EmergencyAlert.objects.values('link_id')).exists())
        self.assertEqual(self.sent, [])

    def test_a_template_hit_message_links_to_its_matches(self):
        ids = self.matches(2)
        hosts = [f'h{i}.al.test' for i in range(2)]
        notify.template_hits([('CVE-2099-7001', h) for h in hosts], project=self.project.pk)
        link_id = int(self.sent[-1].split('alert=')[1].split('&')[0])
        self.assertEqual(sorted(AlertLink.objects.get(pk=link_id).match_ids), sorted(ids))


class ExposureTests(Base):
    def setUp(self):
        super().setUp()
        self.backlog = self.vuln(host='old-db.al.test')  # open before the alerts started: marked, never paged
        self.assertEqual(exposure_alerts.baseline(), 1)
        self.sent.clear()

    def test_the_backlog_pages_nothing_and_a_new_open_database_pages_once(self):
        self.assertEqual(exposure_alerts.sweep(), {})
        db = self.vuln()
        self.assertEqual(exposure_alerts.sweep(), {'db_exposure': 1})
        self.assertEqual(exposure_alerts.sweep(), {})  # once
        self.assertEqual(len(self.sent), 1)
        self.assertIn('1 high-risk exposure proven on 1 host (1 open database)', self.sent[0])
        self.assertIn('`Open MongoDB without authentication` on `db.al.test`', self.sent[0])
        event = EmergencyAlert.objects.get()
        self.assertEqual((event.kind, event.labels, event.hosts), ('db_exposure', ['Open MongoDB without authentication on db.al.test'], ['db.al.test']))
        self.assertEqual(AlertLink.objects.get(pk=event.link_id).vulnerability_ids, [db.pk])
        self.assertEqual(self.findings('al-web', alert=str(event.link_id))[1], [('scanner', db.pk)])
        self.assertFalse(ExposureAnnounced.objects.get(item_id=self.backlog.pk).sent)

    def test_takeovers_buckets_and_cleartext_services_never_page(self):
        takeover = self.vuln(name='Dangling CNAME to an unclaimed bucket', source='bbot', severity=3, host='old.al.test',
                             description='baddns text\n\ncvENGINE check: the target is at a provider anyone can claim')  # rated by cvENGINE's own check
        unchecked = self.vuln(name='Dangling NS Records (NS records without SOA)', source='bbot', severity=3, host='lame.al.test')  # nobody checked it
        stale = self.vuln(name='Dangling CNAME to a deleted app', source='bbot', severity=2, host='stale.al.test')  # not claimable
        sensitive = self.hygiene('bkt_listing', 4, title='Public listing with database dumps')
        plain = self.hygiene('bkt_listing', 3, host='assets.al.test', title='Public listing')  # public, nothing sensitive
        unclaimed = self.hygiene('bkt_takeover', 3, host='cdn.al.test', title='Unregistered bucket name')
        telnet = self.hygiene('cleartext_telnet', 3, host='router.al.test', title='Telnet is open')
        ftp = self.hygiene('cleartext_ftp', 3, host='ftp.al.test', title='FTP is open')  # a file service, not administration
        closed = self.vuln(host='fixed-db.al.test', remediation_status='fixed')
        got = exposure_alerts.sweep()
        # hygiene findings (buckets, cleartext services) and dangling DNS records, checked or not, are never an emergency (cveFeed.emergency_rule)
        self.assertEqual(got, {})
        announced = set(ExposureAnnounced.objects.filter(sent=True).values_list('source', 'item_id'))
        self.assertEqual(announced, set())
        for left_out in (('vulnerability', takeover.pk), ('vulnerability', stale.pk), ('vulnerability', unchecked.pk), ('hygiene', sensitive.pk), ('hygiene', unclaimed.pk),
                         ('hygiene', telnet.pk), ('hygiene', plain.pk), ('hygiene', ftp.pk), ('vulnerability', closed.pk)):
            self.assertNotIn(left_out, announced)
        self.assertFalse(EmergencyAlert.objects.exists())
        self.assertEqual(len(self.sent), 0)  # no chat message either

    def test_the_email_names_the_exposure_and_links_to_it(self):
        self.vuln()
        exposure_alerts.sweep()
        EmergencyAlert.objects.update(created_at=timezone.now() - timedelta(minutes=5))
        self.assertEqual(emergency_email.send_due()['sent'], 1)
        message = self.outbox.messages[0]
        self.assertEqual(message.subject, 'Emergency: an open database on 1 host in Web: close the database to the internet now')
        self.assertIn('Open MongoDB without authentication on db.al.test', message.body)
        self.assertIn('/cve/al-web/vulns/?alert=', message.body)
        db = Vulnerability.objects.get(source='db_exposure', subdomain__name='db.al.test')
        self.assertIn(f'&status=all&group=none#vulnerability-{db.pk}', message.body)  # one finding: the page opens on it
        self.assertIn('What to do: Close the database to the internet now.', message.body)
        self.assertIn('/unsubscribe/em.', message.extra_headers['List-Unsubscribe'])
        self.assertNotIn('CVEs:', message.body)

    def test_exposures_share_the_hourly_limit_and_the_summary(self):
        for i in range(emergency_email.DIGEST_AFTER + 1):
            self.vuln(host=f'db{i}.al.test')
            exposure_alerts.sweep()
        EmergencyAlert.objects.update(created_at=timezone.now() - timedelta(minutes=5))
        out = emergency_email.send_due()
        self.assertEqual(out['digested'], emergency_email.DIGEST_AFTER + 1)
        self.assertEqual(len({m.subject for m in self.outbox.messages}), 1)
        self.assertIn('emergency events', self.outbox.messages[0].subject)

    def test_a_project_with_emergency_emails_off_still_gets_the_chat_message(self):
        from cveFeed.models import ProjectSettings
        ProjectSettings.objects.create(project=self.project, emergency_email=False)
        self.vuln()
        self.assertEqual(exposure_alerts.sweep(), {'db_exposure': 1})
        self.assertFalse(EmergencyAlert.objects.exists())
        self.assertEqual(len(self.sent), 1)

    def test_the_sweep_never_raises(self):
        with mock.patch.object(exposure_alerts, '_candidates', side_effect=RuntimeError('database gone')):
            self.assertEqual(exposure_alerts.sweep(), {})

    def test_the_emergency_beat_runs_the_sweep(self):
        from cveFeed.tasks import send_emergency_emails
        self.vuln()
        send_emergency_emails()
        self.assertTrue(EmergencyAlert.objects.filter(kind='db_exposure').exists())


class FullListLinkTests(Base):
    """A score line or a report row that names three to five of a list ends with a link to all of it (``?ids=``, ``?names=``)."""

    def test_ids_keep_exactly_the_named_findings(self):
        matches = self.matches(4)
        db = self.vuln()
        hyg = self.hygiene('bkt_listing', 4)
        value = alert_links.keys_value(matches[:3], [db.pk], [hyg.pk])
        self.assertEqual(value, f'match-{matches[0]},match-{matches[1]},match-{matches[2]},vulnerability-{db.pk},hygiene-{hyg.pk}')
        _data, rows = self.findings('al-web', ids=value + ',bogus,match-x')
        self.assertEqual(rows, sorted([('cve', m) for m in matches[:3]] + [('scanner', db.pk), ('hygiene', hyg.pk)]))
        theirs = self.matches(1, scan=self.other_scan)
        self.assertEqual(self.findings('al-web', ids=f'match-{theirs[0]}')[1], [])  # another project's finding is not in this list

    def test_a_set_too_large_for_one_link_gets_none(self):
        self.assertIsNone(alert_links.keys_value(range(1, alert_links.MAX_KEYS + 2)))
        self.assertIsNotNone(alert_links.keys_value(range(1, alert_links.MAX_KEYS + 1)))

    def test_the_unknown_versions_score_line_carries_every_match_it_counts(self):
        from cveFeed import scoring
        unknown = [{'id': f'CVE-2099-{i}', 'match_id': 100 + i, 'version_unknown': True} for i in range(12)]
        (line,) = scoring._unknown_line(unknown)
        self.assertIn('(CVE-2099-0, CVE-2099-1, CVE-2099-10)', line['label'])  # names three
        self.assertEqual(line['ref'], {'type': 'matches', 'ids': list(range(100, 112))})  # links to all twelve
        too_many = [{'id': 'CVE-2099-1', 'match_id': i, 'version_unknown': True} for i in range(1, scoring.UNKNOWN_IDS + 2)]
        self.assertEqual(scoring._unknown_line(too_many)[0]['ref'], {'type': 'matches'})  # too many: the host's matches

    def test_a_report_rows_more_opens_all_of_its_findings_and_new_hosts_all_of_them(self):
        from types import SimpleNamespace

        from cveFeed import report_digest
        ids = self.matches(7)
        scope = SimpleNamespace(kind='project', projects=[self.project], project=self.project)
        link = report_digest._group_link('https://cve.test', scope, 'cve', CVEMatch.objects.filter(pk__in=ids), self.project, 'fallback')
        value = link.split('ids=')[1].split('&')[0]
        self.assertEqual(sorted(alert_links.parse_keys(value)['cve']), sorted(ids))
        self.assertTrue(link.startswith('https://cve.test/cve/al-web/vulns/?ids='))
        hosts = [(self.project.pk, f'n{i}.al.test') for i in range(8)]
        href = report_digest._hosts_link('https://cve.test', scope, hosts, 'New hosts of the period')
        self.assertIn('/cve/al-web/hosts/?names=' + '%2C'.join(f'n{i}.al.test' for i in range(8)), href)
        self.assertEqual(report_digest._hosts_link('https://cve.test', scope, [(self.project.pk, 'bad name')], 'x'), '')


class SecretFireTests(Base):
    """The credential Fire emails (kind ``secret``, ``emergency_email.record_secrets``) keep their own words and link beside the exposure alerts:
    the email names the credential's kind and mask, opens that secret, and a summary that mixes them with an exposure still renders both."""

    def secret_event(self, pk=None, masked='ghp_****abcd'):
        from types import SimpleNamespace

        from cveFeed.models import SecretFinding, SecretOccurrence
        live = SecretFinding.objects.create(project=self.project, fingerprint='b' * 64, kind='github-token', klass='S', masked=masked, severity=4,
                                            provider='github', status='live')  # validated live with broad access
        SecretOccurrence.objects.create(finding=live, project=self.project, host='www.al.test', url='https://www.al.test/app.js', source='kingfisher',
                                        rule_id='github')
        row = SimpleNamespace(kind='github-token', masked=masked, pk=pk or live.pk)
        self.assertEqual(emergency_email.record_secrets(self.project.pk, [(row, ['www.al.test'])]), 1)
        return EmergencyAlert.objects.filter(kind='secret').latest('pk')

    @staticmethod
    def secret_pk(event):
        return int(event.cve_ids[0].rsplit('#', 1)[1])

    def test_a_credential_email_names_the_mask_and_opens_that_secret(self):
        event = self.secret_event()
        self.assertIsNone(event.link_id)  # a credential is not a finding row: no alert link, its own address instead
        words = emergency_email.content(self.project, [event])
        self.assertTrue(words['link'].endswith(f'/cve/al-web/secrets/?open={self.secret_pk(event)}'), words['link'])
        self.assertEqual(words['cves'], ['github-token ghp_****abcd'])
        self.assertEqual(words['findings'], [])
        EmergencyAlert.objects.update(created_at=timezone.now() - timedelta(minutes=5))
        self.assertEqual(emergency_email.send_due()['sent'], 1)
        message = self.outbox.messages[0]
        self.assertIn('broad access', message.subject)
        self.assertIn('Credential: github-token ghp_****abcd', message.body)
        self.assertIn(f'/cve/al-web/secrets/?open={self.secret_pk(event)}', message.body)
        self.assertNotIn('CVE:', message.body)
        html = message.alternatives[0][0] if getattr(message, 'alternatives', None) else ''
        if html:
            self.assertIn('Credential', html)

    def test_a_summary_of_a_credential_and_an_exposure_names_both(self):
        exposure_alerts.baseline()
        self.secret_event()
        self.vuln()
        self.assertEqual(exposure_alerts.sweep(), {'db_exposure': 1})
        events = list(EmergencyAlert.objects.order_by('pk'))
        self.assertEqual([e.kind for e in events], ['secret', 'db_exposure'])
        words = emergency_email.content(self.project, events)
        self.assertIn('2 emergency events', words['subject'])
        self.assertEqual(words['findings'], ['Open MongoDB without authentication on db.al.test'])
        self.assertTrue(words['cves'])
        self.assertTrue(words['link'].startswith(mailer.base_url()))

