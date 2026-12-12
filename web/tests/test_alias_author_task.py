"""The name mapping author (cveFeed.alias_author.run and job_answer) with a fake model: questions only with a provider, within the daily cap and
the dollar limits, most valuable names first, Windows release lines and names a rule already connects never asked, no host data in a
question; an answer is decided by the acceptor and an accepted one reaches the hosts. No real model is called."""
import json
from unittest import mock

from django.contrib.auth.models import User
from django.test import TestCase

from cveFeed import alias_author, correlation
from cveFeed.models import AIJob, CVEEntry, CVEMatch, ProductAlias
from dashboard.models import AIProviderSettings
from tests import ai_queue
from tests.test_alias_matching import PRODUCT, SMTPD, Fixture, cve
from tests.test_settings import send
from tests.test_tenancy import client_for


def answer(product=PRODUCT, names=(SMTPD,), vendor='Microsoft', confidence=0.9):
    """What the fake model says."""
    return json.dumps({'vendor': vendor, 'product': product, 'confidence': confidence,
                       'aliases': [{'name': n, 'kind': 'service_banner', 'vendor': vendor, 'match': 'product_only', 'why': 'fake model'} for n in names]})


class AuthorTests(Fixture, TestCase):
    def setUp(self):
        super().setUp()
        alias_author._CACHE.clear()
        self.addCleanup(alias_author._CACHE.clear)

    def world(self):
        """A mail host showing the Exchange banner, a KEV CVE that names Exchange the release way, a Windows release CVE, a BIG-IP CVE the
        name rules already reach from the host's BIG-IP name, and a KEV CVE of a product no host shows from a vendor no host shows."""
        self.exchange = cve()
        CVEEntry.objects.create(cve_id='CVE-2099-73001', title='w', cvss=9.8, kev=True, affected=[{'vendor': 'Microsoft', 'product': 'Windows Server 2019'}])
        CVEEntry.objects.create(cve_id='CVE-2099-73002', title='b', cvss=9.8, kev=True, affected=[{'vendor': 'F5', 'product': 'BIG-IP'}])
        CVEEntry.objects.create(cve_id='CVE-2099-73003', title='a', cvss=9.8, kev=True, affected=[{'vendor': 'Acme Widgets', 'product': 'Widget Hub'}])
        CVEEntry.objects.create(cve_id='CVE-2099-73004', title='n', cvss=5.0, kev=False, affected=[{'vendor': 'Initrode', 'product': 'Report Kiosk'}])
        scan, sub = self.mail()
        self.host_scan(techs=('BIG-IP',), names=('edge.example.test',), address='203.0.113.71')
        return scan, sub

    def test_nothing_is_asked_without_a_provider_or_with_a_zero_cap_or_a_spent_budget(self):
        self.world()
        self.assertEqual(alias_author.run()['state'], 'off')
        row = ai_queue.configure('anthropic', model='fake-model')
        AIProviderSettings.objects.filter(pk=row.pk).update(alias_names_per_day=0)
        self.assertEqual(alias_author.run()['state'], 'off')
        AIProviderSettings.objects.filter(pk=row.pk).update(alias_names_per_day=300)
        with mock.patch('cveFeed.ai_budget.blocked', return_value=(True, 'the daily AI limit is spent')):
            self.assertEqual(alias_author.run()['state'], 'held')
        self.assertEqual(AIJob.objects.filter(kind=alias_author.KIND).count(), 0)

    def test_the_most_valuable_unmapped_names_are_asked_without_host_data(self):
        self.world()
        ai_queue.configure('anthropic', model='fake-model')
        out = alias_author.run()
        self.assertEqual(out['queued'], 2, out)
        asked = [json.dumps(j.packet) for j in AIJob.objects.filter(kind=alias_author.KIND).order_by('id')]
        self.assertIn(PRODUCT, asked[0])  # Microsoft shows on a host: first
        self.assertIn('Widget Hub', asked[1])  # KEV, vendor on no host: after
        for text in asked:
            for private in ('mail.example.test', 'edge.example.test', 'example.test', '203.0.113.70', '203.0.113.71'):
                self.assertNotIn(private, text)
        joined = ' '.join(asked)
        for never in ('Windows Server 2019', 'BIG-IP"', 'Report Kiosk'):  # a Windows release, a name a rule reaches, neither KEV nor on hosts
            self.assertNotIn(never, joined)
        self.assertIn(SMTPD, asked[0])  # the observed names of the vendor are offered
        job = AIJob.objects.filter(kind=alias_author.KIND).first()
        self.assertEqual((job.stage, job.priority), ('alias_mapping', alias_author.PRIORITY))
        self.assertEqual(alias_author.run()['queued'], 0)  # asked once: never queued again while waiting

    def test_the_daily_cap_holds(self):
        self.world()
        row = ai_queue.configure('anthropic', model='fake-model')
        AIProviderSettings.objects.filter(pk=row.pk).update(alias_names_per_day=1)
        self.assertEqual(alias_author.run()['queued'], 1)
        self.assertEqual(alias_author.run()['why'], 'the daily limit is reached')

    def test_an_accepted_answer_marks_the_cves_and_the_host_matches(self):
        scan, _sub = self.world()
        ai_queue.configure('anthropic', model='fake-model')
        alias_author.run()
        job = AIJob.objects.get(kind=alias_author.KIND, packet__icontains='Subscription Edition')
        CVEEntry.objects.update(needs_recorrelation=False)
        job.provider, job.model = 'fake', 'fake-model'
        self.assertIsNone(alias_author.job_answer(job, answer()))
        row = ProductAlias.objects.get(pk=job.context['alias'])
        self.assertEqual((row.status, row.model, row.prompt_version, row.source), ('accepted', 'fake:fake-model', alias_author.PROMPT_VERSION, 'ai'))
        self.assertEqual(row.product_hash, alias_author.product_hash('Microsoft', PRODUCT))
        self.assertTrue(CVEEntry.objects.get(pk=self.exchange.pk).needs_recorrelation)
        match, = self.correlate(scan, self.exchange)
        self.assertEqual((match.evidence['name_mapping'], match.evidence['alias_id']), ('ai', row.pk))

    def test_a_refused_answer_is_listed_with_its_reason_and_matches_nothing(self):
        scan, _sub = self.world()
        ai_queue.configure('anthropic', model='fake-model')
        alias_author.run()
        job = AIJob.objects.get(kind=alias_author.KIND, packet__icontains='Subscription Edition')
        alias_author.job_answer(job, answer(names=(SMTPD, 'Exchange Cloud Relay Daemon')))  # one invented name refuses the whole answer
        row = ProductAlias.objects.get(pk=job.context['alias'])
        self.assertEqual(row.status, 'rejected')
        summary = alias_author.settings_summary()
        self.assertEqual(summary['counts']['rejected'], 1)
        listed, = summary['listed']
        self.assertIn('not a name the scanner reports', listed['reason'])
        self.assertEqual(self.correlate(scan, self.exchange), [])

    def test_a_schema_failure_is_sent_back_once_then_refused(self):
        self.world()
        ai_queue.configure('anthropic', model='fake-model')
        alias_author.run()
        job = AIJob.objects.get(kind=alias_author.KIND, packet__icontains='Subscription Edition')
        from cveFeed import ai_jobs
        self.assertIsInstance(alias_author.job_answer(job, 'I think it is Exchange'), ai_jobs.Retry)
        job.attempt = 2
        self.assertIsNone(alias_author.job_answer(job, 'still not json'))
        self.assertEqual(ProductAlias.objects.get(pk=job.context['alias']).status, 'rejected')

    def test_an_administrators_mapping_is_never_replaced(self):
        self.world()
        ai_queue.configure('anthropic', model='fake-model')
        alias_author.run()
        job = AIJob.objects.get(kind=alias_author.KIND, packet__icontains='Subscription Edition')
        ProductAlias.objects.filter(pk=job.context['alias']).update(source='admin', status='accepted', aliases=[{'name': 'Outlook Web App'}])
        alias_author.job_answer(job, answer())
        self.assertEqual(ProductAlias.objects.get(pk=job.context['alias']).aliases, [{'name': 'Outlook Web App'}])

    def test_the_settings_page_saves_the_daily_cap_and_refuses_a_bad_one(self):
        ai_queue.configure('anthropic', model='fake-model')
        c = client_for(User.objects.create_superuser('alias-root', 'r@x.io', 'x'))
        status, data = send(c, 'PUT', 'ai', {'alias_names_per_day': '120'})
        self.assertEqual((status, data['alias_names_per_day']), (200, 120), data)
        self.assertEqual(alias_author.daily_cap(), (120, 'setting'))
        for bad in ('-1', '9999', 'lots'):
            self.assertEqual(send(c, 'PUT', 'ai', {'alias_names_per_day': bad})[0], 400, bad)
        self.assertIn('name_mappings', send(c, 'GET', 'ai')[1])


class EstimateTests(Fixture, TestCase):
    def test_the_estimate_counts_and_prices_without_asking(self):
        AuthorTests.world(self)
        ai_queue.configure('anthropic', model='fake-model')
        alias_author._CACHE.clear()
        out = alias_author.estimate()
        self.assertEqual((out['names'], out['on_hosts'], out['kev']), (2, 1, 2), out)
        self.assertFalse(out['priced'])  # no rate entered: the top-tier ceiling price
        self.assertGreater(float(out['usd']), 0)
        self.assertEqual(AIJob.objects.filter(kind=alias_author.KIND).count(), 0)
