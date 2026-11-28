"""A technology panel on the host page shows only a product the host runs (owner rule: "ONLY SHOW THIS IF IT IS A TECHNOLOGY FOUND").

Seen on a hosted server: a host that never ran WordPress showed a WordPress panel reading "Status: Not WordPress / Why: the probe found no
WordPress signature / Scan ran ...". The host record (``agentapi.services._host``, read by the host page, the host list and the host export) now
carries the WordPress panel only when WordPress was found, leaves out the probe rows of a product a probe did not find (``absent``) and the Shodan
leads our own check ruled out. The negative results stay in the data: the probe rows, ``host_context`` for the AI reviewer, ``leads_of`` and the
check coverage line."""
from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone

from agentapi import services
from cveFeed import host_context, source_versions, wpscan_scan
from cveFeed.models import ProbeObservation
from tests.test_shodan_leads import GRAFANA, Leads

HOST = 'app.rt.test'


class NegativePanelTests(Leads, TestCase):
    def row(self, sub):
        return services.host_group(self.project, self.fresh(sub))

    def obs(self, probe, kind, product, outcome, version='', **kw):
        return ProbeObservation.objects.create(project=self.project, domain=self.domain, host=HOST, probe=probe, kind=kind, product=product,
                                               version=version, outcome=outcome, source=kw.pop('source', 'probe'), evidence=kw.pop('evidence', {}),
                                               observed_at=timezone.now(), **kw)

    def test_a_scan_that_found_no_wordpress_shows_no_wordpress_panel(self):
        sub = self.host(web=True)
        wpscan_scan.record_state(self.project.pk, self.domain.pk, HOST, 'not_wordpress', 'the probe found no WordPress signature')
        self.assertIsNone(self.row(sub)['wordpress'])
        # the negative stays in the data: the probe row, the AI reviewer's context and the check coverage line
        self.assertTrue(ProbeObservation.objects.filter(host=HOST, probe='wpscan', outcome='absent').exists())
        context = host_context.host_context(self.fresh(sub), self.project.pk)
        self.assertEqual(context['wordpress']['status']['state'], 'not_wordpress')

    def test_a_probe_that_found_no_wordpress_shows_no_wordpress_panel(self):
        sub = self.host(web=True)
        self.obs('wordpress-detect', 'wordpress', 'WordPress', 'absent')
        self.assertIsNone(self.row(sub)['wordpress'])

    def test_signs_that_were_never_confirmed_or_a_site_that_never_answered_show_no_panel(self):
        sub = self.host(web=True)
        self.obs('wordpress-signals', 'wordpress', 'WordPress', 'found', evidence={'signals': ['wp-json link']})
        self.assertIsNone(self.row(sub)['wordpress'])
        wpscan_scan.record_state(self.project.pk, self.domain.pk, HOST, 'unreachable', 'the site did not answer')
        self.assertIsNone(self.row(sub)['wordpress'])

    def test_wordpress_that_was_found_keeps_its_panel(self):
        sub = self.host(web=True)
        self.obs('wordpress-detect', 'wordpress', 'WordPress', 'found', version='6.4.2', source='meta generator')
        panel = self.row(sub)['wordpress']
        self.assertEqual((panel['status']['state'], panel['core']), ('detected', '6.4.2'))
        wpscan_scan.record_state(self.project.pk, self.domain.pk, HOST, 'scanned', '', version='6.4.2', findings=0)
        self.assertEqual(self.row(sub)['wordpress']['status']['state'], 'scanned')

    def test_a_failed_or_blocked_scan_of_a_site_known_to_run_wordpress_keeps_its_panel(self):
        sub = self.host(web=True)
        wpscan_scan.record_state(self.project.pk, self.domain.pk, HOST, 'scanned', '', version='6.4.2', findings=0)
        wpscan_scan.record_state(self.project.pk, self.domain.pk, HOST, 'blocked', 'the edge challenged the scanner')
        panel = self.row(sub)['wordpress']
        self.assertEqual((panel['status']['state'], panel['core']), ('blocked', '6.4.2'))

    def test_a_wordpress_com_site_is_wordpress(self):
        sub = self.host(web=True)
        wpscan_scan.record_state(self.project.pk, self.domain.pk, HOST, 'not_scannable', 'hosted on wordpress.com')
        self.assertEqual(self.row(sub)['wordpress']['status']['state'], 'not_scannable')

    def test_a_version_probe_that_found_no_product_is_no_probe_row(self):
        sub = self.host(web=True)
        self.obs('exchange-owa', 'version', 'Microsoft Exchange', 'absent')
        self.obs('citrix-adc', 'identity', 'Citrix ADC', 'absent', variant='')
        self.obs('nginx-status', 'version', 'nginx', 'found', version='1.25.3')
        self.assertEqual([p['product'] for p in self.row(sub)['probes']], ['nginx'])
        self.assertEqual(ProbeObservation.objects.filter(host=HOST, outcome='absent').count(), 2)  # kept in the data

    def test_a_shodan_lead_our_check_ruled_out_is_not_on_the_host_page(self):
        sub = self.host(web=True, ports=((3000, 'http', 'nginx', '1.25.3'),))
        self.shodan(sub, GRAFANA, port=3000)
        self.assertEqual(source_versions.leads_of(self.fresh(sub))[0]['state'], 'ruled_out')  # kept in the data
        self.assertEqual(self.row(sub)['shodan_leads'], [])

    def test_an_open_shodan_lead_is_still_listed(self):
        sub = self.host(web=True)
        self.shodan(sub)
        self.assertEqual([lead['state'] for lead in self.row(sub)['shodan_leads']], ['open'])

    def test_the_host_list_follows_the_same_rule(self):
        sub = self.host(web=True)
        wpscan_scan.record_state(self.project.pk, self.domain.pk, HOST, 'not_wordpress', 'the probe found no WordPress signature')
        self.obs('exchange-owa', 'version', 'Microsoft Exchange', 'absent')
        admin = User.objects.create_superuser('neg-admin', 'neg-admin@example.com', 'x')
        row, = [r for r in services.list_hosts(services.Ctx(user=admin), self.project.slug, {})['results'] if r['host'] == HOST]
        self.assertIsNone(row['wordpress'])
        self.assertEqual(row['probes'], [])


class WordPressFoundTests(TestCase):
    def test_each_state(self):
        found = {state: host_context.wordpress_found({'status': {'state': state}, 'core': '', 'plugins': [], 'themes': []})
                 for state in wpscan_scan.STATES + ('detected', 'candidate')}
        self.assertEqual({s for s, yes in found.items() if yes}, {'scanned', 'detected', 'not_scannable'})

    def test_a_positive_probe_a_core_version_or_a_plugin_is_wordpress_whatever_the_state(self):
        base = {'status': {'state': 'failed'}, 'core': '', 'plugins': [], 'themes': []}
        self.assertFalse(host_context.wordpress_found(base))
        self.assertTrue(host_context.wordpress_found({**base, 'status': {'state': 'failed', 'detected_how': 'meta generator'}}))
        self.assertTrue(host_context.wordpress_found({**base, 'core': '6.4.2'}))
        self.assertTrue(host_context.wordpress_found({**base, 'plugins': [{'slug': 'akismet'}]}))
        self.assertFalse(host_context.wordpress_found(None))
