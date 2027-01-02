"""An OpenVAS match is keyed by the number of its test and its port. A person reads the product instead, and the key stays where it was."""
import json
import os
import tempfile
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.utils import timezone

from agentapi import report_scope, services
from cveFeed import cve_explorer, report_csv, report_data, report_digest, situations
from cveFeed.models import CVEMatch
from startScan.models import Subdomain
from tests.test_openvas_answers import NGINX, OID, WhatOpenVASStoredTests

KEY = f'OpenVAS NVT {OID} on 8443/tcp'


class ProductNameTests(WhatOpenVASStoredTests):
    def setUp(self):
        super().setUp()
        self.ctx = services.Ctx(user=get_user_model().objects.create_superuser('root', password='x'))
        self.sub = self.bare('www.example.com', '192.0.2.40')
        self.found = self.openvas(self.sub, self.nginx, NGINX, confidence=0.9)
        self.slug = self.project.slug

    def shows(self, text, product='nginx 1.18.0'):
        text = text if isinstance(text, str) else json.dumps(text, default=str)
        self.assertNotIn('NVT', text)
        self.assertIn(product, text)

    def test_the_findings_list_and_the_detail(self):
        row = next(r for r in services.list_findings(self.ctx, self.slug, {})['results'] if r['type'] == 'cve')
        self.shows(row['note'])
        self.assertEqual(row['key'], self.found.finding_key or None)
        detail = services.finding_detail(self.ctx, self.slug, 'match', self.found.pk)
        self.shows(detail['title'], 'CVE-2021-23017 on nginx 1.18.0')

    def test_the_api_keeps_the_key_and_adds_the_name(self):
        row = services.list_matches(self.ctx, self.slug, {})['results'][0]
        self.assertEqual((row['product'], row['product_name'], row['version']), (KEY, 'nginx', '1.18.0'))
        other = self.match(self.host('shop.example.com', '1.18.0', '192.0.2.41'), cve=self.nginx)
        row = next(r for r in services.list_matches(self.ctx, self.slug, {})['results'] if r['id'] == other.pk)
        self.assertEqual((row['product'], row['product_name']), ('nginx', 'nginx'))
        host = cve_explorer.detail(self.nginx.cve_id)['hosts']
        self.assertEqual({(h['host'], h['product'], h['product_name']) for h in host}, {('www.example.com', KEY, 'nginx'), ('shop.example.com', 'nginx', 'nginx')})

    def test_the_grouped_lists(self):
        alone = services.list_matches(self.ctx, self.slug, {'group_by': 'product'})['results']
        self.assertEqual([(r['single']['product'], r['single']['product_name']) for r in alone if 'single' in r], [(KEY, 'nginx')])
        self.openvas(self.sub, self.new(9301), NGINX, confidence=0.9)
        for listed in (services.list_matches(self.ctx, self.slug, {'group_by': 'product'}), services.list_findings(self.ctx, self.slug, {'group': 'product'})):
            group = next(r.get('group') or r for r in listed['results'] if (r.get('group') or r).get('by') == 'product')
            self.assertEqual((group['product'], group['version']), ('nginx', '1.18.0'))
            self.assertIn('nvt', group['product_key'])

    def test_the_reports_and_the_digest(self):
        scope, now = report_scope.resolve(self.ctx, project=self.slug), timezone.now()
        self.openvas(self.sub, self.nginx, {**NGINX, 'port': '443/tcp'}, confidence=0.9)
        digest = report_digest.build(scope, now - timedelta(days=7), now, 'weekly', now)
        titles = sorted(r['title'] for r in digest['top_findings'])
        self.assertEqual(titles, ['CVE-2021-23017 in nginx 1.18.0 on 443/tcp', 'CVE-2021-23017 in nginx 1.18.0 on 8443/tcp'])
        entry = report_data._match_entry(CVEMatch.objects.select_related('cve_entry', 'subdomain__target_domain__project', 'triage').get(pk=self.found.pk), 'smoke')
        self.assertEqual(entry['title'], 'CVE-2021-23017 in nginx 1.18.0')
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, 'x.csv')
            report_csv.write(self.project, 'findings', False, path)
            with open(path, encoding='utf-8') as file:
                self.shows(file.read(), 'CVE-2021-23017 in nginx 1.18.0')

    def test_the_situations_page(self):
        by_host = situations._items_from_rows({'match': [{**dict.fromkeys(situations.FIELDS['match']), 'pk': self.found.pk, 'pid': self.project.pk, 'lname': 'www.example.com', 'tier': situations.LIKELY,
                                                          'sev': 3, 'heat': 2, 'first': timezone.now(), 'cve_entry__cve_id': self.nginx.cve_id, 'matched_product': KEY, 'matched_version': '1.18.0',
                                                          'urgency': 1}]}, 10)
        item = by_host[(self.project.pk, 'www.example.com')][0]
        self.assertEqual(item['product'], 'nginx')
        self.assertIn('Update nginx', situations._action(item))

    def test_the_stored_key_stays(self):
        self.assertEqual(CVEMatch.objects.get(pk=self.found.pk).matched_product, KEY)
        self.assertEqual(Subdomain.objects.filter(cve_matches__matched_product=KEY).count(), 1)


for _name in [n for n in dir(WhatOpenVASStoredTests) if n.startswith('test') and n not in vars(ProductNameTests)]:
    setattr(ProductNameTests, _name, None)  # only its helpers are used here
del WhatOpenVASStoredTests
