"""Sensitive data on pages keeps its items (the defender-friction audit, item 13) and a public bucket shows its object names (item 14)."""
from types import SimpleNamespace

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi import probe_results, services
from cveFeed import bucket_probe as bp
from cveFeed import sensitive as sv

EMAIL = 'johndoe@acme-corp.io'
CARD = '4111 1111 1111 1111'


class ItemTests(SimpleTestCase):
    def test_personal_data_and_internal_names_list_every_value_with_its_line(self):
        found = sv.scan_text(f'contact\n{EMAIL}\nsupport: ops@acme-corp.io card {CARD}\nhost db1.prod.corp.local 10.1.2.3')
        self.assertEqual(found['email']['items'], [{'value': EMAIL, 'line': 2}, {'value': 'ops@acme-corp.io', 'line': 3}])
        self.assertEqual(found['card']['items'], [{'value': '411111******1111', 'line': 3}])  # first six and last four only
        self.assertEqual(found['internal_host']['items'], [{'value': 'db1.prod.corp.local', 'line': 4}])

    def test_the_items_are_split_from_what_lists_and_exports_read(self):
        counts, listed = sv.split_items(sv.scan_text(f'{EMAIL}'))
        self.assertEqual(set(counts['email']), {'count', 'sample'})
        self.assertEqual(listed, {'email': [{'value': EMAIL, 'line': 1}]})

    def test_a_sentinels_items_are_clipped_and_a_credential_kind_keeps_none(self):
        raw = {'email': {'count': 2, 'sample': 'jo**@****.io', 'items': [{'value': EMAIL, 'line': 3}, {'value': 'x' * 900, 'line': True}, 'junk']},
               'aws_key': {'count': 1, 'sample': 'AWS access key', 'items': [{'value': 'AKIA' + 'X' * 16, 'line': 1}]}}
        out = probe_results._route_sensitive(raw)
        self.assertEqual(out['email']['items'][0], {'value': EMAIL, 'line': 3})
        self.assertEqual((len(out['email']['items'][1]['value']), out['email']['items'][1]['line']), (sv.MAX_ITEM_LENGTH, None))
        self.assertEqual(len(out['email']['items']), 2)
        self.assertNotIn('items', out['aws_key'])
        self.assertNotIn('items', probe_results._route_sensitive({'email': {'count': 1, 'sample': 's'}})['email'])  # an older Sentinel

    def test_the_finding_detail_lists_each_value_with_its_line(self):
        route = SimpleNamespace(sensitive_items={'email': [{'value': EMAIL, 'line': 2}], 'internal_ip': [{'value': '10.1.2.3', 'line': None}]})
        self.assertEqual(services.sensitive_lines(route), [f'email, line 2: {EMAIL}', 'internal ip: 10.1.2.3'])
        self.assertEqual(services.sensitive_lines(SimpleNamespace(sensitive_items=None)), [])


class StoredEncryptedTests(TestCase):
    def test_the_values_are_stored_encrypted_and_read_back(self):
        from django.db import connection

        from cveFeed.models import RouteAuth
        from dashboard.models import Project
        from targetApp.models import Domain
        project = Project.objects.create(name='si', slug='si', insert_date=timezone.now())
        domain = Domain.objects.create(name='si.example.test', project=project, insert_date=timezone.now())
        row = RouteAuth.objects.create(project=project, domain=domain, host='si.example.test', url='https://si.example.test/', path='/', auth_state='open',
                                       sensitive_items={'email': [{'value': EMAIL, 'line': 1}]})
        with connection.cursor() as cursor:
            cursor.execute('SELECT sensitive_items::text FROM "cveFeed_routeauth" WHERE id = %s', [row.pk])
            self.assertNotIn(EMAIL, cursor.fetchone()[0])
        self.assertEqual(RouteAuth.objects.get(pk=row.pk).sensitive_items, {'email': [{'value': EMAIL, 'line': 1}]})


class BucketTests(SimpleTestCase):
    def test_object_names_are_shown_as_listed_except_a_credential(self):
        self.assertEqual(bp.redact_name('backups/Xk29aQ7LmP0zR4tV8bN2cW6yH1jD5fG3/db.sql'), 'backups/Xk29aQ7LmP0zR4tV8bN2cW6yH1jD5fG3/db.sql')
        self.assertEqual(bp.redact_name('exports/AKIA' + 'IOSFODNN7EXAMPLE' + '/dump.csv'), 'exports/[redacted]/dump.csv')

    def test_the_sensitive_looking_object_is_the_one_tested(self):
        self.assertEqual(bp.pick_object(['img/', 'img/a.png', 'backup/db.sql']), 'backup/db.sql')
        self.assertEqual(bp.pick_object(['img/a.png']), 'img/a.png')
        self.assertIsNone(bp.pick_object(['img/']))

    def test_a_listing_of_200_names_is_kept_and_the_tested_object_is_named(self):
        raw = {'state': 'public', 'objects': [f'k{i}' for i in range(250)], 'truncated': True, 'object_read': True, 'object_key': 'k7',
               'region': '', 'status': 200, 'code': '', 'request_count': 2}
        verdict = probe_results._verdict(raw)
        self.assertEqual((len(verdict['objects']), verdict['object_key']), (bp.MAX_KEYS, 'k7'))
        self.assertEqual(bp.MAX_KEYS, 200)
        self.assertEqual(bp.Verdict(**verdict).object_key, 'k7')
