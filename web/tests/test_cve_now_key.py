"""The optional cve.now API key (issue 1153). The key is stored encrypted, write-only and never in an answer, the audit log or a feed row. The
environment (CVENGINE_CVE_NOW_API_KEY, or a Docker secret file) wins over a key saved in Settings, and the Settings answer says which one is in
force and the reach it gives. Without a key the reach is 3 days; with one, 90."""
import json
import os
import tempfile
from unittest import mock

from django.contrib.auth.models import User
from django.db import connection
from django.test import TestCase

from cveFeed import cve_now
from cveFeed.models import CveNowSettings

KEY = 'cvn_saved_0123456789abcdef'
ENV_KEY = 'cvn_environment_fedcba9876543210'
URL = '/cve/api/settings/cve-now'


class CveNowKeyTests(TestCase):
	def setUp(self):
		self.boss = User.objects.create_superuser('cn-boss', 'cn@example.com', 'x')
		self.client.force_login(self.boss)
		env = mock.patch.dict(os.environ)
		env.start()
		self.addCleanup(env.stop)
		os.environ.pop('CVENGINE_CVE_NOW_API_KEY', None)
		os.environ.pop('CVENGINE_CVE_NOW_API_KEY_FILE', None)

	def put(self, body):
		return self.client.put(URL, json.dumps(body), content_type='application/json')

	def test_the_key_is_saved_encrypted_and_never_returned_or_audited(self):
		with mock.patch('cveFeed.admin_api.audit') as audit:
			r = self.put({'api_key': KEY})
		self.assertEqual(r.status_code, 200)
		body = r.json()
		self.assertEqual((body['key_set'], body['source'], body['reach_days']), (True, 'saved', 90))
		self.assertNotIn(KEY, r.content.decode())
		self.assertNotIn(KEY, self.client.get(URL).content.decode())
		with connection.cursor() as cur:
			cur.execute('SELECT api_key FROM "cveFeed_cvenowsettings"')
			raw = cur.fetchone()[0]
		self.assertTrue(raw.startswith('enc:v1:'))
		self.assertNotIn(KEY, raw)
		self.assertEqual(CveNowSettings.current().api_key, KEY)  # it reads back decrypted, for the feed
		self.assertEqual(cve_now.configured_key(), KEY)
		for call in audit.call_args_list:
			self.assertNotIn(KEY, repr(call))

	def test_a_key_with_a_space_is_refused_and_a_blank_one_keeps_the_saved_key(self):
		self.put({'api_key': KEY})
		self.assertEqual(self.put({'api_key': 'two words here'}).status_code, 400)
		self.assertEqual(self.put({'api_key': ''}).status_code, 200)
		self.assertEqual(CveNowSettings.current().api_key, KEY)

	def test_clear_removes_the_saved_key(self):
		self.put({'api_key': KEY})
		body = self.put({'clear': True}).json()
		self.assertEqual((body['key_set'], body['source'], body['reach_days']), (False, 'none', 3))
		self.assertEqual(cve_now.configured_key(), '')

	def test_the_environment_wins_over_a_saved_key_and_the_page_says_so(self):
		self.put({'api_key': KEY})
		os.environ['CVENGINE_CVE_NOW_API_KEY'] = ENV_KEY
		body = self.client.get(URL).json()
		self.assertEqual((body['source'], body['key_set']), ('environment', True))
		self.assertEqual(cve_now.configured_key(), ENV_KEY)
		self.assertNotIn(ENV_KEY, self.client.get(URL).content.decode())

	def test_a_key_file_is_read_for_a_docker_secret(self):
		with tempfile.NamedTemporaryFile('w', delete=False) as handle:
			handle.write(ENV_KEY + '\n')
		self.addCleanup(os.unlink, handle.name)
		os.environ['CVENGINE_CVE_NOW_API_KEY_FILE'] = handle.name
		self.assertEqual(cve_now.configured_key(), ENV_KEY)

	def test_no_key_says_the_three_day_reach(self):
		body = self.client.get(URL).json()
		self.assertEqual((body['key_set'], body['source'], body['reach_days']), (False, 'none', 3))
		self.assertIn('3 days', body['status'])

	def test_only_a_superuser_may_read_or_change_the_key(self):
		from django.contrib.auth.models import User as Account
		plain = Account.objects.create_user('cn-plain', 'p@example.com', 'x')
		self.client.force_login(plain)
		self.assertEqual(self.client.get(URL).status_code, 403)
		self.assertEqual(self.put({'api_key': KEY}).status_code, 403)
		self.assertFalse(CveNowSettings.objects.exists())


class CveNowAgentTests(TestCase):
	def test_an_agent_may_remove_the_key_but_never_store_one(self):
		from agentapi import settings_bridge as bridge
		self.assertIn('cve_now', bridge.ENTRIES)
		self.assertIn('cve_now', bridge.AGENT_CANNOT_STORE_KEYS)
		self.assertTrue(bridge._only_clears({'clear': True}))
		self.assertFalse(bridge._only_clears({'api_key': KEY}))
		self.assertFalse(bridge._only_clears({'clear': True, 'api_key': KEY}))
		self.assertIn(('cve_now', 'clear'), bridge.AGENT_MAY_SWITCH_ON)
