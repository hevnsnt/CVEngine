"""cve.now's reach and API key (issue 1153). Without a key, ``since`` reaches back 3 days; with a free key, 90. A position older than the
reach restarts at it in the same run, and so does a 400 ``since_too_old`` (its ``max_since``), with no failed run. A key is sent as a
Bearer header on every request and never stored in a feed row; one cve.now refuses is dropped for the run, which then reads anonymously.
Requests are paced under cve.now's limit of 150 a minute from one address without a key."""
import datetime
from unittest import mock

from django.core.cache import cache
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from cveFeed import cve_now, tasks
from cveFeed.models import IntelSource
from tests.test_feed_coverage_gaps import D, FakeFeed, iso

KEY = 'cvn_test_0123456789abcdef'


class KeyedFeed(FakeFeed):
	"""A FakeFeed that also remembers the Authorization header of each request."""

	def __init__(self, *args, **kwargs):
		super().__init__(*args, **kwargs)
		self.auth_seen = []

	def get(self, url, params=None, timeout=None, headers=None):
		self.auth_seen.append(self.headers.get('Authorization'))
		return super().get(url, params=params, timeout=timeout, headers=headers)


class ClientTests(SimpleTestCase):
	def test_the_reach_is_three_days_without_a_key_and_ninety_with_one(self):
		self.assertEqual(cve_now.CVENowClient(session=mock.Mock(headers={})).reach(), D(days=3) - D(hours=1))
		self.assertEqual(cve_now.CVENowClient(session=mock.Mock(headers={}), api_key=KEY).reach(), D(days=90) - D(hours=1))

	def test_the_key_is_a_bearer_header_on_the_session_and_a_blank_one_is_no_key(self):
		session = mock.Mock(headers={})
		client = cve_now.CVENowClient(session=session, api_key=f'  {KEY}  ')
		self.assertEqual(session.headers['Authorization'], f'Bearer {KEY}')
		self.assertEqual(client.api_key, KEY)
		blank = mock.Mock(headers={})
		self.assertIsNone(cve_now.CVENowClient(session=blank, api_key='   ').api_key)
		self.assertNotIn('Authorization', blank.headers)

	def test_a_depth_limit_is_still_a_depth_limit_with_a_key(self):
		now = timezone.now()
		feed = FakeFeed(now, days=1, per_day=4, depth=0)
		client = cve_now.CVENowClient(session=feed, api_key=KEY)
		with self.assertRaises(cve_now.DepthLimit):
			client.list_entries(limit=10)
		self.assertEqual((client.api_key, client.key_refused), (KEY, ''))  # not a key problem: the key stays

	def test_since_too_old_carries_cve_nows_oldest_accepted_time(self):
		now = timezone.now()
		feed = FakeFeed(now, days=1, per_day=4, reach=D(hours=1))
		client = cve_now.CVENowClient(session=feed)
		with self.assertRaises(cve_now.SinceTooOld) as caught:
			client.changes(now - D(days=2))
		self.assertLess(abs((caught.exception.max_since - (now - D(hours=1))).total_seconds()), 1)

	def test_requests_are_paced_to_the_anonymous_limit_and_a_key_is_paced_faster(self):
		feed = FakeFeed(timezone.now(), days=1, per_day=4)
		for key, expected in ((None, [0.6, 0.6]), (KEY, [0.25, 0.25])):
			client = cve_now.CVENowClient(session=feed, api_key=key)
			sleeps = []
			client.sleep = sleeps.append
			with mock.patch('cveFeed.cve_now.time.monotonic', return_value=100.0):
				for _ in range(3):
					client.list_entries(limit=1)
			self.assertEqual(sleeps, expected)
		self.assertLessEqual(60 / cve_now.ANON_MIN_INTERVAL, 100)  # 100 a minute, under 150 (and 120 a minute for a list)


class _SyncReach(TestCase):
	def setUp(self):
		cache.clear()
		for target in ('cveFeed.tasks.auto_fire_new_cves.delay', 'cveFeed.tasks.correlate_refreshed_cves.delay',
					   'cveFeed.tasks.correlate_new_cves.delay', 'cveFeed.tasks.import_inventory_cve_history.delay',
					   'cveFeed.tasks._follow_signal_changes'):
			mock.patch(target).start()
		self.addCleanup(mock.patch.stopall)

	def sync(self, feed, api_key=None):
		"""One delta read of ``feed`` (no newest-first walk, no refresh): the change listing alone."""
		def factory(*args, **kwargs):
			client = cve_now.CVENowClient(session=feed, api_key=api_key)
			client.sleep = lambda seconds: None
			return client
		with mock.patch('cveFeed.tasks.CVENowClient', side_effect=factory):
			return tasks.sync_cve_now_feed(max_new=0, catch_up_after=40, max_scan=0, refresh_max=0)

	def row(self, name):
		return IntelSource.objects.get(name=name)

	def since_asked(self, feed):
		return [datetime.datetime.fromisoformat(params['since'].replace('Z', '+00:00')) for _url, params in feed.requests if 'since' in params]


class ReachSyncTests(_SyncReach):
	def test_a_position_four_days_old_restarts_in_the_same_run_with_no_failed_row(self):
		now = timezone.now()
		feed = FakeFeed(now, days=1, per_day=10)
		IntelSource.objects.create(name='feed:cve_now_changes', last_modified=iso(now - D(days=4)))
		out = self.sync(feed)
		self.assertTrue(out['changes']['restarted'])
		self.assertEqual(self.row('feed:cve_now_changes').last_error, '')  # no failed run
		first = self.since_asked(feed)[0]
		self.assertLess(abs((first - (now - cve_now.SINCE_REACH_ANONYMOUS)).total_seconds()), 60)
		self.assertTrue(self.row('feed:cve_now_reach').last_modified.startswith('Restarted from '))
		self.assertEqual(self.row('feed:cve_now_key').last_modified, 'no key (3 day reach)')
		self.assertGreater(out['changes']['created'], 0)  # the changes inside the reach were applied in this run

	def test_a_since_too_old_answer_restarts_at_max_since_in_the_same_run(self):
		now = timezone.now()
		feed = FakeFeed(now, days=1, per_day=10, reach=D(days=1))  # cve.now's own window is tighter than the client's estimate
		IntelSource.objects.create(name='feed:cve_now_changes', last_modified=iso(now - D(days=2)))
		out = self.sync(feed)
		self.assertTrue(out['changes']['restarted'])
		self.assertEqual(self.row('feed:cve_now_changes').last_error, '')
		asked = self.since_asked(feed)
		self.assertEqual(len(asked), 2)  # the refused read, then the restarted one
		self.assertLess(abs((asked[1] - (now - D(days=1) + D(minutes=5))).total_seconds()), 60)
		self.assertTrue(self.row('feed:cve_now_reach').last_modified.startswith('Restarted from '))

	def test_with_a_key_a_four_day_old_position_is_inside_the_reach(self):
		now = timezone.now()
		feed = KeyedFeed(now, days=1, per_day=10, reach=D(days=90))  # cve.now reaches back 90 days for a key
		IntelSource.objects.create(name='feed:cve_now_changes', last_modified=iso(now - D(days=4)))
		out = self.sync(feed, api_key=KEY)
		self.assertFalse(out['changes']['restarted'])
		self.assertEqual(self.row('feed:cve_now_changes').last_error, '')
		self.assertEqual(self.row('feed:cve_now_key').last_modified, 'key set (90 day reach)')
		self.assertEqual(self.row('feed:cve_now_key').last_error, '')


class KeySyncTests(_SyncReach):
	def test_the_key_is_sent_on_every_request_and_never_stored_in_a_feed_row(self):
		now = timezone.now()
		feed = KeyedFeed(now, days=1, per_day=10)
		IntelSource.objects.create(name='feed:cve_now_changes', last_modified=iso(now - D(hours=2)))
		self.sync(feed, api_key=KEY)
		self.assertTrue(feed.auth_seen)
		self.assertEqual(set(feed.auth_seen), {f'Bearer {KEY}'})
		for row in IntelSource.objects.filter(name__startswith='feed:'):
			self.assertNotIn(KEY, f'{row.name} {row.last_error} {row.last_modified} {row.etag}')

	def test_a_key_cve_now_refuses_is_dropped_for_the_run_and_the_run_reads_anonymously(self):
		now = timezone.now()
		feed = KeyedFeed(now, days=1, per_day=10)
		feed.key_status = 'invalid_api_key'
		IntelSource.objects.create(name='feed:cve_now_changes', last_modified=iso(now - D(hours=2)))
		out = self.sync(feed, api_key=KEY)
		self.assertEqual(self.row('feed:cve_now_changes').last_error, '')  # the run read anonymously and succeeded
		self.assertGreater(out['changes']['listed'], 0)
		self.assertEqual(feed.auth_seen[0], f'Bearer {KEY}')
		self.assertIsNone(feed.auth_seen[1])  # the next request carries no key
		key = self.row('feed:cve_now_key')
		self.assertIn('refused the API key (invalid)', key.last_error)
		self.assertIn('Replace the key in Settings', key.last_error)
		self.assertEqual(key.last_modified, 'no key (3 day reach)')
		for row in IntelSource.objects.filter(name__startswith='feed:'):
			self.assertNotIn(KEY, f'{row.last_error} {row.last_modified} {row.etag}')
