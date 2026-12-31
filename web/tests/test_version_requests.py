"""Every request a host gets from the web stages, day by day, with the task kind that sent it (the scanner
library's own code over a fake wire)."""
from datetime import timedelta
from unittest import mock

from django.db.models import F
from django.test import TestCase
from django.utils import timezone

from cveFeed import probes, route_auth, version_catalogue, version_sources, web_answers, web_identity
from cveFeed.models import ProbeObservation, RouteAuth, ServiceRun
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import Port
from targetApp.models import Domain
from tests import service_lab
from tests.service_lab import APACHE, HIDDEN, NGINX, SILENT, http, page, svc, web

NAMED = (http('nginx'), (HIDDEN, 'nginx', ''), web(page('ok', server='nginx'), page(NGINX.format('nginx'), 404, server='nginx')))
APACHED = (http('Apache httpd'), (HIDDEN, 'apache', ''), web(page('ok', server='Apache'), page(APACHE.format(''), 404, server='Apache')))
MUTE = (http(), (SILENT, '', ''), web(page('ok'), page('gone', 404)))
KINDS = (('nginx', NAMED), ('apache', APACHED), ('mute', MUTE))
SIZES = ((1, (443,)), (3, (443, 80, 8080)), (20, (443, 80, *range(8080, 8098))))
READS = ('version_read', 'version_digest', 'version_rows')


def site(name, kind, ports):
    service, truth, pages = kind
    first, *rest = ports
    return svc(name, first, service, truth, pages, also=tuple((n, service, truth, pages) for n in rest))


def sentinel(asked):
    """``service_lab.sentinel`` with the kind of the task beside each URL."""
    from cvengine_scanner.probes import routes, version_probes, version_read
    from tests.fake_scanner import FakeScanner
    quiet = {'sleep': lambda _s: None, 'workers': 1}

    def get(kind):
        def one(url, policy, **kw):
            asked.append((kind, url))
            return service_lab.wire(url, policy, **kw)
        return one

    def reads(kind):
        return lambda task: {'outcome': 'done', **version_read.run_batch(task['target'], probe=get(kind), kind=kind, **quiet)}
    responders = {'route_probe': lambda task: {'outcome': 'done', **routes.run_batch(task['target'], probe=get('route_probe'), **quiet)},
                  'http_probe': lambda task: {'outcome': 'done', **version_probes.run_batch(task['target'], probe=get('http_probe'), **quiet)},
                  **{kind: reads(kind) for kind in READS}}
    return FakeScanner(kinds=list(responders), responders=responders)


class RequestTests(TestCase):
    def setUp(self):
        org = Org.objects.create(name='Lab', slug='lab')
        self.project = Project.objects.create(name='Lab', slug='lab', insert_date=timezone.now(), org=org)
        self.domain = Domain.objects.create(name='example.com', project=self.project, insert_date=timezone.now())
        self.engine = EngineType.objects.create(engine_name='e', yaml_configuration='x', default_engine=True)

    def day(self, scan):
        """One day's web stages in the pipeline's order, not forced. Returns ``[(task kind, URL)]``."""
        asked = []
        with sentinel(asked), mock.patch('agentapi.sentinel_broker.claim_limit', return_value=10 ** 6), \
                mock.patch.object(probes, '_sentinel_nmap_probe', side_effect=RuntimeError('no nmap here')), \
                mock.patch('cveFeed.probes.recorrelate', return_value=0), mock.patch('cveFeed.route_auth.host_allowed', return_value=True), \
                mock.patch('targetApp.target_types.is_scannable_ip', return_value=True):
            route_auth.run_route_auth(scan.id)
            probes.run_for_scan(scan.id)
            version_sources.run_for_scan(scan.id)
        return asked

    def pass_a_day(self):
        step = timedelta(days=1)
        ServiceRun.objects.update(finished_at=F('finished_at') - step)
        RouteAuth.objects.update(checked_at=F('checked_at') - step)
        ProbeObservation.objects.update(observed_at=F('observed_at') - step)

    def week(self, services, days=8):
        out = []
        with service_lab.using(services):
            scan = service_lab.store(self.domain, self.engine)
            for _n in range(days):
                out.append(self.day(scan))
                self.pass_a_day()
        return out

    def clear(self):
        for model in (ServiceRun, RouteAuth, ProbeObservation, Port):
            model.objects.all().delete()

    def twice(self, week, kind='version_read'):
        """The URLs one day asked more than once where one of the askers is ``kind`` (None: whoever asks), with every asker."""
        out = {}
        for n, pairs in enumerate(week, 1):
            by_url = {}
            for asker, url in pairs:
                by_url.setdefault(url, []).append(asker)
            again = {u: k for u, k in by_url.items() if len(k) > 1 and (kind is None or kind in k)}
            if again:
                out[f'day {n}'] = again
        return out

    def test_the_new_reads_carry_no_method_body_or_header_to_send(self):
        for source in (web_identity.SOURCE, web_identity.ERROR_ONLY, web_identity.STATIC, version_catalogue.BY_ID['apache-files']):
            for spec in version_catalogue.request_specs(source, 'abc'):
                self.assertLessEqual(set(spec), {'path', 'read', 'fields', 'find', 'headers'})

    def test_no_url_is_asked_twice_in_a_day(self):
        for label, kind in KINDS:
            asked = self.twice(self.week((site(f'{label}3', kind, (443, 80, 8080)),)))
            self.clear()
            with self.subTest(kind=label):
                self.assertEqual(asked, {})

    def test_the_whole_day_asks_no_url_twice_whoever_asks(self):
        """The route check, the version probes and the version reads together: nginx, Apache and a server that names nothing, on three ports. Left out: the
        front page the route check and the version probes each ask for their own reading, which was so before the web identity read and is not its doing."""
        for label, kind in KINDS:
            week = self.week((site(f'{label}4', kind, (443, 80, 8080)),))
            self.clear()
            again = {day: {u: k for u, k in urls.items() if not (u.count('/') == 3 and u.endswith('/') and set(k) <= {'route_probe', 'http_probe'})}
                     for day, urls in self.twice(week, kind=None).items()}
            with self.subTest(kind=label):
                self.assertTrue([u for _kind, u in week[0] if u.endswith(web_identity.ERROR_PATH)])  # the hosts were asked: an empty day would pass too
                self.assertEqual({day: urls for day, urls in again.items() if urls}, {})

    def test_without_the_sharing_the_same_pages_are_asked_twice(self):
        """The control of the test above: it notices when the sharing is taken away."""
        off = (mock.patch.object(probes, 'without_shared_pages', lambda _sub, assets, force=False: assets),
               mock.patch.object(web_answers, 'front_page', lambda *_a: None), mock.patch.object(web_answers, 'front_asked', lambda *_a: False),
               mock.patch.object(web_answers, 'asked_today', lambda *_a: False))
        with mock.patch.object(web_identity, 'bases', return_value=[]):
            with_no_identity_read = self.twice(self.week((site('before', NAMED, (443, 80, 8080)),), days=1), kind='version_read')
        self.assertEqual(with_no_identity_read, {})
        self.clear()
        for patch in off:
            patch.start()
            self.addCleanup(patch.stop)
        self.assertTrue(self.twice(self.week((site('shared', NAMED, (443, 80, 8080)),), days=1)))

    def test_a_redirect_from_80_to_443_does_not_ask_443_twice(self):
        services = (svc('hop', 443, *NAMED[:2], NAMED[2], also=((80, http(), (HIDDEN, 'nginx', ''), web(
            page('', 301, server='nginx', location='https://hop.example.com/'), page('', 301, server='nginx', location='https://hop.example.com/.cvengine-probe/404'))),)),)
        self.assertEqual(self.twice(self.week(services, days=1)), {})
