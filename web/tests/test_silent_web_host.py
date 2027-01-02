"""A web host that answers nothing was not read. The road is the real one, from the decision of a new CVE to the scanner library's own ``run_batch``; only the
network is a stand-in. An earlier test used a probe that raises, which no Sentinel's web probe ever did."""
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from cveFeed import cve_decision as cd
from cveFeed import kev_freshness, probes, validation
from cveFeed.models import CVEDecisionRead
from startScan.models import Technology
from tests.test_cve_decision import DecisionBase

HOST = 'hidden.example.com'
NMAP = ('<nmaprun><host><status state="up"/><address addr="{ip}" addrtype="ipv4"/><ports><port protocol="tcp" portid="{port}"><state state="{state}"/>'
        '<service name="https" product="nginx" method="probed" conf="10"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>')


def dead(url, policy=None, **kw):
    raise TimeoutError('timed out')


def hides(url, policy=None, **kw):
    return {'url': url, 'status': 200, 'headers': {'server': 'nginx'}, 'raw_headers': {'Server': 'nginx'}, 'server': 'nginx', 'body': '<html><title>x</title></html>', 'title': 'x',
            'location': ''}


class SilentWebTests(DecisionBase):
    def wire(self, page, as_new=False, port='open'):
        """The Sentinel: the library's ``run_batch`` with ``page`` for the network. ``as_new`` adds the error a Sentinel with the fix sends, so that the server's
        side is tested with an older pinned library too."""
        from cvengine_scanner.probes import version_probes
        self.asked = 0

        def dispatch(project, kind, target, **kw):
            self.asked += 1
            result = version_probes.run_batch(target, probe=page, sleep=lambda s: None)
            for row in result['probes'] if as_new else ():
                row.setdefault('error', 'no answer: TimeoutError')
            return result

        def nmap(project_id, target, scan=None):
            from agentapi.sentinel_dispatch import nmap_hosts
            return nmap_hosts(NMAP.format(ip=target['ip'], port=target['port'], state=port), target['ip'])
        for patch in (mock.patch('agentapi.probe_dispatch._offered', return_value=True), mock.patch('agentapi.probe_dispatch.sentinel_dispatch.dispatch_or_none', side_effect=dispatch),
                      mock.patch.object(probes, '_sentinel_nmap_probe', side_effect=nmap), mock.patch('cveFeed.port_inventory.persist_inventory'),
                      mock.patch('cvengine.resources.global_pause_requested', return_value=False), mock.patch('cveFeed.validation_gate.refusals', return_value={})):
            patch.start()
            self.addCleanup(patch.stop)

    def web_host(self):
        """A host whose product is known from its pages only, so every read of it is a web probe."""
        sub = self.host(HOST, '', '192.0.2.20')
        sub.ip_addresses.first().ports.update(product='', cpe='')
        sub.technologies.add(Technology.objects.create(name='Nginx'))
        sub.http_url = f'https://{HOST}'
        sub.save()
        return sub

    def decide(self):
        """Two days of the hourly sweep. Returns ``(result, tries)`` of the read and what the decision says about the missing fact."""
        cve, start = self.new(8800 + CVEDecisionRead.objects.count(), kev=True), timezone.now()
        cd.arrived([cve.pk])
        for hour in range(48):
            cd.run(now=start + timedelta(hours=hour))
            while self.sent:
                cd.read_hosts(self.sent.pop(0), now=start + timedelta(hours=hour))
        read = CVEDecisionRead.objects.get(host=HOST)
        return (read.result, read.tries), ' '.join(s['text'] for s in self.row(cve).steps if s['step'] == 'b')

    def test_through_the_librarys_own_run_batch(self):
        from cvengine_scanner.probes import version_probes
        if not hasattr(version_probes, '_counted'):  # the pinned Sentinel is an older one: it reports an empty answer, and the host still counts as read
            self.skipTest('the pinned scanner library does not say yet that a web probe got no answer')
        self.web_host()
        self.wire(dead)
        read, text = self.decide()
        self.assertEqual(read, ('no_answer', cd.MAX_TRIES))
        self.assertIn('could not be read', text)
        self.assertFalse(kev_freshness.read_today(self.project.pk, HOST))

    def test_the_error_of_a_silent_web_probe_is_no_read(self):
        self.web_host()
        self.wire(dead, as_new=True)
        read, text = self.decide()
        self.assertEqual(read, ('no_answer', cd.MAX_TRIES))
        self.assertIn('could not be read', text)
        self.assertNotIn('was read and', text)

    def test_a_silent_port_beside_a_silent_web_host_is_no_half_read(self):
        """It said "another one was answered", and none was."""
        self.host(HOST, '', '192.0.2.20')
        self.wire(dead, as_new=True, port='closed')
        self.assertEqual(self.decide()[0], ('no_answer', cd.MAX_TRIES))
        self.assertEqual(CVEDecisionRead.objects.get(host=HOST).note, cd.NO_ANSWER)

    def test_a_port_that_answers_beside_a_silent_web_host_is_half_a_read(self):
        self.host(HOST, '', '192.0.2.20')
        self.wire(dead, as_new=True)
        self.assertEqual(self.decide()[0], ('partly', cd.MAX_TRIES))

    def test_a_host_that_answers_and_hides_its_version_was_read(self):
        self.web_host()
        self.wire(hides)
        read, text = self.decide()
        self.assertEqual(read, ('read', 1))
        self.assertIn('none states it', text)

    def test_a_check_says_that_the_host_did_not_answer(self):
        sub = self.web_host()
        self.wire(dead, as_new=True)
        found = validation.run_fact_probe({'params': {'project_id': self.project.pk, 'domain_id': sub.target_domain_id, 'subdomain_id': sub.pk, 'host': HOST, 'probe': 'headers-root',
                                                      'probe_target': {'base': f'https://{HOST}'}}})
        self.assertEqual((found['status'], found['summary']), ('failed', 'the host gave no answer to the probe'))
