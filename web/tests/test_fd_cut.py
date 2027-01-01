"""Final review B3: a pass that reached the host for a part of its run only, and the sentence of a fixed finding on the host page."""
from cvengine_scanner import parsers

from cveFeed import not_seen
from startScan.models import Vulnerability
from tests.test_fd_stays import LINE, B
from tests.test_final_stays import HOST, template


class CutOffTests(B):
    def test_a_host_that_stopped_answering_after_its_first_finding_ends_no_other_finding(self):
        """nuclei reports one finding, then the host stops answering (a firewall, a restart): every later request fails to connect. What the Sentinel says of it
        comes from the library itself."""
        errors = {HOST: ['dial tcp 192.0.2.10:443: connect: connection refused'] * 500}
        silent = set(parsers.unreached_targets([HOST], errors, set()))
        cut = set(parsers.unreached_targets([HOST], errors, {HOST}))
        print('FD-CUT unreached without a finding', silent, 'with one', cut, flush=True)
        self.assertEqual(silent, {HOST}, 'control')
        real = self.found(template(), severity=4)
        scan = self.next_scan()
        # the library function is the one this server pins, which cannot name such a host: an older Sentinel, so nothing says that the host answered throughout
        self.deep(scan, [{**LINE, 'template-id': 'first-one', 'matched-at': 'https://www.example.com/a'}], unreached=cut, answered=set())
        self.next_scan()
        shown = Vulnerability.objects.filter(scan_history__gt=scan.pk).values_list('template_id', flat=True)
        self.assertFalse(real.tags.filter(name=not_seen.TAG).exists(), list(shown))
