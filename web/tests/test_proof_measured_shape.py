"""The known exploited matches of the measured customer that carried no version (155 of 229 on 2026-12-30), after a validation read one.

The number of matches is the measured one. Which ranges their CVEs name was not measured: the five cases below share the 155 evenly. A match is ruled out by a
fixed version, named as affected by a version inside any range of its CVE, and otherwise says plainly what is not known. None of them says the host hides a
version that was read."""
from collections import Counter

from django.utils import timezone

from cveFeed import proof
from cveFeed.models import CVEEntry, CVEMatch
from tests.test_proof_path import Base

NGINX = {'product': 'nginx', 'vendor': 'nginx'}
FIRST, SECOND = {'introduced': '1.0.0', 'fixed': '1.26.0'}, {'introduced': '1.27.0', 'fixed': '1.27.3'}
CASES = (  # the affected entries of the CVE, the version that was read, what the page has to say
    ([{**NGINX, 'ranges': [FIRST]}], '1.20.1', 'affected'),
    ([{**NGINX, 'ranges': [FIRST]}], '1.27.1', 'ruled out'),
    ([{**NGINX, 'ranges': [FIRST, SECOND]}], '1.27.1', 'affected'),
    ([{**NGINX}], '1.20.1', 'no range'),
    ([{**NGINX, 'ranges': [{'introduced': '1.20.0', 'fixed': '1.20.4'}]}], '1.20', 'cannot be placed'),
)


class MeasuredShape(Base):
    def said(self, found):
        if found['state'] == proof.RULED_OUT:
            return 'ruled out'
        self.assertIn(found['state'], (proof.NEEDS_FACT, proof.NOT_FROM_OUTSIDE), found['summary'])
        for words, name in (('hides', 'says hidden'), ('is inside the affected range', 'affected'), ('names no affected range', 'no range'), ('cannot place that version', 'cannot be placed')):
            if words in found['summary']:
                return name
        return found['summary']

    def test_every_match_with_a_read_version_is_judged_by_it(self):
        matches = []
        for n in range(155):
            affected, version, _want = CASES[n % len(CASES)]
            cve = CVEEntry.objects.create(cve_id=f'CVE-2099-{7300 + n}', cvss=9.8, kev=True, affected=affected, published_at=timezone.now())
            address = f'192.0.2.{n + 1}'
            m = self.match(self.host(f'm{n}.example.com', '', address), cve=cve, version='', in_range=None)
            CVEMatch.objects.filter(pk=m.pk).update(source='product', evidence={'source': 'port', 'ip': address, 'port': 443, 'seen_source': 'port', 'raw_version': '', 'product_unversioned': True})
            row = self.track(m)[0]
            row.validation_steps = [{'kind': 'nmap_sv', 'target': f'{address}:443', 'result': 'observed', 'ran_at': timezone.now().isoformat(),
                                     'summary': f'nmap reports nginx {version} (method probed)'}]
            row.save()
            matches.append(m)
        if hasattr(proof, 'judge_readings'):  # the release before had none: the same test counts what it said
            proof.judge_readings(project_id=self.project.pk)
        got = Counter(self.said(self.decide(m)) for m in matches)
        print('MEASURED-SHAPE', dict(got), flush=True)
        self.assertEqual(got, Counter(CASES[n % len(CASES)][2] for n in range(155)))
