"""Final review B: what the update does to a stored record of a JavaScript library finding, whose lookup key changed its digest on purpose ("a one time cost")."""
import hashlib
import json
from unittest import mock

from django.utils import timezone

from cveFeed import threat, triage
from cveFeed.models import CVEMatch, Triage
from startScan.models import ScanHistory, Subdomain
from tests.test_ai_asked_once import Lab

EVIDENCE = {'version_source': 'body', 'script_url': '/static/jquery.js', 'version_confidence': 0.9}


def old_key(library):
    return hashlib.sha1(json.dumps(library, sort_keys=True).encode()).hexdigest()[:16]


class LibraryRecordTests(Lab):
    def before_the_update(self):
        with mock.patch.object(triage, 'library_key', old_key):
            match = self.finding(evidence=EVIDENCE)
            CVEMatch.objects.filter(pk=match.pk).update(ai_verdict='not_affected', ai_reason='the site loads a patched copy')
            Triage.objects.filter(match=match).update(status='triaged', classification='not_applicable', reason='patched copy', validation_status='clean',
                                                      validation_steps=[{'kind': 'script_read', 'result': 'no_match'}], validated_at=timezone.now(),
                                                      heat_override=threat.ICE if hasattr(threat, 'ICE') else 'ice', heat_override_reason='set by a person', retest_state='verified_fixed')
            triage.track(triage.with_cves(list(CVEMatch.objects.filter(pk=match.pk).select_related('subdomain__target_domain', 'cve_entry'))))
        row = Triage.objects.get(match=match)
        self.assertEqual((row.classification, row.validation_status), ('not_applicable', 'clean'), 'control: the old key keeps it')
        return match

    def test_the_same_match_keeps_its_record(self):
        match = self.before_the_update()
        triage.track(triage.with_cves(list(CVEMatch.objects.filter(pk=match.pk).select_related('subdomain__target_domain', 'cve_entry'))))
        row = Triage.objects.get(match=match)
        self.assertEqual((row.classification, row.validation_status, CVEMatch.objects.get(pk=match.pk).ai_verdict), ('not_applicable', 'clean', 'not_affected'))

    def rescanned(self, patched):
        self.before_the_update()
        self.scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        again = Subdomain.objects.create(name='www.example.com', target_domain=self.domain, scan_history=self.scan, discovered_date=timezone.now())
        again.ip_addresses.add(self.sub.ip_addresses.get())
        copy = self.match(again, evidence=EVIDENCE)
        loaded = triage.with_cves(list(CVEMatch.objects.filter(pk=copy.pk).select_related('subdomain__target_domain', 'cve_entry')))
        if patched:
            with mock.patch.object(triage, 'library_key', old_key):
                triage.track(loaded)
        else:
            triage.track(loaded)
        row = Triage.objects.get(match=copy)
        return row.heat_override, row.heat_override_reason, row.classification, row.validation_status

    def test_control_a_rescan_under_the_old_key_inherits(self):
        self.assertEqual(self.rescanned(True), ('ice', 'set by a person', 'not_applicable', 'clean'))

    def test_the_first_scan_after_the_update_keeps_the_heat_a_person_set(self):
        self.assertEqual(self.rescanned(False), ('ice', 'set by a person', 'not_applicable', 'clean'))
