"""The sweep over every stored copy of a vendor's own name (cveFeed.httpsys.close_vendor_candidates, run by reconcile_invalid_correlations).

An open HTTP.sys, Windows release or .NET Framework patch level candidate on a name a vendor's own service answers for (hosting.vendor_front)
is closed on every stored copy of that name. The re-correlation reaches only the rows of the current scans, so a copy a later scan replaced
kept its candidate open. The sweep closes it, leaves a remediation a person set alone, and a second pass closes nothing. The hosts are
fixtures: example.test names, documentation addresses, and 52.96.10.10 for an address in Microsoft 365's published range.
"""
from django.test import TestCase

from cveFeed import hosting, httpsys, tasks
from cveFeed.models import CVEMatch
from tests.test_httpsys import cve as bleed
from tests.test_httpsys_vendor_fronts import EXCHANGE_ONLINE, Fronts

DASHES = ('\u2014', '\u2013', '-' * 2)  # em dash, en dash, double hyphen


class VendorSweepTests(Fronts, TestCase):
    def candidate(self, sub, row, product='Windows HTTP.sys', source='windows', verdict='uncertain', status='open', **extra):
        return CVEMatch.objects.create(
            cve_entry=row, subdomain=sub, source=source, matched_product=product, confidence=0.4, matched_version='', version_in_range=None,
            ai_verdict=verdict, ai_reason=('Assessed from a matching finding elsewhere' if verdict == 'uncertain' else ''),
            remediation_status=status, evidence={'limit': 'httpsys', 'windows_patch_unknown': True, 'patch_level_unknown': True}, **extra)

    def test_a_copy_a_later_scan_replaced_is_closed_as_well(self):
        row = bleed()
        _old_scan, old = self.host(address=EXCHANGE_ONLINE)
        _new_scan, new = self.host(address=EXCHANGE_ONLINE)
        self.assertEqual(hosting.vendor_front(old)[0], 'Microsoft 365')
        on_old = self.candidate(old, row)
        on_new = self.candidate(new, row, product='Windows Server 2019')
        result = httpsys.close_vendor_candidates()
        self.assertEqual(result['closed'], 2)
        self.assertEqual(sorted(result['hosts']), sorted([old.pk, new.pk]))
        for match in (on_old, on_new):
            match.refresh_from_db()
            self.assertEqual(match.ai_verdict, 'not_affected')
            self.assertEqual(match.confidence, 0.0)
            self.assertTrue(match.ai_reason.startswith('Closed automatically:'), match.ai_reason)
            self.assertIn("Microsoft 365's own service", match.ai_reason)
            self.assertEqual(match.remediation_status, 'open')  # the stored state of a closure: the verdict takes it off every list

    def test_a_second_pass_closes_nothing(self):
        row = bleed()
        _scan, sub = self.host(address=EXCHANGE_ONLINE)
        self.candidate(sub, row)
        self.assertEqual(httpsys.close_vendor_candidates()['closed'], 1)
        self.assertEqual(httpsys.close_vendor_candidates(), {'closed': 0, 'hosts': []})

    def test_a_runtime_patch_level_candidate_on_the_vendor_name_closes_too(self):
        row = bleed()
        _scan, sub = self.host(address=EXCHANGE_ONLINE)
        match = self.candidate(sub, row, product='ASP.NET', source='runtime')
        self.assertEqual(httpsys.close_vendor_candidates()['closed'], 1)
        match.refresh_from_db()
        self.assertEqual(match.ai_verdict, 'not_affected')

    def test_a_match_a_person_worked_is_left_alone(self):
        row = bleed()
        _scan, sub = self.host(address=EXCHANGE_ONLINE)
        worked = self.candidate(sub, row, verdict='', status='false_positive')
        self.assertEqual(httpsys.close_vendor_candidates(), {'closed': 0, 'hosts': []})
        worked.refresh_from_db()
        self.assertEqual((worked.remediation_status, worked.ai_verdict), ('false_positive', ''))

    def test_a_companys_own_host_keeps_its_candidate(self):
        row = bleed()
        _scan, sub = self.host(name='web.example.test', address='203.0.113.60')
        self.assertEqual(hosting.vendor_front(sub), ('', ''))
        match = self.candidate(sub, row)
        self.assertEqual(httpsys.close_vendor_candidates(), {'closed': 0, 'hosts': []})
        match.refresh_from_db()
        self.assertEqual(match.ai_verdict, 'uncertain')

    def test_the_closing_note_names_the_vendor_and_uses_no_dash(self):
        row = bleed()
        _scan, sub = self.host(address=EXCHANGE_ONLINE)
        match = self.candidate(sub, row)
        httpsys.close_vendor_candidates()
        match.refresh_from_db()
        self.assertIn('Microsoft 365', match.ai_reason)
        self.assertFalse(any(dash in match.ai_reason for dash in DASHES), match.ai_reason)

    def test_the_reconcile_task_runs_the_sweep(self):
        row = bleed()
        _scan, sub = self.host(address=EXCHANGE_ONLINE)
        match = self.candidate(sub, row)
        tasks.reconcile_invalid_correlations(limit=1)
        match.refresh_from_db()
        self.assertEqual(match.ai_verdict, 'not_affected')
        self.assertTrue(match.ai_reason.startswith('Closed automatically:'))
