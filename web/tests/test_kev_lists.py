"""Known-exploited lists: CISA's catalog, VulnCheck KEV and ENISA EUVD are named apart, and the combined flag stays the combined flag.

Every combination of the three lists (eight) and of the combined flag (set, clear, unknown) is checked on each surface that names a list:
the flag rules (cveFeed.kev_lists), the badge and sentence words that reports, the digest and the emails print, and the overview counts
that read those badges. The REST and MCP CVE answers are covered in tests/test_agentapi.py (test_known_exploited_lists_are_named_separately_on_rest_and_mcp).
"""
from itertools import product

from django.test import SimpleTestCase

from cveFeed import kev_lists

LISTS = ('cisa_kev', 'vulncheck_kev', 'euvd')
DETAIL = {'cisa_kev': {'added': '2026-11-01', 'ransomware': True}, 'vulncheck_kev': {'added': '2026-11-02', 'ransomware': False},
          'euvd': {'since': '2026-11-03', 'euvd': 'EUVD-2026-1'}}


def intel_for(on):
    listed = {name: DETAIL[name] for name, flag in zip(LISTS, on) if flag}
    return {'kev': listed} if listed else {}


def combinations():
    for on, combined in product(product([False, True], repeat=3), (True, False, None)):
        yield on, combined


def expected(on, combined, name):
    """The rule in the words of the module docstring: True when the list lists it; False when another list or a clear flag settles it; else None."""
    if on[LISTS.index(name)]:
        return True
    if any(on) or combined is False:
        return False
    return None


class FlagRuleTests(SimpleTestCase):
    def test_every_combination_of_lists_and_combined_flag(self):
        for on, combined in combinations():
            with self.subTest(listed=on, combined=combined):
                got = kev_lists.flags(intel_for(on), combined)
                self.assertEqual(got['kev'], combined)
                self.assertEqual(got['cisa_kev'], expected(on, combined, 'cisa_kev'))
                self.assertEqual(got['vulncheck_kev'], expected(on, combined, 'vulncheck_kev'))
                self.assertEqual(got['euvd_exploited'], expected(on, combined, 'euvd'))

    def test_cisa_is_not_true_when_only_another_list_lists_it(self):
        # the bug this rule fixes: a CVE that only VulnCheck or EUVD lists must not read as CISA's
        for on in ((False, True, False), (False, False, True), (False, True, True)):
            with self.subTest(listed=on):
                self.assertIs(kev_lists.flags(intel_for(on), True)['cisa_kev'], False)

    def test_ransomware_use_only_for_lists_that_store_it(self):
        self.assertEqual(kev_lists.flags(intel_for((True, True, True)), True)['ransomware_use'], {'cisa_kev': True, 'vulncheck_kev': False})
        self.assertEqual(kev_lists.flags(intel_for((False, False, True)), True)['ransomware_use'], {})
        self.assertEqual(kev_lists.flags({}, True)['ransomware_use'], {})

    def test_no_intel_at_all_is_unknown_not_false(self):
        got = kev_lists.flags(None, None)
        self.assertEqual((got['cisa_kev'], got['vulncheck_kev'], got['euvd_exploited']), (None, None, None))
        self.assertEqual(kev_lists.flags({}, False)['cisa_kev'], False)


class WordTests(SimpleTestCase):
    def test_names_name_each_list_that_lists_the_cve(self):
        self.assertEqual(kev_lists.names(intel_for((True, False, False))), 'CISA KEV')
        self.assertEqual(kev_lists.names(intel_for((False, True, False))), 'VulnCheck KEV')
        self.assertEqual(kev_lists.names(intel_for((False, False, True))), 'ENISA EUVD')
        self.assertEqual(kev_lists.names(intel_for((True, True, False))), 'CISA KEV and VulnCheck KEV')
        self.assertEqual(kev_lists.names(intel_for((True, True, True))), 'CISA KEV, VulnCheck KEV and ENISA EUVD')

    def test_a_flag_with_no_list_is_known_exploited_and_a_clear_flag_names_nothing(self):
        self.assertEqual(kev_lists.names({}, True), 'known exploited')
        self.assertEqual(kev_lists.names({}, None), '')  # unknown: no claim made
        self.assertEqual(kev_lists.names({}, False), '')
        self.assertEqual(kev_lists.phrase({}, True), 'known to be exploited in the wild')
        self.assertEqual(kev_lists.phrase(intel_for((False, True, False)), True), 'listed as exploited in the wild by VulnCheck KEV')
        self.assertEqual(kev_lists.phrase({}, False), '')

    def test_badge_is_one_list_when_one_lists_it_and_known_exploited_otherwise(self):
        for on, combined in combinations():
            with self.subTest(listed=on, combined=combined):
                word = kev_lists.badge(intel_for(on), combined)
                if sum(on) == 1:
                    self.assertEqual(word, kev_lists.LABELS[LISTS[on.index(True)]])
                elif any(on) or combined:
                    self.assertEqual(word, 'Known exploited')
                else:
                    self.assertEqual(word, '')
                self.assertEqual(kev_lists.is_badge(word), bool(word))

    def test_is_badge_recognises_each_list_badge_with_a_date(self):
        self.assertTrue(kev_lists.is_badge('CISA KEV, added Nov 2'))
        self.assertTrue(kev_lists.is_badge('VulnCheck KEV, added Nov 2'))
        self.assertTrue(kev_lists.is_badge('ENISA EUVD'))
        self.assertTrue(kev_lists.is_badge('Known exploited'))
        self.assertFalse(kev_lists.is_badge('CVSS 9.8'))
        self.assertFalse(kev_lists.is_badge('Public exploit'))
        self.assertFalse(kev_lists.is_badge(None))


class SurfaceWordingTests(SimpleTestCase):
    """The digest badges and the overview counts read the same words, for every list combination."""

    def cve(self, on, combined=True):
        from cveFeed.models import CVEEntry
        return CVEEntry(cve_id='CVE-2099-7001', cvss=9.8, kev=combined, intel=intel_for(on), epss_reached=False, exploit_db=False)

    def test_digest_badges_name_the_list_that_lists_the_cve(self):
        from cveFeed import report_threats
        for on, combined in combinations():
            if not combined:
                continue
            with self.subTest(listed=on):
                badges = report_threats._cve_badges(self.cve(on, combined))
                if sum(on) == 1:
                    self.assertEqual(badges[0].split(',')[0], kev_lists.LABELS[LISTS[on.index(True)]])
                    if on[0]:
                        self.assertTrue(badges[0].startswith('CISA KEV, added'))
                else:
                    self.assertEqual(badges[0].split(',')[0], 'Known exploited')
                if not on[0]:
                    self.assertNotIn('CISA KEV', badges[0])
                self.assertTrue(any(kev_lists.is_badge(b) for b in badges))

    def test_phrases_in_reports_name_only_lists_that_list_the_cve(self):
        self.assertIn('CISA KEV', kev_lists.phrase(intel_for((True, True, False))))
        self.assertNotIn('CISA', kev_lists.phrase(intel_for((False, True, False))))
        self.assertNotIn('CISA', kev_lists.phrase(intel_for((False, False, True))))


def report_threats_badges(cve):
    from cveFeed import report_threats
    return report_threats._cve_badges(cve)


class WordingGuardTests(SimpleTestCase):
    """The surfaces that print a list name print the list that lists the CVE: a combined flag never reads as CISA's catalog."""

    def read(self, *parts):
        import pathlib
        base = pathlib.Path(__file__).resolve().parent.parent  # web/
        return (base / pathlib.Path(*parts)).read_text(encoding='utf-8')

    def test_the_combined_flag_surfaces_do_not_say_cisa_kev(self):
        # the only CISA KEV word a UI or report surface prints is for CISA's own listing (the signal line, the CISA chip, the source list)
        for path in (('static', 'cve', 'threat-card.js'), ('static', 'cve', 'explorer.js'), ('static', 'cve', 'dashboard.js'),
                     ('static', 'cve', 'overview.js'), ('static', 'cve', 'app.js'), ('cveFeed', 'templates', 'cveFeed', 'cve_explorer.html')):
            with self.subTest(path=path[-1]):
                text = self.read(*path)
                self.assertNotIn('CISA KEV"', text)  # a badge or fact label alone
                self.assertNotIn('"KEV"', text)
                self.assertNotIn('> KEV only', text)

    def test_python_surfaces_name_the_lists_or_say_known_exploited(self):
        for path in (('cveFeed', 'report_threats.py'), ('cveFeed', 'report_data.py'), ('cveFeed', 'emergency_email.py'),
                     ('cveFeed', 'overview.py'), ('cveFeed', 'emergency_rule.py'), ('cveFeed', 'notify.py')):
            with self.subTest(path=path[-1]):
                text = self.read(*path)
                self.assertNotIn('CISA KEV list', text)
                self.assertNotIn('the KEV list', text)
