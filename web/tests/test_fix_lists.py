"""One field that lists the fixed release of several release lines (cveFeed.fix_lists): CVE-2026-63077 and CVE-2026-136858 (JetBrains TeamCity, known
exploited) wrote ``lessThan: "2026.1.3, 2025.11.7"``, and only the oldest fix was kept, so TeamCity 2026.1.2 read "not affected". The records are the real
ones of the CVE List (only the fields the code reads were kept); every expected answer is the vendor's text read by the rule in the module's docstring."""
import re
import time
from datetime import timedelta
from io import StringIO
from types import SimpleNamespace
from unittest import mock

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase
from django.utils import timezone

from cveFeed import confirm_guide, correlation, edge_builds, fix_lists, intel, match_policy, proof, tasks, upgrade_backfills, version_spans, wp_correlation
from cveFeed import cve_decision as cd
from cveFeed.correlation import parse_version, prepared_ranges, range_verdict
from cveFeed.models import CVEEntry, CVEMatch, MatchVerdict
from tests.test_cve_decision import DecisionBase


def record(cve_id, vendor, product, *versions, assigner='JetBrains', text=''):
    """A CVE List V5 record with one affected product; ``versions`` are ``(version, lessThan)``."""
    return {'cveMetadata': {'cveId': cve_id, 'state': 'PUBLISHED', 'assignerShortName': assigner, 'datePublished': '2026-10-22T21:34:58.164Z'},
            'containers': {'cna': {'descriptions': [{'lang': 'en', 'value': text}], 'affected': [
                {'vendor': vendor, 'product': product, 'defaultStatus': 'unaffected',
                 'versions': [{'version': v, 'status': 'affected', 'lessThan': upper, 'versionType': 'semver'} for v, upper in versions]}]}}}


TEAMCITY = record('CVE-2026-63077', 'JetBrains', 'TeamCity', ('0', '2026.1.3, 2025.11.7'),
                  text='In JetBrains TeamCity before 2026.1.3, 2025.11.7 unauthenticated remote code execution was possible via the agent polling protocol')
TEAMCITY_3 = record('CVE-2026-136858', 'JetBrains', 'TeamCity', ('0', '2026.3, 2026.2.3, 2026.1.7'),
                    text='In JetBrains TeamCity before 2026.3, 2026.2.3, 2026.1.7 authentication bypass during agent registration allowed takeover')
PANOS = record('CVE-2026-0257', 'Palo Alto Networks', 'PAN-OS', ('12.1.0', '12.1.7, 12.1.4-h6'), ('11.2.0', '11.2.12, 11.2.10-h7, 11.2.7-h14, 11.2.4-h17'),
               ('11.1.0', '11.1.15, 11.1.13-h5, 11.1.10-h25, 11.1.7-h6, 11.1.6-h32, 11.1.4-h33'), assigner='palo_alto')
SHORT = {'CVE-2026-63077': [{'type': 'SEMVER', 'fixed': '2025.11.7'}], 'CVE-2026-136858': [{'type': 'SEMVER', 'fixed': '2026.1.7'}]}  # what was stored before


def affected(doc):
    return intel.entry_from_cve5(doc, {})['affected']


def ranges(upper, start='0'):
    return intel._ranges({'versions': [{'version': start, 'status': 'affected', 'lessThan': upper, 'versionType': 'custom'}]})


def answers(rngs, versions):
    return {v: range_verdict(parse_version(v), rngs)[0] for v in versions}


class TheRule(SimpleTestCase):
    def check(self, upper, expected, start='0'):
        self.assertEqual(answers(ranges(upper, start), expected), expected)

    def test_teamcity_two_lines(self):
        expected = {'2024.12.3': True, '2025.11.6': True, '2025.11.7': False, '2025.11.9': False, '2025.12': None, '2025.12.1': None, '2026.1': True, '2026.1.2': True,
                    '2026.1.3': False, '2026.1.5': False, '2026.2': False, '2027.1': False}
        self.assertEqual(answers(affected(TEAMCITY)[0]['ranges'], expected), expected)

    def test_teamcity_three_lines(self):
        expected = {'2025.11.9': True, '2026.1.5': True, '2026.1.7': False, '2026.1.9': False, '2026.2': True, '2026.2.1': True, '2026.2.3': False, '2026.2.4': False,
                    '2026.3': False, '2026.3.1': False}
        self.assertEqual(answers(affected(TEAMCITY_3)[0]['ranges'], expected), expected)

    def test_a_line_the_list_does_not_name_is_not_known(self):
        self.check('3.12.3, 3.15.0', {'3.11.9': True, '3.12.2': True, '3.12.4': False, '3.13.0': None, '3.14.1': None, '3.15.0': False, '3.16': False, '4.0': False})
        self.check('2026.1.7, 2026.3', {'2026.1.9': False, '2026.2.1': None, '2026.3': False})

    def test_lines_that_are_majors_cost_certainty_and_never_clear(self):
        # Node's lines are its majors: 20.5.0 is below the only fix of 20, 18.20.0 may be a later release of 18 or a line with no fix, 19 got none
        self.check('18.19.1, 20.11.1, 21.6.2', {'16.20.0': True, '18.19.0': True, '18.19.2': False, '18.20.0': None, '19.9.0': None, '20.5.0': True, '20.11.1': False,
                                                '21.6.1': True, '21.6.2': False, '22.0.0': False})
        # systemd's releases have two numbers, so its lines are the first one
        self.check('262, 261.2, 260.4, 259.8, 258.10', {'257.9': True, '258.11': False, '259.7': True, '260.4': False, '260.12': False, '261': True, '261.1': True,
                                                        '261.3': False, '262~rc1': None, '262': False})

    def test_hotfixes_speak_for_the_release_they_patch(self):
        expected = {'12.1.2': True, '12.1.4-h5': True, '12.1.4-h6': False, '12.1.4-h8': False, '12.1.5': None, '12.1.6': None, '12.1.7': False, '12.1.8': False,
                    '11.1.4-h32': True, '11.1.4-h33': False, '11.1.5': None, '11.1.6': True, '11.1.6-h32': False, '11.1.12': None, '11.1.13-h4': True, '11.1.14': None,
                    '11.1.15': False, '11.2.11': None, '11.2.10-h6': True}
        self.assertEqual(answers(affected(PANOS)[0]['ranges'], expected), expected)
        self.check('9.8P19, 9.9.1P16, 9.13.1', {'9.8P18': True, '9.8P20': False, '9.9.1P15': True, '9.9.1P17': False, '9.10.1P3': None, '9.13.1': False})

    def test_two_fixes_on_one_line_settle_only_what_is_outside_both(self):
        self.check('0.8.5,0.9.4,0.10.0,0.10.1', {'0.8.4': True, '0.9.3': True, '0.9.5': False, '0.10.0': False, '0.10.1': False})
        self.check('9.1.2312.110, 9.1.2312.200', {'9.1.2312.109': True, '9.1.2312.150': None, '9.1.2312.200': False}, start='9.1.2312')

    def test_the_order_and_the_way_it_is_written_change_nothing(self):
        wanted = ranges('2026.1.3, 2025.11.7')
        for text in ('2025.11.7, 2026.1.3', '2026.1.3,2025.11.7', ' 2026.1.3 ,  2025.11.7 ', '2026.1.3 and 2025.11.7', '2026.1.3, and 2025.11.7', '2026.1.3; 2025.11.7',
                     '2026.1.3 or 2025.11.7', '2026.1.3 2025.11.7, 2025.11.7', 'v2026.1.3, v2025.11.7'):
            self.assertEqual(ranges(text), wanted, text)
        three = ranges('2026.3, 2026.2.3, 2026.1.7')
        for text in ('2026.1.7, 2026.3, 2026.2.3', '2026.2.3, 2026.1.7 and 2026.3', '2026.1.7 2026.2.3, 2026.3'):
            self.assertEqual(ranges(text), three, text)

    def test_a_slash_clears_only_from_the_newest_version_on(self):
        # the real slash lists: a BIOS and its controller (CVE-2025-10237), releases the text calls affected (CVE-2021-21527), two products (CVE-2020-29508)
        self.check('1.39 / 1.15', {'1.10': True, '1.15': True, '1.38': True, '1.39': False, '1.40': False})
        self.check('9.0.0 / 9.1.0 / 9.2.0', {'8.2.2': True, '9.0.0': True, '9.1.0': True, '9.2.0': False})
        self.check('4.1.5 / 4.6', {'4.1.4': True, '4.1.5': True, '4.5.2': True, '4.6': False})
        self.assertEqual(ranges('1.39 / 1.15'), [{'type': 'SEMVER', 'fixed': '1.39'}])
        self.assertEqual(ranges('6.7.3954 / 14.3.1299', start='SaaS'), [])

    def test_one_fix_only_is_read_as_before(self):
        self.assertEqual(ranges('2025.11.7'), [{'type': 'SEMVER', 'fixed': '2025.11.7'}])
        self.assertEqual(ranges('2025.11.7, 2025.11.7'), [{'type': 'SEMVER', 'fixed': '2025.11.7'}])
        self.assertEqual(ranges('10.3 HF1 (10.3.0.105)'), [{'type': 'SEMVER', 'fixed': '10.3.0.105'}])
        self.assertEqual(ranges('9.18.0 and below'), [{'type': 'SEMVER', 'lastAffected': '9.18.0'}])

    def test_a_list_that_cannot_be_read_says_nothing(self):
        for text in ('2026.1.3, the build of May', '1.4.83, when using mod_cgi', '6.15.06 except 6.10.10, and 6.13.07', 'October 22, 2014', '2,24.1', '9,.2', '1,06', '4.3,0',
                     '3.9 Mac, 3.7 Win', 'ER8411 1.3.3, ER605 2.3.1', '8.2.x, 9.0.0.x', '5.3.39, 6.0+', '5.5.7,develop', '2.45.2, revision 8539', '2026.1.3,', ', ,',
                     '2.0 beta and 3.0 beta', '1:9.2p1-2+deb12u3, 9.3', ', '.join(f'{n}.1' for n in range(1, 40))):
            self.assertEqual(ranges(text), [], text)
            self.assertIsNone(range_verdict(parse_version('1.0'), ranges(text))[0], text)

    def test_a_long_text_is_read_in_no_time(self):
        for text in ('0.0, 0.0' + '00 0.0' * 5000 + ' x', '1.0 and ' * 5000, '1.0 / ' * 5000, '1 ' * 5000 + ',', '1.0' + ' ' * 5000 + 'x, 2.0'):
            began = time.monotonic()
            self.assertEqual(ranges(text), [])
            self.assertLess(time.monotonic() - began, 2)

    def test_a_start_bounds_the_list(self):
        self.check('2026.1.3, 2025.11.7', {'2025.9': False, '2025.10': True, '2025.11.6': True, '2026.1.2': True, '2025.12': None}, start='2025.10')
        # systemd-machined: the flaw began in 259 and the record still names the fix of 258: what the list says of 258 is not settled by the start
        self.check('262, 261.2, 260.4, 259.8, 258.10', {'257': None, '258.9': None, '258.11': False, '259.7': True, '259.8': False, '261.1': True, '262': False}, start='259')
        self.assertEqual(ranges('2.0.5, 3.1.2', start='2.0.7'), [])  # a start past the fix of its own line: the record contradicts itself
        self.assertEqual(ranges('2.0, 3.0', start='2.0'), [])
        self.assertEqual(ranges('7.17.23, 8.14.2', start='7.17.0, 8.0.0'), [])  # two starts: which belongs to which fix is not said

    def test_several_last_affected_releases_are_no_single_bound(self):
        entry = {'versions': [{'version': '0', 'status': 'affected', 'lessThanOrEqual': '5.4.3 and 6.1.2'}]}
        self.assertEqual(intel._ranges(entry), [])  # read as "up to 5.4.3" it called 6.1.0 not affected
        self.assertEqual(intel.normalize_feed_ranges([{'product': 'X', 'ranges': [{'introduced': '0', 'lastAffected': '5.4.3 and 6.1.2'}]}])[0]['ranges'], [])

    def test_the_answer_never_clears_what_the_list_does_not(self):
        """Every version of a wide grid, against a reading of the same lists by hand-written lines: "not affected" only from a fix of its own narrowest line on, or
        from the newest fix on."""
        for upper in ('2026.1.3, 2025.11.7', '2026.3, 2026.2.3, 2026.1.7', '3.12.3, 3.15.0', '18.19.1, 20.11.1, 21.6.2', '1.39.13, 1.42.7, 1.43.2, 1.44.0', '0.76.4, 0.75.9'):
            fixes = [tuple(map(int, f.split('.'))) for f in upper.split(', ')]
            padded = [(f + (0, 0))[:3] for f in fixes]
            rngs = ranges(upper)
            for major in sorted({f[0] + d for f in fixes for d in (-1, 0, 1)}):
                for minor in range(0, 46):
                    for patch in (0, 1, 2, 3, 6, 7, 8, 13, 14):
                        v = (major, minor, patch)
                        got = range_verdict(v, rngs)[0]
                        cleared = v >= max(padded) or any(v[:2] == f[:2] and v >= f for f in padded)
                        self.assertEqual(got is False, cleared, (upper, v, got))
                        if v < min(padded) or (not cleared and any(v[:2] == f[:2] for f in padded)):
                            self.assertIs(got, True, (upper, v))


class JuniperKeepsItsReading(SimpleTestCase):
    def test_service_releases(self):
        self.assertEqual(ranges('22.3R2-S2, 22.3R3-S1', start='22.3'), [{'type': 'SEMVER', 'introduced': '22.3', 'fixed': '22.3R2-S2'},
                                                                       {'type': 'SEMVER', 'introduced': '22.3R3', 'fixed': '22.3R3-S1'}])
        self.assertEqual(ranges('22.4R2-S1, 22.4R3', start='22.4'), [{'type': 'SEMVER', 'introduced': '22.4', 'fixed': '22.4R2-S1'}])


class TheFeed(SimpleTestCase):
    def test_a_list_cve_now_passes_on_is_read_the_same(self):
        feed = [{'vendor': 'JetBrains', 'product': 'TeamCity', 'ranges': [{'introduced': '0', 'fixed': '2026.1.3, 2025.11.7'}]}]
        expected = {'2025.11.6': True, '2025.11.8': False, '2025.12': None, '2026.1.2': True, '2026.1.3': False}
        once = intel.normalize_feed_ranges(feed)
        self.assertEqual(answers(once[0]['ranges'], expected), expected)
        self.assertEqual(intel.normalize_feed_ranges(once), once)  # a second pass changes nothing
        self.assertEqual(correlation.clean_affected(once)[0]['ranges'], once[0]['ranges'])

    def test_an_empty_block_keeps_the_ranges_of_the_record(self):
        stored = affected(TEAMCITY)
        self.assertEqual(intel.keep_published_ranges([{'vendor': 'JetBrains', 'product': 'TeamCity', 'ranges': []}], stored)[0]['ranges'], stored[0]['ranges'])


class EveryReaderAgrees(SimpleTestCase):
    def setUp(self):
        self.item = affected(TEAMCITY_3)[0]

    def span(self, text):
        return version_spans.verdict(version_spans.parse(text), self.item)[0]

    def test_a_version_read_as_a_range(self):
        self.item = affected(TEAMCITY)[0]
        self.assertEqual({t: self.span(t) for t in ('2025.10.x', '2025.11.x', '2025.12.x', '2026.1.x', '2026.2.x', '2025.11.7 or later', '2026.1.3 or later',
                                                    '2025.11.7 - 2025.11.9', '2025.11.8 - 2025.12.1')},
                         {'2025.10.x': True, '2025.11.x': None, '2025.12.x': None, '2026.1.x': None, '2026.2.x': False, '2025.11.7 or later': None, '2026.1.3 or later': False,
                          '2025.11.7 - 2025.11.9': False, '2025.11.8 - 2025.12.1': None})

    def test_an_edge_appliance_read_as_a_range(self):
        rngs = affected(PANOS)[0]['ranges']

        def reach(low, high):
            return edge_builds.overlap([{'introduced': low, 'lastAffected': high}], rngs)
        self.assertIs(reach('12.1.5', '12.1.6'), True)  # on no listed line: it can be an affected release
        self.assertIs(reach('12.1.4-h6', '12.1.8'), True)
        self.assertIs(reach('12.1.7', '12.1.9'), False)
        self.assertFalse(edge_builds.inside([{'introduced': '12.1.5', 'lastAffected': '12.1.6'}], rngs))

    def match(self, version, product='TeamCity'):
        result, rng, _ = range_verdict(parse_version(version), self.item['ranges'])
        open_fix = (rng or {}).get('open_fix')
        return SimpleNamespace(evidence={'affected_index': 0, 'range': {} if open_fix else rng or {}, 'raw_version': version, **({'open_fix': open_fix} if open_fix else {})},
                               cve_entry=SimpleNamespace(affected=[self.item]), matched_product=product, matched_version=version)

    def test_the_fix_text_names_every_listed_release(self):
        own, every = confirm_guide._ranges_of(self.match('2026.2.1'))
        self.assertEqual(own, {'introduced': '2026.2', 'fixed': '2026.2.3'})
        self.assertEqual(confirm_guide._upgrade('TeamCity', (own, every)), 'one of the fixed TeamCity releases the advisory lists (2026.1.7, 2026.2.3, 2026.3); the nearest is 2026.2.3')
        said = confirm_guide._verdict('TeamCity', '2026.2.1', (own, every), 'The page', '')
        self.assertEqual(sorted(said['fixed_releases']), ['2026.1.7', '2026.2.3', '2026.3'])
        self.assertIn('one of the fixed releases the advisory lists (2026.1.7, 2026.2.3, 2026.3)', said['not_affected'])
        self.assertIn('is not known', said['cant_tell'])

    def test_a_line_that_is_not_named_says_why_it_is_not_known(self):
        self.item = affected(TEAMCITY)[0]
        match = self.match('2025.12.1')
        self.assertEqual(match.evidence['open_fix'], {'fixes': ['2025.11.7', '2026.1.3']})
        text = match_policy.open_fix_reason(match.evidence)
        self.assertIn('2025.11.7, 2026.1.3', text)
        self.assertIn('2025.12.1, which is on none of those lines', text)
        self.assertNotIn('probably fixed', text)

    def test_no_reader_takes_the_list_apart(self):
        rngs = affected(TEAMCITY)[0]['ranges']
        self.assertEqual(prepared_ranges(rngs), rngs)
        self.assertFalse(correlation.fix_only_branch_list(rngs))
        joined = prepared_ranges([{'introduced': '2025.10'}, {'fixed': '2025.11.7', 'fixes': ['2025.11.7', '2026.1.3']}])
        self.assertEqual(joined, [{'introduced': '2025.10', 'fixed': '2025.11.7', 'fixes': ['2025.11.7', '2026.1.3']}])
        self.assertIsNone(range_verdict(parse_version('2025.12'), joined)[0])

    def test_stored_data_that_is_not_sound_never_clears(self):
        for fixes in ('2026.1.3', ['x'], [None], [['2026.1.3']], ['2026.1.3'] * 31, {'a': 1}):
            self.assertIsNone(range_verdict(parse_version('2026.1.2'), [{'fixed': '2025.11.7', 'fixes': fixes}])[0], fixes)
        self.assertEqual(fix_lists.verdict(parse_version('1.0'), []), None)
        feed = correlation.clean_affected([{'product': 'X', 'ranges': [{'fixed': '1.2', 'fixes': 'abc'}, {'fixed': '1.2', 'fixes': ['1.2', '2.3']}]}])
        self.assertEqual(feed[0]['ranges'], [{'fixed': '1.2'}, {'fixed': '1.2', 'fixes': ['1.2', '2.3']}])

    def test_a_plugin_on_a_line_that_is_not_named_is_kept_for_validation(self):
        item = intel.normalize_feed_ranges([{'product': 'Widget Box', 'package': 'widget-box', 'ranges': [{'introduced': '0', 'fixed': '3.15.0, 3.12.3'}]}])[0]
        cve = SimpleNamespace(id=1, affected=[item], kev=False)
        sub = SimpleNamespace(id=1, scan_history_id=1)

        def found(version):
            sighting = {'slug': 'widget-box', 'title': 'Widget Box', 'version': version, 'kind': 'wp-plugin'}
            return [(r['version_in_range'], r['evidence'].get('open_fix')) for r in wp_correlation.match_rows(sub, [sighting], {1: cve}, {'widgetbox': {1}})]
        self.assertEqual(found('3.12.1'), [(True, None)])
        self.assertEqual(found('3.13.0'), [(None, {'fixes': ['3.12.3', '3.15.0']})])
        self.assertEqual(found('3.12.4'), [])

    def test_builds_of_a_distribution_are_still_left_to_its_own_data(self):
        rngs = ranges('0:8.7p1-38.el9_4.4, 0:8.0p1-25.el8_10')
        self.assertTrue(rngs)
        self.assertEqual({r['type'] for r in rngs}, {'RPM'})
        self.assertIsNone(range_verdict(parse_version('8.7p1'), rngs)[0])


def changes(start, upper, *ats):
    return {'version': start, 'status': 'affected', 'versionType': 'custom', **({'lessThan': upper} if upper else {}), 'changes': [{'at': at, 'status': 'unaffected'} for at in ats]}


class FixesWrittenAsChanges(SimpleTestCase):
    """The same list as the ``changes`` of one entry. Read in order, the oldest fix ended the range for every release line."""

    def check(self, entry, expected):
        rngs = intel._ranges({'versions': [entry]})
        self.assertEqual(answers(rngs, expected), expected)

    def test_real_records(self):
        # CVE-2026-0300 (PAN-OS, known exploited), CVE-2025-23419 (nginx), CVE-2024-9180 (Vault: the newest fix is the upper bound), CVE-2025-4748 (Erlang/OTP)
        self.check(changes('12.1.0', '12.1.7', '12.1.7', '12.1.4-h5'), {'12.1.3': True, '12.1.4-h4': True, '12.1.4-h5': False, '12.1.5': None, '12.1.6': None, '12.1.7': False})
        self.check(changes('1.11.4', '*', '1.27.4', '1.26.3'), {'1.25.5': True, '1.26.2': True, '1.26.3': False, '1.27.0': True, '1.27.3': True, '1.27.4': False, '1.28.0': False})
        self.check(changes('0.10.4', '1.18.0', '1.17.7', '1.16.10', '1.15.16'), {'1.15.15': True, '1.15.16': False, '1.16.9': True, '1.16.11': False, '1.17.6': True, '1.17.7': False,
                                                                                '1.18.0': False, '0.10.3': False})
        self.check(changes('17.0', '*', '26.2.5.13', '27.3.4.1', '28.0.1'), {'26.2.5.12': True, '26.2.5.14': False, '27.3.4': True, '27.3.4.2': False, '28.0': True, '28.0.1': False})

    def test_what_the_record_means_in_order_is_read_in_order(self):
        one = changes('5.0', '6.0', '5.3.2')
        self.check(one, {'5.3.1': True, '5.3.2': False, '5.4.0': False})
        mixed = {**changes('2.0', '2.15.0', '2.3.1'), 'changes': [{'at': '2.3.1', 'status': 'unaffected'}, {'at': '2.4', 'status': 'affected'}, {'at': '2.12.2', 'status': 'unaffected'}]}
        self.check(mixed, {'2.3.0': True, '2.3.1': False, '2.4': True, '2.12.1': True, '2.12.2': False, '2.13.0': False})

    def test_junos_keeps_its_reading(self):
        entry = changes('22.4', '22.4R2-S1, 22.4R3', '22.4R2-S1', '22.4R3')
        self.assertEqual(intel._ranges({'versions': [entry]}), [{'type': 'SEMVER', 'introduced': '22.4', 'fixed': '22.4R3'}])  # as before: the service release reads affected


class StoredRows(DecisionBase):
    """What an older release stored, on a server that was updated."""

    def setUp(self):
        super().setUp()
        self.docs = {d['cveMetadata']['cveId']: d for d in (TEAMCITY, TEAMCITY_3, PANOS)}
        patched = mock.patch('cveFeed.intel.fetch_cve5', side_effect=lambda cve, get=None: self.docs.get(cve))
        self.fetch = patched.start()
        self.addCleanup(patched.stop)

    def stored(self, cve_id, ranges=None, product='TeamCity', vendor='JetBrains', **kw):
        return CVEEntry.objects.create(**{'cve_id': cve_id, 'cvss': 9.8, 'sources': ['CVE List V5'], 'published_at': timezone.now(), 'title': 'TeamCity flaw',
                                          'affected': [{'vendor': vendor, 'product': product, 'ranges': SHORT[cve_id] if ranges is None else ranges}], **kw})

    def teamcity(self, name, version, address):
        sub = self.host(name, version, address)
        sub.ip_addresses.first().ports.update(product='TeamCity', cpe='')
        return sub

    def answers(self, cve):
        return {h['host']: h['state'] for h in proof.cve_path(CVEEntry.objects.get(pk=cve.pk), self.project.pk)['hosts']}

    def test_the_repair_gives_the_whole_list_once(self):
        two, three = self.stored('CVE-2026-63077'), self.stored('CVE-2026-136858')
        panos = self.stored('CVE-2026-0257', [{'introduced': '12.1.0', 'fixed': '12.1.4-h6'}, {'introduced': '11.2.0', 'fixed': '11.2.4-h17'},
                                              {'introduced': '11.1.0', 'fixed': '11.1.4-h33'}], product='PAN-OS', vendor='Palo Alto Networks')
        other = self.stored('CVE-2099-1', [{'fixed': '2025.11.7'}], published_at=timezone.now() - timedelta(days=900))
        MatchVerdict.objects.create(cve_entry=two, matched_product='TeamCity', matched_version='2026.1.2', version_in_range=False, ai_verdict='not_affected')
        out = intel.repair_fix_lists(limit=10)
        self.assertEqual((out['scanned'], out['updated'], out['failed']), (3, 3, 0))
        for row, doc in ((two, TEAMCITY), (three, TEAMCITY_3), (panos, PANOS)):
            row.refresh_from_db()
            self.assertEqual(row.affected[0]['ranges'], affected(doc)[0]['ranges'])
            self.assertTrue(row.needs_recorrelation)
        self.assertFalse(MatchVerdict.objects.exists())
        other.refresh_from_db()
        self.assertFalse(other.needs_recorrelation)
        CVEEntry.objects.update(needs_recorrelation=False)
        self.assertEqual(intel.repair_fix_lists(limit=10)['scanned'], 0)
        intel.reset_fix_lists()
        self.assertEqual(intel.repair_fix_lists(limit=10)['updated'], 0)  # walked again, nothing changes twice
        self.assertFalse(CVEEntry.objects.filter(needs_recorrelation=True).exists())

    def test_a_block_cve_now_left_empty_gets_the_list(self):
        row = self.stored('CVE-2026-63077', [], sources=['cvelistV5'])
        self.assertEqual(intel.repair_fix_lists(limit=10)['updated'], 1)
        row.refresh_from_db()
        self.assertEqual(row.affected[0]['ranges'], affected(TEAMCITY)[0]['ranges'])
        self.assertIn('CVE List V5', row.sources)  # what lets the next refresh of cve.now, which still sends none, keep it
        CVEEntry.from_api({'id': 'CVE-2026-63077', 'affected': [{'vendor': 'JetBrains', 'product': 'TeamCity', 'ranges': []}], 'sources': []})
        row.refresh_from_db()
        self.assertEqual(row.affected[0]['ranges'], affected(TEAMCITY)[0]['ranges'])

    def test_a_new_cve_cve_now_sends_empty_is_read_by_the_hourly_step(self):
        row = self.stored('CVE-2026-63077', [], sources=['cvelistV5'])
        self.assertEqual(intel.repair_ranges(limit=10)['repaired'], 1)
        row.refresh_from_db()
        self.assertEqual(row.affected[0]['ranges'], affected(TEAMCITY)[0]['ranges'])

    def test_what_the_feed_reads_wider_and_what_another_source_says_stays(self):
        doc = record('CVE-2026-0300', 'Palo Alto Networks', 'PAN-OS')
        doc['containers']['cna']['affected'][0]['versions'] = [changes('12.1.0', '12.1.7', '12.1.7', '12.1.4-h5')]
        self.docs['CVE-2026-0300'] = doc
        wide = [{'introduced': '12.1.0', 'fixed': '12.1.7'}]  # cve.now's reading: nothing vulnerable is cleared, and the next refresh would bring it back
        row = self.stored('CVE-2026-0300', wide, product='PAN-OS', vendor='Palo Alto Networks')
        package = {'ecosystem': 'Maven', 'package': 'teamcity', 'ranges': [{'fixed': '2025.11.7'}]}
        mixed = self.stored('CVE-2026-63077', affected=[{'vendor': 'JetBrains', 'product': 'TeamCity', 'ranges': [{'fixed': '2025.11.7'}, {'introduced': '2024.1', 'fixed': '2024.2'}]}, package])
        self.assertEqual(intel.repair_fix_lists(limit=10)['updated'], 1)
        row.refresh_from_db()
        mixed.refresh_from_db()
        self.assertEqual(row.affected[0]['ranges'], wide)
        self.assertEqual(mixed.affected[0]['ranges'], [*affected(TEAMCITY)[0]['ranges'], {'introduced': '2024.1', 'fixed': '2024.2'}])
        self.assertEqual(mixed.affected[1], package)

    def test_a_list_that_cannot_be_read_takes_its_old_reading_away(self):
        self.docs['CVE-2026-63077'] = record('CVE-2026-63077', 'JetBrains', 'TeamCity', ('0', '2026.1.3 beta and 2027.1 beta'))
        row = self.stored('CVE-2026-63077', [{'type': 'SEMVER', 'lastAffected': '2026.1.3'}])
        self.assertEqual(intel.repair_fix_lists(limit=10)['updated'], 1)
        row.refresh_from_db()
        self.assertEqual(row.affected[0]['ranges'], [])

    def test_a_not_affected_decision_is_worked_out_again(self):
        self.teamcity('behind.example.com', '2026.1.2', '192.0.2.20')
        self.teamcity('between.example.com', '2025.12.1', '192.0.2.21')
        self.teamcity('fixed.example.com', '2026.1.3', '192.0.2.22')
        cve = self.stored('CVE-2026-63077')
        cd.arrived([cve.pk])
        self.run_once()
        self.assertEqual(self.row(cve).outcome, cd.NOT_AFFECTED)  # the wrong answer
        self.assertEqual(set(self.answers(cve).values()), {proof.RULED_OUT})
        out = StringIO()
        call_command('repair_fix_lists', stdout=out)
        self.assertIn('dry run: 1 stored CVEs', out.getvalue())
        call_command('repair_fix_lists', '--apply', stdout=out)
        self.assertIn('1 got the fix of every release line', out.getvalue())
        self.run_once()  # before the matches are made again: the decision is due, and asks the ranges
        self.assertNotEqual(self.row(cve).outcome, cd.NOT_AFFECTED)
        with mock.patch('cveFeed.triage.run_triage', return_value={'asked': 0}):
            tasks.correlate_refreshed_cves()
        self.run_once()
        matches = {m.subdomain.name: m for m in CVEMatch.objects.filter(cve_entry=cve).select_related('subdomain')}
        self.assertEqual({name: m.version_in_range for name, m in matches.items()}, {'behind.example.com': True, 'between.example.com': None})
        self.assertEqual(matches['between.example.com'].evidence['open_fix'], {'fixes': ['2025.11.7', '2026.1.3']})
        row = self.row(cve)
        self.assertNotEqual(row.outcome, cd.NOT_AFFECTED)
        self.assertEqual((row.affected, row.not_affected, row.unknown), (1, 1, 1))
        self.assertEqual(self.answers(cve)['fixed.example.com'], proof.RULED_OUT)

    def test_a_match_that_was_closed_on_the_short_list_opens_again(self):
        sub = self.teamcity('behind.example.com', '2026.1.2', '192.0.2.20')
        cve = self.stored('CVE-2026-63077')
        match = CVEMatch.objects.create(cve_entry=cve, subdomain=sub, scan_history=self.scan, matched_product='TeamCity', matched_version='2026.1.2', version_in_range=False, source='port',
                                        evidence={'source': 'port'}, ai_verdict='not_affected', ai_reason='Closed automatically: the version is outside the affected range')
        intel.repair_fix_lists(limit=10)
        with mock.patch('cveFeed.triage.run_triage', return_value={'asked': 0}):
            tasks.correlate_refreshed_cves()
        found = CVEMatch.objects.get(cve_entry=cve, subdomain=sub)
        self.assertEqual((found.pk, found.version_in_range, found.ai_verdict), (match.pk, True, ''))

    def test_a_record_that_cannot_be_read_now_is_asked_again(self):
        cve = self.stored('CVE-2026-63077')
        self.fetch.side_effect = intel.TransientSourceError('busy')
        with mock.patch('cveFeed.intel._sleep'), self.assertRaises(CommandError):
            call_command('repair_fix_lists', '--apply', stdout=StringIO())
        cve.refresh_from_db()
        self.assertEqual(cve.affected[0]['ranges'], SHORT['CVE-2026-63077'])
        self.fetch.side_effect = lambda cve, get=None: self.docs.get(cve)
        call_command('repair_fix_lists', '--apply', stdout=StringIO())
        cve.refresh_from_db()
        self.assertEqual(cve.affected[0]['ranges'], affected(TEAMCITY)[0]['ranges'])

    def test_which_cves_are_asked_about(self):
        ids, day = intel.fix_list_cves()
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(re.fullmatch(r'CVE-\d{4}-\d{4,}', i) for i in ids))
        self.assertLessEqual({'CVE-2026-63077', 'CVE-2026-136858', 'CVE-2026-0257'}, set(ids))
        words = {'CVE-2099-10': 'In X before 2026.1.3, 2025.11.7 a flaw', 'CVE-2099-11': 'X before 1.2.3 and 1.3.4 has a flaw', 'CVE-2099-12': 'X 1.2.3 has a flaw'}
        for cve_id, text in words.items():
            self.stored(cve_id, [{'fixed': '1'}], original_description=text, published_at=day + timedelta(days=3))
            self.stored(cve_id + '9', [{'fixed': '1'}], original_description=text, published_at=day - timedelta(days=3))
        self.stored('CVE-2099-13', [{'fixed': '1'}], kev=True, published_at=day + timedelta(days=3))
        self.assertEqual(set(intel.fix_list_candidates().values_list('cve_id', flat=True)), {'CVE-2099-10', 'CVE-2099-11', 'CVE-2099-13'})
        self.assertIn('repair_fix_lists', upgrade_backfills.BACKFILLS)
