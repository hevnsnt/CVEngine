"""One field that lists the fixed release of several release lines (cveFeed.fix_lists): CVE-2026-63077 and CVE-2026-136858 (JetBrains TeamCity, known
exploited) wrote ``lessThan: "2026.1.3, 2025.11.7"``, and only the oldest fix was kept, so TeamCity 2026.1.2 read "not affected". The records are the real
ones of the CVE List (only the fields the code reads were kept); every expected answer is the vendor's text read by the rule in the module's docstring."""
from types import SimpleNamespace

from django.test import SimpleTestCase

from cveFeed import confirm_guide, correlation, edge_builds, fix_lists, intel, match_policy, version_spans
from cveFeed.correlation import parse_version, prepared_ranges, range_verdict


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
                     '2026.1.3 / 2025.11.7', '2026.1.3 or 2025.11.7', '2026.1.3 2025.11.7, 2025.11.7', 'v2026.1.3, v2025.11.7'):
            self.assertEqual(ranges(text), wanted, text)
        three = ranges('2026.3, 2026.2.3, 2026.1.7')
        for text in ('2026.1.7, 2026.3, 2026.2.3', '2026.2.3, 2026.1.7 and 2026.3', '2026.1.7 2026.2.3, 2026.3'):
            self.assertEqual(ranges(text), three, text)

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
