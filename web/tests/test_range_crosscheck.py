"""cvENGINE 1.5.5, the ADP and NVD range cross-checks (issue 1161). Every fixture is synthetic: example products and version numbers, not a
real advisory's record, and the fake NVD answers come from the test itself (the network is blocked in the suite)."""
import json
import tempfile

from django.test import SimpleTestCase, TestCase

from cveFeed import intel, range_crosscheck
from cveFeed.models import CVEEntry, MatchVerdict


def block(product, *ranges, vendor='Acme'):
    return {'vendor': vendor, 'product': product, 'ranges': list(ranges)}


def rng(introduced=None, fixed=None, last=None):
    out = {'type': 'SEMVER'}
    if introduced is not None:
        out['introduced'] = introduced
    if fixed is not None:
        out['fixed'] = fixed
    if last is not None:
        out['lastAffected'] = last
    return out


CNA = [block('Widget', rng('8.1.5', fixed='8.1.29'))]
ADP_WIDER = [block('Widget', rng('8.1.0', fixed='8.1.29'))]


class AdpCrossCheckTests(SimpleTestCase):
    def test_a_wider_adp_lower_bound_widens_the_cna_range_with_provenance(self):
        out, notes = range_crosscheck.cross_check(CNA, ADP_WIDER, source='adp-test')
        self.assertEqual(out[0]['ranges'], [rng('8.1.0', fixed='8.1.29')])
        self.assertEqual(notes, [{'field': 'introduced', 'from': '8.1.5', 'to': '8.1.0', 'line': '8.1', 'source': 'adp-test'}])
        self.assertEqual(out[0]['adp_ranges'], notes)

    def test_a_wider_adp_upper_bound_of_the_same_key_widens_the_fix(self):
        out, notes = range_crosscheck.cross_check(CNA, [block('Widget', rng('8.1.5', fixed='8.1.31'))])
        self.assertEqual(out[0]['ranges'], [rng('8.1.5', fixed='8.1.31')])
        self.assertEqual([(n['field'], n['from'], n['to']) for n in notes], [('fixed', '8.1.29', '8.1.31')])

    def test_an_open_below_or_star_or_unreadable_adp_bound_is_never_adopted(self):
        for other in (rng('0', fixed='8.1.29'), rng('8.1.0', fixed='*'), rng('8.1.0', fixed='8.1.x-beta'), rng(None, fixed='8.1.29'),
                      rng('0.0.0', fixed='8.1.29'), rng('abc123', fixed='8.1.29')):
            out, notes = range_crosscheck.cross_check(CNA, [block('Widget', other)])
            self.assertEqual(out, CNA, other)
            self.assertEqual(notes, [])

    def test_a_narrower_adp_range_never_narrows_the_cna(self):
        narrower = [block('Widget', rng('8.1.7', fixed='8.1.20'))]
        out, notes = range_crosscheck.cross_check(CNA, narrower)
        self.assertEqual(out, CNA)
        self.assertEqual(notes, [])

    def test_the_upper_bound_key_must_match(self):
        last = [block('Widget', rng('8.1.0', last='8.1.40'))]
        out, notes = range_crosscheck.cross_check(CNA, last)  # the CNA says fixed, the ADP says lastAffected: no upper, lower not adopted either
        self.assertEqual(out, CNA)
        self.assertEqual(notes, [])

    def test_multi_range_blocks_and_product_mismatches_are_untouched(self):
        multi = [block('Widget', rng('8.1.5', fixed='8.1.29'), rng('8.2.0', fixed='8.2.20'))]
        self.assertEqual(range_crosscheck.cross_check(multi, ADP_WIDER)[0], multi)
        self.assertEqual(range_crosscheck.cross_check(CNA, [block('Gadget', rng('8.1.0', fixed='8.1.29'))])[0], CNA)
        twice = ADP_WIDER + [block('Widget', rng('8.1.0', fixed='8.1.29'))]  # the ADP names the product twice: nothing to pick from
        self.assertEqual(range_crosscheck.cross_check(CNA, twice)[0], CNA)
        other_vendor = [block('Widget', rng('8.1.0', fixed='8.1.29'), vendor='Other')]
        self.assertEqual(range_crosscheck.cross_check(CNA, other_vendor)[0], CNA)

    def test_a_widened_block_is_not_widened_again_and_notes_are_not_duplicated(self):
        once, notes = range_crosscheck.cross_check(CNA, ADP_WIDER)
        again, more = range_crosscheck.cross_check(once, ADP_WIDER)
        self.assertEqual(again, once)
        self.assertEqual(more, [])
        self.assertEqual(len(again[0]['adp_ranges']), 1)

    def test_an_oracle_reading_is_left_alone(self):
        oracle = [{**block('Widget', rng('8.1.5', fixed='8.1.29')), 'reading': 'oracle_supported_versions'}]
        self.assertEqual(range_crosscheck.cross_check(oracle, ADP_WIDER)[0], oracle)

    def test_a_cna_range_the_adp_extends_widens_end_to_end_through_entry_from_cve5(self):
        doc = {'cveMetadata': {'cveId': 'CVE-2099-0001', 'state': 'PUBLISHED', 'assignerShortName': 'acme', 'datePublished': '2026-01-05T00:00:00Z'},
               'containers': {
                   'cna': {'descriptions': [{'lang': 'en', 'value': 'Synthetic widget flaw.'}],
                           'affected': [{'vendor': 'Acme', 'product': 'Widget', 'versions': [
                               {'version': '8.1.5', 'lessThan': '8.1.29', 'status': 'affected', 'versionType': 'semver'}]}]},
                   'adp': [{'providerMetadata': {'shortName': 'CISA-ADP'}, 'affected': [{'vendor': 'Acme', 'product': 'Widget', 'versions': [
                       {'version': '8.1.0', 'lessThan': '8.1.29', 'status': 'affected', 'versionType': 'semver'}]}]}]}}
        fields = intel.entry_from_cve5(doc, {})
        item = fields['affected'][0]
        self.assertEqual(item['ranges'][0]['introduced'], '8.1.0')
        self.assertEqual(item['ranges'][0]['fixed'], '8.1.29')
        self.assertEqual(item['adp_ranges'][0]['from'], '8.1.5')
        self.assertEqual(item['adp_ranges'][0]['source'], 'CVE List V5 ADP container')


NVD = {'configurations': [{'nodes': [{'operator': 'OR', 'cpeMatch': [
    {'vulnerable': True, 'criteria': 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*', 'versionStartIncluding': '8.1', 'versionEndExcluding': '8.1.31'},
    {'vulnerable': True, 'criteria': 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*', 'versionStartIncluding': '8.2', 'versionEndExcluding': '8.2.10'},
    {'vulnerable': True, 'criteria': 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*', 'versionStartIncluding': '8.3.0', 'versionEndIncluding': '8.3.8'},
    {'vulnerable': True, 'criteria': 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*', 'versionEndExcluding': '9.0.1'},
    {'vulnerable': False, 'criteria': 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*', 'versionStartIncluding': '7.0', 'versionEndExcluding': '7.5'},
    {'vulnerable': True, 'criteria': 'cpe:2.3:o:acme:widgetos:*:*:*:*:*:*:*:*', 'versionStartIncluding': '1.0', 'versionEndExcluding': '2.0'},
    {'vulnerable': True, 'criteria': 'cpe:2.3:a:acme:gadget:*:*:*:*:*:*:*:*', 'versionStartExcluding': '1.0', 'versionEndExcluding': '2.0'},
]}]}]}


class NvdCrossCheckTests(SimpleTestCase):
    def test_nvd_ranges_are_parsed_by_product_with_their_bounds(self):
        by_product = range_crosscheck.nvd_ranges({'configurations': NVD['configurations']})
        self.assertEqual(set(by_product), {'widget'})  # the OS CPE, the non-vulnerable match and the start-excluded one are skipped
        self.assertEqual(by_product['widget'], [
            {'introduced': '8.1', 'fixed': '8.1.31'}, {'introduced': '8.2', 'fixed': '8.2.10'},
            {'introduced': '8.3.0', 'lastAffected': '8.3.8'}, {'fixed': '9.0.1'}])

    def test_a_branch_is_widened_and_an_omitted_fully_bounded_branch_is_added(self):
        cna = [rng('8.1.5', fixed='8.1.29'), rng('8.2.0', fixed='8.2.20')]
        nvd = range_crosscheck.nvd_ranges(NVD)['widget']
        out, notes = range_crosscheck.widen_per_branch(cna, nvd, source='nvd-test')
        self.assertEqual(out[0], {'type': 'SEMVER', 'introduced': '8.1', 'fixed': '8.1.31'})  # widened: lower and upper, same branch
        self.assertEqual(out[1], rng('8.2.0', fixed='8.2.20'))  # NVD's 8.2 upper (8.2.10) is lower than the CNA's: never narrowed
        self.assertEqual(out[2], {'introduced': '8.3.0', 'lastAffected': '8.3.8'})  # the 8.3 branch the CNA left out
        self.assertEqual(len(out), 3)  # the 9.0.1 bound has no lower bound: not added
        self.assertEqual([n['field'] for n in notes], ['introduced', 'fixed', 'branch'])
        self.assertEqual(notes[0]['source'], 'nvd-test')

    def test_nothing_narrows_and_an_unreadable_nvd_bound_is_never_adopted(self):
        cna = [rng('8.1.0', fixed='8.1.40')]
        out, notes = range_crosscheck.widen_per_branch(cna, [{'introduced': '8.1.5', 'fixed': '8.1.31'}, {'introduced': '0', 'fixed': '8.1.99'},
                                                              {'introduced': '8.1.0', 'fixed': '*'}])
        self.assertEqual(out, cna)
        self.assertEqual(notes, [])

    def test_apply_nvd_matches_the_product_and_records_the_widening(self):
        affected = [block('Widget', rng('8.1.5', fixed='8.1.29')), block('Gadget', rng('8.1.5', fixed='8.1.29'))]
        out, changed = range_crosscheck.apply_nvd(affected, NVD)
        self.assertEqual(out[0]['ranges'][0]['introduced'], '8.1')
        self.assertEqual(out[0]['nvd_ranges'][0]['source'], 'NVD CPE applicability')
        self.assertEqual(out[1], affected[1])  # no NVD block for the product: untouched
        self.assertEqual(changed, 4)  # the 8.1 introduced and fixed bounds, and the 8.2 and 8.3 branches the CNA left out
        again, more = range_crosscheck.apply_nvd(out, NVD)
        self.assertEqual(again, out)  # idempotent
        self.assertEqual(more, 0)

    def test_another_vendors_same_named_product_never_widens(self):
        cna = [block('Widget', rng('8.1.5', fixed='8.1.29'))]  # vendor Acme
        other = {'configurations': [{'nodes': [{'cpeMatch': [
            {'vulnerable': True, 'criteria': 'cpe:2.3:a:otherco:widget:*:*:*:*:*:*:*:*', 'versionStartIncluding': '1.0', 'versionEndExcluding': '2.0'}]}]}]}
        out, changed = range_crosscheck.apply_nvd(cna, other)
        self.assertEqual(changed, 0)
        self.assertEqual(out, cna)

    def test_a_widening_stored_from_another_vendor_lapses(self):
        stored = [{**block('Widget', rng('8.1', fixed='8.1.31')), 'nvd_ranges': [
            {'field': 'introduced', 'from': '8.1.5', 'to': '8.1', 'line': '8.1', 'source': 'NVD CPE applicability'},
            {'field': 'fixed', 'from': '8.1.29', 'to': '8.1.31', 'line': '8.1', 'source': 'NVD CPE applicability'}]}]
        out, changed = range_crosscheck.apply_nvd(stored, {'configurations': [{'nodes': [{'cpeMatch': [
            {'vulnerable': True, 'criteria': 'cpe:2.3:a:otherco:widget:*:*:*:*:*:*:*:*', 'versionStartIncluding': '8.1', 'versionEndExcluding': '8.1.31'}]}]}]})
        self.assertGreater(changed, 0)
        self.assertEqual(out, [block('Widget', rng('8.1.5', fixed='8.1.29'))])  # back to the CNA's own range, no provenance left

    def test_the_stored_acme_widening_stands_and_is_not_applied_twice(self):
        out, _changed = range_crosscheck.apply_nvd([block('Widget', rng('8.1.5', fixed='8.1.29'))], NVD)
        again, changed = range_crosscheck.apply_nvd(out, NVD)
        self.assertEqual((again, changed), (out, 0))

    def test_fetch_nvd_sends_only_the_id_and_caches_the_record(self):
        seen = []

        class Resp:
            status_code = 200

            def __init__(self, body):
                self.body, self.closed = body, False

            def iter_content(self, size):
                yield self.body

            def close(self):
                self.closed = True

        record = {'id': 'CVE-2099-0001', 'configurations': NVD['configurations']}
        payload = json.dumps({'vulnerabilities': [{'cve': record}]}).encode()

        def get(url, headers=None, timeout=None, stream=None):
            seen.append((url, headers))
            return Resp(payload)

        with tempfile.TemporaryDirectory() as cache:
            self.assertEqual(range_crosscheck.fetch_nvd('CVE-2099-0001', cache, get=get, api_key='k'), record)
            self.assertEqual(range_crosscheck.fetch_nvd('CVE-2099-0001', cache, get=get), record)  # the second read is from the cache
        self.assertEqual(len(seen), 1)
        url, headers = seen[0]
        self.assertEqual(url, range_crosscheck.nvd_url('CVE-2099-0001'))
        self.assertEqual(headers['apiKey'], 'k')
        self.assertNotIn('widget', url.lower())  # the request names the CVE ID only

    def test_the_pause_is_short_only_with_a_key(self):
        self.assertGreater(range_crosscheck.pause_seconds(''), range_crosscheck.pause_seconds('key'))


class NvdBackfillTests(TestCase):
    def test_a_stored_cve_with_a_match_is_widened_and_marked_once(self):
        entry = CVEEntry.objects.create(cve_id='CVE-2099-0002', sources=['CVE List V5'], affected=CNA)
        MatchVerdict.objects.create(cve_entry=entry, matched_product='Widget', matched_version='8.1.6', version_in_range=True, ai_verdict='unknown')
        with tempfile.TemporaryDirectory() as cache:
            def get(url, headers=None, timeout=None, stream=None):
                record = {'id': 'CVE-2099-0002', 'configurations': NVD['configurations']}

                class Resp:
                    status_code = 200

                    def iter_content(self, size):
                        yield json.dumps({'vulnerabilities': [{'cve': record}]}).encode()

                    def close(self):
                        pass
                return Resp()

            dry = range_crosscheck.backfill(apply=False, get=get, cache=cache, api_key='', sleep=lambda s: None)
            self.assertEqual(list(dry['cves']), ['CVE-2099-0002'])
            entry.refresh_from_db()
            self.assertEqual(entry.affected, CNA)  # a dry run writes nothing
            done = range_crosscheck.backfill(apply=True, get=get, cache=cache, api_key='', sleep=lambda s: None)
            self.assertEqual(list(done['cves']), ['CVE-2099-0002'])
            entry.refresh_from_db()
            self.assertEqual(entry.affected[0]['ranges'][0]['introduced'], '8.1')
            self.assertTrue(entry.needs_recorrelation)
            self.assertFalse(MatchVerdict.objects.filter(cve_entry=entry).exists())
            self.assertEqual(range_crosscheck.backfill(apply=True, get=get, cache=cache, api_key='', sleep=lambda s: None)['cves'], {})
