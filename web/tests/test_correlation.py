"""Unit tests for the deterministic CVE<->asset matching logic.

`cveFeed.correlation`'s matching core (`_match_candidates`, `build_product_index`
and the version/name helpers) is pure Python with only lazy Django imports, so
these run without a database. The same `_match_candidates` backs both the "tech"
(httpx fingerprint) and "port" (nmap -sV service) correlation paths, so testing
it here covers the step-5 port matching without a DB fixture.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from cveFeed import correlation
from cveFeed.correlation import (
    _match_candidates,
    affected_product_tokens,
    build_product_index,
    confidence_for,
    parse_cpe,
    parse_version,
    split_name_version,
    version_in_range,
    _norm,
)


class FakeCVE:
    def __init__(self, cid, affected, kev=False):
        self.id = cid
        self.affected = affected
        self.kev = kev


def _nginx_cve(cid=1, introduced="1.0.0", fixed="1.20.0", kev=False):
    return FakeCVE(cid, [{
        "product": "nginx",
        "vendor": "f5",
        "ranges": [{"introduced": introduced, "fixed": fixed}],
    }], kev=kev)


class TestMatchCandidates(unittest.TestCase):
    def setUp(self):
        self.cves = [_nginx_cve(1, kev=True), FakeCVE(2, [{"product": "apache_http_server",
                                                           "ranges": [{"introduced": "2.4.0", "fixed": "2.4.58"}]}])]
        self.index = build_product_index(self.cves)
        self.by_id = {c.id: c for c in self.cves}

    def _match(self, product, version):
        token = _norm(product)
        ver = parse_version(version)
        return list(_match_candidates(product, ver, token, self.index, self.by_id))

    def test_version_in_range_matches(self):
        results = self._match("nginx", "1.18.0")
        self.assertEqual(len(results), 1)
        cve, matched_product, in_range = results[0]
        self.assertEqual(cve.id, 1)
        self.assertEqual(matched_product, "nginx")
        self.assertIs(in_range, True)
        # KEV CVE with confirmed in-range version -> strong confidence.
        self.assertGreaterEqual(confidence_for(parse_version("1.18.0"), in_range, cve.kev), 0.9)

    def test_version_out_of_range_dropped(self):
        results = self._match("nginx", "1.21.0")  # >= fixed 1.20.0
        self.assertEqual(len(results), 1)
        _, _, in_range = results[0]
        self.assertIs(in_range, False)
        # out of range -> zero confidence -> correlate_subdomain would drop it.
        self.assertEqual(confidence_for(parse_version("1.21.0"), in_range, True), 0.0)

    def test_unknown_version_is_weak_candidate(self):
        results = self._match("nginx", "")  # no version captured
        self.assertEqual(len(results), 1)
        _, _, in_range = results[0]
        self.assertIsNone(in_range)
        self.assertEqual(confidence_for(None, in_range, False), 0.5)

    def test_unrelated_product_no_match(self):
        self.assertEqual(self._match("postgresql", "14.2"), [])

    def test_fuzzy_product_name_matches(self):
        # nmap often reports "Apache Tomcat" / "Apache httpd"; token containment
        # should still reach the apache CVE.
        results = self._match("Apache", "2.4.50")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0][0].id, 2)
        self.assertIs(results[0][2], True)


def _hits(cves, tech_or_product, version="", cpe=None):
    """(cve id, in_range, confidence) for each candidate a host product/tech string produces."""
    index = build_product_index(cves)
    by_id = {c.id: c for c in cves}
    name, ver_text = split_name_version(tech_or_product)
    ver_text = version or ver_text or (parse_cpe(cpe) or ("", "", ""))[2]
    ver = parse_version(ver_text)
    out = []
    for cve, _matched, in_range in _match_candidates(name, ver, _norm(name), index, by_id, cpe=cpe):
        out.append((cve.id, in_range, confidence_for(ver, in_range, cve.kev)))
    return sorted(out, key=lambda r: r[0])


LOG4J = FakeCVE(10, [{"vendor": "apache", "product": "log4j", "ranges": [{"introduced": "2.0", "fixed": "2.17.1"}]}], kev=True)
HTTPD = FakeCVE(11, [{"vendor": "apache", "product": "http_server", "ranges": [{"introduced": "2.4.0", "fixed": "2.4.58"}]}])
EXCHANGE = FakeCVE(12, [{"vendor": "microsoft", "product": "exchange_server", "ranges": [{"introduced": "15.0", "fixed": "15.2"}]}])


class TestVendorTokens(unittest.TestCase):
    """Review 1.1: a vendor is not a product; another product's ranges must never confirm a match."""

    def test_vendor_is_not_a_token(self):
        self.assertEqual(affected_product_tokens({"vendor": "apache", "product": "log4j"}), {"log4j"})
        self.assertEqual(affected_product_tokens({"vendor": "microsoft"}), set())

    def test_apache_httpd_host_is_not_a_log4j_host(self):
        self.assertEqual(_hits([LOG4J], "Apache HTTP Server:2.4.52"), [])
        self.assertEqual(_hits([LOG4J], "Apache", "2.4.52"), [])

    def test_apache_httpd_matches_http_server_cve(self):
        self.assertEqual(_hits([LOG4J, HTTPD], "Apache httpd", "2.4.52"), [(11, True, 0.85)])
        self.assertEqual(_hits([LOG4J, HTTPD], "Apache HTTP Server:2.4.52"), [(11, True, 0.85)])

    def test_iis_is_not_an_exchange_host(self):
        self.assertEqual(_hits([EXCHANGE], "Microsoft IIS httpd", "10.0"), [])

    def test_iis_matches_its_own_cve(self):
        iis = FakeCVE(13, [{"vendor": "microsoft", "product": "internet_information_services",
                            "ranges": [{"introduced": "7.0", "fixed": "10.1"}]}])
        self.assertEqual(_hits([EXCHANGE, iis], "Microsoft IIS httpd", "10.0"), [(13, True, 0.85)])

    def test_alias_does_not_reach_another_vendors_http_server(self):
        oracle = FakeCVE(14, [{"vendor": "oracle", "product": "http_server", "ranges": [{"introduced": "1.0", "fixed": "9.0"}]}])
        self.assertEqual(_hits([oracle], "Apache httpd", "2.4.52"), [])
        self.assertEqual(_hits([oracle], "Oracle HTTP Server", "2.4.52"), [(14, True, 0.85)])

    def test_cpe_names_the_product_without_name_matching(self):
        cpe = "cpe:/a:apache:http_server:2.4.52"
        self.assertEqual(parse_cpe(cpe), ("apache", "httpserver", "2.4.52"))
        self.assertEqual(_hits([LOG4J, HTTPD], "totally unrelated banner", "2.4.52", cpe=cpe), [(11, True, 0.85)])
        self.assertEqual(parse_cpe("cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"), ("f5", "nginx", "1.18.0"))
        self.assertIsNone(parse_cpe("cpe:/o:canonical:ubuntu_linux"))

    def test_cpe_vendor_must_agree(self):
        oracle = FakeCVE(14, [{"vendor": "oracle", "product": "http_server", "ranges": [{"introduced": "1.0", "fixed": "9.0"}]}])
        self.assertEqual(_hits([oracle], "x", "2.4.52", cpe="cpe:/a:apache:http_server:2.4.52"), [])

    def test_cpe_version_fills_a_missing_version_in_record_matches(self):
        from cveFeed.correlation import _record_matches

        class Sub:
            id, scan_history_id = 5, 7
        index = build_product_index([HTTPD])
        rows = []
        _record_matches(Sub, "Apache httpd", "", "apachehttpd", "port", index, {11: HTTPD}, 0.0, None, rows,
                        cpe="cpe:/a:apache:http_server:2.4.52")
        self.assertEqual([(r["version_in_range"], r["matched_version"]) for r in rows], [(True, "2.4.52")])

    def test_cpe_with_unknown_product_falls_back_to_the_name(self):
        self.assertEqual(_hits([HTTPD], "Apache httpd", "2.4.52", cpe="cpe:/a:somevendor:unheardof:1"), [(11, True, 0.85)])


class TestRealWorldVendorFalsePositive(unittest.TestCase):
	"""A host whose service is 'AWS Cloudfront service' matched CVEs of 'Amazon Web Services Multi Model Server' and 'AWS MCP Server'."""

	MMS = FakeCVE(50, [{"vendor": "Amazon Web Services", "product": "Multi Model Server", "ranges": [{"introduced": "0", "fixed": "1.1.11"}]}])
	MCP = FakeCVE(51, [{"vendor": "AWS", "product": "AWS MCP Server", "ranges": [{"introduced": "0", "fixed": "9.9"}]}])
	VENDOR_ONLY = FakeCVE(52, [{"vendor": "aws", "ranges": [{"introduced": "0", "fixed": "9.9"}]}])

	def test_cloudfront_is_not_an_aws_server(self):
		for version in ("", "1.0"):
			self.assertEqual(_hits([self.MMS, self.MCP, self.VENDOR_ONLY], "AWS Cloudfront service", version), [], version)
		self.assertEqual(_hits([self.MMS, self.MCP], "Amazon CloudFront", "1.0"), [])

	def test_generic_aws_service_fingerprint_does_not_identify_a_product(self):
		for label in ('AWS Service -', 'AWS Service', 'Amazon Web Services'):
			self.assertEqual(_hits([self.MMS, self.MCP], label), [], label)
		broad = FakeCVE(53, [{'vendor': 'AWS', 'product': 'AWS Service Multi Model Server',
			'ranges': [{'introduced': '0', 'fixed': '1.1.11'}]}])
		self.assertEqual(_hits([broad], 'AWS Service -'), [])
		self.assertEqual([row[0] for row in _hits([broad], 'Multi Model Server', '1.1.5')], [53])

	def test_the_real_products_still_match_themselves(self):
		self.assertEqual([i for i, _r, _c in _hits([self.MMS, self.MCP], "Multi Model Server", "1.1.5")], [50])
		self.assertEqual([i for i, _r, _c in _hits([self.MMS, self.MCP], "AWS MCP Server", "1.0")], [51])


class TestEmptyRanges(unittest.TestCase):
    """Review 1.2: an advisory naming the product with no version bound is unknown (0.4), never in range."""

    def test_no_ranges_is_unknown(self):
        cve = FakeCVE(20, [{"product": "nginx", "ranges": []}])
        self.assertEqual(_hits([cve], "nginx", "1.26.0"), [(20, None, 0.4)])

    def test_missing_ranges_key_and_empty_range_dict_are_unknown(self):
        self.assertEqual(_hits([FakeCVE(21, [{"product": "nginx"}])], "nginx", "1.26.0"), [(21, None, 0.4)])
        self.assertEqual(_hits([FakeCVE(22, [{"product": "nginx", "ranges": [{}]}])], "nginx", "1.26.0"), [(22, None, 0.4)])

    def test_version_in_range_with_no_bound_is_unknown(self):
        self.assertIsNone(version_in_range((1, 2), {}))
        self.assertIsNone(version_in_range((1, 2), {"introduced": None}))

    def test_a_real_bound_still_decides(self):
        cve = FakeCVE(23, [{"product": "nginx", "ranges": [{"fixed": "1.20.0"}]}])
        self.assertEqual(_hits([cve], "nginx", "1.18.0"), [(23, True, 0.85)])
        self.assertEqual(_hits([cve], "nginx", "1.26.0"), [(23, False, 0.0)])

    def test_a_bounded_entry_out_of_range_does_not_clear_a_boundless_one(self):
        cve = FakeCVE(24, [{"product": "nginx", "ranges": []}, {"product": "nginx", "ranges": [{"fixed": "1.20.0"}]}])
        self.assertEqual(_hits([cve], "nginx", "1.26.0"), [(24, None, 0.4)])


class TestKnownVulnerableMatches(unittest.TestCase):
    """Positive fixtures: real exposures that must be found."""

    def test_nginx_1_18_in_range(self):
        cve = _nginx_cve(30, introduced="1.0.0", fixed="1.20.0")
        self.assertEqual(_hits([cve], "nginx", "1.18.0"), [(30, True, 0.85)])

    def test_apache_cpe_2_4_49_and_2_4_50(self):
        c41773 = FakeCVE(41773, [{"vendor": "apache", "product": "http_server",
                                  "ranges": [{"introduced": "2.4.49", "fixed": "2.4.50"}]}])
        c42013 = FakeCVE(42013, [{"vendor": "apache", "product": "http_server",
                                  "ranges": [{"introduced": "2.4.49", "fixed": "2.4.51"}]}])
        both = [c41773, c42013]
        cpe49, cpe50 = "cpe:/a:apache:http_server:2.4.49", "cpe:/a:apache:http_server:2.4.50"
        self.assertEqual([(i, r) for i, r, _ in _hits(both, "Apache httpd", "", cpe=cpe49)], [(41773, True), (42013, True)])
        self.assertEqual([(i, r) for i, r, _ in _hits(both, "Apache httpd", "", cpe=cpe50)], [(41773, False), (42013, True)])

    def test_jquery_tech_in_range(self):
        cve = FakeCVE(11022, [{"vendor": "jquery", "product": "jquery", "ranges": [{"introduced": "1.2", "fixed": "3.5.0"}]}])
        self.assertEqual(_hits([cve], "jQuery:1.12.4"), [(11022, True, 0.85)])

    def test_a_wrapper_package_named_like_the_product_does_not_decide_the_match(self):
        # CVE-2020-11023 lists jquery (fixed 3.5.0) next to the Ruby gem jquery-rails (fixed 4.4.0) and repackagings of jQuery. The
        # gem's version numbers are its own: jQuery 3.5.1, already patched, is not "before 4.4.0".
        cve = FakeCVE(11023, [
            {"vendor": "jquery", "product": "jquery", "ranges": [{"introduced": "1.0.3", "fixed": "3.5.0"}]},
            {"package": "jquery-rails", "ranges": [{"introduced": "0", "fixed": "4.4.0"}]},
            {"package": "org.webjars.npm:jquery", "ranges": [{"introduced": "1.0.3", "fixed": "3.5.0"}]},
            {"package": "components/jquery", "ranges": [{"introduced": "1.0.3", "fixed": "3.5.0"}]}])
        self.assertEqual(_hits([cve], "jQuery:3.5.1"), [(11023, False, 0.0)])
        self.assertEqual(_hits([cve], "jQuery:3.4.1"), [(11023, True, 0.85)])
        # the evidence names the product that decided it, not the wrapper
        found = list(_match_candidates("jQuery", (3, 4, 1), "jquery", build_product_index([cve]), {11023: cve}))
        self.assertEqual([(c.id, product, ok) for c, product, ok in found], [(11023, "jquery", True)])

    def test_fixed_is_exclusive_and_last_affected_inclusive(self):
        fixed = FakeCVE(31, [{"product": "nginx", "ranges": [{"introduced": "1.0", "fixed": "1.20.0"}]}])
        last = FakeCVE(32, [{"product": "nginx", "ranges": [{"introduced": "1.0", "lastAffected": "1.20.0"}]}])
        self.assertEqual(_hits([fixed], "nginx", "1.20.0"), [(31, False, 0.0)])
        self.assertEqual(_hits([last], "nginx", "1.20.0"), [(32, True, 0.85)])


class TestParseVersion(unittest.TestCase):
    """Review 1.3: epochs, pre-releases, hashes and refs."""

    def test_matrix(self):
        from cveFeed.correlation import _vcmp
        self.assertEqual(parse_version("1:8.9p1-3ubuntu0.6"), (8, 9, 0, 1))  # the epoch is dropped; p1 is a patch level
        self.assertEqual(parse_version("v1.2.3"), (1, 2, 3))
        self.assertEqual(parse_version("2.4.52+deb11u2"), (2, 4, 52))
        self.assertEqual(parse_version("1.18.0-1ubuntu1"), (1, 18, 0))
        self.assertEqual(parse_version("8.5.0.1"), (8, 5, 0, 1))
        self.assertEqual(parse_version("2024.1"), (2024, 1))
        self.assertEqual(parse_version("8.9p1 Ubuntu 3ubuntu0.6"), (8, 9, 0, 1))
        self.assertIsNone(parse_version("abc"))
        self.assertIsNone(parse_version("deadbeef"))
        self.assertIsNone(parse_version("3f2a1b9c0d4e5f60718293a4b5c6d7e8f9012345"))
        self.assertIsNone(parse_version(""))
        self.assertIsNone(parse_version(None))
        self.assertLess(_vcmp(parse_version("2.0-beta9"), parse_version("2.0")), 0)
        self.assertLess(_vcmp(parse_version("2.0-beta5"), parse_version("2.0-beta9")), 0)
        self.assertLess(_vcmp(parse_version("2.0-beta9"), parse_version("2.0-rc1")), 0)
        self.assertLess(_vcmp(parse_version("1.0rc1"), parse_version("1.0")), 0)
        self.assertLess(_vcmp(parse_version("9.0.0-M1"), parse_version("9.0.0")), 0)
        self.assertGreater(_vcmp(parse_version("2.0.1"), parse_version("2.0-rc1")), 0)
        self.assertEqual(_vcmp(parse_version("1.18"), parse_version("1.18.0")), 0)

    def test_an_openssl_patch_letter_or_a_distro_word_is_not_a_pre_release(self):
        from cveFeed.correlation import _vcmp
        self.assertGreater(_vcmp(parse_version("1.0.2k"), parse_version("1.0.2")), 0)  # a patch letter is later, never a pre-release
        self.assertEqual(parse_version("2.4.52-alpine"), (2, 4, 52))
        self.assertEqual(parse_version("1.2.3-RELEASE"), (1, 2, 3))

    def test_a_bound_must_start_with_a_digit(self):
        self.assertIsNone(parse_version("main", strict=True))
        self.assertIsNone(parse_version("release-1.2", strict=True))
        self.assertEqual(parse_version("v2.1", strict=True), (2, 1))

    def test_epoch_host_is_compared_as_its_upstream_version(self):
        # 1:9.6p1-3ubuntu13 against "fixed 9.6p1": (9, 6) is not below 9.6, not (1,) which is below everything
        self.assertIs(version_in_range(parse_version("1:9.6p1-3ubuntu13"), {"introduced": "8.5", "fixed": "9.6p1"}), False)
        self.assertIs(version_in_range(parse_version("1:8.9p1-3ubuntu0.6"), {"introduced": "8.5", "fixed": "9.8p1"}), True)

    def test_a_patch_suffixed_build_is_inside_a_bound_that_names_only_the_release(self):
        # "up to 8.9" and a single listed 1.0.2 cover 8.9p1 and 1.0.2k; a bound that names a patch level still compares it
        self.assertIs(version_in_range(parse_version("8.9p1"), {"introduced": "8.9", "lastAffected": "8.9"}), True)
        self.assertIs(version_in_range(parse_version("1.0.2k"), {"introduced": "1.0.2", "lastAffected": "1.0.2"}), True)
        self.assertIs(version_in_range(parse_version("8.9p2"), {"introduced": "8.0", "lastAffected": "8.9p1"}), False)
        self.assertIs(version_in_range(parse_version("1.0.2k"), {"introduced": "1.0.2", "lastAffected": "1.0.2j"}), False)
        self.assertIs(version_in_range(parse_version("9.0p1"), {"introduced": "8.0", "lastAffected": "8.9"}), False)
        self.assertIs(version_in_range(parse_version("1.2.3.4"), {"introduced": "1.2.3", "lastAffected": "1.2.3"}), False)  # a real fourth part
        self.assertIs(version_in_range(parse_version("8.9p1"), {"introduced": "8.0", "fixed": "8.9"}), False)  # fixed in the release itself

    def test_a_prerelease_host_is_before_the_fix_and_the_boundary_is_inclusive(self):
        # a host on 2.0-beta9 with fixed 2.0 is still affected (it used to parse as 2.0 and fall out of range)
        self.assertIs(version_in_range(parse_version("2.0-beta9"), {"introduced": "1.0", "fixed": "2.0"}), True)
        log4j = {"introduced": "2.0-beta9", "fixed": "2.17.1"}
        self.assertIs(version_in_range(parse_version("2.0-beta9"), log4j), True)
        self.assertIs(version_in_range(parse_version("2.0-beta8"), log4j), False)
        self.assertIs(version_in_range(parse_version("2.17.0"), log4j), True)
        self.assertIs(version_in_range(parse_version("2.17.1"), log4j), False)
        cve = FakeCVE(40, [{"vendor": "apache", "product": "log4j", "ranges": [log4j]}], kev=True)
        self.assertEqual(_hits([cve], "log4j", "2.0-beta9"), [(40, True, 0.95)])

    def test_a_release_with_its_build_in_parentheses_is_read_as_the_build(self):
        # Mitel names a release and then the build it is: "10.3 HF1 (10.3.0.105)". Read as 10.3 the bound left 10.3.0.18 out of the range
        for text, build in (("10.3 HF1 (10.3.0.105)", (10, 3, 0, 105)), ("10.3 (10.3.0.18)", (10, 3, 0, 18)),
                            ("9.8 SP3 FP2 (9.8.3.203)", (9, 8, 3, 203)), ("v10.2 SP1 FP2 (10.2.1.205)", (10, 2, 1, 205))):
            self.assertEqual(parse_version(text, strict=True), build, text)
            self.assertEqual(parse_version(text), build, text)

    def test_parentheses_that_do_not_hold_a_build_of_that_release_change_nothing(self):
        for text, version in (("10.3 HF1", (10, 3)), ("10.3 HF1 (4.5.6)", (10, 3)), ("10.3 (2024.10.3)", (10, 3)), ("10.3 (10.3)", (10, 3)),
                              ("10.3 (10.30.1)", (10, 3)), ("1.2 (Ubuntu 1.2.3)", (1, 2)), ("10.3 (10.3.0.18) and later", (10, 3))):
            self.assertEqual(parse_version(text, strict=True), version, text)
        self.assertIsNone(parse_version("15.2(4)M7", strict=True))  # a Cisco build is still never a bound
        self.assertEqual(parse_version("9.16(4)18").text, "9.16(4)18")

    def test_the_micollab_records_hold_the_builds_their_advisories_list(self):
        def in_range(version, *ranges):
            cve = FakeCVE(44, [{"vendor": "Mitel", "product": "MiCollab", "ranges": list(ranges)}])
            return _hits([cve], "Micollab", version)[0][1]
        hotfix = {"introduced": "0", "fixed": "10.3 HF1 (10.3.0.105)"}  # CVE-2026-146888, MISA-2026-0015
        for version, expected in (("10.2.0.27", True), ("10.3.0.18", True), ("10.3.0.104", True), ("10.3.0.105", False), ("10.4.0.1", False)):
            self.assertIs(in_range(version, hotfix), expected, version)
        through = {"introduced": "0", "lastAffected": "10.3 (10.3.0.18)"}  # CVE-2026-133275
        for version, expected in (("10.3.0.18", True), ("10.3.0.105", False)):
            self.assertIs(in_range(version, through), expected, version)
        lines = ({"introduced": "0", "fixed": "9.8 SP3 FP2 (9.8.3.203)"}, {"introduced": "10", "fixed": "10.2 SP1 FP2 (10.2.1.205)"})  # CVE-2026-158912
        for version, expected in (("9.8.3.202", True), ("9.8.3.203", False), ("10.2.1.204", True), ("10.2.1.205", False)):
            self.assertIs(in_range(version, *lines), expected, version)

    def test_git_ranges_and_hash_bounds_are_unknown_not_in_range(self):
        self.assertIsNone(version_in_range((3, 1), {"type": "GIT", "introduced": "0", "fixed": "3f2a1b9c0d4e5f60718293a4b5c6d7e8f9012345"}))
        self.assertIsNone(version_in_range((3, 1), {"introduced": "0", "fixed": "3f2a1b9c0d4e5f60718293a4b5c6d7e8f9012345"}))
        self.assertIsNone(version_in_range((3, 1), {"introduced": "unspecified"}))
        cve = FakeCVE(41, [{"product": "nginx", "ranges": [{"type": "GIT", "introduced": "0", "fixed": "deadbeefcafe1234"}]}])
        self.assertEqual(_hits([cve], "nginx", "3.1"), [(41, None, 0.4)])

    def test_multiple_ranges_are_or_ed_and_an_unusable_one_does_not_hide_a_real_hit(self):
        item = {"product": "nginx", "ranges": [{"type": "GIT", "introduced": "0", "fixed": "abcdef1234"},
                                               {"introduced": "1.0", "fixed": "1.20"}]}
        self.assertEqual(_hits([FakeCVE(42, [item])], "nginx", "1.18.0"), [(42, True, 0.85)])
        self.assertEqual(_hits([FakeCVE(43, [item])], "nginx", "1.26.0"), [(43, False, 0.0)])  # the usable range decides


if __name__ == '__main__':
    unittest.main()


CRAFT = FakeCVE(70, [{"vendor": "craftcms", "product": "cms", "package": "craftcms/cms",
                      "ranges": [{"introduced": "4.0.0", "fixed": "4.18.9"}, {"introduced": "5.0.0", "fixed": "5.11.2"}]}], kev=False)
PHP_RANGES = [{"introduced": "8.2.*", "fixed": "8.2.35"}, {"introduced": "8.3.*", "fixed": "8.3.36"},
              {"introduced": "8.4.*", "fixed": "8.4.27"}, {"introduced": "8.5.*", "fixed": "8.5.12"}]
PHP2SHELL = FakeCVE(71, [{"vendor": "PHP Group", "product": "PHP", "package": "php-src", "ranges": PHP_RANGES}], kev=True)


MOVEIT_WAF = FakeCVE(72, [{"vendor": "progress", "product": "MOVEit WAF", "ranges": [{"introduced": "1.0", "fixed": "9.9"}]}], kev=False)


class TestCategoryLabelsAreNotProducts(unittest.TestCase):
    """bbot labels a host "WAF" when it sees any web application firewall. That says a firewall answered, not which one, so it must
    not stand for a product whose name merely contains the word (found on a host matched to the MOVEit WAF advisories)."""

    def test_a_generic_waf_label_does_not_match_a_named_waf_product(self):
        for label in ("WAF", "waf", "Web Application Firewall"):
            self.assertEqual(_hits([MOVEIT_WAF], label, "1.0"), [], label)

    def test_a_host_that_is_the_named_product_still_matches(self):
        for label in ("MOVEit WAF", "moveitwaf"):
            self.assertEqual([row[0] for row in _hits([MOVEIT_WAF], label, "1.0")], [72], label)

    def test_a_cve_whose_product_is_just_waf_names_nothing_to_match(self):
        bare = FakeCVE(73, [{"vendor": "acme", "product": "WAF", "ranges": [{"introduced": "1.0", "fixed": "9.9"}]}], kev=False)
        self.assertEqual(_hits([bare], "WAF", "1.0"), [])


class TestWordBoundaryMatching(unittest.TestCase):
    """A shorter name matches a longer one only as whole words. Found on a Netlify site tagged "datocms" that matched Craft CMS
    advisories because the advisory's product is "cms"."""

    def test_datocms_is_not_craft_cms(self):
        self.assertEqual(_hits([CRAFT], "datocms"), [])
        self.assertEqual(_hits([CRAFT], "datocms", "1.0"), [])

    def test_a_craft_host_still_matches_craft_advisories(self):
        for label in ("Craft CMS", "craftcms", "CraftCMS"):
            self.assertEqual([row[0] for row in _hits([CRAFT], label, "4.10.0")], [70], label)

    def test_a_generic_product_word_names_nothing_on_its_own(self):
        self.assertEqual(affected_product_tokens({"vendor": "craftcms", "product": "cms"}), {"craftcms"})
        self.assertEqual(_hits([CRAFT], "Drupal CMS", "4.10.0"), [])
        self.assertEqual(_hits([CRAFT], "cms", "4.10.0"), [])

    def test_php_is_not_every_php_prefixed_product(self):
        for label in ("phpMyAdmin", "PHPUnit", "PHPMailer", "phpBB", "PhpSpreadsheet"):
            self.assertEqual(_hits([PHP2SHELL], label, "8.2.30"), [], label)

    def test_php_and_its_own_variants_match_php(self):
        for label in ("PHP", "php", "PHP-FPM"):
            self.assertEqual([row[0] for row in _hits([PHP2SHELL], label, "8.2.30")], [71], label)

    def test_substrings_inside_one_word_never_match(self):
        js = FakeCVE(72, [{"product": "javascript", "ranges": [{"introduced": "1.0", "fixed": "9.0"}]}])
        self.assertEqual(_hits([js], "java", "1.5"), [])
        sp = FakeCVE(73, [{"product": "spring", "ranges": [{"introduced": "1.0", "fixed": "9.0"}]}])
        self.assertEqual(_hits([sp], "ring", "1.5"), [])

    def test_whole_words_of_a_longer_name_still_match(self):
        tomcat = FakeCVE(74, [{"vendor": "apache", "product": "tomcat", "ranges": [{"introduced": "9.0.0", "fixed": "9.0.50"}]}])
        self.assertEqual([row[0] for row in _hits([tomcat], "Apache Tomcat", "9.0.10")], [74])
        server = FakeCVE(75, [{"product": "http_server", "vendor": "oracle", "ranges": [{"introduced": "1.0", "fixed": "9.0"}]}])
        self.assertEqual([row[0] for row in _hits([server], "Oracle HTTP Server", "2.0")], [75])

    def test_one_generic_word_left_over_is_not_a_product(self):
        server = FakeCVE(76, [{"product": "server", "ranges": [{"introduced": "1.0", "fixed": "9.0"}]}])
        self.assertEqual(_hits([server], "Apache Server", "2.0"), [])

    def test_nextjs_reaches_the_next_package(self):
        nxt = FakeCVE(77, [{"vendor": "vercel", "product": "next.js", "package": "next",
                            "ranges": [{"introduced": "13.0.0", "fixed": "13.5.9"}]}])
        self.assertEqual([row[0] for row in _hits([nxt], "Next.js", "13.1.0")], [77])
        only_pkg = FakeCVE(78, [{"package": "next", "ranges": [{"introduced": "13.0.0", "fixed": "13.5.9"}]}])
        self.assertEqual([row[0] for row in _hits([only_pkg], "Next.js", "13.1.0")], [78])

    def test_host_strings_cannot_use_up_the_catalogue_word_table(self):
        from cveFeed import correlation
        saved, saved_host = dict(correlation._WORDS), dict(correlation._HOST_WORDS)
        try:
            correlation._HOST_WORDS.clear()
            original = correlation._HOST_WORDS_MAX_TOKENS
            correlation._HOST_WORDS_MAX_TOKENS = 20
            before = len(correlation._WORDS)
            for i in range(200):
                correlation._norm(f"Hostile Banner Product {i}")
            self.assertEqual(len(correlation._WORDS), before)  # nothing a host says reaches the catalogue's registry
            self.assertLessEqual(len(correlation._HOST_WORDS), 20)  # and the host table drops its oldest entry instead of growing
            token = correlation._norm("Hostile Banner Product 199")
            self.assertTrue(correlation.name_matches_token(token, token))
            self.assertFalse(correlation.name_matches_token(token, correlation._norm("Product 199")))
            correlation._HOST_WORDS_MAX_TOKENS = original
            # a catalogue name registers however many host names came first, and the lookup sees it
            correlation._norm("Zzyzx Directory Server", True)
            self.assertIn(("zzyzx", "directory", "server"), correlation._words_for("zzyzxdirectoryserver"))
        finally:
            correlation._HOST_WORDS_MAX_TOKENS = 2000
            correlation._WORDS.clear()
            correlation._WORDS.update(saved)
            correlation._HOST_WORDS.clear()
            correlation._HOST_WORDS.update(saved_host)

    def test_a_full_catalogue_table_is_logged_once_and_fails_closed(self):
        from cveFeed import correlation
        saved = dict(correlation._WORDS)
        try:
            correlation._WORDS_MAX_TOKENS, original = len(correlation._WORDS), correlation._WORDS_MAX_TOKENS
            correlation._words_full_logged = False
            with self.assertLogs("cveFeed.correlation", level="WARNING") as logs:
                correlation._norm("Another Catalogue Product", True)
                correlation._norm("Yet Another Catalogue Product", True)
            self.assertEqual(len(logs.records), 1)
            self.assertEqual(len(correlation._WORDS), correlation._WORDS_MAX_TOKENS)
        finally:
            correlation._WORDS_MAX_TOKENS = original
            correlation._words_full_logged = False
            correlation._WORDS.clear()
            correlation._WORDS.update(saved)

    def test_overlong_and_many_word_names_are_not_recorded(self):
        from cveFeed import correlation
        n = len(correlation._WORDS) + len(correlation._HOST_WORDS)
        for catalogue in (False, True):
            correlation._norm("a " * 120, catalogue)
            correlation._norm(" ".join(f"w{i}x" for i in range(20)), catalogue)
        self.assertEqual(len(correlation._WORDS) + len(correlation._HOST_WORDS), n)


PHP_FIXES_ONLY = [{"fixed": "8.2.35"}, {"fixed": "8.3.36"}, {"fixed": "8.4.27"}, {"fixed": "8.5.12"}]


class TestFixOnlyBranchList(unittest.TestCase):
    """cve.now publishes PHP2Shell as four ``fixed`` bounds with no lower bound. Read alone, the fix for 8.4 stands for every older
    version, so a patched 8.3.36 reads as vulnerable (issue 205). No lower bound is invented: a fix is compared only with the releases of
    its own line, and the CNA's own bounds replace the list when the CVE List record has them (TestBranchBoundsFromTheCveList)."""

    def _cve(self, ranges=PHP_FIXES_ONLY, cid=90):
        from cveFeed.correlation import clean_affected
        return FakeCVE(cid, clean_affected([{"vendor": "PHP Group", "product": "PHP", "package": "php-src", "ranges": ranges}]), kev=True)

    def _verdict(self, version, ranges=PHP_FIXES_ONLY, label="PHP"):
        rows = _hits([self._cve(ranges)], label, version)
        return rows[0][1] if rows else "no match"

    def test_the_ranges_are_left_exactly_as_the_feed_gave_them(self):
        self.assertEqual(self._cve().affected[0]["ranges"], PHP_FIXES_ONLY)

    def test_the_fixed_releases_are_not_vulnerable(self):
        for fixed in ("8.2.35", "8.3.36", "8.4.27", "8.5.12", "8.5.20", "8.6.0", "9.0.0"):
            self.assertIs(self._verdict(fixed), False, fixed)

    def test_the_releases_before_each_fix_are_vulnerable(self):
        for version in ("8.2.34", "8.3.30", "8.4.26", "8.5.11", "8.2.0"):
            self.assertIs(self._verdict(version), True, version)

    def test_a_branch_the_advisory_does_not_list_is_unknown_not_cleared(self):
        for version in ("8.1.30", "8.0.30", "7.4.33", "5.6.40"):
            self.assertIsNone(self._verdict(version), version)

    def test_a_fix_at_a_new_minor_does_not_clear_the_older_minor_of_that_line(self):
        # the first heuristic gave "8.13" as the lower bound of 8.13.0 and cleared 8.12.2
        ranges = [{"fixed": "7.17.19"}, {"fixed": "8.13.0"}]
        self.assertIs(self._verdict("8.12.2", ranges), True)
        self.assertIs(self._verdict("8.13.0", ranges), False)
        self.assertIs(self._verdict("7.17.18", ranges), True)

    def test_release_trains_named_by_their_major_are_compared_by_major(self):
        ranges = [{"fixed": "18.19.1"}, {"fixed": "20.11.1"}, {"fixed": "21.6.2"}]
        self.assertIs(self._verdict("20.5.0", ranges), True)  # the first heuristic cleared it
        self.assertIs(self._verdict("20.11.1", ranges), False)
        self.assertIs(self._verdict("20.15.0", ranges), False)
        self.assertIs(self._verdict("21.1.0", ranges), True)
        self.assertIsNone(self._verdict("19.0.0", ranges))  # no fix on the 19 line
        self.assertIsNone(self._verdict("16.0.0", ranges))

    def test_the_evidence_says_no_lower_bound_was_published(self):
        from cveFeed import correlation
        cve = self._cve()
        details = {}
        index = correlation.build_product_index([cve])
        list(correlation._match_candidates("PHP", correlation.parse_version("8.3.30"), correlation._norm("PHP"), index, {cve.id: cve}, details=details))
        self.assertEqual(details[cve.id]["range"], {"fixed": "8.3.36"})
        self.assertTrue(details[cve.id]["no_lower_bound"])

    def test_other_shapes_are_judged_as_before(self):
        from cveFeed.correlation import fix_only_branch_list
        self.assertFalse(fix_only_branch_list([{"fixed": "1.2.3"}]))  # one fix is a plain range
        self.assertFalse(fix_only_branch_list([{"fixed": "1.2.3"}, {"introduced": "2.0", "fixed": "2.4.5"}]))  # one range has its lower bound
        self.assertFalse(fix_only_branch_list([{"fixed": "1.2.3"}, {"lastAffected": "2.4.5"}]))
        self.assertFalse(fix_only_branch_list([{"fixed": "1.2.3"}, {"fixed": "abc"}]))
        self.assertFalse(fix_only_branch_list([{"fixed": "1.2.3", "type": "GIT"}, {"fixed": "2.0.0"}]))
        self.assertTrue(fix_only_branch_list([{"fixed": "1.2.3"}, {"fixed": "1.2.9"}]))

    def test_the_cve_list_shape_is_unchanged(self):
        from cveFeed.correlation import clean_affected
        self.assertEqual(clean_affected([{"product": "PHP", "ranges": PHP_RANGES}])[0]["ranges"], PHP_RANGES)


CONFLUENCE_SPLIT = [{"fixed": "7.4.17"}, {"introduced": "7.13.0"}, {"fixed": "7.13.7"}, {"introduced": "7.14.0"}, {"fixed": "7.14.3"},
                    {"introduced": "7.15.0"}, {"fixed": "7.15.2"}, {"introduced": "7.18.0"}, {"fixed": "7.18.1"}]


class TestSplitBranchRanges(unittest.TestCase):
    """The CVE List writes a branch as two entries, one with its lower bound and one with its fix, and the conversion keeps two ranges
    (CVE-2022-26134, 43 entries of the feed, 14 of them in KEV). Read alone each half matched every version (issue 205)."""

    def _verdict(self, version, ranges=CONFLUENCE_SPLIT, label="Confluence Server"):
        from cveFeed.correlation import clean_affected
        cve = FakeCVE(91, clean_affected([{"vendor": "Atlassian", "product": "Confluence Server", "ranges": ranges}]), kev=True)
        rows = _hits([cve], label, version)
        return rows[0][1] if rows else "no match"

    def test_the_fixed_releases_are_not_vulnerable(self):
        for fixed in ("7.4.17", "7.13.7", "7.14.3", "7.15.2", "7.18.1", "7.19.0", "8.0.0"):
            self.assertIsNot(self._verdict(fixed), True, fixed)

    def test_the_releases_inside_a_branch_before_its_fix_are_vulnerable(self):
        for version in ("7.4.16", "6.0.1", "7.13.0", "7.13.6", "7.14.2", "7.15.1", "7.18.0"):
            self.assertIs(self._verdict(version), True, version)

    def test_a_release_between_listed_branches_is_not_matched_by_either_half(self):
        self.assertIsNot(self._verdict("7.12.0"), True)
        self.assertIsNot(self._verdict("7.16.4"), True)

    def test_pairs_are_joined_only_when_they_alternate_and_the_fix_is_newer(self):
        from cveFeed.correlation import pair_split_ranges
        self.assertEqual(pair_split_ranges([{"introduced": "1.0"}, {"fixed": "1.5"}]), [{"introduced": "1.0", "fixed": "1.5"}])
        self.assertEqual(pair_split_ranges([{"introduced": "2.0"}, {"fixed": "1.5"}]), [{"introduced": "2.0"}, {"fixed": "1.5"}])  # fix before the start
        self.assertEqual(pair_split_ranges([{"introduced": "1.0"}]), [{"introduced": "1.0"}])  # a branch with no fix stays open
        self.assertEqual(pair_split_ranges([{"introduced": "1.0"}, {"introduced": "2.0"}, {"fixed": "2.5"}]),
                         [{"introduced": "1.0"}, {"introduced": "2.0", "fixed": "2.5"}])
        self.assertEqual(pair_split_ranges([{"introduced": "1.0", "fixed": "1.5"}, {"fixed": "2.5"}]),
                         [{"introduced": "1.0", "fixed": "1.5"}, {"fixed": "2.5"}])  # a whole range is never joined
        self.assertEqual(pair_split_ranges([{"introduced": "1.0", "type": "GIT"}, {"fixed": "1.5"}]),
                         [{"introduced": "1.0", "type": "GIT"}, {"fixed": "1.5"}])

    def test_the_evidence_names_the_joined_range(self):
        from cveFeed import correlation
        from cveFeed.correlation import clean_affected
        cve = FakeCVE(92, clean_affected([{"vendor": "Atlassian", "product": "Confluence Server", "ranges": CONFLUENCE_SPLIT}]), kev=True)
        details = {}
        index = correlation.build_product_index([cve])
        list(correlation._match_candidates("Confluence Server", correlation.parse_version("7.13.2"), correlation._norm("Confluence Server"), index,
                                           {cve.id: cve}, details=details))
        self.assertEqual(details[cve.id]["range"], {"introduced": "7.13.0", "fixed": "7.13.7"})


class TestBranchBoundsFromTheCveList(unittest.TestCase):
    """The CNA's own per-branch bounds replace a bare fix list at ingest (cveFeed.intel.overlay_branch_ranges)."""

    RECORD = {"containers": {"cna": {"affected": [{
        "vendor": "PHP Group", "product": "PHP", "packageName": "php-src",
        "versions": [{"version": "8.2.*", "lessThan": "8.2.35", "status": "affected", "versionType": "semver"},
                     {"version": "8.3.*", "lessThan": "8.3.36", "status": "affected", "versionType": "semver"},
                     {"version": "8.4.*", "lessThan": "8.4.27", "status": "affected", "versionType": "semver"}]}]}}}

    def _affected(self):
        return [{"vendor": "PHP Group", "product": "PHP", "package": "php-src", "ranges": [{"fixed": "8.2.35"}, {"fixed": "8.3.36"}, {"fixed": "8.4.27"}]}]

    def test_the_published_bounds_are_taken(self):
        from cveFeed import intel
        out, overlaid = intel.overlay_branch_ranges("CVE-2099-1", self._affected(), get=lambda *a, **k: self._resp(self.RECORD))
        self.assertTrue(overlaid)
        self.assertEqual([(r["introduced"], r["fixed"]) for r in out[0]["ranges"]], [("8.2", "8.2.35"), ("8.3", "8.3.36"), ("8.4", "8.4.27")])
        self.assertEqual(out[0]["vendor"], "PHP Group")  # the feed's naming stays

    def _resp(self, doc, status=200):
        from unittest import mock
        import json as _json
        body = _json.dumps(doc).encode()
        resp = mock.Mock(status_code=status)
        resp.iter_content = lambda size: iter([body])
        return resp

    def test_nothing_is_taken_for_a_shape_that_is_not_a_bare_fix_list(self):
        from cveFeed import intel
        calls = []
        plain = [{"product": "PHP", "ranges": [{"introduced": "8.2", "fixed": "8.2.35"}, {"introduced": "8.3", "fixed": "8.3.36"}]}]
        out, overlaid = intel.overlay_branch_ranges("CVE-2099-1", plain, get=lambda *a, **k: calls.append(1))
        self.assertEqual((out, overlaid, calls), (plain, False, []))

    def test_an_unreadable_record_leaves_the_feeds_ranges(self):
        from cveFeed import intel

        def boom(*a, **k):
            raise OSError("offline")
        out, overlaid = intel.overlay_branch_ranges("CVE-2099-1", self._affected(), get=boom)
        self.assertEqual((out, overlaid), (self._affected(), False))

    def test_a_record_without_both_bounds_is_not_used(self):
        from cveFeed import intel
        doc = {"containers": {"cna": {"affected": [{"product": "PHP", "versions": [{"version": "0", "lessThan": "8.2.35", "status": "affected"},
                                                                                  {"version": "0", "lessThan": "8.3.36", "status": "affected"}]}]}}}
        out, overlaid = intel.overlay_branch_ranges("CVE-2099-1", self._affected(), get=lambda *a, **k: self._resp(doc))
        self.assertEqual((out, overlaid), (self._affected(), False))


class TestUnlistedBranch(unittest.TestCase):
    """PHP2Shell lists only the branches that got a fix (8.2 to 8.5). PHP 7.4 to 8.1 are older than all of them: not cleared."""

    def _verdict(self, version, cve=PHP2SHELL, label="PHP"):
        rows = _hits([cve], label, version)
        return rows[0][1] if rows else "no match"

    def test_older_branches_are_unknown_not_cleared(self):
        for version in ("7.4.33", "8.0.30", "8.1.30", "7.3.0", "5.6.40"):
            self.assertIsNone(self._verdict(version), version)

    def test_listed_branches_are_decided_by_their_own_range(self):
        self.assertIs(self._verdict("8.2.30"), True)
        self.assertIs(self._verdict("8.3.20"), True)
        self.assertIs(self._verdict("8.4.26"), True)
        self.assertIs(self._verdict("8.5.11"), True)
        for fixed in ("8.2.35", "8.3.36", "8.4.27", "8.5.12", "8.5.13", "8.6.0", "9.0.0"):
            self.assertIs(self._verdict(fixed), False, fixed)

    def test_an_unlisted_branch_keeps_a_usable_confidence(self):
        self.assertEqual(_hits([PHP2SHELL], "PHP", "8.1.30"), [(71, None, 0.5)])

    def test_the_evidence_says_why_it_is_unknown(self):
        index = build_product_index([PHP2SHELL])
        details = {}
        list(_match_candidates("PHP", parse_version("8.1.30"), "php", index, {71: PHP2SHELL}, details=details))
        self.assertEqual(details[71]["branch_unlisted"], True)
        self.assertEqual(details[71]["lowest_listed_branch"], "8.2")

    def test_a_cold_advisory_does_not_add_noise_for_old_versions(self):
        cold = FakeCVE(79, [{"product": "PHP", "ranges": PHP_RANGES}], kev=False)  # no cvss, no kev, no epss: ice
        self.assertIs(self._verdict("8.1.30", cold), False)

    def test_other_shapes_of_range_are_unchanged(self):
        self.assertIs(self._verdict("1.18.0", _nginx_cve(80, "1.20.0", "1.25.0", kev=True), "nginx"), False)  # one range
        two = FakeCVE(81, [{"product": "widget", "ranges": [{"introduced": "1.0", "fixed": "1.9"}, {"introduced": "2.0", "fixed": "2.5"}]}], kev=True)
        self.assertIs(self._verdict("0.5", two, "widget"), False)  # not branch-style: the fix is not a patch of the branch
        mixed = FakeCVE(82, [{"product": "PHP", "ranges": PHP_RANGES + [{"introduced": "9.0", "lastAffected": "9.1"}]}], kev=True)
        self.assertIs(self._verdict("8.1.30", mixed), False)  # one odd range: do not guess

    def test_helpers(self):
        from cveFeed.correlation import branch_unlisted, lowest_listed_branch
        self.assertEqual(lowest_listed_branch(PHP_RANGES), (8, 2))
        self.assertIsNone(lowest_listed_branch(PHP_RANGES[:1]))
        self.assertTrue(branch_unlisted((8, 1, 30), PHP_RANGES))
        self.assertFalse(branch_unlisted((8, 2, 0), PHP_RANGES))
        self.assertFalse(branch_unlisted(None, PHP_RANGES))


class TestEsxiBuildRanges(unittest.TestCase):
    """VMware ESXi's advisories name each fix by its patch release and build ("ESXi70U3s-24585291"); a host's vmware-version reply states the
    release and the build (7.0.3, build 21930508, read as "7.0.3-21930508"). The ranges are cve.now's own, as stored."""

    CVE_2025_22224 = {"vendor": "VMware", "product": "ESXi", "ranges": [
        {"introduced": "8.0", "fixed": "ESXi80U3d-24585383"}, {"introduced": "8.0", "fixed": "ESXi80U2d-24585300"},
        {"introduced": "7.0", "fixed": "ESXi70U3s-24585291"}]}
    # CVE-2021-21974 (ESXiArgs): cve.now passed the record on as bare versions; the 6.x lines name a patch id, no build
    CVE_2021_21974 = {"vendor": "n/a", "product": "VMware ESXi", "ranges": [], "versions": [
        "7.0 before ESXi70U1c-17325551", "6.7 before ESXi670-202102401-SG", "6.5 before ESXi650-202102101-SG"]}

    def verdict(self, item, version):
        from cveFeed.correlation import clean_affected, item_verdict
        cleaned, = clean_affected([item])
        return item_verdict(parse_version(version), cleaned, version)[0]

    def test_each_fix_covers_its_own_update_by_build(self):
        from cveFeed.correlation import clean_affected
        cleaned, = clean_affected([self.CVE_2025_22224])
        self.assertEqual(cleaned["ranges"], [
            {"introduced": "7.0", "fixed": "7.0.3"}, {"introduced": "7.0.3", "fixed": "7.0.3-24585291", "build_bound": True},
            {"introduced": "8.0", "fixed": "8.0.2"}, {"introduced": "8.0.2", "fixed": "8.0.2-24585300", "build_bound": True},
            {"introduced": "8.0.3", "fixed": "8.0.3-24585383", "build_bound": True}])
        cases = {"7.0.3-21930508": True, "7.0.3-24585291": False, "7.0.2-17867351": True, "8.0.1-22088125": True,
                 "8.0.2-24000000": True, "8.0.2-24585300": False,  # Update 2 patched by its own fix, though below Update 3's
                 "8.0.3-24280767": True, "8.0.3-24585383": False, "6.7.0-17700523": False,
                 "7.0.3": None}  # the update without its build (nmap's port row): unknown, never "not affected"
        for version, expected in cases.items():
            self.assertIs(self.verdict(self.CVE_2025_22224, version), expected, version)

    def test_a_patch_id_keeps_only_its_line(self):
        for version, expected in {"7.0.1-16850804": True, "7.0.1-17325551": False, "7.0.3-21930508": False, "6.7.0-17700523": None,
                                  "6.5.0-4564106": None, "8.0.3-24585383": False}.items():
            self.assertIs(self.verdict(self.CVE_2021_21974, version), expected, version)

    def test_other_products_and_unreadable_lists_are_left_alone(self):
        from cveFeed.correlation import clean_affected
        workstation = {"vendor": "VMware", "product": "Workstation", "ranges": [{"introduced": "17.x", "fixed": "17.6.3"}]}
        self.assertEqual(clean_affected([workstation]), [workstation])
        mixed = {"vendor": "n/a", "product": "VMware ESXi", "ranges": [], "versions": ["7.0 before ESXi70U1c-17325551", "6.7 (all)"]}
        self.assertEqual(clean_affected([mixed])[0]["ranges"], [])  # one line it cannot read: the block stays as it was

    def test_a_long_build_after_a_dash_is_a_revision(self):
        self.assertEqual(parse_version("7.0.3-21930508").revision, 21930508)
        self.assertTrue(version_in_range(parse_version("7.0.3-21930508"), {"introduced": "7.0.3", "fixed": "7.0.3-24585291"}))
        self.assertEqual(parse_version("2.4.57-11.el9"), (2, 4, 57))  # a distribution build is still no revision


# Issue #987: one host running Grafana 12.3.3 (a web probe's fingerprint) matched 182 Grafana CVEs through the Go vulnerability database's
# entries for github.com/grafana/grafana, which list the module as affected from 0, from a +incompatible version or from a pseudo-version,
# with no fix. The records below keep the shapes the issue names.
def _go(ranges, advisory="GO-2024-2523"):
    return {"package": "github.com/grafana/grafana", "advisory": advisory, "ecosystem": "Go", "ranges": ranges}


def _ghsa(ranges, advisory="GHSA-XXXX"):
    return {"package": "github.com/grafana/grafana", "advisory": advisory, "ecosystem": "Go", "ranges": ranges}


GRAFANA_987 = [
    # CVE-2020-11110: GHSA says introduced 0, fixed 6.7.2; GO-2024-2523 only introduced 0
    FakeCVE(2011110, [_ghsa([{"introduced": "0", "fixed": "6.7.2"}]), _go([{"introduced": "0"}])]),
    # CVE-2020-13430: the CNA's product entry (before 7.0.0) beside an open Go entry
    FakeCVE(2013430, [{"vendor": "grafana", "product": "grafana", "ranges": [{"fixed": "7.0.0"}]}, _go([{"introduced": "0"}])]),
    # CVE-2022-39229: branch fixes 8.5.14 and 9.1.8, and a Go entry open from a +incompatible version
    FakeCVE(2239229, [{"vendor": "grafana", "product": "grafana", "ranges": [{"introduced": "0", "fixed": "8.5.14"},
                                                                             {"introduced": "9.0.0", "fixed": "9.1.8"}]},
                      _go([{"introduced": "5.0.0-beta1+incompatible"}])]),
    # CVE-2024-1442: fixed in the 9.5 to 10.3 lines, and a Go entry open from a pseudo-version
    FakeCVE(241442, [{"vendor": "grafana", "product": "grafana", "ranges": [{"introduced": "9.5.0", "fixed": "9.5.16"},
                                                                            {"introduced": "10.3.0", "fixed": "10.3.3"}]},
                     _go([{"introduced": "0.0.0-20250101000000-0123456789ab"}])]),
    # CVE-2018-15727 shape: the only Go database entry is on the module's +incompatible line, beside the GHSA's own bounds
    FakeCVE(1815727, [_ghsa([{"introduced": "0", "fixed": "4.6.4"}]),
                      _go([{"introduced": "0", "fixed": "4.6.4+incompatible"}, {"introduced": "5.0.0+incompatible", "fixed": "5.2.3+incompatible"}],
                          advisory="GO-2022-0707")]),
]


class TestFingerprintAgainstGoModuleEntries(unittest.TestCase):
    """#987: a version read from a product fingerprint is never compared with a Go module entry (a package registry's entry applies only
    to a version read from that registry's own files), and a version read from the module itself is not compared with the module's own
    version line, nor with an open entry when the CVE has bounded ranges for the product."""

    def hits(self, cves, version, read_from=None, name="Grafana"):
        index = build_product_index(cves)
        return {cve.id: in_range for cve, _m, in_range in _match_candidates(name, parse_version(version), _norm(name), index,
                                                                             {c.id: c for c in cves}, read_from=read_from)}

    def test_grafana_12_3_3_matches_none_of_the_issues_cves(self):
        hits = self.hits(GRAFANA_987, "12.3.3")
        self.assertNotIn(True, hits.values(), hits)
        self.assertNotIn(2011110, hits)  # only Go entries: not compared with a web probe's version at all
        self.assertNotIn(1815727, hits)

    def test_the_products_own_entries_still_decide_an_affected_release(self):
        hits = self.hits(GRAFANA_987, "6.7.1")
        self.assertIs(hits[2013430], True)
        self.assertIs(hits[2239229], True)  # before 8.5.14
        self.assertNotIn(2011110, hits)  # the GHSA's Go entry is the module's, not the fingerprint's
        self.assertIs(self.hits(GRAFANA_987, "10.3.1")[241442], True)

    def test_a_module_version_reads_the_bounded_go_entries(self):
        hits = self.hits(GRAFANA_987, "6.7.1", read_from="go")
        self.assertIs(hits[2011110], True)
        self.assertIs(hits[1815727], False)  # past 4.6.4, and the +incompatible range from 5.0.0 is never read
        self.assertIs(self.hits(GRAFANA_987, "4.6.3", read_from="go")[1815727], True)
        self.assertEqual(self.hits(GRAFANA_987, "12.3.3", read_from="go")[2011110], False)  # the GHSA's fix 6.7.2 decides, not the open GO entry

    def test_an_open_go_entry_alone_is_compared_only_with_a_module_version(self):
        alone = [FakeCVE(1, [_go([{"introduced": "0"}])])]
        self.assertEqual(self.hits(alone, "12.3.3"), {})
        self.assertIs(self.hits(alone, "12.3.3", read_from="go")[1], True)

    def test_an_entry_only_on_the_module_line_is_not_compared(self):
        only = [FakeCVE(2, [_go([{"introduced": "0", "fixed": "20.10.0-beta1+incompatible"}])])]
        self.assertEqual(self.hits(only, "12.3.3", read_from="go"), {})

    def test_a_bounded_npm_entry_still_matches_a_library_version(self):
        jquery = [FakeCVE(3, [{"package": "jquery", "ecosystem": "npm", "ranges": [{"introduced": "1.2.0", "fixed": "3.5.0"}]}])]
        self.assertIs({c: r for c, r, _ in _hits(jquery, "jquery", "3.4.1")}[3], True)

    def test_the_deciding_entry_is_the_bounded_one(self):
        cve = GRAFANA_987[0]
        details = {}
        index = build_product_index([cve])
        list(_match_candidates("Grafana", parse_version("6.7.1"), _norm("Grafana"), index, {cve.id: cve}, details=details, read_from="go"))
        self.assertEqual(details[cve.id]["affected_index"], 0)
        self.assertEqual(details[cve.id]["range"], {"introduced": "0", "fixed": "6.7.2"})


# CVE-2018-1000120 as the feed stores it: the CNA names no product ("n/a"), and GHSA-674j-7m97-j2p9 lists the NuGet package "curl" (a .NET
# packaging of libcurl published as 7.30.0.1 and 7.30.0.2 and never updated) as affected from 7.12.3 with no fix. curl 8.5.0 from an Ubuntu
# package, a banner or a web probe was put inside that open NuGet range.
CURL_NUGET = FakeCVE(181000120, [{"vendor": "n/a", "product": "n/a", "ranges": []},
                                 {"package": "curl", "advisory": "GHSA-674J-7M97-J2P9", "ecosystem": "NuGet", "versions": ["7.30.0.1", "7.30.0.2"],
                                  "ranges": [{"introduced": "7.12.3"}]}])
CURL_OWN = FakeCVE(242398, [{"vendor": "curl", "product": "curl", "ranges": [{"introduced": "8.5.0", "lastAffected": "8.6.0"}]},
                            {"package": "curl", "ecosystem": "NuGet", "ranges": [{"introduced": "7.12.3"}]}])


class TestPackageRegistryEntries(unittest.TestCase):
    """A package registry's entry (NuGet, npm, PyPI, Go, Maven, crates.io) describes that package's own release line: it is compared only
    with a version read from that registry's own files, never with a version a fingerprint or an operating system package states."""

    def hits(self, cves, name, version, read_from=None):
        index = build_product_index(cves)
        return {cve.id: in_range for cve, _m, in_range in _match_candidates(name, parse_version(version), _norm(name), index,
                                                                             {c.id: c for c in cves}, read_from=read_from)}

    def test_curl_8_5_0_is_not_read_against_the_nuget_curl_package(self):
        for name in ("curl", "libcurl"):
            self.assertNotIn(CURL_NUGET.id, self.hits([CURL_NUGET], name, "8.5.0"), name)
        self.assertEqual(_hits([CURL_NUGET], "curl/8.5.0"), [])

    def test_a_nuget_version_still_reads_the_nuget_entry(self):
        self.assertIs(self.hits([CURL_NUGET], "curl", "7.30.0.2", read_from="NuGet")[CURL_NUGET.id], True)
        self.assertNotIn(CURL_NUGET.id, self.hits([CURL_NUGET], "curl", "7.30.0.2", read_from="npm"))

    def test_the_products_own_entry_still_decides(self):
        details = {}
        index = build_product_index([CURL_OWN])
        found = {c.id: r for c, _m, r in _match_candidates("curl", parse_version("8.5.0"), _norm("curl"), index, {CURL_OWN.id: CURL_OWN},
                                                            details=details)}
        self.assertIs(found[CURL_OWN.id], True)
        self.assertEqual(details[CURL_OWN.id]["affected_index"], 0)
        self.assertIs(self.hits([CURL_OWN], "curl", "8.7.1")[CURL_OWN.id], False)  # past the product's range; the open NuGet range is not read

    def test_each_registry_is_left_out_for_a_fingerprint(self):
        for ecosystem in ("NuGet", "npm", "PyPI", "Go", "Maven", "crates.io", "PyPI:3"):
            cve = FakeCVE(7, [{"package": "widget", "ecosystem": ecosystem, "ranges": [{"introduced": "0", "fixed": "9.0"}]}])
            self.assertEqual(self.hits([cve], "widget", "1.0"), {}, ecosystem)
            self.assertIs(self.hits([cve], "widget", "1.0", read_from=ecosystem.split(":")[0].lower())[7], True, ecosystem)

    def test_other_ecosystems_keep_their_reading(self):
        for ecosystem in ("Packagist", "RubyGems", "Debian:12", "Bitnami"):
            cve = FakeCVE(8, [{"package": "widget", "ecosystem": ecosystem, "ranges": [{"introduced": "0", "fixed": "9.0"}]}])
            self.assertIs(self.hits([cve], "widget", "1.0")[8], True, ecosystem)

    def test_a_client_librarys_own_packagings_stay(self):
        cve = FakeCVE(9, [{"package": "jQuery", "ecosystem": "NuGet", "ranges": [{"introduced": "1.2", "fixed": "3.5.0"}]},
                          {"package": "org.webjars.npm:jquery", "ecosystem": "Maven", "ranges": [{"introduced": "1.2", "fixed": "3.5.0"}]}])
        self.assertIs(self.hits([cve], "jQuery", "3.4.1")[9], True)
        self.assertIs(self.hits([cve], "jQuery", "3.5.1")[9], False)


# GHSA-VPP8-G58W-M8MP as production stores it: one PyPI entry for the package twisted, fixed in 26.10.0rc1 (the version list cut short)
TWISTED_VPP8 = FakeCVE(39264, [{"package": "twisted", "ecosystem": "PyPI", "ranges": [{"introduced": "0", "fixed": "26.10.0rc1"}],
                                "versions": ["21.7.0", "22.1.0", "22.2.0", "24.3.0", "26.4.0"]}])
# CVE-2025-1974 shape: the only entry is the Go module k8s.io/ingress-nginx, whose numbers are the controller's, not nginx's
INGRESS_NGINX = FakeCVE(251974, [{"package": "k8s.io/ingress-nginx", "ecosystem": "Go", "ranges": [{"introduced": "0", "fixed": "1.11.5"}]},
                                 {"package": "github.com/kubernetes/ingress-nginx", "ecosystem": "Go",
                                  "ranges": [{"introduced": "0", "fixed": "1.31.3"}]}])


class TestReleasePackages(unittest.TestCase):
    """A product whose release IS one package's version (``correlation.RELEASE_PACKAGES``) is read against that exact package's entries,
    under the rules of every fingerprint: never a Go module's own version line, and an open entry beside a bounded one is dropped (#989)."""

    def hits(self, cves, name, version, read_from=None, os_package=False, details=None):
        index = build_product_index(cves)
        return {cve.id: in_range for cve, _m, in_range in _match_candidates(name, parse_version(version), _norm(name), index,
                                                                             {c.id: c for c in cves}, raw=version, read_from=read_from,
                                                                             os_package=os_package, details=details)}

    def test_twisted_web_22_1_0_matches_ghsa_vpp8_g58w_m8mp(self):
        for name in ("Twisted Web", "TwistedWeb", "Twisted httpd", "TwistedWeb httpd"):
            details = {}
            self.assertIs(self.hits([TWISTED_VPP8], name, "22.1.0", details=details)[TWISTED_VPP8.id], True, name)
            self.assertEqual(details[TWISTED_VPP8.id]["affected_index"], 0)
        self.assertIs(self.hits([TWISTED_VPP8], "Twisted Web", "26.10.0")[TWISTED_VPP8.id], False)
        self.assertEqual(sorted(cve for cve, in_range, _c in _hits([TWISTED_VPP8], "Twisted Web:22.1.0") if in_range), [TWISTED_VPP8.id])

    def test_only_that_registry_and_that_package(self):
        for item in ({"package": "twisted", "ecosystem": "npm"}, {"package": "twisted", "ecosystem": "NuGet"},
                     {"package": "twisted-iocpsupport", "ecosystem": "PyPI"}, {"package": "txtwisted", "ecosystem": "PyPI"}):
            cve = FakeCVE(11, [{**item, "ranges": [{"introduced": "0", "fixed": "99.0"}]}])
            self.assertNotIn(True, self.hits([cve], "Twisted Web", "22.1.0").values(), item)
        self.assertEqual(correlation.release_packages(_norm("Twisted Web")), frozenset({("pypi", "twisted")}))

    def test_an_operating_system_package_is_not_read_against_the_registry(self):
        # python3-twisted 24.3.0-1ubuntu0.3 on a host: the distribution's own build and patches, never the PyPI release line
        self.assertNotIn(TWISTED_VPP8.id, self.hits([TWISTED_VPP8], "twisted", "24.3.0", os_package=True))
        self.assertIs(self.hits([TWISTED_VPP8], "twisted", "24.3.0")[TWISTED_VPP8.id], True)  # the same version from a fingerprint

    def test_grafana_stays_unmatched(self):
        self.assertEqual(correlation.release_packages(_norm("Grafana")), frozenset())
        for version in ("12.3.3", "6.7.1"):
            hits = self.hits(GRAFANA_987, "Grafana", version)
            self.assertNotIn(2011110, hits)  # its only entries are the Go module's
            self.assertNotIn(1815727, hits)

    def test_curl_and_libcurl_stay_unmatched_against_the_nuget_curl_package(self):
        for name in ("curl", "libcurl"):
            self.assertEqual(correlation.release_packages(_norm(name)), frozenset(), name)
            self.assertNotIn(CURL_NUGET.id, self.hits([CURL_NUGET], name, "8.5.0"), name)

    def test_nginx_stays_unmatched_against_ingress_nginx(self):
        self.assertEqual(correlation.release_packages(_norm("nginx")), frozenset())
        for version in ("1.31.2", "1.10.0"):
            self.assertNotIn(True, self.hits([INGRESS_NGINX], "nginx", version).values(), version)

    def test_a_listed_go_module_never_reads_its_module_line(self):
        gitea = FakeCVE(12, [{"package": "code.gitea.io/gitea", "ecosystem": "Go",
                              "ranges": [{"introduced": "0", "fixed": "1.4.3+incompatible"},
                                         {"introduced": "0.0.0-20250101000000-0123456789ab"}]}])
        self.assertEqual(self.hits([gitea], "Gitea", "1.2.0"), {})
        bounded = FakeCVE(13, [{"package": "code.gitea.io/gitea", "ecosystem": "Go", "ranges": [{"introduced": "0", "fixed": "1.22.2"}]}])
        self.assertIs(self.hits([bounded], "Gitea", "1.22.1")[13], True)
        self.assertIs(self.hits([bounded], "Gitea", "1.22.2")[13], False)

    def test_the_bounded_entry_still_wins_over_an_open_package_entry(self):
        # #989: the CVE's bounded entry for the product decides; the package's open entry beside it is dropped
        cve = FakeCVE(14, [{"vendor": "twistedmatrix", "product": "twisted", "ranges": [{"introduced": "0", "fixed": "22.4.0"}]},
                           {"package": "twisted", "ecosystem": "PyPI", "ranges": [{"introduced": "0"}]}])
        self.assertIs(self.hits([cve], "Twisted Web", "22.1.0")[14], True)
        self.assertIs(self.hits([cve], "Twisted Web", "24.3.0")[14], False)

    def test_every_row_names_a_package_registry_and_says_why(self):
        for names, ecosystem, packages, why in correlation.RELEASE_PACKAGES:
            self.assertIn(ecosystem, correlation.PACKAGE_ONLY_ECOSYSTEMS, names)
            self.assertTrue(names and packages and len(why) > 20, names)
            for name in names:
                self.assertNotIn(_norm(name), {"grafana", "nginx", "curl", "libcurl"}, name)
