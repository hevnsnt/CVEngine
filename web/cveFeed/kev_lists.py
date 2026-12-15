"""Which known-exploited list names a CVE.

Three public lists say a CVE is exploited in the wild: CISA's Known Exploited Vulnerabilities catalog (``cisa_kev``), VulnCheck KEV
(``vulncheck_kev``, with a key) and ENISA EUVD's exploited filter (``euvd``). ``CVEEntry.kev`` is the combined flag: true when any of
them lists the CVE, or when cve.now says it is known exploited. The per-list detail is stored in ``CVEEntry.intel['kev']``, keyed by
the intel source name, so each list can be read on its own.

Surfaces use these helpers so a word for one list is printed only when that list lists the CVE. The rules:

* ``cisa_kev`` is True only when CISA's catalog lists the CVE (``intel['kev']`` has ``cisa_kev``).
* A list that is not in the stored detail is False when some other list (or a known combined flag of False) settles it, and None
  when the combined flag is set (or unknown) and no list is named: the feed says exploited, but no list is recorded for it.
* ``ransomware_use`` carries the ``knownRansomwareCampaignUse`` value only for the lists that store it (CISA and VulnCheck); EUVD does
  not store it, so it has no key.
"""

CISA = 'cisa_kev'
VULNCHECK = 'vulncheck_kev'
EUVD = 'euvd'

LABELS = {CISA: 'CISA KEV', VULNCHECK: 'VulnCheck KEV', EUVD: 'ENISA EUVD'}
CISA_CATALOG_URL = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'


def listed_detail(intel):
    """The ``intel['kev']`` mapping (source name to its detail), or {} when the CVE has none."""
    if not isinstance(intel, dict):
        return {}
    kev = intel.get('kev')
    return kev if isinstance(kev, dict) else {}


def _one(name, listed, combined):
    if name in listed:
        return True
    if listed or combined is False:
        return False
    return None


def flags(intel, combined):
    """``{'kev', 'cisa_kev', 'vulncheck_kev', 'euvd_exploited', 'ransomware_use'}`` for one CVE (see the module docstring)."""
    listed = listed_detail(intel)
    ransomware = {}
    for name in (CISA, VULNCHECK):
        detail = listed.get(name)
        if isinstance(detail, dict) and 'ransomware' in detail:
            ransomware[name] = bool(detail.get('ransomware'))
    return {'kev': combined,
            CISA: _one(CISA, listed, combined),
            VULNCHECK: _one(VULNCHECK, listed, combined),
            'euvd_exploited': _one(EUVD, listed, combined),
            'ransomware_use': ransomware}


def names(intel, combined=True):
    """The lists that name the CVE, as words for a surface: 'CISA KEV', 'CISA KEV and VulnCheck KEV', or 'known exploited' when the
    combined flag is set but no list is recorded. '' when the CVE is not known exploited."""
    listed = listed_detail(intel)
    found = [LABELS[n] for n in (CISA, VULNCHECK, EUVD) if n in listed]
    if not found:
        return 'known exploited' if combined else ''
    if len(found) == 1:
        return found[0]
    return ', '.join(found[:-1]) + ' and ' + found[-1]


def badge(intel, combined=True):
    """A short badge word for a card or a row: the one list that lists the CVE when only one does, else 'Known exploited'."""
    listed = listed_detail(intel)
    found = [n for n in (CISA, VULNCHECK, EUVD) if n in listed]
    if len(found) == 1:
        return LABELS[found[0]]
    if found or combined:
        return 'Known exploited'
    return ''


BADGE_WORDS = tuple(LABELS.values()) + ('Known exploited',)


def is_badge(text):
    """Whether a badge word (from ``badge``) says the CVE is known exploited, so a surface can count or colour it."""
    return str(text or '').startswith(BADGE_WORDS)


def phrase(intel, combined=True):
    """'listed as exploited in the wild by CISA KEV' (the lists that name it), or 'known to be exploited in the wild' when the
    combined flag is set but no list is recorded. '' when the CVE is not known exploited. Reads inside a sentence, lower case."""
    found = names(intel, combined)
    if not found:
        return ''
    if found == 'known exploited':
        return 'known to be exploited in the wild'
    return f'listed as exploited in the wild by {found}'
