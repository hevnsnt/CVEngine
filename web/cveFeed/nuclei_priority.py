"""What the template scanner says beside a match that moves a scanner finding up or down the list (audit N1 and N3).

- **Out-of-band proof.** An out-of-band (OAST) template matches only when the target called back to the interactsh server: the blind flaw was shown,
  not inferred. Such a finding counts as confirmed by the scanner (``cveFeed.threat.finding_confirmed``), and its fire does not wait for a validation
  (``cveFeed.threat.validation_gated``): the callback is the reproduction.
- **A verified template's CVSS score.** A template its authors verified against a real vulnerable target, whose own CVSS score
  (``classification.cvss-score``) puts it in a higher band than the severity the template states, is filed at that band, so a verified critical flaw is
  never ranked as a medium one. An unverified template keeps its stated severity: its score is the CVE's, not proof that this check is precise.
"""
CVSS_BANDS = ((9.0, 4), (7.0, 3), (4.0, 2), (0.1, 1))  # critical, high, medium, low (cveFeed.threat.CRITICAL_CVSS and HIGH_CVSS)
OAST_TAG = 'oast-confirmed'  # a finding whose template saw the target call back: the badge and a filter read it


def cvss_band(score):
    """The severity number (1 low to 4 critical) of a CVSS base score, or None for no score."""
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        return None
    return next((band for floor, band in CVSS_BANDS if score >= floor), None)


def effective_severity(severity, cvss_score=None, verified=None):
    """The severity a template finding is filed at: the template's, lifted to its CVSS band when the template is verified and the band is higher."""
    band = cvss_band(cvss_score) if verified is True else None
    return band if band is not None and band > severity else severity


def oast_proven(vuln):
    """Whether a scanner finding carries an out-of-band callback (its ``oast_interaction``): the target called back, so the flaw was shown."""
    interaction = getattr(vuln, 'oast_interaction', None)
    return isinstance(interaction, dict) and bool(interaction.get('protocol'))
