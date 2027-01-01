"""What an AI question is worth, as one small number: the order of the proof queue (``hot_validation.sweep``, ``proof.check_work``) for the AI's work.

There is no second queue. ``AIJob.priority`` is this number, so ``ai_jobs.next_jobs`` hands the questions out in the same order the checks run in:

0. a KEV match nothing has decided yet
1. an undecided critical match with a public exploit
2. what a person asked for (they are waiting for it, and it is rare)
3. a draft of a check that needs repair or has not been judged
4. a CVE with an undecided host and no check
5. everything else about a finding (triage and check plans)
6. and up: background work (host reviews, records of CVEs, names, tags)

The last two give way first when the day's AI budget runs short (``ai_budget.short``): what is held stays queued, and nothing raises a limit. The limits
on the number of questions a day keep a share for 0 and 1 (``kept``), and at a full limit such a question takes the place of a lesser one that is only
queued (``ai_jobs.give_way``).
"""
KEV, EXPLOIT, PERSON, REPAIR, GAP, REST, BACKGROUND = 0, 1, 2, 3, 4, 5, 6
LOW = REST  # this and every higher number waits while the budget is short
CRITICAL = 9.0
KEPT_PERCENT = 20  # of every limit on a day's number of questions: what only undecided KEV and exploited matches may use


def kept(cap):
    """How many of a day's ``cap`` questions lesser work never uses. The limit itself stays what it is: lesser work stops earlier."""
    return max(1, cap * KEPT_PERCENT // 100) if cap > 1 else 0


def room(worth, used, cap):
    """Whether a question worth ``worth`` may still be asked today, with ``used`` of ``cap`` asked. A KEV listing at noon found the day's questions used up by
    lesser findings, and waited until midnight UTC; with a backlog of thousands it did so every day for a week. Critical matches with a public exploit use the
    share that is kept too, but not its last half: that is for KEV matches alone."""
    share = kept(cap)
    return used < cap - (0 if worth <= KEV else (share + 1) // 2 if worth <= EXPLOIT else share)


def undecided(match, row=None):
    """Whether nothing has decided the match yet: the Python form of ``hot_validation.undecided_q`` with its triage row. A check's hit decides it only when
    it is proof (``proof.facet_of``, asked for the few matches a check confirmed), and a model's word that the host is not affected decides nothing."""
    from cveFeed import proof
    from cveFeed.hot_validation import CLOSED_BY_RULE
    if match.distro_status == 'patched' or match.remediation_status != 'open':
        return False
    if match.ai_verdict == 'not_affected' and (match.ai_reason or '').startswith(CLOSED_BY_RULE):
        return False
    return not proof.flagged(match, row or getattr(match, 'triage', None)) or proof.facet_of(match) != 'proven'


def of_match(match, row=None):
    """The worth of a question about one CVE match (its ``cve_entry`` loaded): ``KEV``, ``EXPLOIT`` or ``REST``."""
    from cveFeed import proof
    if match is None or not undecided(match, row):
        return REST
    return {'kev': KEV, 'exploit': EXPLOIT}.get(proof.urgency(match.cve_entry), REST)


def of_cve(cve_id, other=BACKGROUND):
    """The worth of writing about one CVE (its id in the database): ``GAP`` when a current host has an undecided match of it, else ``other``."""
    return GAP if _undecided_matches(cve_id).exists() else other


def urgent_cve(cve_id):
    """Whether a current host has an undecided match of this CVE and it is known exploited, or critical with a public exploit: work about it may use the
    share of a day's limit that is kept (``kept``)."""
    from django.db.models import Q
    exploited = Q(cve_entry__kev=True) | Q(cve_entry__exploit_db=True, cve_entry__cvss__gte=CRITICAL)
    return _undecided_matches(cve_id).filter(exploited).exists()


def _undecided_matches(cve_id):
    from cveFeed.correlation import latest_scan_q
    from cveFeed.hot_validation import undecided_q
    from cveFeed.models import CVEMatch
    return CVEMatch.objects.filter(undecided_q(''), cve_entry_id=cve_id).filter(latest_scan_q('subdomain__'))


def match_expr(prefix='match__'):
    """The database form of ``of_match`` over Triage rows that have a CVE match."""
    from django.db.models import Case, IntegerField, Q, Value, When
    from cveFeed.hot_validation import undecided_q
    open_question = undecided_q(prefix)
    return Case(When(open_question & Q(**{prefix + 'cve_entry__kev': True}), then=Value(KEV)),
                When(open_question & Q(**{prefix + 'cve_entry__exploit_db': True, prefix + 'cve_entry__cvss__gte': CRITICAL}), then=Value(EXPLOIT)),
                default=Value(REST), output_field=IntegerField())
