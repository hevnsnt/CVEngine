"""The reply of a host review (``cveFeed.host_review``): read, checked, and never acted on unless it is right as it came.

One rule: **a reply this server had to fill in or correct closes no finding and starts no step.** What each field may hold, and what happens when it is
missing, empty, unknown, too long, about itself or against another field, is the table in docs/AI-REVIEWER.md ("What a reply may do"), and
tests/test_host_review_reply_fields.py holds one test for each cell of it.
"""
from collections import Counter

STEP_REASONS = ('needs_proof', 'needs_fresh_data', 'needs_visual', 'needs_check', 'needs_person', 'nothing_to_do')
SAME_AS = 'same_as_ref'     # a reason code of this call only: "the same as the finding I name in same_as"
DUPLICATE = (SAME_AS, 'duplicate')
SPEAKS_FOR_THE_FINDING = ('confirmed_by_evidence', 'plausible_exposure', 'remediated')  # reason codes no false positive can have
NOTE_CHARS = 600
HOST_NOTE_CHARS = 1200
REPLY_KEYS = {'findings', 'next_step', 'host_note'}
FINDING_KEYS = {'ref', 'verdict', 'confidence', 'reason_code', 'same_as', 'note'}
STEP_KEYS = {'action', 'target', 'reason_code', 'note'}
NO_REF = ('', 'none', 'empty', 'null', 'n/a')  # how a model writes "no ref" where the answer is an empty string
SLIP_WORDS = {'reason_code': 'its reason_code is missing or is not one of the codes', 'same_as_itself': 'same_as names the finding itself',
              'long_note': 'its note is too long', 'no_note': 'it has no note that says why', 'no_ref': 'a ref is neither a ref of the packet nor an empty string',
              'duplicate_of_nothing': 'it is called a duplicate and same_as names no finding this reply answers',
              'duplicate_circle': 'it is called a duplicate of a finding that is called a duplicate of it',
              'contradiction': 'its reason_code says the opposite of what it decides'}
WHERE = {('finding', True): 'a finding is called a false positive and ', ('step', True): 'next_step names an action and ',
         ('finding', False): 'the reply would close a finding or start a step, and in another finding ',
         ('step', False): 'the reply calls a finding a false positive, and in next_step ',
         ('host_note', False): 'the reply would close a finding or start a step, and of host_note '}


def _text(value, limit, what, slips):
    """``value`` as the text of a note. A note longer than its room is cut at a word and ``long_note`` is added to ``slips``. The caller keeps the whole
    text (``parsed['said']``): what a note repeats is looked for before it is cut."""
    if not isinstance(value, str):
        raise ValueError(f'{what} must be text')
    if len(value) > limit:
        slips.append('long_note')
        value = value[:limit].rsplit(' ', 1)[0].rstrip() or value[:limit]
    return value


def _ref(value, slips):
    """``value``, with the usual ways to write "no ref" (left out, null, "none") read as an empty string. ``no_ref`` is added to ``slips`` for each way but
    the right one, an empty string."""
    if value == '':
        return ''
    if value is None or (isinstance(value, str) and value.strip().lower() in NO_REF):
        slips.append('no_ref')
        return ''
    return value


def _duplicate_slip(item, by_ref):
    """What is wrong with a false positive that is said to be another finding again: '' or the name of the slip. The other finding has to be named and
    answered in the same reply, and must not lead back here: of two findings each called the duplicate of the other, one is real."""
    at, passed = item, {item['ref']}
    while at['verdict'] == 'false_positive' and at['reason_code'] in DUPLICATE:
        if at['same_as'] not in by_ref:
            return 'duplicate_of_nothing'
        if at['same_as'] in passed:
            return 'duplicate_circle'
        passed.add(at['same_as'])
        at = by_ref[at['same_as']]
    return ''


def _finding(item, refs, seen):
    """One entry of ``findings``: ``(the entry as stored, its slips)``. ValueError when what it decides cannot be read."""
    from cveFeed import reviewer
    if not isinstance(item, dict) or set(item) - FINDING_KEYS or not {'ref', 'verdict', 'confidence'} <= set(item):
        raise ValueError('a finding has keys the schema does not have, or lacks ref, verdict or confidence')
    ref = item['ref']
    if not isinstance(ref, str) or ref not in refs:
        raise ValueError('a finding names a ref that is not in the packet')
    if ref in seen:
        raise ValueError('a ref is answered twice')
    if item['verdict'] not in reviewer.VERDICTS:
        raise ValueError('a verdict is not one of the verdicts')
    if item['confidence'] not in reviewer.CONFIDENCES:
        raise ValueError('a confidence is not one of the confidences')
    slips, closes, code = [], item['verdict'] == 'false_positive', item.get('reason_code')
    if code not in (*reviewer.REASON_CODES, SAME_AS):
        slips.append('reason_code')
        code = 'other'
    same = _ref(item.get('same_as'), slips)
    if same and (not isinstance(same, str) or same not in refs):
        raise ValueError('same_as names a ref that is not in the packet')
    if same == ref:
        slips.append('same_as_itself')
        same = ''
    note = '' if item.get('note') is None else item['note']
    cut = _text(note, NOTE_CHARS, 'a note', slips)
    if item.get('note') is None or (closes and not reviewer.usable_note(note)):
        slips.append('no_note')
    if closes and code in SPEAKS_FOR_THE_FINDING:
        slips.append('contradiction')
    return {'ref': ref, 'verdict': item['verdict'], 'confidence': item['confidence'], 'reason_code': code, 'same_as': same, 'note': cut, 'whole_note': note}, slips


def _step(step, refs):
    """``next_step``: ``(the step as stored, its whole note, its slips)``. ValueError when what it decides cannot be read."""
    from cveFeed import host_actions
    if not isinstance(step, dict) or set(step) - STEP_KEYS or 'action' not in step:
        raise ValueError('next_step has keys the schema does not have, or no action')
    if not isinstance(step['action'], str) or step['action'] not in host_actions.ACTIONS:
        raise ValueError('next_step names an action that is not an action of the review')
    slips, starts, reason = [], step['action'] != 'none', step.get('reason_code')
    target = _ref(step.get('target'), slips)
    if target and (not isinstance(target, str) or target not in refs):
        raise ValueError('next_step names a target that is not a ref of the packet')
    if reason not in STEP_REASONS:
        slips.append('reason_code')
        reason = 'nothing_to_do'
    elif starts and reason == 'nothing_to_do':
        slips.append('contradiction')
    note = '' if step.get('note') is None else step['note']
    cut = _text(note, NOTE_CHARS, 'a note', slips)
    if step.get('note') is None:
        slips.append('no_note')
    return {'action': step['action'], 'target': target, 'reason_code': reason, 'note': cut}, note, slips


def validate(text, refs, offered=None):
    """``(parsed, '')`` for a reply that answers the question, else ``(None, reason)`` (the reason is fixed wording, safe to send back to the model):
    the reply is one JSON object with only the keys ``findings``, ``next_step`` and ``host_note``; every finding names a ref of this packet (a ref of
    another host or project is not in ``refs``) at most once, with a verdict, a confidence and a ``same_as`` that are in the fixed
    lists; the next step names an action of ``host_actions.ACTIONS`` and a target that is a ref of this packet or empty.
    Whether the action and its target were OFFERED is not a schema question: that step is stored as refused (``host_review.store_step``).

    Slips in the other fields are put right here instead of costing a second call on the whole host: a note over its room is cut, a reason code that is
    missing or unknown becomes ``other`` (a step's: ``nothing_to_do``), and a finding that names itself in ``same_as`` names nothing.
    ``parsed['adjusted']`` counts them (``{what: times}``), so nothing is hidden. That holds only where the reply acts on nothing. When it calls a
    finding a false positive or names a step other than ``none``, a slip anywhere in it is in ``parsed['unsafe']`` (the words of one): ``job_answer`` asks
    again. A slip in one finding counts for the others too: a real finding that names itself in ``same_as`` meant another one, and that one must not close.
    What a reply says about a finding, its verdict, its confidence and its ref, is never guessed. ``parsed['said']`` holds every note whole, as the model
    wrote it."""
    from cvengine.ai_providers import extract_json
    body = extract_json(text, keys=('findings', 'next_step'), single=True)
    if not isinstance(body, dict):
        return None, 'the reply is not one JSON object with findings and next_step'
    if set(body) - REPLY_KEYS:
        return None, 'the reply has keys the schema does not have'
    slipped = []  # (which part, whether that part acts, the slip)
    try:
        if not isinstance(body['findings'], list) or len(body['findings']) > max(1, len(refs)):
            raise ValueError('findings must be a list with at most one entry per ref')
        by_ref = {}
        for item in body['findings']:
            found, slips = _finding(item, refs, by_ref)
            by_ref[found['ref']] = found
            slipped += [('finding', found['verdict'] == 'false_positive', slip) for slip in slips]
        if not any(slip == 'same_as_itself' for _part, _acts, slip in slipped):  # that one already says what is wrong
            slipped += [('finding', True, slip) for f in by_ref.values() if (slip := _duplicate_slip(f, by_ref))]
        step, step_note, slips = _step(body['next_step'], refs)
        starts = step['action'] != 'none'
        slipped += [('step', starts, slip) for slip in slips]
        host_note = '' if body.get('host_note') is None else body['host_note']
        slips = ['no_note'] if body.get('host_note') is None else []
        cut = _text(host_note, HOST_NOTE_CHARS, 'host_note', slips)
        slipped += [('host_note', False, slip) for slip in slips]
    except ValueError as exc:
        return None, str(exc)
    findings = list(by_ref.values())
    parsed = {'findings': findings, 'host_note': cut, 'next_step': step, 'said': [*(f['whole_note'] for f in findings), step_note, host_note], 'unsafe': '',
              'adjusted': dict(Counter(slip for _part, _acts, slip in slipped))}
    if slipped and (starts or any(f['verdict'] == 'false_positive' for f in findings)):
        part, acts, slip = min(slipped, key=lambda s: not s[1])  # a part that acts is named first
        parsed['unsafe'] = WHERE[(part, acts)] + SLIP_WORDS[slip]
    return parsed, ''
