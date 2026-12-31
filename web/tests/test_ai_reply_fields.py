"""Every field a model's reply can carry, and what becomes of it when it is missing, empty, unknown, too long, about itself or against another field. The rule
(docs/AI-REVIEWER.md, "What a reply may do"): only a reply that is right as it came closes a finding, lowers one or starts a step."""
import copy
import json
from unittest import mock

from django.test import SimpleTestCase

from cveFeed import host_reply, reviewer
from cveFeed.models import Triage
from cvengine import ai_providers
from tests.test_host_review_job import Fixture

REFS = {'f1': 1, 'f2': 2, 'f3': 3}
NOTE = 'The version shown is outside the affected range.'
CLOSES = {'findings': [{'ref': 'f1', 'verdict': 'false_positive', 'confidence': 'high', 'reason_code': 'version_not_affected', 'same_as': '', 'note': NOTE},
                       {'ref': 'f2', 'verdict': 'true_open', 'confidence': 'high', 'reason_code': 'plausible_exposure', 'same_as': '', 'note': 'Nothing rules it out.'}],
          'next_step': {'action': 'none', 'target': '', 'reason_code': 'nothing_to_do', 'note': ''}, 'host_note': 'Read together.'}
STARTS = {**CLOSES, 'findings': [CLOSES['findings'][1]], 'next_step': {'action': 'ask_person', 'target': '', 'reason_code': 'needs_person', 'note': 'A person should look.'}}
GONE = object()
# (where, field, what it holds) and what the server does with a reply that would act: 'refused' (no answer: asked again) or 'unsafe' (read, and acts on nothing)
FIELDS = [
    ('reply', 'findings', GONE, 'refused'), ('reply', 'findings', None, 'refused'), ('reply', 'findings', {}, 'refused'), ('reply', 'next_step', GONE, 'refused'),
    ('reply', 'next_step', None, 'refused'), ('reply', 'next_step', 'none', 'refused'), ('reply', 'host_note', GONE, 'unsafe'), ('reply', 'host_note', None, 'unsafe'),
    ('reply', 'host_note', 7, 'refused'), ('reply', 'host_note', 'word ' * 400, 'unsafe'), ('reply', 'extra', 'x', 'refused'),
    ('closing', 'ref', GONE, 'refused'), ('closing', 'ref', '', 'refused'), ('closing', 'ref', 'f9', 'refused'), ('closing', 'ref', 'f2', 'refused'),
    ('closing', 'verdict', GONE, 'refused'), ('closing', 'verdict', '', 'refused'), ('closing', 'verdict', 'False_Positive', 'refused'),
    ('closing', 'confidence', GONE, 'refused'), ('closing', 'confidence', '', 'refused'), ('closing', 'confidence', 'certain', 'refused'),
    ('closing', 'reason_code', GONE, 'unsafe'), ('closing', 'reason_code', '', 'unsafe'), ('closing', 'reason_code', None, 'unsafe'),
    ('closing', 'reason_code', 'it_is_old', 'unsafe'), ('closing', 'reason_code', 'plausible_exposure', 'unsafe'),
    ('closing', 'reason_code', 'confirmed_by_evidence', 'unsafe'), ('closing', 'reason_code', 'remediated', 'unsafe'),
    ('closing', 'reason_code', 'duplicate', 'unsafe'), ('closing', 'reason_code', 'same_as_ref', 'unsafe'),
    ('closing', 'same_as', GONE, 'unsafe'), ('closing', 'same_as', None, 'unsafe'), ('closing', 'same_as', 'none', 'unsafe'), ('closing', 'same_as', 'f9', 'refused'),
    ('closing', 'same_as', 'f1', 'unsafe'), ('closing', 'same_as', 5, 'refused'),
    ('closing', 'note', GONE, 'unsafe'), ('closing', 'note', '', 'unsafe'), ('closing', 'note', None, 'unsafe'), ('closing', 'note', 'n/a', 'unsafe'),
    ('closing', 'note', ['x'], 'refused'), ('closing', 'note', NOTE * 40, 'unsafe'), ('closing', 'extra', 1, 'refused'),
    # a slip in another finding: which one the model meant is not known, so nothing closes
    ('other', 'reason_code', GONE, 'unsafe'), ('other', 'reason_code', 'x', 'unsafe'), ('other', 'same_as', 'f2', 'unsafe'), ('other', 'same_as', GONE, 'unsafe'),
    ('other', 'note', GONE, 'unsafe'), ('other', 'note', NOTE * 40, 'unsafe'), ('other', 'verdict', GONE, 'refused'),
    ('step', 'action', GONE, 'refused'), ('step', 'action', '', 'refused'), ('step', 'action', 'reboot', 'refused'), ('step', 'target', GONE, 'unsafe'),
    ('step', 'target', None, 'unsafe'), ('step', 'target', 'f9', 'refused'), ('step', 'target', 'none', 'unsafe'), ('step', 'reason_code', GONE, 'unsafe'),
    ('step', 'reason_code', '', 'unsafe'), ('step', 'reason_code', 'because', 'unsafe'), ('step', 'note', GONE, 'unsafe'), ('step', 'note', 4, 'refused'),
    ('step', 'note', NOTE * 40, 'unsafe'), ('step', 'extra', 1, 'refused'),
]


def changed(body, where, field, value):
    body = copy.deepcopy(body)
    part = {'reply': body, 'closing': body['findings'][0], 'other': body['findings'][-1], 'step': body['next_step']}[where]
    if value is GONE:
        part.pop(field)
    else:
        part[field] = value
    return body


def read(body):
    return host_reply.validate(body if isinstance(body, str) else json.dumps(body), REFS)


class HostReviewFields(SimpleTestCase):
    def outcome(self, body):
        parsed, why = read(body)
        return 'refused' if parsed is None and why else 'unsafe' if parsed['unsafe'] else 'acts'

    def test_control_the_replies_as_they_came_act(self):
        self.assertEqual((self.outcome(CLOSES), self.outcome(STARTS)), ('acts', 'acts'))
        self.assertEqual(read(CLOSES)[0]['adjusted'], {})

    def test_every_field_of_a_reply_that_would_close(self):
        for where, field, value, want in FIELDS:
            with self.subTest(where=where, field=field, value=str(value)[:30]):
                self.assertEqual(self.outcome(changed(CLOSES, where, field, value)), want)

    def test_every_field_of_a_reply_that_would_start_a_step(self):
        for where, field, value, want in FIELDS:
            if where != 'closing':
                with self.subTest(where=where, field=field, value=str(value)[:30]):
                    self.assertEqual(self.outcome(changed(STARTS, where, field, value)), want)

    def test_every_allowed_field_is_in_the_table(self):
        named = {where: {f for w, f, _v, _o in FIELDS if w == where} - {'extra'} for where in ('reply', 'closing', 'step')}
        self.assertEqual(named, {'reply': host_reply.REPLY_KEYS, 'closing': host_reply.FINDING_KEYS, 'step': host_reply.STEP_KEYS})

    def test_a_step_that_says_there_is_nothing_to_do_does_not_start(self):
        self.assertEqual(self.outcome(changed(STARTS, 'step', 'reason_code', 'nothing_to_do')), 'unsafe')

    def test_duplicates_in_a_circle_of_any_length_and_of_an_unanswered_finding(self):
        def pairs(*same):
            return {**CLOSES, 'findings': [{**CLOSES['findings'][0], 'ref': ref, 'reason_code': code, 'same_as': to} for ref, code, to in same]}
        self.assertEqual(self.outcome(pairs(('f1', 'duplicate', 'f2'), ('f2', 'same_as_ref', 'f1'))), 'unsafe')
        self.assertEqual(self.outcome(pairs(('f1', 'duplicate', 'f2'), ('f2', 'duplicate', 'f3'), ('f3', 'duplicate', 'f1'))), 'unsafe')
        self.assertEqual(self.outcome(pairs(('f1', 'duplicate', 'f2'))), 'unsafe')  # f2 is a finding of the packet the reply says nothing about
        self.assertEqual(self.outcome(pairs(('f1', 'duplicate', 'f2'), ('f2', 'version_not_affected', ''))), 'acts')

    def test_a_key_given_twice_and_two_different_replies_are_no_answer(self):
        text = json.dumps(CLOSES)
        self.assertEqual(self.outcome(text.replace('"verdict": "false_positive"', '"verdict": "true_open", "verdict": "false_positive"')), 'refused')
        self.assertEqual(self.outcome(json.dumps(STARTS) + '\n' + text), 'refused')
        self.assertEqual(self.outcome(text + '\n' + text), 'acts')  # the same reply twice says one thing

    def test_a_reply_that_acts_on_nothing_is_put_right_and_counted(self):
        parsed, _why = read(changed({**CLOSES, 'findings': [CLOSES['findings'][1]]}, 'other', 'reason_code', GONE))
        self.assertEqual((parsed['unsafe'], parsed['adjusted'], parsed['findings'][0]['reason_code']), ('', {'reason_code': 1}, 'other'))


class FindingReviewFields(Fixture):
    """The verdict on one finding, posted by the container (``reviewer.apply_verdict``)."""

    def post(self, **over):
        match = self.match()
        row = Triage.objects.get(match=match)
        key = next(p['review_key'] for p in reviewer.next_packets(10) if p['ref'] == f't{row.pk}')
        packet = {'review_key': key, 'verdict': 'false_positive', 'confidence': 'high', 'reason_code': 'version_not_affected', 'note': NOTE,
                  'whole_note': NOTE, 'model': 'm', **over}
        try:
            reviewer.apply_verdict(f't{row.pk}', {k: v for k, v in packet.items() if v is not GONE})
        except reviewer.VerdictError:
            return 'refused'
        return self.status_of(match)

    def test_every_field(self):
        self.assertEqual(self.post(), 'false_positive')  # the control: right as it came
        for field, value, want in (
                ('verdict', GONE, 'refused'), ('verdict', 'fake', 'refused'), ('confidence', GONE, 'refused'), ('confidence', 'sure', 'refused'),
                ('reason_code', GONE, 'refused'), ('reason_code', '', 'refused'), ('reason_code', 'x', 'refused'), ('reason_code', 'duplicate', 'open'),
                ('reason_code', 'plausible_exposure', 'open'), ('reason_code', 'confirmed_by_evidence', 'open'), ('reason_code', 'remediated', 'open'),
                ('note', GONE, 'open'), ('note', '', 'open'), ('note', 'Placeholder', 'open'), ('whole_note', NOTE * 60, 'open'), ('whole_note', 5, 'refused')):
            with self.subTest(field=field, value=str(value)[:30]):
                self.assertEqual(self.post(**{field: value}), want)

    def test_a_container_that_still_cuts_the_note_closes_nothing_with_a_cut_one(self):
        self.assertEqual(self.post(whole_note=GONE, note=(NOTE + ' ') * 40), 'open')
        self.assertEqual(self.post(whole_note=GONE), 'false_positive')


class TriageFields(SimpleTestCase):
    BASE = {'classification': 'likely_false_positive', 'severity_adjust': 0, 'severity_reason': '', 'reason': 'The version is fixed.', 'impact': '',
            'validation_steps': []}

    def taken(self, **over):
        body = {k: v for k, v in {**self.BASE, **over}.items() if v is not GONE}
        parsed, _why = ai_providers.validate_triage(json.dumps(body))
        return parsed is not None

    def test_an_answer_that_lowers_a_finding_says_why_and_is_not_corrected(self):
        self.assertTrue(self.taken())
        for over in ({'reason': GONE}, {'reason': ''}, {'reason': '   '}, {'reason': 'x ' * 2000}, {'classification': 'Likely_False_Positive'}, {'severity_adjust': 1, 'severity_reason': 'Worse.'},
                     {'classification': 'likely', 'severity_adjust': -1, 'severity_reason': ''}, {'classification': 'likely', 'severity_adjust': -1, 'severity_reason': GONE},
                     {'classification': 'likely', 'severity_adjust': -1, 'severity_reason': 'x ' * 2000}):
            with self.subTest(**{k: str(v)[:20] for k, v in over.items()}):
                self.assertFalse(self.taken(**over))

    def test_an_answer_that_lowers_nothing_is_read_as_before(self):
        self.assertTrue(self.taken(classification='likely', reason='x ' * 2000))


class ContainerReply(SimpleTestCase):
    def test_a_key_given_twice_is_no_reply(self):
        from cveFeed.ai_compare import reviewer_modules
        _jobs, guard, _prompts = reviewer_modules()
        self.assertEqual(guard.reply_value('{"verdict": "true_open"}'), {'verdict': 'true_open'})
        with self.assertRaises(guard.ReplyError):
            guard.reply_value('{"verdict": "true_open", "verdict": "false_positive"}')


class StoredRepliesTests(Fixture):
    def test_an_unsafe_reply_is_asked_again_once_and_then_closes_nothing(self):
        found = self.match()
        body = self.body({'f1': {'verdict': 'false_positive', 'confidence': 'high', 'same_as': '', 'note': NOTE}})
        review = self.deliver(self.queue(), body)
        self.assertEqual((self.status_of(found), review.status), ('open', 'queued'))
        with mock.patch('cveFeed.host_review.logger'):
            review = self.deliver(review, body)
        self.assertEqual(self.status_of(found), 'open')
