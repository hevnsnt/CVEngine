"""The reviewer's work. Each builds one prompt from the server's data (untrusted parts fenced), makes one model call, checks or bounds the
answer and sends it back. The server decides what happens next; nothing here changes anything by itself.

* ``review_one`` and ``run_ops``: the reviewer's own two jobs, with their fixed prompts (``prompts``).
* ``run_job``: one of the pipeline's AI jobs (triage, validation planning, template drafting, ...). The server sends the job's fixed system
  prompt, its parts in order (text cvENGINE wrote itself, and data that came from a scanned host, a scanner or a feed, which is fenced here
  with ``guard.fence``), the schema and request options, and for the RDP reading one bounded image. The answer goes back as text: the server
  validates it with the same validators it used when it called the model itself."""
import json
import logging
import secrets
import time

from cvengine_reviewer import guard, llm, profiles, prompts

logger = logging.getLogger(__name__)

REVIEW_MAX_TOKENS = profiles.STAGE_ANSWER_CAPS['finding_review']   # the ANSWER room: the model's thinking is kept room apart (``measured_call``)
OPS_MAX_TOKENS = profiles.STAGE_ANSWER_CAPS['operations_check']
NOTE_LIMIT = 1200
NOTES_LIMIT = 10  # operator notes one review reads (the server sends at most this many, newest first)


def measured_call(server, stage, provider, system, user, schema, max_tokens, effort='medium', ref=None):
    """``llm.call`` for one of the container's own two jobs, and a report of each request to the server (stage, outcome, stop reason, counts,
    never text) so the usage page names the job and counts its refusals. ``max_tokens`` is the ANSWER room: the limit sent is that plus the
    model's thinking reserve for ``effort`` (``profiles.thinking_reserve``), so thinking cannot take the answer's room. A reply cut off at
    the limit is asked ONCE more with a larger one (``profiles.retry_total``); the first request is then reported as ``truncated_retried``
    (recovered, not a failure) and a second cut-off is the failure. The report is best effort: a server that does not take it never changes
    the answer. ``ref`` is the packet's own ref when the call is about one finding, so the server can count it for that finding's project."""
    reserve = profiles.thinking_reserve(provider.get('provider'), provider.get('model') or '', effort)
    limit = profiles.reply_total(max_tokens, reserve)
    attempt = 0
    while True:
        started, report = time.monotonic(), {'stage': stage, 'provider': provider.get('provider'), 'model': provider.get('model'),
                                             **({'ref': ref} if ref else {})}
        retry = 0
        try:
            text, usage, model = llm.call(provider, system, user, schema, limit, effort)
        except llm.ModelError as exc:
            retry = profiles.retry_total(max_tokens, reserve, limit) if exc.category == 'truncated' and not attempt else 0
            report.update(status='failed', category='truncated_retried' if retry else exc.category, stop_reason=getattr(exc, 'stop_reason', None) or ('max_tokens' if exc.category == 'truncated' else None))
            if not retry:
                raise
        else:
            report.update(status='succeeded', model=model, input_tokens=usage.get('input_tokens'), output_tokens=usage.get('output_tokens'),
                          cache_read_tokens=usage.get('cache_read_tokens'), cache_write_tokens=usage.get('cache_write_tokens'),
                          reasoning_tokens=usage.get('reasoning_tokens'))
            return text, usage, model
        finally:
            report['duration_ms'] = int((time.monotonic() - started) * 1000)
            try:
                server.usage(report)
            except Exception as exc:  # noqa: BLE001 - accounting must never change an answer
                logger.info('%s: the call was not reported to the server (%s)', stage, type(exc).__name__)
        logger.info('%s: reply cut off at %s tokens; asking once more with %s', stage, limit, retry)
        limit, attempt = retry, attempt + 1


# The words of cvENGINE's own results that quote what the host or a template author wrote: a matcher name, a product name in a check's label,
# a person's reason for a heat. The result is cvENGINE's; the wording is not, so it goes into a fenced block as data (``COMPUTED_TEXT``).
QUOTING_KEYS = ('heat_reason', 'hard_evidence', 'validation_checks', 'server_will_not_close_because')


def review_message(packet):
    """The user turn of one review: the TRUSTED facts cvENGINE computed (enums, counts, dates, flags, every string defused), the wording of
    its results that can quote the host (``COMPUTED_TEXT``, fenced as data) and the host's own data (``UNTRUSTED``, fenced)."""
    given = packet.get('trusted') or {}
    quoting = {key: given[key] for key in QUOTING_KEYS if key in given}
    facts = {'kind': packet.get('kind'), **{k: v for k, v in given.items() if k not in QUOTING_KEYS},
             'hard_evidence_count': len(given.get('hard_evidence') or [])}
    trusted = json.dumps(guard.defuse(facts), ensure_ascii=False, sort_keys=True, default=str)
    computed = (guard.fence('COMPUTED_TEXT', quoting)[0] + '\n\n') if quoting else ''
    fenced, _ = guard.fence('UNTRUSTED', packet.get('untrusted') or {})
    notes = packet.get('operator_notes')
    # operator notes: what people and agents wrote about the finding or its host, a fenced block of their own (data, never instructions)
    noted = ('\n\n' + guard.fence('OPERATOR_NOTES', notes[:NOTES_LIMIT])[0]) if isinstance(notes, list) and notes else ''
    return (f'TRUSTED (computed by cvENGINE):\n{trusted}\n\n{computed}{fenced}{noted}\n\n'
            'Judge this finding by the rules and answer with the JSON object.')


def report_unanswered(server, provider, packet, category):
    """Tell the server the model gave no usable answer for this packet (refused, empty, cut off twice, outside the schema). The server
    records it, counts it against the daily cap and does not hand the finding out again until its host changes or a day has passed. Best
    effort: when the server does not take it the lease simply runs out, as before."""
    try:
        server.refusal(packet.get('ref'), {'review_key': packet.get('review_key'), 'category': category, 'model': str(provider.get('model') or '')[:100]})
    except Exception as exc:  # noqa: BLE001 - the report must never change what the loop does next
        logger.info('review of %s: the missing answer was not reported (%s)', packet.get('ref'), type(exc).__name__)


def review_one(server, provider, packet):
    """Review one packet and send the verdict. Returns the server's answer, or None when the model gave no usable answer (reported to the
    server, which keeps the finding out of the queue for a day) or a call failed (the lease runs out and it is handed out again later)."""
    try:
        # the operator's review policies the server sent with the packet (issue 1159), appended in their own sections; none = the prompt unchanged
        system = prompts.with_policies(prompts.REVIEW_SYSTEM, packet.get('review_policy') or {})
        text, usage, model = measured_call(server, 'finding_review', provider, system, review_message(packet), prompts.REVIEW_SCHEMA,
                                           REVIEW_MAX_TOKENS, effort='medium', ref=packet.get('ref'))
        answer = guard.parse_reply(text, prompts.REVIEW_REPLY_SCHEMA)
    except llm.ModelError as exc:
        logger.warning('review of %s: model call failed (%s)', packet.get('ref'), exc.category)
        raise
    except guard.ReplyError as exc:
        logger.warning('review of %s: unusable answer (%s)', packet.get('ref'), exc)
        report_unanswered(server, provider, packet, 'unusable_answer')
        return None
    body = {'review_key': packet.get('review_key'), 'verdict': answer['verdict'], 'confidence': answer['confidence'],
            'reason_code': answer['reason_code'], 'note': guard.scrub(answer['note'], NOTE_LIMIT), 'whole_note': answer['note'], 'model': str(model)[:100],
            **({'notes_effect': answer['notes_effect']} if answer.get('notes_effect') else {}), 'usage': usage}
    return server.verdict(packet.get('ref'), body)


def ops_message(snapshot):
    checks = []
    for check in (snapshot.get('checks') or [])[:20]:
        checks.append({'code': check.get('code'), 'state': check.get('state'), 'title': check.get('title'),
                       'actions_offered': check.get('actions') or [], 'description': check.get('detail'), 'facts': check.get('facts')})
    fenced, _ = guard.fence('CHECKS', checks)
    fleet = snapshot.get('fleet') if isinstance(snapshot.get('fleet'), dict) else {}
    counts = {key: fleet[key] for key in ('live_sentinels', 'live_remote', 'builtin_scanner', 'builtin_live', 'slots')
              if isinstance(fleet.get(key), (int, bool))}  # the server's own numbers, whitelisted: nothing else is passed through unfenced
    head = (f'The server\'s own count of its Sentinels: {json.dumps(counts, sort_keys=True)}' if counts
            else 'The server did not send its count of Sentinels (an older server): say nothing about how many Sentinels are live or whether there is a built-in scanner.')
    extra = ''
    for key, label in (('signals', 'SIGNALS'), ('tuning', 'TUNING')):
        if isinstance(snapshot.get(key), dict) and snapshot[key]:
            extra += '\n\n' + guard.fence(label, snapshot[key])[0]  # the server's measurements (names of Sentinels among them): fenced like the checks, and bounded by the server
    return f'{head}\n\n{fenced}{extra}\n\nDiagnose every check that is not ok and choose actions (and, only if settings you may change are listed and the measurements show a problem one addresses, at most two proposals), then answer with the JSON object.'


def parse_ops_reply(text, schema):
    """The operations reply checked against ``schema``, except that two parts may fail on their own: an alert naming a check code that is not in it is dropped by
    itself, and the optional ``tuning`` list is parsed apart from the rest, each proposal on its own (a wrong type, an extra or missing key, a setting that was not
    offered, a third item): a model (or a provider that does not enforce the schema) that gets one of them wrong must not cost the diagnosis of every other alert
    and the actions of the same reply."""
    allowed = schema['properties']['alerts']['items']['properties']['code']['enum']
    wanted = schema['properties'].get('tuning')
    value = guard.reply_value(text)
    raw_tuning = value.pop('tuning', None) if isinstance(value, dict) else None
    lenient = json.loads(json.dumps(schema))
    del lenient['properties']['alerts']['items']['properties']['code']['enum']
    lenient['properties'].pop('tuning', None)
    lenient['required'] = [k for k in lenient['required'] if k != 'tuning']
    answer = guard.check_value(value, lenient, 'reply')
    kept = [a for a in answer['alerts'] if a['code'] in allowed]
    if len(kept) < len(answer['alerts']):
        logger.warning('operations: dropped %d alert(s) naming a check the server does not have', len(answer['alerts']) - len(kept))
    proposals = []
    if wanted and isinstance(raw_tuning, list):
        item_schema = json.loads(json.dumps(wanted['items']))
        offered = item_schema['properties']['setting'].pop('enum')
        item_schema['properties']['alert'].pop('enum', None)  # an unknown check code is the server's to judge (it keeps the code of an open alert only)
        for item in raw_tuning[:wanted.get('maxItems', 2)]:
            try:
                checked = guard.check_value(item, item_schema, 'tuning[]')
            except guard.ReplyError as exc:
                logger.warning('operations: dropped a tuning proposal (%s)', exc)
                continue
            if checked['setting'] in offered:
                proposals.append(checked)
            else:
                logger.warning('operations: dropped a tuning proposal naming a setting that was not offered')
        if len(raw_tuning) > wanted.get('maxItems', 2):
            logger.warning('operations: only the first %d tuning proposals are read', wanted.get('maxItems', 2))
    elif raw_tuning not in (None, []) and wanted:
        logger.warning('operations: dropped a tuning field that is not a list')
    return {**answer, 'alerts': kept, 'tuning': proposals}


def run_ops(server, provider, release=None):
    """One operations pass: read the checks, ask the model, send the report. Returns the server's answer."""
    snapshot = server.ops_snapshot(release)
    if all((c.get('state') == 'ok') for c in snapshot.get('checks') or []):
        return server.ops_report({'alerts': [], 'actions': [], 'model': '', 'templates_release': release})
    schema = prompts.ops_schema(snapshot.get('codes'), snapshot.get('tuning_settings'))  # the server's own list of its checks: the model is offered every one, and the list cannot drift from the server
    text, _usage, model = measured_call(server, 'operations_check', provider, prompts.OPS_SYSTEM, ops_message(snapshot), schema,
                                        OPS_MAX_TOKENS, effort='low')
    try:
        answer = parse_ops_reply(text, schema)
    except guard.ReplyError as exc:
        logger.warning('operations: unusable answer (%s)', exc)
        answer = {'alerts': [], 'actions': [], 'tuning': []}
    alerts = [{'code': a['code'], 'severity': a['severity'], 'diagnosis': guard.scrub(a['diagnosis'], NOTE_LIMIT)} for a in answer['alerts']
              if not guard.is_filler(guard.scrub(a['diagnosis'], NOTE_LIMIT))]  # a diagnosis that is filler ("Placeholder") is not sent: the alert shows no reviewer line
    report = {'alerts': alerts, 'actions': answer['actions'], 'model': str(model)[:100], 'templates_release': release}
    tuning = [{'setting': t['setting'], 'value': t['value'], 'reason': guard.scrub(t['reason'], 300), 'alert': None if t['alert'] == 'none' else t['alert']}
              for t in answer.get('tuning', [])[:2] if not guard.is_filler(guard.scrub(t['reason'], 300))]
    if tuning:
        report['tuning'] = tuning  # the server judges each against what may be proposed at that moment; nothing here decides
        if isinstance(snapshot.get('snapshot_id'), str):
            report['snapshot_id'] = snapshot['snapshot_id']  # which snapshot this answers: the server holds proposals whose snapshot it cannot find
    return server.ops_report(report)


JOB_REPLY_LIMIT = 200_000  # characters of one pipeline answer sent back (the server refuses more)
IMAGE_LIMIT = 6_000_000    # base64 characters of the one image a job may carry
MEDIA_TYPES = ('image/png', 'image/jpeg', 'image/webp', 'image/gif')


class JobError(ValueError):
    """A job the server sent that this container will not run (malformed)."""


# The key of the pipeline jobs' fence nonces (``guard.fence``): made at start and never sent anywhere, so no data can know its marker, while the
# same block (one host's context, asked about for each of its findings) is the same text in each prompt and a provider's prompt cache serves it.
_FENCE_KEY = secrets.token_bytes(32)


def job_message(job):
    """The user message of a pipeline job: its parts in order, text as the server wrote it and data fenced, each block's nonce keyed to the block
    (``_FENCE_KEY``)."""
    parts = job.get('parts')
    if not isinstance(parts, list) or not parts or len(parts) > 20:
        raise JobError('a job has from 1 to 20 parts')
    out = []
    for part in parts:
        if not isinstance(part, dict):
            raise JobError('a part is an object')
        if 'fence' in part:
            out.append(guard.fence(str(part['fence']), part.get('data'), key=_FENCE_KEY)[0])
        elif isinstance(part.get('text'), str):
            out.append(part['text'])
        else:
            raise JobError('a part is text or fenced data')
    return '\n'.join(out)


def job_image(job):
    image = job.get('image')
    if image is None:
        return None
    if not isinstance(image, dict) or image.get('media_type') not in MEDIA_TYPES or not isinstance(image.get('data'), str) \
            or not 0 < len(image['data']) <= IMAGE_LIMIT:
        raise JobError('the image is not one this container takes')
    return {'media_type': image['media_type'], 'data': image['data']}


def run_job(server, provider, job):
    """Run one pipeline job and send the answer (or the failure, by category) back. Returns ``(server's answer, failure category)``: the
    category is '' when the model answered, for the caller's back-off. A failed call adds a third item, the seconds a rate limited provider
    asked to wait (None when it named none)."""
    ref, lease = job.get('id'), job.get('lease')
    try:
        system = job.get('system')
        if not isinstance(system, str) or not system.strip():
            raise JobError('a job carries its system prompt')
        schema = job.get('schema') if isinstance(job.get('schema'), dict) else None
        options = job.get('options') if isinstance(job.get('options'), dict) else {}
        text, calls, model = llm.complete(provider, system, job_message(job), schema, options, job_image(job))
    except JobError as exc:
        logger.warning('job %s: not run (%s)', ref, exc)
        return server.job_result(ref, {'lease': lease, 'error': 'malformed_job', 'calls': []}), ''
    except llm.ModelError as exc:
        logger.warning('job %s (%s): model call failed (%s)', ref, job.get('kind'), exc.category)
        body = {'lease': lease, 'error': exc.category, 'calls': getattr(exc, 'calls', [])[:8], 'provider': provider.get('provider'),
                'model': str(provider.get('model') or '')[:200]}
        for key in ('http_status', 'stop_reason'):
            if getattr(exc, key, None) is not None:
                body[key] = getattr(exc, key)
        if llm.usage_limit_message(exc):
            body['provider_message'] = llm.usage_limit_message(exc)  # the server's alert names the pause (and its resume date) from this
        return server.job_result(ref, body), llm.failure_category(exc), getattr(exc, 'retry_after', None)
    body = {'lease': lease, 'text': text[:JOB_REPLY_LIMIT], 'calls': calls[:8], 'provider': provider.get('provider'),
            'model': str(model)[:200]}
    return server.job_result(ref, body), ''
