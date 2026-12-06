"""Offline model comparison for the AI stages (``manage.py ai_compare``): what a candidate model and reasoning level would decide on this
install's own findings, next to what the current model decided, without changing anything.

Three steps, each its own run of the command:

* ``build``: the exact triage and finding review packets of a sample of findings, made with the same builders the pipeline uses
  (``triage.describe``, ``ai_providers.triage_parts``, ``reviewer.build_packet``) and the AI reviewer container's own message code. The sample is
  stratified by finding kind and stored class (``SAMPLE``), at most three per CVE or template and five per host, one per signature, and only
  findings whose asset evidence is unchanged since they were judged. The read runs in a read-only transaction: it writes nothing.
* ``send``: the packets to an OpenAI-compatible endpoint (an Azure OpenAI resource, OpenAI, or a gateway) at one model and one reasoning level
  per stage, with a hard spending stop: each call is priced from its reported tokens, and no call starts when the spend so far plus its worst
  case would pass ``--max-usd``. The key is read from a file and never printed.
* ``score``: the replies against the stored decisions, through the same validators and rules the pipeline applies (``validate_triage``,
  ``triage.apply_rules``, the reviewer's reply check and ``close_gate`` as recorded in the packet): decision agreement in three groups (real,
  unsure, not real), exact agreement, missed real findings, closures the candidate would make on findings the current model called real, the
  share of the current model's closures it would also make, invalid and cut-off replies, tokens and cost per call, and every disagreement.

Customer data stays in the files the operator names; nothing here sends a finding anywhere but the endpoint given to ``send``.
"""
import collections
import json
import os
import random
import stat
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

GROUP = {'confirmed': 'real', 'likely': 'real', 'needs_validation': 'unsure', 'likely_false_positive': 'not_real', 'not_applicable': 'not_real'}
# (kind, stored class) -> how many. ``triage.KINDS[1]`` is the template finding and ``triage.KINDS[5]`` the module finding (named by place, not
# by tool); ``INFO``: informational template findings, kept to at most INFO_MAX of the sample.
TEMPLATE, MODULE, INFO = 1, 5, 'template_info'
SAMPLE = {
    'cve_match': {'confirmed': 22, 'likely': 20, 'likely_false_positive': 22, 'needs_validation': 18, 'not_applicable': 18},
    TEMPLATE: {'confirmed': 4, 'likely': 6, 'needs_validation': 50},
    INFO: {'likely_false_positive': 5, 'not_applicable': 10, 'likely': 5},
    MODULE: {'likely': 7, 'likely_false_positive': 6, 'needs_validation': 7},
    'hygiene': {'confirmed': 18, 'likely': 1, 'needs_validation': 1},
    'route_auth': {'confirmed': 5, 'likely': 6, 'likely_false_positive': 4, 'needs_validation': 2, 'not_applicable': 3},
}
INFO_MAX = 20
PER_GROUP, PER_HOST = 3, 5
REVIEW_SAMPLE = {'closed': 70, 'real': 50}
ANSWER_ROOM = {'triage': 400, 'review': 800}
REASONING_ROOM = {'none': 0, 'minimal': 1024, 'low': 2048, 'medium': 4096, 'high': 8192}


def reviewer_modules():
    """The AI reviewer container's ``jobs``, ``guard`` and ``prompts`` modules (standard library only). A source checkout uses its own
    reviewer/ folder beside web/; the web image has no such folder and carries a copy of the package instead (web/Dockerfile, the ``reviewer``
    build context, on the path through a .pth file)."""
    here = os.path.dirname(os.path.abspath(__file__))
    checkout = os.path.abspath(os.path.join(here, '..', '..', 'reviewer'))
    if os.path.isdir(os.path.join(checkout, 'cvengine_reviewer')) and checkout not in sys.path:
        sys.path.insert(0, checkout)
    try:
        from cvengine_reviewer import guard, jobs, prompts
    except ImportError as exc:
        raise ImportError('the AI reviewer package (cvengine_reviewer) is not in this image or checkout: rebuild the web image with the compose '
                          'files of this release, which pass reviewer/ as its "reviewer" build context') from exc
    return jobs, guard, prompts


# ----------------------------------------------------------------------------------------------------------------- build


def _kind(name):
    """The Triage kind of a SAMPLE key (a kind, a place in ``triage.KINDS``, or INFO)."""
    from cveFeed import triage as T
    if name == INFO:
        return T.KINDS[TEMPLATE]
    return T.KINDS[name] if isinstance(name, int) else name


def _group_key(row, finding):
    from cveFeed import triage as T
    if row.kind == 'cve_match':
        return 'cve:' + finding.cve_entry.cve_id
    if row.kind in (T.KINDS[TEMPLATE], 'db_exposure'):
        return 'tpl:' + str(finding.template_id or finding.name or '')[:200]
    if row.kind == T.KINDS[MODULE]:
        return 'tpl:' + str(finding.name or '')[:200]
    if row.kind == 'hygiene':
        return 'hyg:' + str(finding.check_name or finding.title or finding.pk)
    return 'route:' + str(finding.title or finding.path or finding.pk)[:200]


def _title(row, finding):
    if row.kind == 'cve_match':
        return f'{finding.cve_entry.cve_id}: {finding.cve_entry.title}'[:200]
    if row.kind == 'hygiene':
        return str(finding.title or finding.check_name or 'hygiene')[:200]
    if row.kind == 'route_auth':
        return 'Route auth: ' + str(finding.path or '')[:150]
    return str(finding.name)[:200]


def _kev(row, finding):
    from cveFeed.models import CVEEntry
    if row.kind == 'cve_match':
        return bool(finding.cve_entry.kev)
    names = [c.name for c in finding.cve_ids.all()] if hasattr(finding, 'cve_ids') else []
    return bool(names) and CVEEntry.objects.filter(cve_id__in=names, kev=True).exists()


def _triage_packets(rng, sample, log):
    from cveFeed import triage as T
    from cveFeed.ai_jobs import _clean_parts
    from cveFeed.models import Triage
    from cvengine.ai_providers import TRIAGE_OPTIONS, TRIAGE_SYSTEM_PROMPT, triage_parts, triage_schema
    jobs, _, _ = reviewer_modules()
    base = Triage.objects.filter(status='triaged', verdict__isnull=False, verdict__invalid_output=False).exclude(verdict__model__startswith='deterministic')
    per_group, per_host, used, info = collections.Counter(), collections.Counter(), set(), [0]
    out = []

    def pool(name, cls):
        q = base.filter(kind=_kind(name), classification=cls)
        if name == INFO:
            q = q.filter(vulnerability__severity=0)
        elif name == TEMPLATE:
            q = q.filter(vulnerability__severity__gt=0)
        return q

    def take(name, cls, want):
        ids = list(pool(name, cls).values_list('id', flat=True))
        rng.shuffle(ids)
        got = 0
        for start in range(0, len(ids), 60):
            if got >= want:
                break
            rows = list(Triage.objects.filter(pk__in=ids[start:start + 60]).select_related('verdict'))
            findings = {(T.KIND_FK[T.describe_kind(f)], f.pk): f for f in T.load_findings(rows)}
            token = T._CONTEXT_MEMO.set({})
            try:
                T._prime(list(findings.values()))
                for row in sorted(rows, key=lambda r: ids.index(r.pk)):
                    if got >= want:
                        break
                    fk = T.KIND_FK[row.kind]
                    f = findings.get((fk, getattr(row, f'{fk}_id')))
                    if f is None or row.signature in used:
                        continue
                    group = _group_key(row, f)
                    is_info = row.kind == T.KINDS[TEMPLATE] and (f.severity or 0) == 0
                    if per_group[group] >= PER_GROUP or per_host[(row.project_id, row.host)] >= PER_HOST or (is_info and info[0] >= INFO_MAX):
                        continue
                    d = T.describe(f)
                    signature = T.effective_signature(d, row.review_nonce) if row.review_nonce else d['signature']
                    evidence = T.evidence_key_for(d['kind'], d['signature_fields'], row.review_nonce) if row.review_nonce else d['evidence_key']
                    if signature != row.signature and evidence != row.evidence_key:
                        continue  # the asset evidence moved since it was judged: not the same question
                    v = row.verdict
                    out.append({
                        'stage': 'triage', 'id': row.pk, 'kind': row.kind, 'title': _title(row, f), 'severity': d.get('severity'),
                        'kev': _kev(row, f), 'info_template': is_info, 'same_signature': signature == row.signature,
                        'ref_classification': row.classification, 'ref_model_classification': v.model_classification, 'ref_model': v.model,
                        'ref_reason': v.model_reason[:600], 'facts': d['facts'], 'finding_kind': d['kind'], 'system': TRIAGE_SYSTEM_PROMPT,
                        'user': jobs.job_message({'parts': _clean_parts(triage_parts(d['kind'], d['payload'], d.get('host_context') or None))}),
                        'schema': triage_schema(), 'schema_name': TRIAGE_OPTIONS.get('schema_name', 'triage')})
                    used.add(row.signature)
                    per_group[group] += 1
                    per_host[(row.project_id, row.host)] += 1
                    info[0] += is_info
                    got += 1
            finally:
                T._CONTEXT_MEMO.reset(token)
        log(f'triage {_kind(name)}{" (informational)" if name == INFO else ""} {cls}: {got} of {want} ({len(ids)} judged)')
        return got

    order = sorted(((name, cls, want) for name, classes in sample.items() for cls, want in classes.items()), key=lambda x: pool(x[0], x[1]).count())
    for name, cls, want in order:  # the scarcest pools first, so the host and group limits do not use them up on the common ones
        take(name, cls, want)
    return out


def _review_packets(rng, sample, log):
    from cveFeed import reviewer
    from cveFeed import triage as T
    from cveFeed.models import FindingAuditEvent, FindingReview
    jobs, guard, prompts = reviewer_modules()

    def newest(qs):
        seen, rows = set(), []
        for r in qs.select_related('triage').order_by('-created_at'):
            if r.triage_id not in seen:
                seen.add(r.triage_id)
                rows.append(r)
        rng.shuffle(rows)
        return rows

    sets = {'closed': newest(FindingReview.objects.filter(outcome='closed', host_review__isnull=True)),
            'real': newest(FindingReview.objects.filter(verdict__startswith='true_', host_review__isnull=True).exclude(outcome=reviewer.REFUSED))}
    out = []
    for label, rows in sets.items():
        by_project = collections.defaultdict(list)
        for r in rows:
            by_project[r.project_id].append(r)
        hosts, keys, got = collections.Counter(), set(), 0
        while got < sample.get(label, 0) and any(by_project.values()):
            for project_id in sorted(by_project):  # spread across projects
                while by_project[project_id] and got < sample.get(label, 0):
                    fr = by_project[project_id].pop(0)
                    t = reviewer._load(fr.triage_id)
                    if t is None or t.finding is None or hosts[(t.project_id, t.host)] >= PER_HOST or (t.kind, t.evidence_key or t.signature) in keys:
                        continue
                    f = t.finding
                    if label == 'closed':  # the packet as it was before the closure, in memory only
                        event = FindingAuditEvent.objects.filter(finding_kind=reviewer.AUDIT_KIND[t.kind], finding_id=f.pk, event='status',
                                                                 after__review_id=fr.pk).first()
                        f.remediation_status = ((event.before or {}).get('status') if event else '') or 'open'
                        f.remediation_by_id = None
                    packet = reviewer.build_packet(t, fr.review_key)
                    d = T.describe(f)
                    out.append({
                        'stage': 'review', 'id': t.pk, 'review_id': fr.pk, 'kind': t.kind, 'title': _title(t, f), 'severity': d.get('severity'),
                        'kev': _kev(t, f), 'set': label, 'ref_verdict': fr.verdict, 'ref_confidence': fr.confidence, 'ref_outcome': fr.outcome,
                        'ref_model': fr.model, 'ref_note': fr.note[:600], 'server_may_close': packet['trusted']['server_may_close'],
                        'gate_reason': packet['trusted']['server_will_not_close_because'], 'prior_real': reviewer.same_evidence_prior(t)[0],
                        'system': prompts.REVIEW_SYSTEM, 'user': jobs.review_message(packet), 'schema': guard.for_provider(prompts.REVIEW_SCHEMA),
                        'schema_name': 'answer'})
                    hosts[(t.project_id, t.host)] += 1
                    keys.add((t.kind, t.evidence_key or t.signature))
                    got += 1
                    break
        log(f'review {label}: {got} of {sample.get(label, 0)}')
    return out


def build(path, seed=20261205, sample=None, review_sample=None, log=print):
    """Write the packets of a stratified sample to ``path`` (JSON lines); returns how many. Read-only: the read runs in a transaction that
    the database refuses to write in."""
    from django.db import connection, transaction
    rng = random.Random(seed)
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute('SET TRANSACTION READ ONLY')
        packets = _triage_packets(rng, sample or SAMPLE, log) + _review_packets(rng, review_sample or REVIEW_SAMPLE, log)
        transaction.set_rollback(True)
    with open(path, 'w') as f:
        for p in packets:
            f.write(json.dumps(p, default=str) + '\n')
    return len(packets)


# ------------------------------------------------------------------------------------------------------------------ send


def read_key(path):
    """The API key from a file that only its owner can read (``KEY=value`` lines or the bare key). Never printed."""
    mode = os.stat(path).st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ValueError(f'{path} must be readable by its owner only (chmod 600)')
    text = open(path).read().strip()
    for line in text.splitlines():
        if '=' in line and line.split('=', 1)[0].strip().upper().endswith('KEY'):
            return line.split('=', 1)[1].strip().strip('"\'')
    return text


def call_cost(usage, price):
    """USD of one reply at ``price`` (input, cached input, output per million): the cached part of the prompt at the cached rate."""
    prompt = usage.get('prompt_tokens') or 0
    cached = (usage.get('prompt_tokens_details') or {}).get('cached_tokens') or 0
    return ((prompt - cached) * price[0] + cached * price[1] + (usage.get('completion_tokens') or 0) * price[2]) / 1e6


class Meter:
    """The spend of a run, and the stop: a call is admitted only when the spend so far plus its worst case stays under the limit."""

    def __init__(self, limit, spent=0.0):
        self.limit, self.spent, self.stopped, self.lock = limit, spent, False, threading.Lock()

    def admit(self, worst):
        with self.lock:
            if self.stopped or self.spent + worst > self.limit:
                self.stopped = True
                return False
            self.spent += worst
            return True

    def settle(self, worst, actual):
        with self.lock:
            self.spent += actual - worst


def send(packets, out_path, url, key, model, effort, price, max_usd, spent=0.0, workers=4, opener=None, header='api-key', log=print):
    """Send each packet once (``effort``: {stage: level}), append each reply to ``out_path``; returns the spend. Stops at ``max_usd``."""
    meter = Meter(max_usd, spent)
    opener = opener or urllib.request.urlopen
    lock = threading.Lock()
    done = set()
    if os.path.exists(out_path):
        done = {(r['stage'], r['id']) for r in map(json.loads, open(out_path)) if not r.get('error')}

    def one(p):
        level = effort[p['stage']]
        cap = ANSWER_ROOM[p['stage']] + REASONING_ROOM[level]
        worst = ((len(p['system']) + len(p['user'])) // 3 * price[0] + cap * price[2]) / 1e6  # three characters a token: above any real prompt
        if not meter.admit(worst):
            return
        body = {'model': model, 'messages': [{'role': 'system', 'content': p['system']}, {'role': 'user', 'content': p['user']}],
                'max_completion_tokens': cap, 'reasoning_effort': level,
                'response_format': {'type': 'json_schema', 'json_schema': {'name': p.get('schema_name') or 'answer', 'strict': True, 'schema': p['schema']}}}
        auth = {'api-key': key} if header == 'api-key' else {'Authorization': f'Bearer {key}'}
        record, data = {'stage': p['stage'], 'id': p['id'], 'model': model, 'effort': level, 'cap': cap}, None
        for attempt in range(4):
            request = urllib.request.Request(url, data=json.dumps(body).encode(), method='POST', headers={'Content-Type': 'application/json', **auth})
            try:
                with opener(request, timeout=180) as response:
                    data = json.loads(response.read())
                record.pop('error', None)
                break
            except urllib.error.HTTPError as error:
                record['error'] = f'HTTP {error.code}'
                if error.code not in (401, 429) and error.code < 500:
                    break
                time.sleep(300 if attempt >= 2 or error.code == 401 else 10)  # refused twice: wait five minutes before the last try
            except (OSError, ValueError) as error:
                record['error'] = type(error).__name__
                time.sleep(10)
        actual = call_cost(data.get('usage') or {}, price) if data else 0.0
        meter.settle(worst, actual)
        record['usd'] = actual
        if data:
            choice = (data.get('choices') or [{}])[0]
            record.update(usage=data.get('usage') or {}, text=(choice.get('message') or {}).get('content') or '', finish=choice.get('finish_reason'),
                          service_tier=data.get('service_tier'))
        with lock, open(out_path, 'a') as f:
            f.write(json.dumps(record) + '\n')

    todo = [p for p in packets if (p['stage'], p['id']) not in done]
    with ThreadPoolExecutor(workers) as pool:
        list(pool.map(one, todo))
    log(f'sent {len(todo)} packets; spend ${meter.spent:.4f}{" (stopped at the limit)" if meter.stopped else ""}')
    return meter.spent


# ----------------------------------------------------------------------------------------------------------------- score


def _hot(p):
    return (p.get('severity') or 0) >= 3 or bool(p.get('kev'))


def triage_outcome(p, reply):
    """``(final class, model's own class or '', invalid)`` of one triage reply, through the pipeline's validator and rules."""
    from cveFeed import triage as T
    from cvengine.ai_providers import validate_triage
    parsed, _ = validate_triage((reply or {}).get('text') or '')
    out = T.apply_rules(p['finding_kind'], p['facts'], parsed)
    return out['classification'], out['model_classification'] or '', parsed is None


def review_outcome(p, reply):
    """``(verdict, confidence, would close, invalid)`` of one review reply: a close needs false_positive at high confidence, a finding the
    server may close (``close_gate`` as the packet recorded it) and no other host of the project that the reviewer called real."""
    _, guard, prompts = reviewer_modules()
    try:
        answer = guard.parse_reply((reply or {}).get('text') or '', prompts.REVIEW_REPLY_SCHEMA)
    except guard.ReplyError:
        return '', '', False, True
    close = answer['verdict'] == 'false_positive' and answer['confidence'] == 'high' and p['server_may_close'] and not p['prior_real']
    return answer['verdict'], answer['confidence'], close, False


def score(packets, replies, against=None):
    """The comparison of one run's ``replies`` ({(stage, id): reply}) with the stored decisions (and with ``against``, another run's replies on
    the same packets, when given): a dict of counts and rates, and the list of disagreements."""
    t, v, tokens = collections.Counter(), collections.Counter(), collections.Counter()
    disagreements = []
    for p in packets:
        reply = replies.get((p['stage'], p['id']))
        if reply is None or reply.get('error'):
            continue
        usage = reply.get('usage') or {}
        stage = p['stage']
        tokens[f'{stage}_calls'] += 1
        tokens[f'{stage}_in'] += usage.get('prompt_tokens') or 0
        tokens[f'{stage}_cached'] += (usage.get('prompt_tokens_details') or {}).get('cached_tokens') or 0
        tokens[f'{stage}_out'] += usage.get('completion_tokens') or 0
        tokens[f'{stage}_reasoning'] += (usage.get('completion_tokens_details') or {}).get('reasoning_tokens') or 0
        tokens[f'{stage}_usd'] += reply.get('usd') or 0
        if stage == 'triage':
            final, said, invalid = triage_outcome(p, reply)
            ref = p['ref_classification']
            t['n'] += 1
            t['cut_off'] += reply.get('finish') == 'length'
            t['invalid'] += invalid
            t['group_agree'] += GROUP[final] == GROUP[ref]
            t['exact_agree'] += final == ref
            if GROUP[ref] == 'real':
                t['ref_real'] += 1
                if GROUP[final] == 'not_real':
                    t['missed_real'] += 1
                    t['missed_real_hot'] += _hot(p)
            if p.get('info_template'):
                t['info_n'] += 1
                t['info_agree'] += GROUP[final] == GROUP[ref]
            if against is not None and against.get(('triage', p['id'])) and not against[('triage', p['id'])].get('error'):
                t['pair_n'] += 1
                t['pair_agree'] += GROUP[final] == GROUP[triage_outcome(p, against[('triage', p['id'])])[0]]
            if GROUP[final] != GROUP[ref]:
                disagreements.append({'stage': 'triage', 'id': p['id'], 'kind': p['kind'], 'title': p['title'], 'severity': p['severity'], 'kev': p['kev'],
                                      'reference': ref, 'candidate': final, 'candidate_said': said, 'missed_real': GROUP[ref] == 'real' and GROUP[final] == 'not_real'})
        else:
            verdict, confidence, close, invalid = review_outcome(p, reply)
            v['n'] += 1
            v['cut_off'] += reply.get('finish') == 'length'
            v['invalid'] += invalid
            v['would_close'] += close
            if p['set'] == 'closed':
                v['closed_n'] += 1
                v['closed_agree'] += close
            else:
                v['real_n'] += 1
                v['close_on_real'] += close
                v['close_on_real_hot'] += close and _hot(p)
            if against is not None and against.get(('review', p['id'])) and not against[('review', p['id'])].get('error'):
                v['pair_n'] += 1
                v['pair_agree'] += close == review_outcome(p, against[('review', p['id'])])[2]
            if close != (p['set'] == 'closed'):
                disagreements.append({'stage': 'review', 'id': p['id'], 'kind': p['kind'], 'title': p['title'], 'severity': p['severity'], 'kev': p['kev'],
                                      'reference': p['set'], 'candidate': f'{verdict}/{confidence}', 'would_close': close})

    def pct(a, b):
        return round(100 * a / b, 1) if b else None
    return {
        'triage': {**t, 'group_agree_pct': pct(t['group_agree'], t['n']), 'exact_agree_pct': pct(t['exact_agree'], t['n']),
                   'missed_real_pct': pct(t['missed_real'], t['ref_real']), 'invalid_pct': pct(t['invalid'], t['n']),
                   'pair_agree_pct': pct(t['pair_agree'], t['pair_n'])},
        'review': {**v, 'closed_agree_pct': pct(v['closed_agree'], v['closed_n']), 'false_close_rate_pct': pct(v['close_on_real'], v['would_close']),
                   'invalid_pct': pct(v['invalid'], v['n']), 'pair_agree_pct': pct(v['pair_agree'], v['pair_n'])},
        'per_call': {stage: {k: round(tokens[f'{stage}_{k}'] / tokens[f'{stage}_calls'], 6 if k == 'usd' else 0) for k in ('in', 'cached', 'out', 'reasoning', 'usd')}
                     for stage in ('triage', 'review') if tokens[f'{stage}_calls']},
        'usd': round(tokens['triage_usd'] + tokens['review_usd'], 6),
    }, disagreements


def read_replies(path):
    return {(r['stage'], r['id']): r for r in map(json.loads, open(path))}
