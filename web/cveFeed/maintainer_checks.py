"""The verdicts of the maintainer's checks: ``memory``, ``queue_starvation``, ``sentinel_claims_refused``, ``ai_budget`` and ``triage_backlog``
(docs/AI-REVIEWER.md), and the corrected
reason of ``sentinel_waiting``. ``cveFeed.reviewer.ops_checks`` gathers the numbers (``system.signals`` of the status, ``agentapi.maintainer_signals``, and a few
counts from the database) and each function here turns them into ``{state, title, detail, facts}``; nothing here reads a source or changes anything.

The rules every verdict keeps:

* ``unknown`` is a state of its own: a signal that is missing, damaged or stale gives no verdict, never ``ok`` and never an alarm. A check made of several
  parts judges the parts it could read and lists the others in ``facts['not_read']``; one with nothing read is ``unknown``.
* The thresholds are the named constants below, in one place, and the numbers they were compared with are in the facts.
* The text says what is wrong, on what, and the one thing to do, in plain words. A fact the signals do not give is not guessed.
"""
import time

# memory
MEMORY_WARN_PERCENT = 85         # a lane or a container using this share of its memory limit is a warning
MEMORY_PROBLEM_PERCENT = 95      # ...and this share, a problem: the kernel's next kill is close
OOM_KILLS_PROBLEM = 1            # kernel oom kills of one container in 24 hours that make it a problem (one kill already lost every task that container held)
LANE_RESTARTS_PROBLEM = 3        # restarts of one worker lane in 24 hours that make it a problem (an update restarts each lane once)
LIMIT_SETTING = {'web': 'WEB_MEM_LIMIT', 'worker': 'CELERY_MEM_LIMIT'}  # the .env key of each container's memory limit (docs/CONFIGURATION.md)

# queue starvation
SCAN_STARVED_SECONDS = 3600      # a queued scan that has waited this long, while host assessments hold the discovery workers, is starved (a scan normally starts within minutes)
SENTINEL_STARVED_SECONDS = 3600  # a Sentinel task kind's oldest queued task must have waited at least this long...
SENTINEL_STARVED_FACTOR = 6      # ...and this many times what that kind normally waits (its median over the last day), when that is known
SENTINEL_BUSY_MINUTES = 30       # "the Sentinels are busy with another kind": a task of another kind was claimed within this many minutes

# claims refused by the server's rate limiter (clock hours: this one and the one before)
CLAIM_REFUSED_WARN = 10          # refused claim calls in the two hours that make a warning
CLAIM_REFUSED_PROBLEM = 100      # ...and a problem (every claim of one Sentinel refused for an hour is hundreds)

# sentinel_waiting: tasks expiring unclaimed while the slots are free
NOT_CLAIMING_SLOT_SHARE = 0.5    # slots in use at or below this share of all slots, while tasks expire unclaimed, means the Sentinels are not claiming work

# the AI budgets and the triage backlog
TRIAGE_BACKLOG_WARN_SECONDS = 6 * 3600     # the oldest finding of the current inventory waiting this long for its AI triage is a warning (the sweep runs hourly)
TRIAGE_BACKLOG_PROBLEM_SECONDS = 48 * 3600  # ...and this long, a problem: findings are shown without an AI verdict for days


def unknown(why):
    return {'state': 'unknown', 'title': 'Not known', 'detail': why, 'facts': {}}


def _known(signal):
    return isinstance(signal, dict) and signal.get('state') in ('known', 'partial')


def _num(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def span(seconds):
    """Return a short English phrase for a number of seconds."""
    seconds = int(seconds or 0)
    if seconds < 90:
        return f'{seconds} seconds'
    minutes = seconds // 60
    if minutes < 120:
        return f'{minutes} minutes'
    hours, rest = divmod(minutes, 60)
    phrase = f'{hours} hours'
    if rest and hours < 10:
        phrase += f' {rest} minutes'
    return phrase


def _utc(epoch):
    try:
        return time.strftime('%H:%M UTC', time.gmtime(float(epoch)))
    except (TypeError, ValueError, OverflowError, OSError):
        return 'an unknown time'


def _mb(value):
    return f'{int(round(value)):,} MB'


def _plural(n, word):
    return f'{n} {word}' + ('' if n == 1 else 's')


# --- memory ------------------------------------------------------------------------------------------------------------------------

def _restart_was_memory(entry, limit):
    """True when the lane's own record says memory may have ended it: it holds at least ``MEMORY_WARN_PERCENT`` of its limit now, or did just before its last
    restart. False when both readings are below that share. None when neither can be compared (no limit, no reading)."""
    pct = _num(entry.get('percent_of_limit'))
    last_rss = _num((entry.get('last_restart') or {}).get('last_rss_mb'))
    before = round(100 * last_rss / limit, 1) if last_rss is not None and limit else None
    readings = [p for p in (pct, before) if p is not None]
    if not readings:
        return None
    return max(readings) >= MEMORY_WARN_PERCENT


def _restart_sentences(rows, watchdog_restarts):
    """The restart issues of the lanes whose memory was low: one sentence for lanes that restarted together (the celery container restarts all four at once),
    with their memory, and what the watchdog says it did. ``rows`` is ``[(row, last_epoch)]``."""
    groups = {}
    for row, last in rows:
        groups.setdefault(row['restarts_24h'], []).append((row, last))
    out = []
    for count, members in sorted(groups.items(), key=lambda g: -g[0]):
        names = [r['lane'] for r, _ in members]
        lasts = [last for _, last in members if last]
        pcts = [r['percent_of_limit'] for r, _ in members if r.get('percent_of_limit') is not None]
        limits = {r['limit_mb'] for r, _ in members if r.get('limit_mb')}
        who = (f'all {len(names)} worker lanes' if len(names) >= 4 else 'the ' + ', '.join(names[:-1]) + (' and ' if len(names) > 1 else '') + names[-1]
               + (' worker lanes' if len(names) > 1 else ' worker lane'))
        text = f'{who} restarted {count} times in 24 hours' + (' together' if len(names) > 1 else '') + (f' (last at {_utc(max(lasts))})' if lasts else '')
        if pcts and len(pcts) == len(members):
            low, high = min(pcts), max(pcts)
            share = f'{low:.0f}%' if round(low) == round(high) else f'{low:.0f}% to {high:.0f}%'
            text += (f', while using {share} of {"their" if len(names) > 1 else "its"} {_mb(limits.pop()) + " " if len(limits) == 1 else ""}memory limit, '
                     f'so memory is not what stops {"them" if len(names) > 1 else "it"}')
        else:
            text += ', and no memory reading against a limit points at memory'
        out.append(text)
    wd = watchdog_restarts if isinstance(watchdog_restarts, dict) else {}
    n = wd.get('count')
    if isinstance(n, int) and n > 0:
        out.append(f"the watchdog restarted the workers {_plural(n, 'time')} in 24 hours because a lane stopped answering"
                   + (f" (rule {', '.join(sorted(wd.get('rules') or []))})" if wd.get('rules') else '')
                   + (f', last at {_utc(wd["last_at"])}' if wd.get('last_at') else ''))
    return out


TOGETHER_SECONDS = 180  # lanes whose last starts lie this close together started with their container, not one by one


def started_together(quiet_restarts, watchdog_restarts):
    """True when every lane that keeps restarting did so about the same number of times (at most one apart), its last start within ``TOGETHER_SECONDS`` of the others, and
    the watchdog carried out no worker restart in the window: the container was started again, which no lane does on its own."""
    if len(quiet_restarts) < 2:
        return False
    wd = watchdog_restarts if isinstance(watchdog_restarts, dict) else {}
    if wd.get('count') != 0:
        return False  # the watchdog restarted them, or its events could not be read: no claim about who started the container
    counts = [row['restarts_24h'] for row, _ in quiet_restarts]
    lasts = [last for _, last in quiet_restarts]
    # a lane whose first start of the window fell just outside it, or was not recorded, counts one fewer: still the same container starts
    if max(counts) - min(counts) > 1 or any(not isinstance(v, (int, float)) for v in lasts):
        return False
    return max(lasts) - min(lasts) <= TOGETHER_SECONDS


def memory(signals, watchdog_restarts=None):
    """Worker lanes and containers against their memory limits, kernel oom kills, lane restarts. ``signals`` is ``system.signals['signals']``.
    ``watchdog_restarts`` (optional) is what the watchdog's own events say it did: ``{'count': restarts of the workers it had carried out in 24 hours, 'rules':
    [rule codes], 'last_at': epoch}``. A lane that keeps restarting while its memory is low is not called out of memory: the title says it keeps restarting
    and the detail gives its memory and the restarts the watchdog made, so the reader looks for the cause where it is."""
    lanes_signal, containers_signal = (signals or {}).get('lanes'), (signals or {}).get('containers')
    issues = []          # (rank, sentence, kind, fact)
    quiet_restarts = []  # (row, last restart epoch): lanes that keep restarting with low memory, said together below
    facts = {'lanes': [], 'containers': [], 'not_read': [],
             'thresholds': {'warn_percent': MEMORY_WARN_PERCENT, 'problem_percent': MEMORY_PROBLEM_PERCENT, 'oom_kills_24h': OOM_KILLS_PROBLEM,
                            'lane_restarts_24h': LANE_RESTARTS_PROBLEM}}
    read = 0
    biggest = None
    for entry in (lanes_signal.get('lanes') or [] if _known(lanes_signal) else []):
        if not isinstance(entry, dict) or entry.get('state') != 'known':
            facts['not_read'].append(f"lane {entry.get('lane') if isinstance(entry, dict) else '?'}")
            continue
        read += 1
        rss, pct, restarts = _num(entry.get('rss_mb')), _num(entry.get('percent_of_limit')), entry.get('restarts_24h')
        if rss is not None and (biggest is None or rss > biggest[1]):
            biggest = (entry['lane'], rss)
        row = {'lane': entry['lane'], 'rss_mb': rss, 'limit_mb': _num(entry.get('limit_mb')), 'percent_of_limit': pct, 'restarts_24h': restarts}
        bad = False
        if pct is not None and pct >= MEMORY_WARN_PERCENT:
            bad = True
            issues.append((2 if pct >= MEMORY_PROBLEM_PERCENT else 1,
                           f"the {entry['lane']} worker lane holds {_mb(rss)}, {pct:.0f}% of its {_mb(row['limit_mb'])} limit", 'lane', row))
        if isinstance(restarts, int) and restarts >= LANE_RESTARTS_PROBLEM:
            bad = True
            last = (entry.get('last_restart') or {}).get('at')
            row['memory_cause'] = _restart_was_memory(entry, row['limit_mb'])
            if not row['memory_cause']:  # low memory, or nothing to compare: a restart alone is not evidence of memory
                quiet_restarts.append((row, last))
            else:
                issues.append((2, f"the {entry['lane']} worker lane restarted {restarts} times in 24 hours" + (f' (last at {_utc(last)})' if last else ''), 'restarts', row))
        if bad:
            facts['lanes'].append(row)
    if not _known(lanes_signal):
        facts['not_read'].append('worker lanes')
    for entry in (containers_signal.get('containers') or [] if _known(containers_signal) else []):
        if not isinstance(entry, dict) or entry.get('state') != 'known':
            facts['not_read'].append(f"container {entry.get('role') if isinstance(entry, dict) else '?'}")
            continue
        read += 1
        role, used, limit, pct, kills = entry['role'], _num(entry.get('used_mb')), _num(entry.get('limit_mb')), _num(entry.get('percent_of_limit')), entry.get('oom_kills_24h')
        row = {'role': role, 'used_mb': used, 'limit_mb': limit, 'percent_of_limit': pct, 'oom_kills_24h': kills}
        bad = False
        if isinstance(kills, int) and kills >= OOM_KILLS_PROBLEM:
            bad = True
            issues.append((3, f"the {role} container was killed by the kernel for running out of memory {_plural(kills, 'time')} in 24 hours"
                              + (f" (last at {_utc(entry['last_oom_at'])})" if entry.get('last_oom_at') else ''), 'oom', row))
        if pct is not None and pct >= MEMORY_WARN_PERCENT:
            bad = True
            issues.append((2 if pct >= MEMORY_PROBLEM_PERCENT else 1,
                           f'the {role} container uses {_mb(used)}, {pct:.0f}% of its {_mb(limit)} limit', 'container', row))
        if bad:
            facts['containers'].append(row)
    if not _known(containers_signal):
        facts['not_read'].append('containers')
    facts['not_read'] = sorted(set(facts['not_read']))
    if not read:
        return unknown('no worker lane and no container has a current memory reading, so nothing can be said about memory')
    if quiet_restarts:
        facts['restarts_not_memory'] = True
        if isinstance(watchdog_restarts, dict) and watchdog_restarts.get('count') is not None:
            facts['watchdog_restarts_24h'] = watchdog_restarts.get('count')
    if not issues and not quiet_restarts:
        return {'state': 'ok', 'title': 'Memory is within its limits', 'detail': '', 'facts': facts}
    if not issues and started_together(quiet_restarts, watchdog_restarts):
        # every lane started again within moments of the others, every time, and the watchdog restarted none of them: the worker container itself was
        # started again (an update, a deploy, a restart of the container). That is no crash and no memory fault; said as a note, never as red
        rows = [row for row, _ in quiet_restarts]
        lasts = [last for _, last in quiet_restarts if last]
        facts['started_together'] = True
        return {'state': 'warning', 'severity': 'info', 'title': 'The worker container was started again several times',
                'detail': (f"All {len(rows)} worker lanes started again together {max(r['restarts_24h'] for r in rows)} times in 24 hours"
                           + (f' (last at {_utc(max(lasts))})' if lasts else '') + '. Lanes start together when the worker container itself is started '
                           'again: by an update, a deploy or a restart of the container. The watchdog restarted none of them, and their memory is low, so this '
                           'is not a crash and not a memory limit. Work that was running at those moments was cut off and is asked again. If no update or deploy '
                           'ran at those times, the worker container\'s log (docker compose logs celery) shows why it stopped.'),
                'facts': facts}
    if not issues:  # nothing points at memory: the lanes keep restarting for another reason, and the alert says so
        sentences = _restart_sentences(quiet_restarts, watchdog_restarts)
        detail = '; '.join(sentences)
        several = len(quiet_restarts) > 1
        step = ('Next step: the watchdog events (Status, Watchdog) say which lane stopped answering before each restart it made; `docker compose logs celery` shows '
                'why a worker stopped on its own (a "Segmentation fault" line is a crash of the worker process, not a lack of memory).')
        return {'state': 'problem', 'title': 'The worker lanes keep restarting' if several else 'A worker lane keeps restarting',
                'detail': detail[0].upper() + detail[1:] + '. ' + step, 'facts': facts}
    issues.sort(key=lambda i: -i[0])
    worst = issues[0]
    state = 'problem' if worst[0] >= 2 else 'warning'
    role = worst[3].get('role')
    if role in LIMIT_SETTING:
        biggest_text = (f", and the largest lane is {biggest[0]} at {_mb(biggest[1])}" if role == 'worker' and biggest else '')
        step = (f"Next step: raise {LIMIT_SETTING[role]} in the .env file (it is {_mb(worst[3]['limit_mb']) if worst[3].get('limit_mb') else 'unset'} now) and run "
                f"`docker compose up -d`; if it keeps filling, `docker compose logs {'celery' if role == 'worker' else 'web'}` shows what ran before the kill{biggest_text}.")
    elif role:
        step = f'Next step: raise the memory limit of the {role} container in the compose file, then run `docker compose up -d`.'
    else:
        step = (f"Next step: `docker compose logs celery` shows what the {worst[3]['lane']} lane was running before each restart; the status page lists the tasks "
                'that left it largest.')
    sentences = [i[1] for i in issues[:4]] + [f"the {row['lane']} worker lane restarted {row['restarts_24h']} times in 24 hours" + (f' (last at {_utc(last)})' if last else '')
                                              for row, last in quiet_restarts]  # beside memory evidence, a restart may well be the kill: no verdict on its cause
    detail = '; '.join(sentences)
    return {'state': state, 'title': 'A container or worker lane is out of memory' if worst[0] >= 2 else 'Memory is getting close to its limit',
            'detail': detail[0].upper() + detail[1:] + '. ' + step, 'facts': facts}


# --- queue starvation ---------------------------------------------------------------------------------------------------------------

def queue_starvation(signals, work):
    """Work of one kind waiting far longer than its normal while the workers are busy with another kind. ``work`` is what ``ops_checks`` counted:
    ``{paused, scans_queued, scans_oldest_age_seconds, scans_stuck: {count, ids, oldest_age_seconds}, assessments_running, assessments_queued,
    sentinel_kinds: [{kind, queued, oldest_age_seconds, typical_wait_seconds, busy_with}]}`` (a number it could not count is ``None``).

    Only a scan that waits for a worker can be starved. A queued row that nothing will ever start (``counts.stuck_queued_q``: a host pipeline whose task
    stopped before it started it, or a scan queued longer than ``counts.queued_scan_limit()``) is not waiting for the workers the assessments hold, so it
    never makes this a problem and never yields the advice to give scans more room: lowering the assessment batch would not start it. Those rows are
    named in the facts and the text, and the reaper closes them (``reaper.expire_stuck_queued``)."""
    work = work or {}
    queues = (signals or {}).get('queues')
    oldest = (queues.get('oldest_queued') if _known(queues) else None) or {}
    scan = oldest.get('scan') if isinstance(oldest.get('scan'), dict) and oldest['scan'].get('state') == 'known' else None
    if 'scans_oldest_age_seconds' in work and work.get('scans_queued') is not None:  # counted with the stuck rows left out, fresher than the signal
        scan = {'state': 'known', 'queued': bool(work['scans_queued']), 'age_seconds': work['scans_oldest_age_seconds']}
    facts = {'not_read': [], 'thresholds': {'scan_seconds': SCAN_STARVED_SECONDS, 'sentinel_seconds': SENTINEL_STARVED_SECONDS, 'sentinel_factor': SENTINEL_STARVED_FACTOR,
                                              'busy_minutes': SENTINEL_BUSY_MINUTES}}
    issues = []
    read = 0
    if work.get('paused'):
        return {'state': 'ok', 'title': 'Scanning is paused', 'detail': '', 'facts': {**facts, 'paused': True}}
    stuck = work.get('scans_stuck') if isinstance(work.get('scans_stuck'), dict) and work['scans_stuck'].get('count') else None
    stuck_text = ''
    if stuck:
        facts['stuck_scans'] = {'count': stuck['count'], 'ids': list(stuck.get('ids') or []), 'oldest_age_seconds': stuck.get('oldest_age_seconds')}
        shown = ', '.join(f'#{i}' for i in (stuck.get('ids') or [])[:10]) + (', ...' if stuck['count'] > len(stuck.get('ids') or []) else '')
        age = f", the oldest queued {span(stuck['oldest_age_seconds'])} ago" if stuck.get('oldest_age_seconds') is not None else ''
        stuck_text = (f"{_plural(stuck['count'], 'queued scan')} ({shown}{age}) {'are rows' if stuck['count'] != 1 else 'is a row'} that nothing will start "
                      '(a host pipeline whose worker stopped before starting it, or a scan queued longer than any real wait), not scans waiting for a worker, '
                      'so they are not counted here and giving scans more room would not start them. The reaper marks such a row failed with the reason '
                      'every 15 minutes once the broker confirms that no task holds it; if they stay, the broker or the workers could not be asked '
                      '(`docker compose logs celery` shows the reap_stuck_jobs runs)')
    running, queued = work.get('assessments_running'), work.get('assessments_queued')
    if scan is None or running is None or queued is None:
        facts['not_read'].append('scan queue')
    else:
        read += 1
        age = scan.get('age_seconds') if scan.get('queued') else None
        holders = running + queued
        facts.update(scans_queued=work.get('scans_queued'), oldest_scan_age_seconds=age, assessments_running=running, assessments_queued=queued)
        if age is not None and age >= SCAN_STARVED_SECONDS and holders:
            n = work.get('scans_queued')
            issues.append((f"{_plural(n, 'scan') + ' are' if isinstance(n, int) and n != 1 else 'A scan is'} queued, the oldest for {span(age)}, while host assessments hold the "
                           f"discovery workers ({running} running, {queued} queued); a scan normally starts within minutes. Next step: lower Hosts per assessment batch "
                           '(Settings, Scan concurrency) so assessments give way to scans between runs'))
    kinds = work.get('sentinel_kinds')
    if kinds is None:
        facts['not_read'].append('Sentinel queue')
    else:
        read += 1
        starved = []
        for k in kinds:
            floor = SENTINEL_STARVED_SECONDS
            typical = k.get('typical_wait_seconds')
            if typical is not None:
                floor = max(floor, SENTINEL_STARVED_FACTOR * typical)
            if k.get('oldest_age_seconds') is not None and k['oldest_age_seconds'] >= floor and k.get('busy_with'):
                starved.append(k)
        facts['sentinel_kinds'] = [{'kind': k['kind'], 'queued': k.get('queued'), 'oldest_age_seconds': k['oldest_age_seconds'], 'typical_wait_seconds': k.get('typical_wait_seconds'),
                                    'busy_with': k['busy_with']} for k in starved]
        for k in starved[:3]:
            normal = f", normally about {span(k['typical_wait_seconds'])}" if k.get('typical_wait_seconds') is not None else ''
            issues.append(f"{_plural(k.get('queued') or 1, k['kind'] + ' task')} queued, the oldest for {span(k['oldest_age_seconds'])}{normal}, while the Sentinels worked on "
                          f"{', '.join(k['busy_with'][:3])}. Next step: the Sentinels page says which Sentinels offer {k['kind']} and why none takes it")
    facts['not_read'] = sorted(set(facts['not_read']))
    if not read:
        return unknown('neither the scan queue nor the Sentinel queue could be read, so nothing can be said about work waiting')
    if not issues:
        # stuck rows alone are not starvation: an ok verdict (an open starvation alert would let the tuning lower the assessment share for them), with the
        # rows named so the text is still true
        return {'state': 'ok', 'title': 'No work is starved', 'detail': (stuck_text[0].upper() + stuck_text[1:] + '.') if stuck_text else '', 'facts': facts}
    text = '. '.join(i[0].upper() + i[1:] for i in issues[:3]) + '.'
    if stuck_text:
        text += ' Apart from these, ' + stuck_text + '.'
    return {'state': 'problem', 'title': 'Work of one kind is waiting while workers do another', 'detail': text, 'facts': facts}


# --- claims refused by the rate limiter ----------------------------------------------------------------------------------------------

def claim_refusals(signals):
    """Sentinel claim calls the server's own rate limiter refused in the last two clock hours."""
    signal = (signals or {}).get('claim_refusals')
    if not _known(signal):
        return unknown("the server's count of refused calls could not be read")
    rows = [r for r in signal.get('by') or [] if isinstance(r, dict) and r.get('action') == 'claim']
    total = sum((_num(r.get('this_hour')) or 0) + (_num(r.get('previous_hour')) or 0) for r in rows)
    callers = sorted(rows, key=lambda r: -((_num(r.get('this_hour')) or 0) + (_num(r.get('previous_hour')) or 0)))[:5]
    facts = {'refused_2h': total, 'refused_this_hour': sum(_num(r.get('this_hour')) or 0 for r in rows), 'refused_previous_hour': sum(_num(r.get('previous_hour')) or 0 for r in rows),
             'callers': [{'caller': r.get('caller'), 'sentinel': bool(r.get('sentinel')), 'this_hour': r.get('this_hour'), 'previous_hour': r.get('previous_hour')} for r in callers],
             'thresholds': {'warn': CLAIM_REFUSED_WARN, 'problem': CLAIM_REFUSED_PROBLEM}}
    if total < CLAIM_REFUSED_WARN:
        return {'state': 'ok', 'title': 'Sentinel claims are accepted', 'detail': '', 'facts': facts}
    who = ', '.join(f"{r.get('caller')} ({(_num(r.get('this_hour')) or 0) + (_num(r.get('previous_hour')) or 0)})" for r in callers[:3])
    return {'state': 'problem' if total >= CLAIM_REFUSED_PROBLEM else 'warning', 'title': "The server is refusing Sentinels' claims for work",
            'detail': (f"The server's own rate limiter refused {total} claim calls in the last two clock hours: {who}. Those Sentinels are being turned away although they ask "
                       'for work, so tasks wait or expire unclaimed; this is not a shortage of Sentinels, and adding more will not help. Next step: `docker compose logs web` '
                       'lines saying "rate limit reached" name the counter, and a Sentinel polling faster than the limit, or several Sentinels sharing one user, is the usual cause.'),
            'facts': facts}


# --- AI budgets used up ------------------------------------------------------------------------------------------------------------

def ai_budget(signals):
    """The AI caps whose use reached the cap (``ai_spend``): that work stops until the window resets, silently unless this says so. A cap of 0 is
    switched off on purpose and is not reported. A part that could not be read is listed in ``not_read``; nothing read is ``unknown``."""
    signal = (signals or {}).get('ai_spend')
    if not _known(signal):
        return unknown('the AI calls used against their caps could not be read')
    rows = [r for r in signal.get('caps') or [] if isinstance(r, dict)]
    known = [r for r in rows if r.get('state') == 'known']
    not_read = [r.get('key') for r in rows if r.get('state') != 'known']
    full = [r for r in known if (_num(r.get('cap')) or 0) > 0 and (_num(r.get('used')) or 0) >= r['cap']]
    facts = {'exhausted': [{'key': r.get('key'), 'used': r.get('used'), 'cap': r.get('cap'), 'scope': r.get('scope') or 'install', 'window': r.get('window')}
                           for r in full], 'not_read': not_read}
    if not full:
        if not known:
            return unknown('none of the AI call counters could be read')
        return {'state': 'ok', 'title': 'AI budgets have room', 'detail': '', 'facts': facts}
    parts = [f"{r.get('label') or r.get('key')}: {r.get('used')} of {r.get('cap')}" + (' (the busiest project)' if r.get('scope') == 'busiest project' else '')
             + (f" {r['window']}" if r.get('window') else '') + f", set in {CAP_PLACE.get(r.get('key'), 'Settings')}" for r in full]
    return {'state': 'warning', 'title': 'A daily AI limit is reached',
            'detail': ('This AI work has reached its limit and pauses until the limit resets: ' + '; '.join(parts)
                       + '. The work is not lost: it waits in the queue and continues after the reset. To get it done sooner, raise the limit where it is set.'),
            'facts': facts}


# where a person raises each AI call cap, in the words the Settings page shows: the per-day call caps sit on the AI spend card of the section whose
# intro reads "configMaxxing is for advanced performance settings" (static/cve/config-maxxing-logic.js), so the plain words come first and the section's
# own name follows, which is the label a person finds on the page
_SPEND_CARD = 'Settings, advanced performance settings (configMaxxing), AI spend card'
CAP_PLACE = {
    'triage_max_per_day': _SPEND_CARD, 'triage_max_per_project_day': _SPEND_CARD,
    'validate_max_per_day': _SPEND_CARD, 'template_gen_max_per_day': _SPEND_CARD,
    'autotune_ai_max_per_day': _SPEND_CARD, 'nuclei_ai_max_per_day': _SPEND_CARD,
    'review_daily_max': 'Settings, AI reviewer', 'host_review_daily_max': 'Settings, AI reviewer',
    'cve_guidance_daily': 'Settings, AI model', 'plan_daily_total': 'Settings, AI model', 'plan_daily_per_project': 'Settings, AI model',
}


# --- the triage backlog -----------------------------------------------------------------------------------------------------------------

def triage_backlog(signals):
    """How long the oldest finding of the current inventory has waited for its AI triage (``triage_backlog``)."""
    signal = (signals or {}).get('triage_backlog')
    if not _known(signal):
        return unknown('the triage backlog could not be read')
    pending, errors = _num(signal.get('pending')) or 0, _num(signal.get('errors')) or 0
    oldest = _num(signal.get('oldest_pending_age_seconds'))
    oldest_error = _num(signal.get('oldest_error_age_seconds'))
    worst = max(x for x in (oldest, oldest_error, 0) if x is not None)
    facts = {'pending': pending, 'errors': errors, 'oldest_pending_age_seconds': oldest, 'oldest_error_age_seconds': oldest_error,
             'thresholds': {'warn_seconds': TRIAGE_BACKLOG_WARN_SECONDS, 'problem_seconds': TRIAGE_BACKLOG_PROBLEM_SECONDS}}
    if worst < TRIAGE_BACKLOG_WARN_SECONDS:
        return {'state': 'ok', 'title': 'AI triage keeps up', 'detail': '', 'facts': facts}
    return {'state': 'problem' if worst >= TRIAGE_BACKLOG_PROBLEM_SECONDS else 'warning', 'title': 'Findings are waiting for their AI triage',
            'detail': (f"{_plural(pending, 'finding')} of the current inventory wait for their AI triage"
                       + (f', the oldest for {span(oldest)}' if oldest is not None else '')
                       + ((f", and {_plural(errors, 'finding')} failed with a provider error" + (f' (the oldest {span(oldest_error)} ago)' if oldest_error is not None else ''))
                          if errors else '')
                       + '. Until they are answered they are shown without an AI verdict and held at smoke. Next step: check that an AI provider is set and '
                       'the AI reviewer container is answering (Settings, AI reviewer), and whether an AI budget is used up (the AI budget check).'),
            'facts': facts}


def not_claiming(slots, in_use, claimed_2h, refused_2h):
    """For ``sentinel_waiting``: whether tasks that expired unclaimed mean the Sentinels are not claiming (slots are free), and why. ``(flag, reason)``;
    the reason is a sentence ending in a full stop, or '' when nothing says why."""
    if not slots or in_use is None or in_use > NOT_CLAIMING_SLOT_SHARE * slots:
        return False, ''
    if refused_2h:
        return True, (f"The server's rate limiter refused {refused_2h} claim calls in the last two clock hours (the sentinel_claims_refused check names them), "
                      'so the work was offered and turned away.')
    if claimed_2h == 0:
        return True, 'No Sentinel has claimed any task in the last two hours, and the server refused none, so the Sentinels are not asking for work: check on each Sentinel host that the Sentinel is running and can reach this server.'
    return True, ''


# --- what the AI is shown ------------------------------------------------------------------------------------------------------------

BRIEF_MAX_CHARS = 6000


def brief(signals, tuning=None):
    """The signals and auto-tuning's recent decisions as a small dict for the operations snapshot: numbers and names only, no reasons that are not
    the server's own words, at most ``BRIEF_MAX_CHARS`` characters as JSON (the lists are cut first)."""
    import json
    signals = signals if isinstance(signals, dict) else {}

    def pick(d, keys):
        return {k: (d[k][:160] if isinstance(d[k], str) else d[k]) for k in keys if isinstance(d, dict) and d.get(k) is not None}

    out = {'unknown': [], 'lanes': [], 'containers': [], 'queues': {}, 'claim_refusals': {}, 'database': {}, 'redis': {}, 'ai_spend': [],
           'triage_backlog': {}}
    for name, signal in signals.items():
        if not _known(signal):
            out['unknown'].append(name)
    lanes = signals.get('lanes')
    if _known(lanes):
        out['lanes'] = [pick(e, ('lane', 'rss_mb', 'limit_mb', 'percent_of_limit', 'restarts_24h')) for e in lanes.get('lanes') or [] if isinstance(e, dict) and e.get('state') == 'known']
    containers = signals.get('containers')
    if _known(containers):
        out['containers'] = [pick(e, ('role', 'used_mb', 'limit_mb', 'percent_of_limit', 'oom_kills_24h')) for e in containers.get('containers') or []
                             if isinstance(e, dict) and e.get('state') == 'known']
    queues = signals.get('queues')
    if _known(queues):
        by = queues.get('by_queue') or {}
        out['queues'] = {'oldest_age_seconds': queues.get('oldest_age_seconds'),
                         'by_queue': {q: pick(v, ('waiting', 'oldest_age_seconds')) for q, v in sorted(by.items(), key=lambda i: -(i[1].get('waiting') or 0))[:6]},
                         'oldest_queued': {k: v.get('age_seconds') for k, v in (queues.get('oldest_queued') or {}).items() if isinstance(v, dict) and v.get('state') == 'known'}}
    refusals = signals.get('claim_refusals')
    if _known(refusals):
        out['claim_refusals'] = {**pick(refusals, ('this_hour', 'previous_hour', 'last_24h')),
                                 'by': [pick(r, ('action', 'caller', 'this_hour', 'previous_hour')) for r in (refusals.get('by') or [])[:5] if isinstance(r, dict)]}
    if _known(signals.get('database')):
        out['database'] = pick(signals['database'], ('size_mb', 'longest_query_seconds'))
    if _known(signals.get('redis')):
        out['redis'] = pick(signals['redis'], ('used_mb', 'limit_mb', 'percent_of_limit', 'evicted_keys'))
    spend = signals.get('ai_spend')
    if _known(spend):
        # a per-project cap's row is left out: it is about one project (its use is the busiest project's), and the brief holds no tenant data
        out['ai_spend'] = [pick(r, ('key', 'used', 'cap', 'percent_of_cap')) for r in spend.get('caps') or []
                           if isinstance(r, dict) and r.get('state') == 'known' and r.get('scope') != 'busiest project']
    if _known(signals.get('triage_backlog')):
        out['triage_backlog'] = pick(signals['triage_backlog'], ('pending', 'errors', 'oldest_pending_age_seconds', 'oldest_error_age_seconds'))
    result = {'signals': out}
    if isinstance(tuning, dict):
        result['tuning'] = {'mode': tuning.get('effective_mode') or tuning.get('mode'), 'pinned': (tuning.get('pinned') or [])[:15],
                            'last_decisions': [pick(d, ('at', 'setting', 'old_value', 'new_value', 'source', 'action', 'applied', 'reason')) for d in (tuning.get('last_decisions') or [])[:5]
                                               if isinstance(d, dict)]}
    for key in ('lanes', 'containers', 'ai_spend'):
        out[key] = out[key][:8]
    for _ in range(40):
        if len(json.dumps(result, default=str)) <= BRIEF_MAX_CHARS:
            break
        for key in ('ai_spend', 'containers', 'lanes'):
            if len(out[key]) > 1:
                out[key] = out[key][:-1]
                break
        else:
            decisions = (result.get('tuning') or {}).get('last_decisions') or []
            if decisions:
                decisions.pop()
    return result
