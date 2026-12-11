"""The reviewer's loop: ask the server what to do, run the pipeline's AI jobs it queued, review what it hands out, run the operations job
when it is due, sleep, repeat.

The pipeline's jobs are polled often (every 15 seconds while there is nothing to do): triage, validation planning and the rest wait for
them. The finding review and the operations job keep their own slower pace, and take their turn when it comes even while jobs are queued.

Failures slow it down rather than stop it: no token yet, the server restarting, the provider down or refusing the key. After three
provider failures in a row it waits fifteen minutes before trying again, so a wrong key never turns into a stream of paid or failing
calls; the jobs it did not take wait in the server's queue meanwhile.

A rate limit (HTTP 429) is not an outage and never starts that pause. The provider that refused waits as long as its Retry-After asked
(15 seconds, doubling to five minutes, when it named no wait), the jobs run fewer side by side (halved at each refusal, one more after each
batch that went through), and work on another provider keeps running. The one retry of a refused call is the Flex tier's: a background job
refused on the Flex tier is asked once more at the normal tier here (``llm._attempt``), and the cvengine.live AI gateway does not retry it
again."""
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from cvengine_reviewer import jobs, llm
from cvengine_reviewer.server import Server, ServerError, latest_templates_release

logger = logging.getLogger('cvengine_reviewer')
_LOCK = threading.Lock()  # the loop's state is changed from the review threads too

BATCH = 10
BUSY_SLEEP = 20
IDLE_SLEEP = 300
ERROR_SLEEP = 60
BACKOFF_SLEEP = 900
MAX_FAILURES = 3
USAGE_LIMIT_SLEEP = 3 * 3600  # the provider paused the organisation (usage limit reached): one probe call every three hours, not every fifteen minutes
OPS_RETRY_SECONDS = 3600  # the operations job runs at most once an hour, whatever happens to it: it is a paid model call
JOB_POLL = 15          # seconds between asks for pipeline jobs while there are none
JOB_BATCH = 8          # jobs taken per ask
MAX_WORKERS = 8        # pipeline jobs run side by side (the server says how many, up to this)
REVIEW_WORKERS = 4     # finding reviews of one batch run side by side, after the first
# Failures of the provider itself (as against an answer that was cut off or empty): three in a row pause the work.
OUTAGE = ('provider_usage_limit', 'auth', 'network', 'http', 'provider_auth', 'provider_network', 'provider_http',
          'provider_timeout', 'provider_connect_timeout', 'provider_error')
# A rate limit: the provider answered and asked for a slower pace. It slows that provider down (``_rate_limited``) and never pauses the rest.
RATE_LIMIT = ('rate_limit', 'provider_rate_limit')
RATE_FIRST_WAIT = 15   # seconds a provider that named no Retry-After is left alone after its first refusal, doubling at each refusal in a row
RATE_MAX_WAIT = 300    # and never longer than this


def _key(provider):
    """Which provider a configuration block calls: a rate limit slows that one only."""
    provider = provider or {}
    return (str(provider.get('provider') or ''), str(provider.get('base_url') or ''), str(provider.get('model') or ''))


def _rate(state, provider):
    return state['rate'].setdefault(_key(provider), {'until': 0.0, 'streak': 0, 'workers': None})


def _rate_limited(state, provider, retry_after=None):
    """The provider refused a call with a rate limit: leave it alone as long as it asked (or 15 seconds, doubling at each refusal in a row,
    at most five minutes), and halve how many jobs run side by side on it."""
    rate = _rate(state, provider)
    rate['streak'] += 1
    wait = retry_after if retry_after else min(RATE_MAX_WAIT, RATE_FIRST_WAIT * 2 ** (rate['streak'] - 1))
    until = time.monotonic() + min(RATE_MAX_WAIT, max(1, wait))
    if until > rate['until']:
        logger.info('%s: rate limited by the provider; waiting %d seconds', _key(provider)[0] or 'provider', until - time.monotonic())
    rate['until'] = max(rate['until'], until)
    rate['workers'] = max(1, (rate['workers'] or MAX_WORKERS) // 2)


def _went_through(state, provider):
    """A batch on the provider had no refusal: one more job side by side, up to what the server allows."""
    rate = _rate(state, provider)
    rate['streak'] = 0
    if rate['workers'] is not None:
        rate['workers'] = None if rate['workers'] + 1 >= MAX_WORKERS else rate['workers'] + 1


def _waiting(state, provider):
    """Seconds until the provider may be asked again after a rate limit (0 when it may be asked now)."""
    rate = state['rate'].get(_key(provider))
    return max(0.0, rate['until'] - time.monotonic()) if rate else 0.0


def _failed(state, category, provider=None, retry_after=None):
    if category in RATE_LIMIT:
        _rate_limited(state, provider, retry_after)
        return
    if category == llm.USAGE_LIMIT_CATEGORY:
        if state['pause_until'] <= time.monotonic():
            logger.warning('the provider reports its usage limit reached: pausing for %s hours', USAGE_LIMIT_SLEEP // 3600)
        state['pause_until'] = max(state['pause_until'], time.monotonic() + USAGE_LIMIT_SLEEP)
        state['failures'] = 0
        return
    if category in OUTAGE:
        state['failures'] += 1
        if state['failures'] >= MAX_FAILURES and state['pause_until'] <= time.monotonic():
            logger.warning('three provider failures in a row: pausing for %s minutes', BACKOFF_SLEEP // 60)
            state['pause_until'] = time.monotonic() + BACKOFF_SLEEP


def run_jobs(server, config, state):
    """Take one batch of pipeline jobs and run them side by side. Returns how many were answered."""
    provider = config['jobs']
    if _waiting(state, provider):
        return 0  # rate limited: the jobs wait in the server's queue, not in a lease here
    cap = _rate(state, provider)['workers'] or MAX_WORKERS
    batch = server.next_jobs(min(JOB_BATCH, cap))
    if not batch:
        return 0
    workers = max(1, min(int(config.get('job_workers') or 4), MAX_WORKERS, cap, len(batch)))
    done, limited, asked = 0, False, []

    def one(job):
        try:
            return jobs.run_job(server, provider, job)
        except ServerError as exc:
            logger.info('job %s: answer not taken: %s', job.get('id'), exc)
            return None, ''

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for answer, category, *rest in pool.map(one, batch):
            if category in RATE_LIMIT:
                limited = True  # one step down per batch, however many of its calls were refused
                asked.append(rest[0] if rest and rest[0] else 0)
            elif category:
                _failed(state, category)
            elif answer is not None:
                state['failures'] = 0
                done += 1
    if limited:
        _rate_limited(state, provider, max(asked) or None)
    else:
        _went_through(state, provider)
    return done


def run_reviews(server, config, state):
    """The reviewer's own two jobs. Returns how long until they should run again."""
    worked = 0
    ops_at = state.get('ops_at')
    if config.get('ops_due') and config.get('ops') and (ops_at is None or time.monotonic() - ops_at >= OPS_RETRY_SECONDS):
        state['ops_at'] = time.monotonic()  # noted BEFORE the call: no failure path (a refused report, a dead server, a bug) can run it again within the hour
        try:
            result = jobs.run_ops(server, config['ops'], latest_templates_release())
            logger.info('operations: %s alert(s) diagnosed, actions run %s', result.get('alerts_updated'), result.get('actions_run'))
            state['failures'] = 0
        except llm.ModelError as exc:
            _failed(state, llm.failure_category(exc), config['ops'], getattr(exc, 'retry_after', None))
            logger.warning('operations: model call failed (%s)', exc.category)
        except Exception as exc:  # noqa: BLE001 - the reviews below must still run; the job waits an hour
            logger.warning('operations: not completed (%s); next try in an hour', type(exc).__name__)
    left = int(config.get('reviews_left_today') or 0)
    if left and config.get('review') and not _waiting(state, config['review']):
        packets = list(server.next_findings(min(BATCH, left)))

        def one(packet):
            if state['pause_until'] > time.monotonic() or _waiting(state, config['review']):
                return 0  # paused or rate limited: the rest are handed out again later
            try:
                answer = jobs.review_one(server, config['review'], packet)
                with _LOCK:
                    state['failures'] = 0
            except llm.ModelError as exc:
                category = llm.failure_category(exc)
                with _LOCK:
                    _failed(state, category, config['review'], getattr(exc, 'retry_after', None))
                if category not in OUTAGE + RATE_LIMIT:  # the model refused, answered nothing or was cut off twice: say so, or it is asked again every 15 minutes
                    jobs.report_unanswered(server, config['review'], packet, exc.category)
                return 0
            except ServerError as exc:
                logger.info('verdict for %s not taken: %s', packet.get('ref'), exc)
                return 0
            if answer:
                logger.info('reviewed %s: %s', packet.get('ref'), answer.get('outcome'))
                return 1
            return 0

        # The first review goes alone, so a provider that refuses (a rate limit, an outage) sees one call; the rest run side by side. One at a
        # time, a batch of ten reviews held the pipeline's jobs (CVE guidance, triage) back for over a minute in every pass.
        if packets:
            worked += one(packets[0])
        if packets[1:]:
            with ThreadPoolExecutor(max_workers=min(REVIEW_WORKERS, len(packets) - 1)) as pool:
                worked += sum(pool.map(one, packets[1:]))
    if worked:
        return BUSY_SLEEP
    limited = _waiting(state, config.get('review')) if config.get('review') else 0
    return min(IDLE_SLEEP, max(1, limited)) if limited else IDLE_SLEEP  # rate limited: ask again when the provider said, not in five minutes


def cycle(server, state):
    """One pass. Returns how long to sleep."""
    config = server.config()
    now = time.monotonic()
    if state['pause_until'] > now:
        return min(JOB_POLL * 4, state['pause_until'] - now)
    if state['failures'] >= MAX_FAILURES:
        state['failures'] = 0  # the back-off has passed: try again
    jobs_on = bool(config.get('jobs_enabled') and config.get('jobs'))
    answered = run_jobs(server, config, state) if jobs_on else 0
    # The finding review takes its turn whenever it is due, also while pipeline jobs are queued: triage nearly always has a backlog, and a
    # review that waited for a pass with no jobs never ran. Its own pace (``review_at``: BUSY_SLEEP after a batch that reviewed, IDLE_SLEEP
    # after one that did not) and the server's daily limit (``reviews_left_today``) bound it, so the jobs keep most of each minute.
    if config.get('enabled') and state['review_at'] <= time.monotonic() and state['pause_until'] <= time.monotonic():
        state['review_at'] = time.monotonic() + run_reviews(server, config, state)
    if state['pause_until'] > time.monotonic():
        return BACKOFF_SLEEP
    if answered:
        return 1  # more may be waiting
    wait = max(1, state['review_at'] - time.monotonic()) if config.get('enabled') else IDLE_SLEEP
    if jobs_on and _waiting(state, config['jobs']):
        wait = min(wait, max(1, _waiting(state, config['jobs'])))  # rate limited: back as soon as the provider said
    return min(wait, JOB_POLL) if jobs_on else min(wait, IDLE_SLEEP)


def new_state():
    return {'failures': 0, 'pause_until': 0.0, 'review_at': 0.0, 'ops_at': None, 'rate': {}}


def main():
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    logging.getLogger('httpx2').setLevel(logging.WARNING)
    logging.getLogger('anthropic').setLevel(logging.WARNING)
    server = Server()
    state = new_state()
    logger.info('AI reviewer started; server %s', server.base)
    while True:
        try:
            delay = cycle(server, state)
        except ServerError as exc:
            logger.info('waiting for the server: %s', exc)
            delay = ERROR_SLEEP
        except Exception:  # noqa: BLE001 - the loop must survive anything one pass throws
            logger.exception('unexpected error; trying again shortly')
            delay = ERROR_SLEEP
        time.sleep(delay)


if __name__ == '__main__':
    main()
