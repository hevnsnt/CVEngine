"""Celery tasks for syncing the cve.now feed.

Autodiscovered by the cvengine.tasks celery app; routed to cve_feed_queue, which
a dedicated worker consumes (see web/celery-entrypoint.sh). Schedule it with
django_celery_beat (e.g. every 30 minutes).
"""
import logging
import os
import re
import time

from cvengine.celery import app
from cveFeed import cve_now
from cveFeed.cve_now import CVENowClient
from cveFeed.models import CVEEntry

logger = logging.getLogger(__name__)


@app.task(name='rediscover_archived_hosts', bind=False, queue='cve_feed_queue')
def rediscover_archived_hosts(run_id=None):
    from cveFeed.archive_rediscovery import run_page
    return run_page(run_id)


@app.task(name='review_inactive_hosts', bind=False, queue='cve_feed_queue')
def review_inactive_hosts(run_id=None):
    from cveFeed.inactive_archive import run_page
    return run_page(run_id)


@app.task(name='review_unresolved_hosts', bind=False, queue='cve_feed_queue')
def review_unresolved_hosts(run_id=None):
    """Daily, checkpointed archival of hosts that have never once resolved to a scannable IP (see
    cveFeed.unresolved_archive), a shorter and separate timeline from review_inactive_hosts' 30-day case."""
    from cveFeed.unresolved_archive import run_page
    return run_page(run_id)


@app.task(name='top_up_host_assessments', bind=False, queue='discovery_queue')
def top_up_host_assessments():
    """Every few minutes: enqueue due host assessments directly (no model call), so a coverage backlog drains in hours (see
    cveFeed.coverage_topup)."""
    from cveFeed.coverage_topup import top_up
    return top_up()


@app.task(name='wpscan_thorough', bind=False, queue='wpscan_queue')
def wpscan_thorough(project_id, attempt=0):
    """The thorough WordPress scan pass (plugins and themes in mixed mode, hours per site, each site one task of kind ``wpscan_thorough`` on a
    Sentinel) for one project: see ``wpscan_scan.run_thorough``. It has a queue of its own so a pass that takes hours never holds up the feed
    workers. When no scanner could take the work the hosts stay pending and the pass is asked again a little later, ``THOROUGH_RETRIES`` times;
    after that the next scan's quick pass starts it again."""
    from cveFeed import wpscan_scan
    result = wpscan_scan.run_thorough(project_id)
    if result.get('unavailable') and attempt < wpscan_scan.THOROUGH_RETRIES:
        wpscan_thorough.apply_async(args=[project_id, attempt + 1], countdown=wpscan_scan.THOROUGH_RETRY_DELAY * (attempt + 1), queue='wpscan_queue')
    return result


@app.task(name='wpscan_quick', bind=False, queue='wpscan_queue')
def wpscan_quick(scan_id, hosts, attempt=1):
    """The quick WordPress scan pass for WordPress sites the scan's own stage could not reach in time (over its limit, out of its time budget, no memory),
    a little later each attempt: see ``wpscan_scan.run_quick``."""
    from cveFeed import wpscan_scan
    return wpscan_scan.run_quick(scan_id, hosts, attempt)


@app.task(name='testssl_sweep', bind=False, queue='testssl_queue')
def testssl_sweep():
    """Daily: the TLS audit of the targets that are due, on a Sentinel, one at a time (see ``cveFeed.tls_audit``). It has a queue of its own so
    a sweep that waits on a scanner never holds up the feed workers."""
    from cveFeed import tls_audit
    return tls_audit.sweep_all()


@app.task(name='secrets_validate_hosts', bind=False, queue='vhost_queue')
def secrets_validate_hosts(project_id, hosts, user_id=None):
    """A person asked to validate a secret (``agentapi.secrets_api.request_validation``): the built-in scanner reads its hosts again and checks what it
    finds with the allow-listed read-only validators (see ``cveFeed.secrets_validation``). On the slow, polite queue: it waits for the scanner."""
    from cveFeed import secrets_scan
    return secrets_scan.validate_hosts(project_id, hosts, user_id)


@app.task(name='bucket_sweep', bind=False, queue='bucketscan_queue')
def bucket_sweep():
    """Daily: the cloud storage exposure check of every project's due buckets, a few requests per second (see ``cveFeed.bucket_scan``). It has a
    queue of its own so a slow, deliberately paced sweep never holds up the feed workers."""
    from cveFeed import bucket_scan
    return bucket_scan.sweep_all()

@app.task(name='vhost_sweep', bind=False, queue='vhost_queue')
def vhost_sweep():
    """Hourly: the project's known names asked at its web addresses (other sites on the same address), a few addresses per run: see
    ``cveFeed.vhost_scan``. It has a queue of its own, shared with the subdirectory sweep, so slow polite work never holds up the feed workers."""
    from cveFeed import vhost_scan
    return vhost_scan.sweep_all()


@app.task(name='subdir_apps_sweep', bind=False, queue='vhost_queue')
def subdir_apps_sweep():
    """Every 30 minutes: a few web hosts asked for the well-known application mount paths (see ``cveFeed.subdir_apps``)."""
    from cveFeed import subdir_apps
    return subdir_apps.sweep_all()


@app.task(name='drain_screenshots', bind=False, queue='screenshot_queue')
def drain_screenshots():
    """Hand the web pages waiting in the screenshot queue (``HostScreenshot`` rows with outcome ``queued``) to Sentinels (kind ``web_screenshot``) and store the
    pictures they send back, one drain at a time: see ``cveFeed.web_shot``. No browser runs here. Kicked by a scan stage, the Take screenshot button and the hourly
    sweep; a second call while one runs returns at once, and with no scanner able to take the kind the pages stay queued."""
    from cveFeed import web_shot
    return web_shot.drain()


@app.task(name='screenshot_backfill', bind=False, queue='screenshot_queue')
def screenshot_backfill():
    """Hourly: queue the hosts that have no web screenshot (or an old one), a few per project per run, then drain: see ``cveFeed.web_shot.backfill``."""
    from cveFeed import web_shot
    return web_shot.sweep()


@app.task(name='refresh_live_snapshots', bind=False, queue='live_cache_queue', ignore_result=True)
def refresh_live_snapshots():
    """Every few seconds (``CVENGINE_LIVE_REFRESH_SECONDS``, 5): recompute the live screen's snapshots of the scopes people are looking at, so a
    poll is served from the cache (see ``cveFeed.live_refresh``). It has a queue and a worker of its own so scan work never starves it, and
    it reads and writes only the cache and the database: it never touches a target."""
    from cveFeed import live_refresh
    return live_refresh.refresh_hot_scopes()


@app.task(name='refresh_openvas_queue', bind=False, queue='live_cache_queue', ignore_result=True, time_limit=300, soft_time_limit=270)
def refresh_openvas_queue(project_id):
    """Asked by the Sentinels page when its kept OpenVAS queue explanation for a project is over a minute old (``cveFeed.openvas_scan.queue_explained``):
    work it out again off the request. Reads the database and writes the cache only; it never touches a target."""
    from cveFeed import openvas_scan
    openvas_scan.refresh_queue(int(project_id))


@app.task(name='openvas_sweep', bind=False, queue='openvas_queue')
def openvas_sweep():
    """Every 15 minutes while the OpenVAS add-on is switched on (the beat entry is disabled otherwise): one step of the slow GVM sweep, which
    imports the running Sentinel task's report or hands the next due batch to a Sentinel (see ``cveFeed.openvas_scan``). It has a queue of its own so it never holds up the
    feed workers."""
    from cveFeed import openvas_scan
    return openvas_scan.tick()


@app.task(name='supplier_sweep', bind=False, queue='supplier_queue')
def supplier_sweep():
    """Daily: the passive posture checks of every project's due third-party suppliers (TLS, email authentication, security headers, banners), a few
    requests per second at most, each supplier once a week (see ``cveFeed.supplier_scan``). A supplier is not an owned host: this never
    scans, enumerates or assesses anything. It has a queue of its own so a slow, deliberately paced sweep never holds up the feed workers."""
    from cveFeed import supplier_scan
    return supplier_scan.sweep_all()


@app.task(name='sync_tailscale', bind=False, queue='cve_feed_queue')
def sync_tailscale():
    """Every 15 minutes: bring each connected tailnet's devices, findings and scans up to date (see cveFeed.tailscale_sync)."""
    from cveFeed import tailscale_sync
    return tailscale_sync.sync_all()


@app.task(name='tailscale_node_state', bind=False, queue='cve_feed_queue')
def tailscale_node_state():
    """What this server's own Tailscale node reports, for Settings > Tailscale's Test connection. Only the worker can read the
    node's status file (the web container has none), so the page asks here; no credential is involved."""
    from cveFeed import tailscale_local
    from cveFeed.tailscale_api import TailscaleError
    if not tailscale_local.available():
        return {'present': False}
    try:
        state, peers = tailscale_local.read()
    except TailscaleError as exc:
        return {'present': True, 'error': str(exc)}
    shown = {k: state[k] for k in ('backend_state', 'tailnet', 'self_name', 'version', 'peers')}
    return {'present': True, 'state': shown, 'peer_count': len(peers)}


@app.task(name='sync_tailscale_link', bind=False, queue='cve_feed_queue')
def sync_tailscale_link(link_id):
    """One tailnet now, started by an administrator (Settings, REST or MCP)."""
    from cveFeed import tailscale_sync
    return tailscale_sync.sync_link(link_id)


def _follow_signal_changes(changes):
    """After cve.now rewrote stored CVEs (``changes``: ``(cvss, kev, epss_reached, exploit_db)`` as they were, or None for a CVE that was not
    stored, and the CVEEntry now): the hosts of a CVE whose score or exploitation signals moved are rescored (the heat of its matches moved), and
    the proven matches of a CVE that joined the KEV or gained an exploit are paged once (``notify.cves_turned_hot``). Never raises."""
    from cveFeed.threat import is_hot
    moved, turned_hot = [], []
    for before, obj in changes:
        if before is None or not getattr(obj, 'pk', None):
            continue
        after = (obj.cvss, obj.kev, obj.epss_reached, obj.exploit_db)
        if tuple(before) != after:
            moved.append(obj.pk)
            if is_hot(obj.kev, obj.exploit_db) and not is_hot(before[1], before[3]):
                turned_hot.append(obj.pk)
    if not moved:
        return
    try:
        from cveFeed import notify, scoring
        from cveFeed.models import CVEMatch
        for ids in scoring._chunks(moved, scoring.CHUNK):
            scoring.rescore_for_matches(CVEMatch.objects.filter(cve_entry_id__in=ids).select_related('subdomain__target_domain'))
        notify.cves_turned_hot(turned_hot)
        if turned_hot:
            chase_cves.delay(turned_hot)
            _decide(turned_hot, 'exploit')
    except Exception:  # noqa: BLE001 - the CVEs are stored; scores catch up at the daily pass
        logger.exception('could not follow up %d CVEs whose signals changed', len(moved))


def _decide(cve_pks, trigger='published'):
    """Open the decision of CVEs that just arrived, or joined a known exploited list, and have it made now (``cveFeed.cve_decision``), whatever auto-fire
    says. Called after their matching was queued, which the same queue runs first. Never raises: the five-minute run finds what this could not hand over."""
    from cveFeed import cve_decision
    try:
        if cve_pks and cve_decision.arrived(cve_pks, trigger):
            decide_new_cves.delay()
    except Exception:  # noqa: BLE001
        logger.exception('could not open the decisions of %d CVE(s)', len(cve_pks))


def _known_in_batches(summaries, size=100):
    """Yield (summary, ids already stored) with one lookup per ``size`` summaries instead of one per entry."""
    from itertools import islice
    iterator = iter(summaries)
    while True:
        batch = list(islice(iterator, size))
        if not batch:
            return
        known = set(CVEEntry.objects.filter(cve_id__in=[s.get("id") for s in batch if s.get("id")]).values_list("cve_id", flat=True))
        for summary in batch:
            yield summary, known


SYNC_LOCK = 'cvengine:cve-now-sync'
SYNC_LOCK_TTL = 3600
CHANGES_FIRST = 6 * 3600         # seconds of changes the first delta read (or one that fell past what since reaches) starts from
# full entries one sync reads for the changes: at ENTRY_PAUSE about 12 minutes of a 30-minute interval, under cve.now's 120 entry reads a
# minute. 200 (9,600 a day) fell 15 hours behind on a day cve.now rewrote more than 20,000 entries; 900 is 43,200 a day.
CHANGES_MAX_READS = 900
CHANGES_MAX_PAGES = 100          # delta pages one sync lists (200 each): enough listing to find CHANGES_MAX_READS changes to apply
ENTRY_PAUSE = 0.5                # seconds between entry reads
PAGE_PAUSE = 0.3                 # seconds between delta pages
NEW_FROM_CHANGES_DAYS = 30       # an unstored entry the changes list is created when published this recently (older ones: the inventory import)
DEAD_STATUSES = ('withdrawn', 'merged')  # cve.now's tombstones in the delta listing


def _sync_owner():
    import socket
    return f'{socket.gethostname()}:{os.getpid()}'


@app.task(name="sync_cve_now_feed", bind=False, queue="cve_feed_queue")
def sync_cve_now_feed(max_new=200, catch_up_after=40, max_scan=5000, refresh_max=10, changes_max=CHANGES_MAX_READS):
    """Pull new entries from cve.now and apply what changed in the stored ones.

    * New entries: the feed newest-first; each id not stored is read in full and saved. The walk stops after ``max_new`` records or
      ``catch_up_after`` known ids in a row; the coverage walk (``backfill_cve_now_feed``) reads anything older.
    * Changes: cve.now's delta listing (``since``, kept in the ``feed:cve_now_changes`` IntelSource row with its ETag) names every entry it
      wrote since the last read, oldest first. A stored CVE it names is read again and rewritten (``from_api``); a withdrawn or merged one is
      closed like a rejected one. At most ``changes_max`` entries a run; the position moves only past what was applied.
    * A few CVEs with open matches not read for a day are read again anyway (``refresh_max``): a safety net while the changes lag.
    One run at a time (a Redis claim): a run that finds another running returns at once.
    """
    from cvengine import resources
    with resources.redis_claim(SYNC_LOCK, _sync_owner(), SYNC_LOCK_TTL) as holder:
        if holder is not True:
            return {'status': 'running', 'holder': str(holder)}
        return _sync_cve_now(max_new, catch_up_after, max_scan, refresh_max, changes_max)


def _sync_cve_now(max_new, catch_up_after, max_scan, refresh_max, changes_max):
    from cveFeed import activity, feed_health
    from cveFeed.threat import FIRE, SMOKE
    from django.utils import timezone
    client = CVENowClient(api_key=cve_now.configured_key())
    reading = activity.log('feed', 'Reading the cve.now feed', status='running')
    new_entries = []
    seen = created = skipped = failed = 0
    consecutive_existing = 0
    listing_error = None
    try:
        for summary, known in _known_in_batches(client.iter_entries(max_entries=max_scan)):
            cve_id = summary.get("id")
            if not cve_id:
                continue
            seen += 1
            if cve_id in known:
                skipped += 1
                consecutive_existing += 1
                if consecutive_existing >= catch_up_after:
                    break
                continue
            consecutive_existing = 0
            try:
                entry = client.get_entry(cve_id)
                if isinstance(entry, dict) and summary.get("firstSeenAt"):
                    entry.setdefault("firstSeenAt", summary["firstSeenAt"])
                obj, _ = CVEEntry.from_api(entry)
                new_entries.append(obj)
                created += 1
            except Exception as exc:  # one bad entry must not abort the sync
                failed += 1
                logger.warning(f"cve.now: failed to sync {cve_id}: {exc}")
            if created >= max_new:
                break
    except Exception as exc:  # noqa: BLE001 - a listing that fails ends this read; the row must not stay "running"
        listing_error = f'{type(exc).__name__}: {exc}'[:200]
        logger.warning('cve.now: the listing failed: %s', exc)
    now = timezone.now()
    signals = []
    changes = _apply_changes(client, now, changes_max, new_entries, signals)
    refreshed, refresh_changed, refresh_failed = _refresh_open_matched(client, now, refresh_max, signals)
    _follow_signal_changes(signals)
    failed += changes['failed'] + refresh_failed
    changed = changes['changed'] + refresh_changed
    created += changes['created']
    result = {"seen": seen, "created": created, "skipped": skipped, "refreshed": refreshed + changes['read'], "changed": changed,
              "failed": failed, "changes": changes, "depth_limited": bool(getattr(client, 'depth_limited', False))}
    if listing_error:
        result['listing_error'] = listing_error
    logger.info(f"cve.now sync complete: {result}")
    feed_health.record('cve_now_sync', not listing_error, listing_error or '')
    tiers = [e.threat_tier for e in new_entries]
    pending_recorrelation = CVEEntry.objects.filter(needs_recorrelation=True).exists()
    if new_entries:
        auto_fire_new_cves.delay([e.pk for e in new_entries if getattr(e, "pk", None)])
        correlate_new_cves.delay([e.pk for e in new_entries if getattr(e, "pk", None)])  # every tier, not only the hot ones
        _decide([e.pk for e in new_entries if getattr(e, "pk", None)])
    if pending_recorrelation:
        correlate_refreshed_cves.delay()
    _queue_inventory_import()
    if not created and not failed and not changed and not listing_error and not changes['dead']:
        logger.debug('cve.now: nothing new since the last read')  # recorded above (feed_health): the activity feed stays quiet
        activity.discard(reading)
        return result
    activity.settle(
        reading, 'failed' if listing_error or (failed and not created) else 'done',
        message=(f"cve.now: {created} new CVEs ({tiers.count(FIRE)} fire, {tiers.count(SMOKE)} smoke); "
                 f"{result['refreshed']} stored CVEs read again ({changed} changed"
                 + (f", {changes['dead']} withdrawn or merged" if changes['dead'] else '') + ")")
                + (f"; {failed} could not be saved (see the worker log)" if failed else "")
                + (f"; the listing failed: {listing_error}" if listing_error else ""),
        created=created, fire=tiers.count(FIRE), smoke=tiers.count(SMOKE))
    return result


INVENTORY_IMPORT_EVERY = 6 * 3600
INVENTORY_IMPORT_KEY = 'cvengine:inventory-import-due'


def _queue_inventory_import():
    """Queue the inventory CVE history import at most every ``INVENTORY_IMPORT_EVERY`` seconds (a cache key the first sync of the window
    sets). Never raises."""
    from cveFeed import catalog_import
    if not catalog_import.per_run():
        return
    try:
        from django.core.cache import cache
        if cache.add(INVENTORY_IMPORT_KEY, '1', INVENTORY_IMPORT_EVERY):
            import_inventory_cve_history.delay()
    except Exception:  # noqa: BLE001
        logger.exception('could not queue the inventory CVE history import')


@app.task(name='import_inventory_cve_history', bind=False, queue='cve_feed_queue')
def import_inventory_cve_history(reads=None):
    """Read the older CVEs of the products the inventory runs that the catalog lacks (cveFeed.catalog_import), then match them against the
    inventory, whatever their tier. Bounded per run; a product already read is not asked again for a week."""
    from cveFeed import activity, catalog_import, feed_health
    client = CVENowClient(api_key=cve_now.configured_key())
    try:
        out = catalog_import.run(client, reads=reads)
    except Exception as exc:  # noqa: BLE001
        feed_health.record('inventory_import', False, f'{type(exc).__name__}: {exc}')
        logger.exception('inventory CVE history import failed')
        return {'status': 'failed'}
    feed_health.record('inventory_import', True, detail=f"{len(out['done'])} of {len(out['products'])} products complete")
    created = out['created']
    for start in range(0, len(created), NEW_CORRELATE_CHUNK):
        correlate_cve_rows(list(CVEEntry.objects.filter(pk__in=created[start:start + NEW_CORRELATE_CHUNK])))
    if created:
        auto_fire_new_cves.delay(created)
        activity.log('feed', f"cve.now: {len(created)} older CVEs of {len(out['products'])} products the inventory runs were read and matched",
                     status='done')
    return {**out, 'created': len(created)}


def _parse_feed_time(value):
    from cveFeed.cve_now import _time
    return _time(value)


def _rewrite(client, cve_id, old, signals, first_seen=None):
    """Read one entry again and store it; mark it for re-correlation when what correlation reads changed. Returns (obj, changed)."""
    from cveFeed.models import MatchVerdict
    entry = client.get_entry(cve_id)
    if isinstance(entry, dict) and first_seen:
        entry.setdefault('firstSeenAt', first_seen)
    before = None if old is None else (old.affected, old.cvss, old.kev, old.epss_reached, old.exploit_db, old.original_description,
                                       old.summary, old.status)
    obj, _ = CVEEntry.from_api(entry)
    after = (obj.affected, obj.cvss, obj.kev, obj.epss_reached, obj.exploit_db, obj.original_description, obj.summary, obj.status)
    changed = before is not None and before != after
    if changed:
        CVEEntry.objects.filter(pk=obj.pk).update(needs_recorrelation=True)
        MatchVerdict.objects.filter(cve_entry_id=obj.pk).delete()
    signals.append((None if before is None else before[1:5], obj))
    return obj, changed


_KEY_REFUSAL_WORDS = {'invalid_api_key': 'invalid', 'key_revoked': 'revoked', 'key_expired': 'expired'}


def _record_reach(client, now, restart_from):
    """The feed health rows of the reach. ``cve_now_key`` says in plain words whether a key is set (90 day reach), not set (3 day
    reach), or refused (cve.now answered 401: this run read without one, and the key has to be replaced). ``cve_now_reach`` is a note,
    not a failure: the position was restarted at the oldest time the reach allows, and changes older than that were not read."""
    from cveFeed import feed_health
    days = 90 if client.api_key else 3
    if client.key_refused:
        word = _KEY_REFUSAL_WORDS.get(client.key_refused, 'not accepted')
        feed_health.record('cve_now_key', False, error=f'cve.now refused the API key ({word}): this run read without a key, with a 3 day '
                           'reach. Replace the key in Settings or remove it.', detail='no key (3 day reach)')
    elif client.api_key:
        feed_health.record('cve_now_key', True, detail=f'key set ({days} day reach)')
    else:
        feed_health.record('cve_now_key', True, detail=f'no key ({days} day reach)')
    if restart_from is not None:
        feed_health.record('cve_now_reach', True, detail=f'Restarted from {feed_health.when(restart_from)}: older than the {days} day reach')


def _apply_changes(client, now, max_reads, new_entries, signals):
    """Apply cve.now's delta listing since the stored position (see ``sync_cve_now_feed``). Returns the counts."""
    from datetime import timedelta
    from cveFeed import feed_health
    from cveFeed.correlation import close_rejected
    from cveFeed.models import IntelSource
    out = {'listed': 0, 'read': 0, 'changed': 0, 'created': 0, 'dead': 0, 'failed': 0, 'complete': False, 'restarted': False}
    state, _ = IntelSource.objects.get_or_create(name=feed_health.PREFIX + 'cve_now_changes')
    since_text = state.last_modified or ''
    since = _parse_feed_time(since_text)
    reach = client.reach()
    restart_from = None
    if since is None:
        since = now - timedelta(seconds=CHANGES_FIRST)  # never read: start a few hours back
        since_text, state.etag = '', ''
    elif since < now - reach:
        # the position fell past what since reaches (3 days without a key, 90 with one): restart at the oldest time it still reaches, in this
        # run, not after a failed one. What lies before it is not readable: the coverage walk reads the entries published in the gap (their
        # archive days) and the targeted refresh the open ones; a change to an older entry is not, without a key
        out['restarted'] = True
        restart_from = since = now - reach
        since_text, state.etag = '', ''
    position, etag, cursor, pages, stop, error = since_text or since, state.etag or None, None, 0, False, ''
    restarts = 0
    try:
        while not stop:
            try:
                page = client.changes(since_text or since, cursor=cursor, etag=etag if cursor is None else None)
            except cve_now.SinceTooOld as exc:
                # cve.now answered its oldest accepted time (the reach it actually has): restart there now, so this run reads and succeeds
                if restarts or exc.max_since is None:
                    raise
                restarts += 1
                restart_from = exc.max_since
                since = min(now, exc.max_since + cve_now.SINCE_RESTART_MARGIN)
                since_text, cursor, etag, position = '', None, None, since
                out['restarted'] = True
                continue
            if page['not_modified']:
                out['complete'] = True
                break
            items = page['items']
            out['listed'] += len(items)
            stored = {c.cve_id: c for c in CVEEntry.objects.filter(cve_id__in=[str(i.get('id') or '') for i in items])}
            for item in items:
                cve_id = str(item.get('id') or '').strip()
                updated = item.get('updatedAt')
                old = stored.get(cve_id)
                if not cve_id:
                    continue
                if str(item.get('status') or '').lower() in DEAD_STATUSES:
                    if old is not None and old.status != item['status']:
                        CVEEntry.objects.filter(pk=old.pk).update(status=str(item['status'])[:128], needs_recorrelation=False, synced_at=now)
                        out['dead'] += 1
                    position = updated or position
                    continue
                written = _parse_feed_time(updated)
                if old is not None and written is not None and old.synced_at and old.synced_at >= written:
                    position = updated or position  # stored after cve.now wrote it (the newest-first walk just read it): nothing to apply
                    continue
                published = _parse_feed_time(item.get('publishedAt'))
                if old is None and (published is None or published < now - timedelta(days=NEW_FROM_CHANGES_DAYS)):
                    position = updated or position  # an old entry the catalog never held: the inventory import decides those
                    continue
                if out['read'] >= max_reads:
                    stop = True
                    break
                if out['read'] and ENTRY_PAUSE:
                    client.sleep(ENTRY_PAUSE)
                out['read'] += 1
                try:
                    obj, changed = _rewrite(client, cve_id, old, signals, first_seen=item.get('firstSeenAt'))
                    if old is None:
                        new_entries.append(obj)
                        out['created'] += 1
                    out['changed'] += bool(changed)
                except Exception as exc:  # noqa: BLE001 - one entry must not hold the listing back; the targeted refresh retries matched ones
                    out['failed'] += 1
                    logger.warning('cve.now: could not apply the change of %s: %s', cve_id, exc)
                position = updated or position
            if stop:
                break
            if not page['has_more'] or not page['next_cursor']:
                position, etag = page['next_since'] or position, page.get('etag') or ''
                out['complete'] = True
                break
            pages += 1
            if pages >= CHANGES_MAX_PAGES:
                break
            cursor = page['next_cursor']
            etag = None
            client.sleep(PAGE_PAUSE)  # the listing is read gently, as the coverage walk reads it
    except Exception as exc:  # noqa: BLE001 - the position stays at what was applied; the next run continues from it
        error = f'{type(exc).__name__}: {exc}'[:200]
        logger.warning('cve.now: the change listing failed: %s', exc)
    if isinstance(position, str):
        moved = position
    else:
        moved = position.isoformat()
    if not out['complete']:
        etag = ''  # an answer cut short is not what the next read will ask for
    IntelSource.objects.filter(pk=state.pk).update(etag=(etag or '')[:200])
    feed_health.record('cve_now_changes', not error, error, detail=moved)
    _record_reach(client, now, restart_from)
    out['position'] = moved
    if out['dead'] or out['changed']:
        close_rejected()  # a withdrawn, merged or rejected CVE stops being a finding now, not at the next scan
    return out


def _refresh_open_matched(client, now, refresh_max, signals):
    """Read again the CVEs with an open match, and the recent ones that arrived with no affected-product data, not read for a day (at most
    ``refresh_max``): the delta listing names every change, so this only covers a listing that lags or a change it could not apply.
    Returns (read, changed, failed)."""
    from datetime import timedelta
    from django.db.models import Exists, OuterRef, Q
    from cveFeed.closure import CLOSED
    from cveFeed.models import CVEMatch
    open_match = CVEMatch.objects.filter(cve_entry=OuterRef('pk')).exclude(remediation_status__in=CLOSED).exclude(ai_verdict='not_affected')
    # and a recent CVE that arrived with no affected-product data, read again until it gains some
    thin = Q(affected=[], published_at__gte=now - timedelta(days=90))
    due = CVEEntry.objects.filter(Q(Exists(open_match)) | thin, synced_at__lt=now - timedelta(hours=24)).order_by('synced_at', 'id')[
        :max(0, min(int(refresh_max), 20))]
    read = changed = failed = 0
    for old in list(due):
        try:
            _obj, moved = _rewrite(client, old.cve_id, old, signals)
            read += 1
            changed += bool(moved)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            logger.warning('cve.now: failed to refresh %s: %s', old.cve_id, exc)
            # to the back of the queue: an entry that cannot be read or saved must not hold the first places of every later run
            CVEEntry.objects.filter(pk=old.pk).update(synced_at=now)
    return read, changed, failed


COVERAGE_DAYS_DEFAULT = 14
GAP_MAX_NEW = 1500
BACKFILL_ID_RE = re.compile(r'^(CVE-\d{4}-\d{4,9}|GHSA(-[a-z0-9]{4}){3}|OSV-[A-Za-z0-9-]{4,40})$', re.IGNORECASE)


def _coverage_days():
    try:
        return int(os.environ.get('CVENGINE_CVE_COVERAGE_DAYS', COVERAGE_DAYS_DEFAULT))
    except ValueError:
        return COVERAGE_DAYS_DEFAULT


def _watch_techs():
    raw = os.environ.get('CVENGINE_CVE_WATCH_TECHS', 'php')
    return [t.strip().lower() for t in raw.split(',') if t.strip()]


def _parse_time(value):
    from django.utils.dateparse import parse_datetime
    try:
        return parse_datetime(value) if value else None
    except (TypeError, ValueError):
        return None


def _walk_windows(client, cutoff, below, now, force, want, first_seen, result):
    """The part of a backfill window the newest-first listing could not reach (it stops at the newest 400 for a caller without a key):
    the entries published from ``cutoff`` to ``below``, by date windows (``CVENowClient.published_between``). Each one not stored is
    wanted. Returns None when the window was listed in full (``published_between`` raises when it was not), or the time below which it
    was, when only today's delta listing ran past its page budget: the walk then covers up to that time, and the rest of today is read
    by the sync's delta and, the day after, from the day's archive page (``result['deferred']`` says so)."""
    try:
        listed, whole_below = client.published_between(cutoff, below, now, pause=0.3), None
    except cve_now.WindowIncomplete as exc:
        if exc.partial is None:
            raise
        listed, whole_below = exc.partial, exc.complete_below
        result['deferred'] = str(exc)[:200]
        logger.info('cve.now backfill: %s; the window is whole below %s, today follows from the delta sync and tomorrow\'s archive',
                    exc, whole_below.isoformat())
    result['window_listed'] = len(listed)
    for start in range(0, len(listed), 500):
        chunk = listed[start:start + 500]
        known = set(CVEEntry.objects.filter(cve_id__in=[i for i, _seen in chunk]).values_list('cve_id', flat=True))
        for entry_id, seen_at in chunk:
            if force or entry_id not in known:
                want(entry_id)
                if seen_at:
                    first_seen.setdefault(entry_id, seen_at)
    return whole_below


@app.task(name='backfill_cve_now_feed', bind=False, queue='cve_feed_queue')
def backfill_cve_now_feed(days=None, max_new=400, max_scan=6000, ids=None, techs=None, pause=0.5, force=False, sleep=None):
    """Fill the gap behind the incremental sync.

    The scheduled sync walks the feed newest-first and stops after 40 known entries in a row or 200 new ones, so entries older
    than its first run were never read. This task reads them:

    * ``ids``: exactly these entries (a CVE, GHSA or OSV id), whatever the listing says.
    * ``techs``: the entries cve.now files under a technology slug (default the CVENGINE_CVE_WATCH_TECHS list, php), read from
      its per-technology feed, which lists entries the newest-first walk does not reach.
    * otherwise the window from a little before the watermark (``feed_watermark.floor_for``) to the head: the newest-first listing,
      without the known-in-a-row stop, and below what it may list (the newest 400 without a key, then a 401 ``depth_limit``) the date
      windows of ``CVENowClient.published_between`` (each day's archive page, and the delta listing for today). The listing ending is
      never taken for the floor: only a window listed down to it moves the watermark. Skipped at once, with no request, while the last
      complete walk is recent (``force`` walks anyway).

    Bounded per run (``max_new`` entries, ``max_scan`` listed, ``pause`` seconds between entry fetches) and safe to repeat: stored
    entries are skipped, so each run continues where the last stopped. A refusal (403) or repeated failure stops the run
    instead of retrying, so a block on the feed is never made worse."""
    import requests
    from datetime import timedelta
    from django.utils import timezone
    from cveFeed import activity
    from cveFeed.threat import FIRE, SMOKE
    pause_for = sleep or time.sleep
    explicit = bool(ids or techs)
    row = cutoff = now = None
    assumed_days, failures, set_aside = None, {}, set()
    if not explicit:
        from cveFeed import feed_watermark
        window = _coverage_days() if days is None else int(days)
        if window <= 0:
            return {'status': 'disabled'}
        now = timezone.now()
        row = feed_watermark.current()
        # a walk that read back to its floor is not repeated for a few hours, so the hourly schedule costs no request in between
        if (not force and row.covered_through is not None and not row.resume_cursor and row.checked_at
                and now - row.checked_at < feed_watermark.RECHECK):
            return {'status': 'covered', 'covered_through': row.covered_through.isoformat()}
        cutoff = feed_watermark.floor_for(row, now, window)
        if row.covered_through is None or row.covered_through > now + feed_watermark.SKEW:
            assumed_days = max(feed_watermark.LEGACY_DAYS, window)  # nothing says how far back the feed is complete: this window is a guess
        failures = dict(row.failures or {})
        set_aside = {i for i, tries in failures.items() if tries >= feed_watermark.MAX_ATTEMPTS}
        max_scan = feed_watermark.scan_budget(cutoff, now, max_scan)
        if now - cutoff > timedelta(days=2):
            max_new = max(max_new, GAP_MAX_NEW)
    client = CVENowClient(api_key=cve_now.configured_key())
    result = {'status': 'ok', 'listed': 0, 'wanted': 0, 'created': 0, 'failed': 0, 'blocked': False, 'invalid': []}
    wanted, first_seen = [], {}
    # how the walk ended: it read back to the floor or to the end of the listing ("reached"), or stopped at a cap with entries left
    reached, head, page_cursor = False, None, None

    def want(entry_id):
        if entry_id in set_aside and not force:
            return  # refused on every attempt of earlier runs: reported (feed_watermark.status), retried by a forced run, not read again here
        if entry_id not in first_seen and entry_id not in wanted:
            wanted.append(entry_id)

    try:
        for raw in (ids or []):
            entry_id = str(raw).strip()
            if BACKFILL_ID_RE.match(entry_id):
                want(entry_id.upper() if entry_id.upper().startswith('CVE-') else entry_id)
            else:
                result['invalid'].append(entry_id[:64])
        for tech in ((techs if techs is not None else []) if explicit else _watch_techs()):
            try:
                listed = client.tech_entry_ids(tech)
            except ValueError:
                result['invalid'].append(str(tech)[:64])
                continue
            known = set(CVEEntry.objects.filter(cve_id__in=listed).values_list('cve_id', flat=True))
            for entry_id in listed:
                if force or entry_id not in known:
                    want(entry_id)
        if not explicit:
            from cveFeed import feed_watermark
            resumed = row.resume_cursor or None  # a walk cut short by a cap or a failure continues where it was
            head = row.resume_head if resumed else None
            walked, stopped, oldest = 0, False, None
            for page_cursor, page in client.iter_pages(max_entries=max_scan, page_pause=0.3, cursor=resumed):
                known = set(CVEEntry.objects.filter(cve_id__in=[e.get('id') for e in page if e.get('id')]).values_list('cve_id', flat=True))
                for summary in page:
                    walked += 1
                    published = feed_watermark.published(summary)
                    if head is None and not resumed and published:
                        head = published  # the first entry of a walk from the head: what a complete walk will have covered
                    if published and published < cutoff:
                        reached = True
                        break
                    if published:
                        oldest = published if oldest is None else min(oldest, published)
                    entry_id = summary.get('id')
                    if entry_id and (force or entry_id not in known):
                        want(entry_id)
                        first_seen[entry_id] = summary.get('firstSeenAt')
                    if len(wanted) >= max_new:
                        stopped = True
                        break
                if reached or stopped:
                    break
            else:
                if walked < max_scan:
                    # the listing ended above the floor: its last page, or the newest 400 a caller without a key may list (a 401
                    # depth_limit). Neither says the floor was reached; the rest of the window is read by date windows
                    result['depth_limited'] = bool(getattr(client, 'depth_limited', False))
                    whole_below = _walk_windows(client, cutoff, oldest or head, now, force, want, first_seen, result)
                    reached = True
                    if whole_below is not None:
                        head = min(head or now, whole_below)  # the watermark moves only as far as the window was listed whole
            result['listed'] = walked
    except cve_now.WindowIncomplete as exc:
        result['status'] = 'incomplete'
        result['window'] = str(exc)[:200]
        logger.warning('cve.now backfill could not list the whole window: %s', exc)
        reached = False
        if not wanted:
            _record_backfill(row, result)
            return result
    except requests.RequestException as exc:
        status = getattr(getattr(exc, 'response', None), 'status_code', None)
        result['blocked'] = status in (401, 403, 429)
        result['status'] = 'blocked' if result['blocked'] else 'failed'
        logger.warning('cve.now backfill could not read the listing: %s', exc)
        reached = False
        if not wanted:
            _record_backfill(row, result)
            return result
    result['wanted'] = len(wanted)
    created_rows, refused = [], []
    # an entry already stored (a forced walk, or ids given) is rewritten: what its signals were, to follow up a change (_follow_signal_changes)
    stored = {c: (cvss, kev, epss, exploit) for c, cvss, kev, epss, exploit in CVEEntry.objects.filter(cve_id__in=wanted[:max_new])
              .values_list('cve_id', 'cvss', 'kev', 'epss_reached', 'exploit_db')}
    existed = set(stored)
    signals = []
    for entry_id in wanted[:max_new]:
        try:
            entry = client.get_entry(entry_id)
            if isinstance(entry, dict) and first_seen.get(entry_id):
                entry.setdefault('firstSeenAt', first_seen[entry_id])
            obj, _ = CVEEntry.from_api(entry)
            signals.append((stored.get(obj.cve_id), obj))
            created_rows.append(obj)
            result['created'] += 1
            failures.pop(entry_id, None)
        except requests.RequestException as exc:
            status = getattr(getattr(exc, 'response', None), 'status_code', None)
            result['failed'] += 1
            refused.append(entry_id)
            logger.warning('cve.now backfill: failed to fetch %s: %s', entry_id, exc)
            if status in (401, 403, 429):
                result['blocked'], result['status'] = True, 'blocked'
                break
        except Exception as exc:  # noqa: BLE001 - one bad entry must not stop the run
            result['failed'] += 1
            logger.warning('cve.now backfill: failed to save %s: %s', entry_id, exc)
            refused.append(entry_id)
        pause_for(pause)
    if row is not None:
        if result['status'] == 'ok':
            # an entry that fails run after run is set aside once (up to a few), so one bad entry cannot hold the window back for good; a feed
            # that refuses everything is not a bad entry and never gets that far (the cap), and a refusal (401/403/429) says nothing about an entry
            for entry_id in refused:
                tries = failures.get(entry_id, 0) + 1
                if tries >= feed_watermark.MAX_ATTEMPTS and entry_id not in set_aside:
                    if len(set_aside) >= feed_watermark.MAX_UNREADABLE:
                        tries = feed_watermark.MAX_ATTEMPTS - 1
                    else:
                        set_aside.add(entry_id)
                        activity.log('feed', f'cve.now backfill: {entry_id} could not be read in {tries} runs and is set aside; it is listed in the feed status', status='failed')
                failures[entry_id] = min(tries, feed_watermark.MAX_ATTEMPTS)
        if failures:
            stored = set(CVEEntry.objects.filter(cve_id__in=list(failures)).values_list('cve_id', flat=True))
            failures = {i: t for i, t in failures.items() if i not in stored}
        failures_changed = failures != (row.failures or {})
        row.failures = failures
        if feed_watermark.unreadable(row):
            result['unreadable'] = feed_watermark.unreadable(row)
        clean = result['status'] == 'ok' and not result['failed'] and result['created'] == result['wanted'] and len(wanted) <= max_new
        if reached and clean:
            # everything the feed lists back to the floor is stored: the watermark moves to the head this walk started from
            row.covered_through, row.resume_cursor, row.resume_head, row.checked_at = min(head or now, now), '', None, now
            if assumed_days:
                row.assumed_days = assumed_days
                result['window_assumed_days'] = assumed_days
                activity.log('feed', f'cve.now backfill: no seed time or earlier walk says how far back the feed was complete, so it was read back '
                             f'{assumed_days} days; anything older that is missing stays missing', status='done')
            row.save()
            result['covered_through'] = row.covered_through.isoformat()
        elif clean:
            # stopped at a cap with more to read: continue from this page next time (a failure keeps the earlier state, so nothing is skipped)
            row.resume_cursor, row.resume_head = page_cursor or '', head
            row.save()
            result['continues'] = True
        elif failures_changed:
            row.save(update_fields=['failures', 'updated_at'])
        if len(wanted) > max_new:
            result['continues'] = True  # more is missing than one run reads: the next run lists the window again and reads the rest
    _follow_signal_changes(signals)
    tiers = [e.threat_tier for e in created_rows]
    if created_rows:
        activity.log('feed', f"cve.now backfill: {len(created_rows)} older CVEs read ({tiers.count(FIRE)} fire, {tiers.count(SMOKE)} smoke)"
                     + (f"; {result['failed']} could not be read" if result['failed'] else ''), status='done')
        auto_fire_new_cves.delay([e.pk for e in created_rows if getattr(e, 'pk', None)])
        correlate_new_cves.delay([e.pk for e in created_rows if getattr(e, 'pk', None) and e.cve_id not in existed])
        _decide([e.pk for e in created_rows if getattr(e, 'pk', None) and e.cve_id not in existed])
    _record_backfill(row, result)
    return result


def _record_backfill(row, result):
    """The coverage walk's outcome for the feed status (cveFeed.feed_health); only the scheduled walk (``row``), not a run for given ids."""
    if row is None:
        return
    from cveFeed import feed_health
    ok = result['status'] == 'ok'
    # the walk's progress, for the new server's loading notice (feed_health.first_load): the entries it still found missing and how many it read
    progress = f"left {max(0, int(result.get('wanted') or 0) - int(result.get('created') or 0))} read {int(result.get('created') or 0)}" if ok else None
    feed_health.record('cve_now_backfill', ok, '' if ok else (result.get('window') or result['status']), detail=progress)


@app.task(name='sync_bounty_catalogue', bind=False, queue='cve_feed_queue')
def sync_bounty_catalogue(platforms=None, force=False):
    """Refresh the bug bounty program catalogue (public scope data, see cveFeed.bounty_data). The hourly schedule does nothing until
    someone with bug bounty access has loaded the catalogue once from the page (``force``), so an instance that never uses the
    feature never makes the request. ``CVENGINE_BOUNTY_CATALOGUE=0`` or ``CVENGINE_BOUNTY=0`` turns it off entirely. An unchanged file costs one conditional
    request (ETag)."""
    from django.core.cache import cache
    from django.utils import timezone

    from cveFeed import activity, bounty_data
    from cveFeed.bounty_api import CATALOGUE_REQUESTED, CATALOGUE_RUNNING
    from cveFeed.models import BountySource
    from cveFeed import bounty_switch
    if os.environ.get('CVENGINE_BOUNTY_CATALOGUE', '1') == '0' or not bounty_switch.enabled():
        cache.delete(CATALOGUE_REQUESTED)
        return {'status': 'disabled'}
    if not force and not BountySource.objects.filter(last_changed__isnull=False).exists():
        return {'status': 'not loaded yet'}
    cache.set(CATALOGUE_RUNNING, timezone.now().isoformat(), 1800)
    entry = activity.log('feed', 'Loading the bug bounty program catalog (bounty-targets-data)', status='running') if force else None
    try:
        results = bounty_data.sync_all(platforms)
    finally:
        cache.delete(CATALOGUE_RUNNING)
        cache.delete(CATALOGUE_REQUESTED)
    failed = [r for r in results if r.get('status') == 'error']
    summary = ', '.join(f"{r['platform']} {r.get('programs', 0)}" if r.get('status') == 'updated' else f"{r['platform']} {r['status']}"
                        for r in results)
    activity.settle(entry, 'failed' if failed else 'done', message=f'Bug bounty catalog: {summary}'
                    + (''.join(f"; {r['platform']}: {r.get('error', '')}" for r in failed)))
    return results


@app.task(name='sync_threat_intel', bind=False, queue='cve_feed_queue')
def sync_threat_intel():
    """Hourly: refresh the due threat-intelligence sources (CISA KEV, ENISA EUVD, EPSS, Exploit-DB, Metasploit, VulnCheck KEV
    with a key), reconcile every stored CVE's exploitation signals with them, and import the CVEs they name that the cve.now
    feed never delivered (cveFeed.intel). New CVEs go through the same correlation and announcement as the feed's own; hosts
    matched to a CVE whose signals changed are rescored."""
    from django.core.cache import cache

    from cveFeed import activity, intel
    from cveFeed.models import CVEMatch
    from cveFeed.threat import FIRE, SMOKE
    if not cache.add('cvengine:threat-intel', 1, timeout=2 * 3600):
        return {'skipped': 'another threat-intel run is in progress'}
    from cveFeed import feed_health
    try:
        result = intel.run()
    except Exception as exc:
        feed_health.record('threat_intel', False, f'{type(exc).__name__}: {exc}')
        raise
    finally:
        cache.delete('cvengine:threat-intel')
    if result.get('status') == 'disabled':
        return result
    feed_health.record('threat_intel', not result.get('errors'),
                       '; '.join(f'{n}: {e}' for n, e in (result.get('errors') or {}).items()))
    created, changed = result['imported'], result['signals_changed']
    if changed:
        from cveFeed import scoring
        rescored = set()  # a host matched by CVEs in several chunks is scored once
        for cve_ids in scoring._chunks(changed, scoring.CHUNK):
            scoring.rescore_for_matches(CVEMatch.objects.filter(cve_entry_id__in=cve_ids)
                                        .select_related('subdomain__target_domain')
                                        .order_by('subdomain__target_domain__project_id', 'subdomain__name'), rescored)
    if result.get('signals_turned_hot'):  # a CVE that joined the KEV or gained an exploit: its proven matches turned fire, paged once
        from cveFeed import notify
        chase_cves.delay(list(result['signals_turned_hot']))
        _decide(list(result['signals_turned_hot']), 'exploit')
        notify.cves_turned_hot(result['signals_turned_hot'])
    if created:
        auto_fire_new_cves.delay([c.pk for c in created])
        correlate_new_cves.delay([c.pk for c in created])  # the ones auto-fire leaves out: imported for their exploit probability alone
        _decide([c.pk for c in created])
    if result.get('ranges_repaired'):  # entries whose ranges were re-derived are correlated again (cveFeed.intel.repair_ranges)
        correlate_refreshed_cves.delay()
    tiers = [c.threat_tier for c in created]
    if created or changed or result['errors']:
        activity.log('feed', (f"Threat intelligence: {len(created)} CVEs imported from the CVE List ({tiers.count(FIRE)} fire, "
                              f"{tiers.count(SMOKE)} smoke), {len(changed)} stored CVEs changed exploitation signals; sources: "
                              + ', '.join(f"{intel.SOURCES[n]['label']} {count:,}" for n, count in result['sources'].items()))
                     + ''.join(f"; {intel.SOURCES[n]['label']} failed: {e}" for n, e in result['errors'].items()),
                     status='failed' if result['errors'] else 'done', imported=len(created), changed=len(changed))
    return {**result, 'imported': len(created), 'signals_changed': len(changed)}


def correlate_cve_rows(cves):
    """Match ``cves`` (CVEEntry rows) against the current inventory in one walk of the hosts, whatever their tier, and track the matches
    of the latest scans for triage, and ask them (within the triage caps). What ``correlate_refreshed_cves`` does for a refreshed CVE. Returns
    how many triage questions were asked."""
    from cveFeed import triage
    from cveFeed.autofire import correlate_hot_cves
    from cveFeed.correlation import latest_scan_q
    from cveFeed.models import CVEMatch
    if not cves:
        return 0
    correlate_hot_cves(cves)
    from cveFeed import proof
    proof.judge_readings(cves=[c.pk for c in cves])  # what validations read before is judged by the ranges the CVEs have now
    qs = CVEMatch.objects.filter(cve_entry__in=cves).filter(latest_scan_q('subdomain__')).select_related(
        'cve_entry', 'subdomain__target_domain').order_by('id')
    asked = 0
    for start in range(0, qs.count(), 500):
        chunk = list(qs[start:start + 500])
        closed = {m.pk for m in chunk if triage.closed_automatically(m)}
        # tracked AND asked, within the triage caps: tracking alone left the rows pending until the triage sweep came round. A match the new
        # range closed (correlation's own closure) is tracked, never asked: an answer must not reopen it
        open_pairs = [(row, d) for row, d in triage.track(chunk) if row.match_id not in closed]
        asked += triage.run_triage(open_pairs)['asked'] if open_pairs else 0
    return asked


@app.task(name='chase_cves', bind=False, queue='cve_feed_queue')
def chase_cves(cve_pks):
    """A stored CVE joined the KEV or gained an exploit, or a new one arrived so: match it to the current hosts, put its matches first in the
    validation queue and ask the hosts that hide the version for it (``cveFeed.proof.chase``)."""
    from cveFeed import proof
    try:
        return proof.chase(cve_pks)
    except Exception as exc:  # noqa: BLE001 - the sweep and the next scan pick the CVE up all the same
        logger.exception('could not chase %d CVE(s)', len(cve_pks or ()))
        return {'error': str(exc)[:200]}


@app.task(name='decide_new_cves', bind=False, queue='cve_feed_queue')
def decide_new_cves():
    """Every 5 minutes, and when CVEs arrive: decide what it takes to know whether the hosts are affected, and start it (``cveFeed.cve_decision``)."""
    from cveFeed import cve_decision
    from django.core.cache import cache
    if not cache.add('cvengine:cve-decisions', 1, timeout=cve_decision.SECONDS + 120):
        return {'skipped': 'another run is in progress'}
    try:
        return cve_decision.run()
    finally:
        cache.delete('cvengine:cve-decisions')


@app.task(name='read_for_decisions', bind=False, queue='cve_feed_queue', time_limit=900, soft_time_limit=840)
def read_for_decisions(subdomain_ids):
    """Read the version of these hosts for the decisions that wait for it, on a Sentinel (``cveFeed.cve_decision.read_hosts``), then ask for the next ones."""
    from cveFeed import cve_decision
    out = cve_decision.read_hosts(subdomain_ids or [])
    if 'no_scanner' not in out and 'paused' not in out:  # else the five-minute run tries again
        out['sent'] = cve_decision.send_reads()
    return out


@app.task(name='sync_upstream_templates', bind=False, queue='cve_feed_queue')
def sync_upstream_templates():
    """Every 3 hours: which templates upstream published that the installed release lacks, and what the read-only gate says of them
    (``cveFeed.upstream_templates``). Downloads files for known exploited and matched CVEs only, and runs none."""
    from cveFeed import activity, feed_health, upstream_templates
    out = upstream_templates.sync()
    if out['status'] != 'disabled':
        feed_health.record('upstream_templates', out['status'] == 'ok', '' if out['status'] == 'ok' else 'the upstream list could not be read')
    if out.get('judged'):
        activity.log('feed', f"Upstream nuclei templates: {out['judged']} read, {out['drafts']} passed the read-only gate and wait for validation", status='done')
    return out


RECORRELATE_BATCH = 100      # CVEs matched in one walk of the inventory
RECORRELATE_SECONDS = 600    # one run drains for this long, then queues the next if any are left


@app.task(name='correlate_refreshed_cves', bind=False, queue='cve_feed_queue')
def correlate_refreshed_cves(seconds=RECORRELATE_SECONDS, batch=RECORRELATE_BATCH, clock=None):
    """Recheck the CVEs marked for re-correlation (a refresh, a range repair, a correction changed what correlation reads), a batch per walk
    of the inventory, until none is left or the time is up; then the next run is queued, so a backlog of thousands (an update step) drains
    within the hour instead of ten every half hour. A withdrawn, merged or rejected CVE is only unmarked: ``close_rejected`` closes its matches."""
    from cveFeed.correlation import DEAD_STATUS_RE
    clock = clock or time.monotonic
    deadline = clock() + max(1, int(seconds))
    done = asked = 0
    while clock() < deadline:
        pending = list(CVEEntry.objects.filter(needs_recorrelation=True).order_by('synced_at', 'id')[:max(1, int(batch))])
        if not pending:
            return {'correlated': done, 'left': 0, 'asked': asked}
        live = [c for c in pending if not re.search(DEAD_STATUS_RE, c.status or '', re.I) and not c.local_only]
        asked += correlate_cve_rows(live) or 0
        CVEEntry.objects.filter(pk__in=[c.pk for c in pending]).update(needs_recorrelation=False)
        done += len(pending)
    left = CVEEntry.objects.filter(needs_recorrelation=True).count()
    if left:
        correlate_refreshed_cves.delay()
    return {'correlated': done, 'left': left, 'asked': asked}


NVD_CROSSCHECK_SECONDS = 3000  # one weekly run stops asking NVD after this long; the cached records let the next week carry on


@app.task(name='crosscheck_nvd_ranges', bind=False, queue='cve_feed_queue', time_limit=3600, soft_time_limit=3300)
def crosscheck_nvd_ranges(seconds=NVD_CROSSCHECK_SECONDS):
    """Weekly: widen the stored CVE ranges that have a match from NVD's CPE applicability (``manage.py crosscheck_nvd --apply``,
    cveFeed.range_crosscheck, issue 1161). Each changed CVE is marked for re-correlation and the re-correlation run is queued. The walk stops
    at ``seconds`` (``done`` False), so a run never reaches the time limit; the next week reads the records already cached."""
    from cveFeed import range_crosscheck
    result = range_crosscheck.backfill(apply=True, deadline=time.monotonic() + max(1, int(seconds)))
    if result['cves']:
        correlate_refreshed_cves.delay()
    return {'widened': len(result['cves']), 'failed': len(result['failed']), 'done': result['done']}


NEW_CORRELATE_MAX = 2000  # new CVEs one run matches against the inventory (a run of the coverage walk creates up to 1,500)
NEW_CORRELATE_CHUNK = 200


@app.task(name='correlate_new_cves', bind=False, queue='cve_feed_queue')
def correlate_new_cves(cve_pks=None):
    """Match CVEs the feed just created against the current inventory, whatever their tier: a CVE neither hot nor in a runtime used to wait
    for the next scan of its hosts. The hot ones are left to ``auto_fire_new_cves``, which correlates them itself. One walk of the inventory
    per ``NEW_CORRELATE_CHUNK`` CVEs, at most ``NEW_CORRELATE_MAX`` a run."""
    from cveFeed.correlation import DEAD_STATUS_RE
    from cveFeed.threat import FIRE, SMOKE
    rows = [c for c in CVEEntry.objects.filter(pk__in=list(cve_pks or [])[:NEW_CORRELATE_MAX]).exclude(status__iregex=DEAD_STATUS_RE)
            .exclude(local_only=True).order_by('id') if c.attention_tier not in (FIRE, SMOKE)]
    asked = 0
    for start in range(0, len(rows), NEW_CORRELATE_CHUNK):
        asked += correlate_cve_rows(rows[start:start + NEW_CORRELATE_CHUNK]) or 0
    return {'correlated': len(rows), 'asked': asked}

@app.task(name='retriage_cve_strategy', bind=False, queue='cve_feed_queue')
def retriage_cve_strategy(cve_entry_id):
    """A CVE's detection record changed what the triage reads (its remote ceiling or guidance): ask its current matches again
    (``triage.strategy_changed``)."""
    from cveFeed import triage
    try:
        return triage.strategy_changed(int(cve_entry_id))
    except Exception as exc:  # noqa: BLE001
        logger.exception('retriage after the detection record of CVE %s changed failed', cve_entry_id)
        return {'error': str(exc)[:200]}


@app.task(name='apply_fp_rules', bind=False, queue='cve_feed_queue')
def apply_fp_rules(match_ids):
    """Apply cvENGINE's own false-positive rules (``cveFeed.fp_rules``) to these CVE matches once a validation or a template outcome that may
    close or reopen them is committed (``fp_rules.apply_after_commit``)."""
    from cveFeed import fp_rules
    ids = [int(pk) for pk in (match_ids or [])][:2000]
    return fp_rules.apply_ids(ids)


@app.task(name='retriage_matches', bind=False, queue='cve_feed_queue')
def retriage_matches(match_ids):
    """Track and triage CVE matches a correlation outside a scan created or changed (``correlation.retriage_after_commit``): their Triage row takes the
    signature of their current evidence (a changed version, range result or distribution answer resets it) and the question is asked within the
    triage caps (``triage.run_triage``; what a cap holds back stays pending for the hourly sweep). Matches a later scan replaced are left alone."""
    from cveFeed import triage
    from cveFeed.correlation import latest_scan_q
    from cveFeed.models import CVEMatch
    ids = [int(pk) for pk in (match_ids or [])][:2000]
    matches = triage.with_cves(CVEMatch.objects.filter(pk__in=ids).filter(latest_scan_q('subdomain__'))
                               .select_related('subdomain__target_domain').order_by('id'))
    if not matches:
        return {'rows': 0}
    try:
        closed = {m.pk for m in matches if triage.closed_automatically(m)}
        pairs = [(row, d) for row, d in triage.track(matches) if row.match_id not in closed]  # a closure is tracked, never asked
        return triage.run_triage(pairs) if pairs else {'rows': 0}
    except Exception as exc:  # noqa: BLE001 - the hourly sweep asks what this could not
        logger.exception('retriage of %d match(es) failed', len(matches))
        return {'error': str(exc)[:200]}


FEED_RECOVERY_RUNS = 12
FEED_RECOVERY_CHUNK = 200


@app.task(name='recover_cve_feed_window', bind=False, queue='cve_feed_queue')
def recover_cve_feed_window(max_runs=FEED_RECOVERY_RUNS, sleep=None):
    """Read again the feed window a walk wrongly declared covered (``recover_feed_gap`` moved the watermark back): the backfill walk runs
    until the window is covered (each run reads at most ``GAP_MAX_NEW`` entries; a failure or a refusal stops it, and the hourly backfill
    carries on from there), then every CVE created meanwhile is matched against the inventory, whatever its tier (the backfill itself only
    fires the hot ones)."""
    from django.utils import timezone
    from cveFeed import activity
    started = timezone.now()
    outcome, runs = {}, 0
    for runs in range(1, max(1, int(max_runs)) + 1):
        outcome = backfill_cve_now_feed(sleep=sleep)
        if outcome.get('status') != 'ok' or 'covered_through' in outcome or not outcome.get('created'):
            break
    created = list(CVEEntry.objects.filter(created_at__gte=started).order_by('id'))
    for start in range(0, len(created), FEED_RECOVERY_CHUNK):
        correlate_cve_rows(created[start:start + FEED_RECOVERY_CHUNK])
    covered = 'covered_through' in outcome or outcome.get('status') == 'covered'
    activity.log('feed', f'cve.now recovery: {len(created)} CVEs the feed listed and the catalog lacked were read and matched against the '
                         f'inventory in {runs} walk(s); ' + ('the window is covered again' if covered else
                                                            f'the walk stopped ({outcome.get("status")}); the hourly backfill continues it'),
                 status='done' if covered else 'failed')
    return {'runs': runs, 'created': len(created), 'covered': covered, 'last': outcome}


@app.task(name='reread_stale_fingerprints', bind=False, queue='cve_feed_queue', time_limit=900, soft_time_limit=840)
def reread_stale_fingerprints(subdomain_ids):
    """Read again the version of hosts whose new KEV match was held on a fingerprint older than a day, and correlate them again
    (cveFeed.kev_freshness). A host that was read in the last day, for a decision or for another CVE, is not asked again."""
    from cveFeed import kev_freshness
    return {'read': kev_freshness.reread(kev_freshness.not_read_today(subdomain_ids or []))}


@app.task(name="correlate_host_inventory", bind=False, queue="cve_feed_queue")
def correlate_host_inventory(inventory_id):
    """Match one host report (its packages, operating system and patch level) against the CVEs."""
    from cveFeed import host_inventory
    return host_inventory.run_correlation(inventory_id)


@app.task(name="correlate_cves", bind=False, queue="cve_feed_queue")
def correlate_cves(scan_history_id=None, project_slug=None, min_confidence=0.4, cve_limit=None):
    """Correlate stored CVE entries against discovered subdomains' technologies.

    Builds a product index from the CVE table once, then walks the in-scope
    subdomains creating CVEMatch rows. Scope: one scan (scan_history_id), one
    project (project_slug), or everything. `cve_limit` caps the CVE pool to the
    most recently published N (useful for a fresh-CVE focused pass).
    """
    from cveFeed.correlation import candidate_subdomains, close_rejected, correlate_subdomains, cve_pool
    from startScan.models import Subdomain, ScanHistory
    from cveFeed import activity, match_policy

    close_rejected()  # a CVE rejected since the last run stops being a finding
    from cveFeed import verdict_tenancy
    verdict_tenancy.release_once()  # once after the upgrade: findings closed by another tenant's stored verdict are reopened (task 256)
    from cveFeed import library_reopen
    library_reopen.reopen_once()  # once after the upgrade: library matches an earlier build closed on the page's own files are reopened
    from cveFeed import module_line_recheck
    module_line_recheck.recheck_once()  # once after the upgrade: matches a package registry's entry put in range are judged again (#987)
    module_line_recheck.restore_once()  # once: matches of a product whose release is a package version (RELEASE_PACKAGES) open again
    from cveFeed import open_range_recheck
    open_range_recheck.recheck_once()  # once after the upgrade: open-ended ranges whose branch the advisory names a fix for are judged again (#1120)
    from cveFeed import locality
    locality.refresh()  # new or changed CVEs: which are only usable from the host itself
    locality.close_local_matches()  # ...never a finding, so any open match on one is closed
    match_policy.close_policy_matches()  # a product seen without a version is a lead, not a match: close what the old rules made
    cve_by_id, index = cve_pool(cve_limit)
    scan = None
    if scan_history_id:
        scan = ScanHistory.objects.filter(id=scan_history_id).first()
        subs = Subdomain.objects.filter(scan_history=scan).prefetch_related("technologies", "ip_addresses__ports")
    else:
        # only hosts carrying something a CVE names, from each domain's latest scan: the rest cannot match
        base = Subdomain.objects.filter(target_domain__project__slug=project_slug) if project_slug else None
        subs = candidate_subdomains(index, base=base)

    checking = activity.log(
        'inventory', f'Checking {len(cve_by_id)} CVEs against the host inventory', status='running')
    subdomains, matches = correlate_subdomains(
        subs.iterator(chunk_size=500), index, cve_by_id, min_confidence=min_confidence, scan_history=scan)
    if scan or not scan_history_id:
        from cveFeed import host_inventory
        host_inventory.refresh_scope(scan=scan, project_slug=project_slug)  # what the hosts reported about themselves, on the new rows
    result = {"subdomains": subdomains, "matches": matches, "cve_pool": len(cve_by_id)}
    logger.info(f"correlate_cves complete: {result}")
    activity.settle(checking, 'done', message=(
        f'Checked {len(cve_by_id)} CVEs against {subdomains} hosts: {matches} potential '
        f'match{"es" if matches != 1 else ""}'), hosts=subdomains, matches=matches)
    return result


@app.task(name="auto_fire_new_cves", bind=False, queue="cve_feed_queue")
def auto_fire_new_cves(new_cve_pks=None):
    """AI-first loop: for each unseen FIRE/SMOKE CVE, correlate, confirm, and test the affected hosts.

    The test and the AI confirmation need auto-fire enabled in AI Settings. The announcement does not: an operator who turned
    auto-fire off still wants to hear that a fire-tier CVE matches the inventory, so with it off the feed sync's new CVEs
    (``new_cve_pks``) are still correlated and announced. The inventory is walked once for the whole batch, and the one message
    goes out after the AI has judged the matches, so it never names a match the AI then clears.
    """
    from django.utils import timezone

    from cveFeed import notify
    from cveFeed.autofire import correlate_hot_cves, fire_for_cve, hot_cves_without_run
    from dashboard.models import AIProviderSettings

    cfg = AIProviderSettings.objects.filter(auto_fire=True).first()
    cves = hot_cves_without_run()
    if not cfg:
        cves = [c for c in cves if c.pk in set(new_cve_pks or ())]  # off: only what this sync brought in, not the whole backlog
    from cveFeed import java_runtime
    runtime = java_runtime.runtime_cves_among(new_cve_pks, exclude={c.pk for c in cves})
    if runtime:
        # a CVE in the Java runtime is correlated the moment it lands, whatever its heat: every host where Java is clear is a candidate
        # (cveFeed.java_runtime), and the version-unknown ones wait for review instead of staying silent
        correlate_hot_cves(runtime)
    from cveFeed import version_sources
    languages = version_sources.runtime_cves_among(new_cve_pks, exclude={c.pk for c in cves} | {c.pk for c in runtime})
    if languages:
        # a CVE in a language runtime (Python, Go, Node.js ...) likewise: the hosts that state the runtime are candidates (cveFeed.version_sources)
        correlate_hot_cves(languages)
    if not cves:
        return {"fired": 0} if cfg else {"skipped": "auto-fire disabled"}
    since = timezone.now()
    leads = correlate_hot_cves(cves)
    fired = 0
    if cfg:
        from cveFeed import hit_batch
        from cveFeed.autofire import dispatch_template_test
        batch = hit_batch.start()  # the run holds the first place until everything is queued

        def dispatch(cve_pk, hosts, project_id):
            hit_batch.join(batch)
            try:
                dispatch_template_test(cve_pk, hosts, project_id, batch=batch)
            except Exception:
                hit_batch.leave(batch)
                raise
        try:
            for cve in cves:
                fire_for_cve(cve, max_hosts=cfg.auto_fire_max_scans, correlated=True, test_dispatcher=dispatch, leads=leads.get(cve.id, ()))
                fired += 1
        finally:
            hit_batch.leave(batch)  # the last test to finish (or this, if none were queued) sends the one message
    notify.fire_matches(since, cve_ids=[c.pk for c in cves])  # one message, after the verdicts
    from cveFeed import proof
    fresh = set(new_cve_pks or ())
    urgent = [c.pk for c in cves if c.pk in fresh and proof.urgency(c) != 'other']
    if urgent:  # a new CVE already on the KEV or critical with an exploit: its matches go first and the hosts that hide the version are asked
        chase_cves.delay(urgent)
    logger.info(f"auto-fire complete: {fired} CVEs ({len(cves)} correlated)")
    return {"fired": fired} if cfg else {"skipped": "auto-fire disabled", "announced_for": len(cves)}


@app.task(name="sync_distro_fixes", bind=False, queue="cve_feed_queue")
def sync_distro_fixes_task():
    """Daily: refresh what Ubuntu, Debian and Red Hat say fixes the CVEs matched on their hosts (Debian security tracker, OSV, Red Hat's
    security data), so a match on a patched backport is labelled "patched by distro" instead of exposed. Bounded, and a source that is unreachable
    is skipped, never an error. Correlation reads whatever is there; new data triggers one re-correlation."""
    from cveFeed import distro_sync, ledger
    if not ledger.sweep_claim("distro-sync", 3000):
        return {"skipped": "another sync is running"}
    from cveFeed import feed_health
    try:
        result = distro_sync.sync_distro_fixes()
    except Exception as exc:  # noqa: BLE001 - a failed sync must never surface as a task failure
        logger.exception("distro fix sync failed")
        feed_health.record('distro_sync', False, f'{type(exc).__name__}: {exc}')
        return {"error": str(exc)[:200]}
    failed = {n: e for n, e in (result.get("sources") or {}).items() if e != "ok"}
    feed_health.record('distro_sync', not failed, '; '.join(f'{n}: {e}' for n, e in failed.items()))
    if result.get("changed"):
        correlate_cves.delay()
    logger.info("distro fix sync complete: %s", result)
    return result


@app.task(name="template_test_for_cve", bind=False, queue="cve_feed_queue")
def template_test_for_cve(cve_pk, hosts, project_id=None, batch=None):
    """Stage 7: use an installed nuclei template for the CVE or AI-generate one, then test ``hosts``. Started by an auto-fire
    run (``batch``), its hits go into that run's one notification; started on its own, it announces them itself."""
    from cveFeed import hit_batch, notify
    from cveFeed.models import CVEEntry
    from cveFeed.templategen import run_cve_tests
    from cveFeed import ai_jobs
    from cveFeed.conductor import bounty_blocked_projects

    try:
        if project_id in bounty_blocked_projects():  # a bug bounty project that has not confirmed automated testing is not tested on its own
            return {"cve_pk": cve_pk, "skipped": "the bug bounty engagement has not confirmed automated testing"}
        cve = CVEEntry.objects.get(pk=cve_pk)
        outcome = run_cve_tests(cve, hosts, ai=ai_jobs.ai_on(), project=project_id)  # a draft, when one is needed, is written by the AI reviewer container
        logger.info("template test %s: %s on %d hosts", cve.cve_id, outcome["source"], len(hosts))
        if outcome["results"]:
            from cveFeed import cve_decision
            cve_decision.checked(cve, project_id, outcome["results"])
        from cveFeed.templategen import is_confirmed
        vulnerable = [r["host"] for r in outcome["results"] if is_confirmed(r)]  # a version-class template's hit is not a confirmation
        pairs = [(cve.cve_id, host) for host in vulnerable]
        if batch:
            hit_batch.record(batch, pairs, project=project_id)  # the run's one message checks each hit against its own project
        else:
            notify.template_hits(pairs, project=project_id)  # one message per CVE test, never per host
        return {"cve": cve.cve_id, "source": outcome["source"], "vulnerable": vulnerable}
    finally:
        if batch:
            hit_batch.leave(batch)  # also when the test failed: the run's count must still reach zero


VALIDATE_SLICE_SECONDS = 45  # how long one validate_findings task holds a worker slot before handing the rest back to the queue


@app.task(name="validate_findings", bind=False, queue="cve_feed_queue")
def validate_findings(project_id, triage_ids, scan_id=None):
    """Run the validation checks (cveFeed.validation) for ``triage_ids``, all of one project: one task per project, never a list
    that mixes tenants. Started by the pipeline's triage stage (``scan_id`` then carries its stop flag) and by the validation sweep."""
    from cveFeed import validation
    try:
        result = validation.run_validation(project_id, triage_ids, scan_id=scan_id, budget_seconds=VALIDATE_SLICE_SECONDS)
        left = result.pop('deferred_ids', None)
        if left:  # the rest goes to the back of the queue: the lane's slot is free for the scheduler's ticks in between
            validate_findings.apply_async((project_id, left, scan_id))
            result['deferred'] = len(left)
        return result
    except Exception as exc:  # noqa: BLE001 - validation is best effort and must never surface as a task failure
        logger.exception("validation failed for project %s", project_id)
        return {"error": str(exc)[:200]}


HOST_ONLY_SCOPE_TEXT = 'its target is set to this host only: a name under it is not validated'  # targetApp.models.narrowed_names


def _skip_on_demand_validation(job, progress, cve_id, reason):
    """A queued request whose match is no longer the host's current finding is superseded work: it spends no attempt, schedules no retry
    and is not logged as a failure (the automatic path does the same, ``_skip_automatic_validation``)."""
    from django.utils import timezone
    from cveFeed import activity
    from cveFeed.models import OnDemandValidation

    text = {'historical': 'the match was replaced by a newer scan before the request ran',
            'out_of_scope': 'the host is outside the scannable project scope',
            'host_only_scope': HOST_ONLY_SCOPE_TEXT,
            'bounty_not_confirmed': 'the bug bounty engagement has not confirmed automated testing: only a person\'s own request runs'}[reason]
    result = {'check_state': 'not_run', 'ai_state': 'not_run', 'reason': reason, 'next_action': text}
    OnDemandValidation.objects.filter(pk=job.pk, status='running').update(
        status='skipped', result=result, error='', next_attempt_at=None, finished_at=timezone.now())
    activity.settle(progress, 'done', f'Validation request #{job.pk} skipped for {cve_id}: {text}',
                    check_state='not_run', ai_state='not_run', reason=reason)
    return result


def _draft_check(job, cve, provider, detail):
    """Ask for a draft check of a validation request (``validation_plan.generate_candidate``) and log it. A check that cannot exist, or that waits for the
    person-only setting, was said once already (``check_outcome.say``): the request's result carries it, and no line is written for each request."""
    from cveFeed import activity, named_findings, validation_plan
    from cveFeed.models import CVEMatch
    if job.source == 'automatic' and not named_findings.unreported(CVEMatch.objects.filter(pk=job.match_id)):  # a person who asks gets the check all the same
        return {'status': 'not_needed', 'reason': 'a scanner finding already names this CVE on the host'}
    candidate = validation_plan.generate_candidate(job.project_id, cve, provider)
    if candidate['status'] not in ('not_needed', 'waiting'):
        activity.log('write_check', f'Validation request #{job.pk}: template candidate {candidate["status"]}; not run on the host', project=job.project_id,
                     cve_id=cve.cve_id, status='failed' if candidate['status'] in ('invalid', 'failed') else 'done', candidate_id=candidate.get('id'), **detail)
    return candidate


def _park_on_demand(job, done_before, plan, round_number, line):
    """The request waits for its AI plan (``validation_plan.park``): it goes back to the queue and is sent on when the answer, or the job's
    failure, is in (or by the nudge after ``validation_plan.PLAN_WAIT``). Nothing is spent while it waits: no attempt, no check."""
    from cveFeed import activity, validation_plan
    validation_plan.park(job.pk, plan, done_before, round_number)
    activity.settle(line, 'done', f'Validation request #{job.pk} is waiting for the AI reviewer container to choose its checks',
                    check_state='not_run', ai_state='queued')
    return {'waiting': 'validation_plan', 'job': plan['job'], 'round': round_number}


@app.task(name="validate_match_on_demand", bind=False, queue="validation_priority_queue")
def validate_match_on_demand(request_id):
    """Review exactly the persisted match; the task accepts no host or target from the caller."""
    from django.db import transaction
    from django.utils import timezone
    from cveFeed import activity, correlation, triage, validation, validation_plan
    from cveFeed.validation_authority import by_person, require_authority
    from cveFeed.correlation import latest_scan_q
    from cveFeed.models import CVEMatch, OnDemandValidation, ServiceRun, Triage
    from targetApp.target_types import scannable_hosts

    job = OnDemandValidation.objects.filter(pk=request_id, status='queued').first()
    if not job or not OnDemandValidation.objects.filter(pk=request_id, status='queued').update(
            status='running', started_at=timezone.now()):
        return {'skipped': 'request is no longer queued'}
    cve_id = CVEMatch.objects.filter(pk=job.match_id).values_list('cve_entry__cve_id', flat=True).first() or ''
    detail = {'request_id': job.pk, 'match_id': job.match_id}
    progress = activity.log('validate', f'Validation request #{job.pk} running for {cve_id}',
                            project=job.project_id, cve_id=cve_id, status='running', **detail)
    try:
        require_authority(job)
        owned = CVEMatch.objects.filter(pk=job.match_id, subdomain__target_domain__project_id=job.project_id)
        def still_current():
            return owned.filter(latest_scan_q('subdomain__')).exists()
        match = owned.filter(latest_scan_q('subdomain__')).select_related('cve_entry', 'subdomain__target_domain').first()
        if not match:
            # a rescan replaced the match while the job waited (or the host left the inventory): superseded work, not a worker failure.
            # The rescan's own match is queued by the next sweep, which does not count this job against it.
            return _skip_on_demand_validation(job, progress, cve_id, 'historical')
        if not match.subdomain or not scannable_hosts([match.subdomain.name], project=job.project_id):
            return _skip_on_demand_validation(job, progress, cve_id, 'out_of_scope')
        from targetApp.models import narrowed_names
        if narrowed_names(job.project_id, [match.subdomain.name]):  # held only under a target that is now exactly one host
            return _skip_on_demand_validation(job, progress, cve_id, 'host_only_scope')
        from cveFeed.conductor import bounty_blocked_projects
        if not by_person(job) and job.project_id in bounty_blocked_projects():  # only a person's own request runs in a bug bounty project that has not confirmed automated testing
            return _skip_on_demand_validation(job, progress, cve_id, 'bounty_not_confirmed')
        # a match an earlier script read closed is read again (the page may have changed back): Validate now re-checks it, and a read that
        # finds an affected copy running reopens it (validation._reopen_on_script_read)
        invalid_reason = '' if validation.closed_by_script_read(match) else correlation.invalid_identity_reason(match)
        if invalid_reason:
            correlation.close_invalid_correlation(match, invalid_reason)
            note = 'The product recorded for this host is not the software this advisory covers.'
            result = {'check_state': 'no_check', 'checks': {'ran': 0, 'reused': 0}, 'ai_state': 'not_needed',
                      'assessment_status': 'closed_not_applicable', 'assessment_reason': invalid_reason,
                      'check_notes': [note]}
            OnDemandValidation.objects.filter(pk=job.pk, status='running').update(
                status='completed', result=result, finished_at=timezone.now())
            activity.settle(progress, 'done', f'Validation request #{job.pk}: {cve_id} closed ({correlation.closure_summary(invalid_reason)})',
                            check_state='no_check', ai_state='not_needed', assessment_status='closed_not_applicable')
            return result
        row, described = triage.track(triage.with_cves([match]))[0]
        if by_person(job):  # a person gets a fresh answer. Work the system started asks nothing twice: the same evidence has its answer already
            triage.request_fresh_review(row, described, triage.person_nonce(job))
            row, _ = triage.track(triage.with_cves([match]))[0]
        OnDemandValidation.objects.filter(pk=job.pk, status='running').update(evidence_signature=row.signature)
        unattended = not by_person(job)  # the bug bounty gate holds a run the system started to the project's confirmation
        subject = validation.subject_for(row, match, unattended=unattended)
        template = validation.resolve_template(match.cve_entry.cve_id, job.project_id)
        available_checks, plan_notes = validation.plan_checks(subject, row.signature, template)
        available_checks = [check for check in available_checks if check]
        from cveFeed import host_context
        host = host_context.clipped(host_context.host_context(match.subdomain, job.project_id, focus=match.matched_product))
        # A request parked on its AI plan (``validation_plan.park``) comes back here when the answer (or its failure) is in: ``waiting`` names the
        # job, ``progress`` holds what it already did (its first round of checks, when it waited for the second plan)
        waiting = (job.result or {}).get('waiting') or None
        done_before = dict((job.result or {}).get('progress') or {}) if waiting else {}
        first = done_before.get('first')
        if first is None:
            planning = activity.log('confirm', f'Validation request #{job.pk}: choosing permitted checks for {cve_id}',
                                    project=job.project_id, cve_id=cve_id, status='running', **detail)
            plan, provider = validation_plan.plan(job.project_id, row, match.cve_entry, subject, available_checks, template, host=host,
                                                  waiting=waiting, person=by_person(job))
            if plan.get('source') == 'pending':
                activity.settle(planning, 'done', f'Validation request #{job.pk}: waiting for the AI reviewer container to choose the checks')
                return _park_on_demand(job, done_before, plan, 1, progress)
            selected = set(plan['check_kinds'])
            checks = [check for check in available_checks if check['kind'] in selected]
            plans = [plan]
            activity.settle(planning, 'done', f'Validation request #{job.pk}: {plan["reason"]}',
                            check_kinds=plan['check_kinds'], plan_source=plan['source'])
            if not still_current():
                # a scan finished while the plan was asked for: stop before the checks, the template draft and the review, which are the
                # rest of the work (and of the AI calls) and would all be spent on a match nobody sees any more
                return _skip_on_demand_validation(job, progress, cve_id, 'historical')
            candidate = None
            if plan['generate_template']:
                candidate = _draft_check(job, match.cve_entry, provider, detail)
            if not checks and template[1] == 'no template covers this CVE':
                from cveFeed import check_outcome
                plan_notes.append('No permitted template covers this CVE. ' + check_outcome.of(match.cve_entry, template)['text'])
            if not checks:
                plan_notes.append(plan['reason'])
            if not any(check['kind'] in ('fact_probe', 'script_read') for check in available_checks):
                from cveFeed import probes
                plan_notes.append(probes.unaddressable(match.subdomain, match.cve_entry) or
                                  'No version or identity probe applies: the host exposes no web service or service port to ask for this product.')
            # A person's request runs its checks afresh (this finding's planned ones only, not other hosts that share its signature). Work the
            # system started leaves the ledger alone: the same check is not sent to the same host twice in a day.
            for check in checks if job.source == 'manual' else ():
                ServiceRun.objects.filter(project_id=job.project_id, service=check['service'], asset=check['asset']).delete()
            row.validation_status, row.attempts, row.next_attempt_at = 'pending', 0, None
            row.save(update_fields=['validation_status', 'attempts', 'next_attempt_at', 'updated_at'])
            require_authority(job)
            check_result = validation.run_validation(job.project_id, [row.pk], selected_kinds=selected, unattended=unattended)
            match.refresh_from_db()
            if validation.closed_by_script_read(match):
                # the script read showed the library fixed or the host an alias, and closed the match through the guarded closure: the
                # AI review has nothing left to judge, as for a different-product closure above
                result = {'check_state': 'checked', 'checks': check_result, 'ai_state': 'not_needed', 'plan': plan, 'plans': plans,
                          'assessment_status': 'closed_not_applicable', 'assessment_reason': match.ai_reason[:700],
                          'check_notes': plan_notes + ['A fresh read of the page\'s scripts closed this match.'],
                          'classification': 'not_applicable', 'validation_status': Triage.objects.filter(pk=row.pk).values_list(
                              'validation_status', flat=True).first()}
                OnDemandValidation.objects.filter(pk=job.pk, status='running').update(status='completed', result=result, finished_at=timezone.now())
                activity.settle(progress, 'done', f'Validation request #{job.pk}: {cve_id} closed ({correlation.closure_summary(match.ai_reason)})',
                                check_state='checked', ai_state='not_needed', assessment_status='closed_not_applicable')
                return result
            waiting = None  # the first round's wait is over: a second plan is asked for afresh
        else:  # the first round ran before the request waited for its second plan: what it did is restored, not done again
            plan, plans, candidate, check_result = first['plan'], first['plans'], first['candidate'], first['check_result']
            selected = set(first['selected'])
            checks = [check for check in available_checks if check['kind'] in selected]
            plan_notes = list(first['plan_notes'])
            if not still_current():
                return _skip_on_demand_validation(job, progress, cve_id, 'historical')
        # One bounded second decision uses observations from the first checks. A banner cannot end
        # the request while another already-approved, scoped check remains available.
        remaining = [check for check in available_checks if check['kind'] not in selected]
        if remaining and checks and not check_result.get('hits') and not check_result.get('stopped'):
            row.refresh_from_db()
            # a step's summary can quote the URL it read ("Fetched https://<host>/..."): the host's own names out, as in the host context
            names = host_context._names_of(match.subdomain)
            observations = [{'kind': step.get('kind'), 'result': step.get('result'), 'summary': host_context._s(step.get('summary'), 300, names)}
                            for step in (row.validation_steps or [])[-6:]]
            second_step = activity.log('confirm', f'Validation request #{job.pk}: reviewing observations and choosing the next check',
                                       project=job.project_id, cve_id=cve_id, status='running', **detail)
            second, provider = validation_plan.plan(job.project_id, row, match.cve_entry, subject, remaining, template,
                                                    observations=observations, host=host, waiting=waiting, person=by_person(job))
            if second.get('source') == 'pending':
                activity.settle(second_step, 'done', f'Validation request #{job.pk}: waiting for the AI reviewer container to choose the next check')
                first = {'plan': plan, 'plans': plans, 'candidate': candidate, 'check_result': check_result, 'selected': sorted(selected),
                         'plan_notes': plan_notes}
                return _park_on_demand(job, {'first': first}, second, 2, progress)
            next_kinds = set(second['check_kinds'])
            plans.append(second)
            activity.settle(second_step, 'done', f'Validation request #{job.pk}: {second["reason"]}',
                            check_kinds=second['check_kinds'], plan_source=second['source'])
            if second['generate_template'] and candidate is None:
                candidate = _draft_check(job, match.cve_entry, provider, detail)
            for check in remaining:
                if check['kind'] in next_kinds and job.source == 'manual':
                    ServiceRun.objects.filter(project_id=job.project_id, service=check['service'], asset=check['asset']).delete()
            require_authority(job)
            next_result = (validation.run_validation(job.project_id, [row.pk], selected_kinds=next_kinds, unattended=unattended)
                           if next_kinds else {})
            for key in ('ran', 'reused', 'failed', 'blocked', 'capped', 'hits', 'no_check'):
                check_result[key] = check_result.get(key, 0) + next_result.get(key, 0)
            check_result['stopped'] = check_result.get('stopped') or next_result.get('stopped')
            checks += [check for check in remaining if check['kind'] in next_kinds]
        no_execution = not (check_result.get('ran') or check_result.get('reused'))
        no_check = no_execution and (bool(check_result.get('no_check')) or not checks)
        if no_execution and checks and not any(check_result.get(key) for key in ('failed', 'blocked', 'capped')):
            plan_notes.append('Planned checks did not execute; no validation coverage was established.')
        activity.log('validate', f'Validation request #{job.pk}: {check_result.get("ran", 0)} checks ran, '
                     f'{check_result.get("reused", 0)} reused, {check_result.get("capped", 0)} deferred'
                     + ('; no executable check available' if no_check else ''), project=job.project_id,
                     cve_id=cve_id, **detail)
        if not still_current():
            return _skip_on_demand_validation(job, progress, cve_id, 'historical')
        # Rebuild the signature after checks, so a fresh template hit is part of the AI review.
        match.refresh_from_db()
        row, described = triage.track(triage.with_cves([match]))[0]
        if not by_person(job) and triage.ask_about_checks(row, described):  # the checks read something new: asked about, with the reading in the prompt
            row, described = triage.track(triage.with_cves([match]))[0]
        ai_progress = activity.log('confirm', f'Validation request #{job.pk}: AI review started for {cve_id}',
                                   project=job.project_id, cve_id=cve_id, status='running', **detail)
        try:
            require_authority(job)
            ai_result = triage.run_triage([(row, described)])
        except Exception:
            activity.settle(ai_progress, 'failed', f'Validation request #{job.pk}: AI review failed')
            raise
        row.refresh_from_db()
        ai_state = ('failed' if ai_result.get('errors') or row.status == 'error' else
                    'unavailable' if ai_result.get('not_triaged') or row.status == 'not_triaged' else
                    'deferred' if ai_result.get('queued') or row.status == 'pending' else 'completed')
        activity.settle(ai_progress, 'failed' if ai_state == 'failed' else 'done',
                        f'Validation request #{job.pk}: AI review {ai_state} for {cve_id}', ai_status=row.status)
        check_state = ('no_check' if no_check else 'not_run' if no_execution else
                       'observed' if row.validation_status == 'observed' else 'checked')
        if check_state in ('no_check', 'observed') and validation.library_read_step(row.validation_steps):
            check_state = 'checked'  # cvENGINE read the library's served file itself: shown as a completed check (validation.library_step)
        if check_state == 'observed':
            plan_notes.append('The external checks observed service metadata only. They cannot identify software behind a frontend '
                              'or verify the affected product without specific evidence.')
        # the triage question the review queued (asked now or already in flight): its answer updates this record (triage.settle_validations)
        ai_job = triage.open_job_id(described['kind'], described['signature']) if ai_state == 'deferred' else None
        result = {'ai': ai_result, 'ai_state': ai_state, 'checks': check_result, 'check_state': check_state,
                  'plan': plan, 'plans': plans, 'template_candidate': candidate,
                  'check_notes': plan_notes, 'classification': row.classification or None,
                  'ai_status': row.status, 'validation_status': row.validation_status,
                  'assessment_status': 'unsupported_external' if no_check and not candidate else 'checked' if checks else 'inconclusive'}
        from cveFeed import hot_validation
        from cveFeed.hot_validation import retry_after
        broken = bool(check_result.get('failed') or check_result.get('blocked') or ai_state == 'failed')
        capped_only = bool(check_result.get('capped')) and not broken
        status = 'failed' if broken or capped_only else 'completed'  # capped: no coverage was established yet
        if capped_only:
            result['deferred_by_cap'] = True  # retried once the per-day caps reset, without spending an attempt
        # what the job answered for. The signature it recorded when it started is not the row's once the checks ran: the probe results and
        # the earlier checks a validation stores are part of the host context the signature is made from, so the next sweep took the
        # finished job for one of other evidence and queued the same match again (issue 338, jobs 4750 and 4752).
        row.refresh_from_db()
        match.refresh_from_db()  # the review writes the match's ai_verdict, which closure_basis reads: key the state enqueue will read
        with transaction.atomic():
            done = OnDemandValidation.objects.filter(pk=job.pk, status='running').update(
                status=status, result=result, finished_at=timezone.now(), evidence_signature=row.signature, ai_job_id=ai_job,
                next_attempt_at=retry_after(job.attempts, capped_only) if status == 'failed' else None,
                error=('deferred until the daily validation cap resets' if capped_only else
                       'a check or AI review failed or was blocked') if status == 'failed' else '')
            if done:
                # What the job answered for is described AFTER it left 'running', in the same transaction (nobody sees the finished job
                # without it). A manual job counts as standing (match_policy.has_standing) once it is no longer running, and closure_basis
                # reads that: the key, and the signature, made while it still ran described an edge-fronted match as clearable, the ones
                # enqueue and track make from the database do not, so the gap never held after a manual validation (the key), and the job
                # was never taken for the evidence the row has (the signature), so the same match was validated again later.
                after = triage.describe(match)
                result['revalidation_key'] = triage.revalidation_key(after)
                signature = triage.effective_signature(after, row.review_nonce)
                OnDemandValidation.objects.filter(pk=job.pk).update(result=result, evidence_signature=signature)
                # Equal but for the job's own standing: closure_basis, and the host text key that only a match with no floor has (the
                # standing is what gives this one its floor back), which is compared as the match would have it
                ignored = ('closure_basis', 'host_text')
                standing_only = (
                    {k: v for k, v in described['signature_fields'].items() if k not in ignored}
                    == {k: v for k, v in after['signature_fields'].items() if k not in ignored}
                    and described['signature_fields'].get('host_text') in (None, triage.host_text_key(after)))
                if (standing_only and row.status == 'triaged' and row.verdict_id and row.signature != signature
                        and triage.rank(row.classification) >= triage.rank(triage.hard_evidence('cve_match', after['facts'])[0])):
                    # The review above was made with the signature the running job gave the match, and the only thing that differs now is the
                    # job's own standing (closure_basis): the evidence is the one the model answered for. The answer it stored already
                    # satisfies the floor the finished job leaves, so the row takes the new signature without a second review (and not over
                    # a fresh review requested meanwhile). A classification below the floor is asked again.
                    Triage.objects.filter(pk=row.pk, signature=row.signature, review_nonce=row.review_nonce).update(
                        signature=signature, evidence_key=triage.evidence_key_for(after['kind'], after['signature_fields'], row.review_nonce))
        if done and ai_job:
            triage.settle_if_done(ai_job)
        if done:
            # Anything else that moved while the checks and the review ran (a lowered floor, a new banner, a new template result) is NOT
            # absorbed above: track the match as it is now, so a real change resets or queues the row as always, and the row and the finished
            # job describe the same evidence (a failed job's backoff then holds: enqueue sees one signature, not two).
            try:
                triage.track(triage.with_cves([match]))
            except Exception:  # noqa: BLE001 - the job is finished; the next sweep tracks the match
                logger.exception('could not track match %s after validation request %s', match.pk, job.pk)
        really = bool(check_result.get('failed')) or ai_state == 'failed'
        activity.settle(progress, hot_validation.line_status(status == 'failed', really),
                        f'Validation request #{job.pk} {hot_validation.outcome_words(status == "failed", really, capped_only)} for {cve_id}'
                        + ('; no executable check was available' if no_check else '; no check executed' if no_execution else '')
                        + f'; AI review {ai_state}', check_state=result['check_state'], ai_state=ai_state)
        return result
    except Exception as exc:
        logger.exception('on-demand validation %s failed', request_id)
        from cveFeed.hot_validation import retry_after
        OnDemandValidation.objects.filter(pk=job.pk, status='running').update(
            status='failed', error=activity.diagnostic(f'Validation request #{job.pk}', f'{type(exc).__name__}: {exc}',
                                                       type(exc).__name__)[:300], finished_at=timezone.now(),
            next_attempt_at=retry_after(job.attempts))
        activity.settle(progress, 'failed', f'Validation request #{job.pk} failed for {cve_id}: {type(exc).__name__}')
        return {'error': str(exc)[:200]}


@app.task(name='reconcile_invalid_correlations', bind=False, queue='cve_feed_queue')
def reconcile_invalid_correlations(limit=50):
    """Bounded, durable backfill of legacy product matches without running scans or spending AI calls: every project's current matches,
    ``limit`` (at most 100) a run in id order from a stored cursor, so the whole table is walked in turn with no long lock. It closes a
    wrong product link (``correlation.invalid_identity_reason``) and a JavaScript library match the host's own page contradicts
    (``correlation.library_provenance_reason``), and logs how many it closed for each reason."""
    from django.db import transaction
    from cveFeed import correlation, js_libraries
    from cveFeed.models import BackgroundCursor, CVEMatch

    # Every stored copy of a vendor's own name (cveFeed.httpsys): its open HTTP.sys, Windows and .NET Framework candidates close here, also on
    # the copies a later scan replaced, which the re-correlation (current scans only) never reaches. A failed sweep is retried by the next run.
    try:
        from cveFeed import httpsys, scoring
        swept = httpsys.close_vendor_candidates()
        if swept['closed']:
            scoring.rescore_subdomain_ids(swept['hosts'])
            logger.info('vendor-front sweep closed %d candidate(s) on %d stored host(s)', swept['closed'], len(swept['hosts']))
    except Exception:  # noqa: BLE001 - the backfill below still runs; the sweep is retried on the next run
        logger.exception('vendor-front candidate sweep failed')

    batch_size = max(1, min(int(limit), 100))
    with transaction.atomic():
        cursor, _ = BackgroundCursor.objects.select_for_update().get_or_create(lane='invalid_correlation')
        base = CVEMatch.objects.filter(correlation.latest_scan_q('subdomain__')).select_related(
            'cve_entry', 'subdomain__target_domain').order_by('pk')
        batch = list(base.filter(pk__gt=cursor.last_pk)[:batch_size])
        if not batch:
            cursor.last_pk = 0
            batch = list(base[:batch_size])
        closed, reopened, by_reason = 0, 0, {}
        from cveFeed import match_policy, platform_precond, precond_author
        match_policy.prime_standing(batch)  # what invalid_identity_reason asks of each match, read for the batch at once
        match_policy.prime_sightings(batch)
        try:
            for match in batch:
                reason = correlation.invalid_identity_reason(match)
                if reason and correlation.close_invalid_correlation(match, reason):
                    closed += 1
                    kind = js_libraries.closure_kind(reason) or 'identity'
                    by_reason[kind] = by_reason.get(kind, 0) + 1
                elif not reason and platform_precond.reopen(match):  # a platform closure the host's reading no longer supports (cveFeed.platform_precond)
                    reopened += 1
                elif not reason and precond_author.reopen(match):  # a model's precondition closure its rule no longer supports (cveFeed.precond_author)
                    reopened += 1
        finally:
            match_policy.forget_primed(batch)
        if batch:
            cursor.last_pk = batch[-1].pk
        cursor.save(update_fields=['last_pk', 'updated_at'])
    if closed:
        logger.info('reconcile_invalid_correlations closed %d of %d matches: %s', closed, len(batch),
                    ', '.join(f'{kind} {count}' for kind, count in sorted(by_reason.items())))
    if reopened:
        logger.info('reconcile_invalid_correlations reopened %d of %d matches: an operating system closure no longer holds', reopened, len(batch))
    library = reconcile_library_provenance()
    return {'reviewed': len(batch), 'closed': closed, 'reopened': reopened, 'closed_by_reason': by_reason, 'last_match_id': cursor.last_pk,
            'library': library}


SETTLE_LANE = 'library_body_settle'           # BackgroundCursor: where settle_library_proven_task resumes
SETTLE_DONE_LANE = 'library_body_settle_done'  # BackgroundCursor: present once every row has been looked at
SETTLE_SECONDS = 60  # one run of settle_library_proven_task works this long, then queues the next run to resume from the cursor


@app.task(name='settle_library_proven', bind=False, queue='cve_feed_queue')
def settle_library_proven_task(seconds=SETTLE_SECONDS, clock=None):
    """Bring the CVE matches judged before the library rule in line with it (``triage.settle_library_proven``), once per install, off the
    worker's start: queued by ``cvengine.celery.settle_library_proven_answers``. One worker at a time holds the cursor row (``SELECT ... FOR
    UPDATE SKIP LOCKED``: another run that finds it held returns at once), works batches in pk order for ``seconds``, saves the cursor after
    each batch and queues the next run to resume from it; the last batch records the done lane, and any later run returns at once.
    Idempotent: a batch that is run twice writes nothing the second time. Returns the counts."""
    import time as _time

    from django.db import transaction

    from cveFeed import triage
    from cveFeed.models import BackgroundCursor
    clock = clock or _time.monotonic
    if BackgroundCursor.objects.filter(lane=SETTLE_DONE_LANE).exists():
        return {'state': 'done'}
    started, changed, batches, done = clock(), 0, 0, False
    BackgroundCursor.objects.get_or_create(lane=SETTLE_LANE)
    with transaction.atomic():
        cursor = BackgroundCursor.objects.select_for_update(skip_locked=True).filter(lane=SETTLE_LANE).first()
        if cursor is None:
            return {'state': 'held'}  # another worker runs it
        while not done and clock() - started < seconds:
            count, last, done = triage.settle_library_proven(after=cursor.last_pk)
            changed, batches = changed + count, batches + 1
            cursor.last_pk = last
            cursor.save(update_fields=['last_pk', 'updated_at'])
        if done:
            BackgroundCursor.objects.get_or_create(lane=SETTLE_DONE_LANE)
    if not done:
        transaction.on_commit(lambda: settle_library_proven_task.apply_async(countdown=5))
    if changed:
        logger.info('settle_library_proven: %d CVE matches proven by the served library file brought in line (%d batches)', changed, batches)
    return {'state': 'done' if done else 'resumed', 'changed': changed, 'batches': batches}



@app.task(name='run_upgrade_backfills', bind=False, queue='cve_feed_queue', time_limit=3600, soft_time_limit=3300)
def run_upgrade_backfills():
    """Apply the next backfill this install has not finished (``cveFeed.upgrade_backfills``), then queue the next run while any remain.
    Queued by ``cvengine.celery.run_pending_backfills`` when a worker starts, so an update needs nobody to run a command. A run that finds
    another one holding the claim returns; that one queues the rest. Returns the outcome."""
    from cveFeed import upgrade_backfills
    result = upgrade_backfills.run_next()
    if result['state'] in ('done', 'failed', 'partial', 'given_up') and result['remaining']:
        # a failure waits before the next try (it is tried again after the others, at most MAX_ATTEMPTS times)
        run_upgrade_backfills.apply_async(countdown=600 if result['state'] == 'failed' else 5)
    return result

LIBRARY_SWEEP_BATCH = 500   # open technology-scan matches looked at per run of the reconcile sweep (every five minutes)
LIBRARY_SWEEP_SECONDS = 120  # and at most this long


def reconcile_library_provenance(limit=LIBRARY_SWEEP_BATCH, seconds=LIBRARY_SWEEP_SECONDS, clock=None):
    """Re-check stored JavaScript library matches against their host's own page (``correlation.library_closure``) without a rescan, in
    every project: the OPEN technology-scan matches of the current inventory, ``limit`` a run in id order from a cursor of their own
    (claimed, then worked outside the lock), at most ``seconds`` long. One query loads the batch, one the sightings' names, and each host's
    page is read once (``HostLibraries.for_subdomain``) for all its matches. Closes with the stored reason (never shared, never one a person
    or a check vouches for) and logs how many it closed for each reason. Returns the counts."""
    import time as _time

    from django.db import transaction
    from cveFeed import correlation, js_libraries
    from cveFeed.models import BackgroundCursor, CVEMatch
    from startScan.models import Subdomain, Technology
    clock = clock or _time.monotonic
    started = clock()
    size = max(1, min(int(limit), 2000))
    base = (CVEMatch.objects.filter(correlation.latest_scan_q('subdomain__'), source='tech').exclude(ai_verdict='not_affected')
            .order_by('pk'))
    with transaction.atomic():
        cursor, _ = BackgroundCursor.objects.select_for_update().get_or_create(lane='library_provenance')
        batch = list(base.filter(pk__gt=cursor.last_pk).select_related('cve_entry', 'subdomain__target_domain')[:size])
        if not batch:
            cursor.last_pk = 0
            batch = list(base.select_related('cve_entry', 'subdomain__target_domain')[:size])
        if batch:
            cursor.last_pk = batch[-1].pk
        cursor.save(update_fields=['last_pk', 'updated_at'])
    names = dict(Technology.objects.filter(pk__in={(m.evidence or {}).get('source_id') for m in batch if isinstance(m.evidence, dict)}
                                                   - {None}).values_list('pk', 'name'))
    candidates = []
    for m in batch:
        source_id = (m.evidence or {}).get('source_id') if isinstance(m.evidence, dict) else None
        name = correlation.split_name_version(names[source_id])[0] if source_id in names else m.matched_product
        if js_libraries.is_library(name) or js_libraries.is_library(m.matched_product):
            candidates.append((m, name if js_libraries.is_library(name) else m.matched_product))
    hosts = {sub.pk: sub for sub in Subdomain.objects.filter(pk__in={m.subdomain_id for m, _ in candidates})
             .select_related('target_domain').prefetch_related('ip_addresses__ports', 'technologies')}
    pages, closed, by_reason, looked = {}, 0, {}, 0
    for m, name in candidates:
        if clock() - started > seconds:  # out of time: the next run starts at the first match this one did not look at
            BackgroundCursor.objects.filter(lane='library_provenance').update(last_pk=m.pk - 1)
            break
        looked += 1
        sub = hosts.get(m.subdomain_id)
        if sub is None:
            continue
        if sub.pk not in pages:
            pages[sub.pk] = (js_libraries.HostLibraries.for_subdomain(sub), correlation.host_library_versions(sub))
        reason, _hold = correlation.library_closure(m, pages[sub.pk][0], name=name, present=pages[sub.pk][1])
        if reason and correlation.close_invalid_correlation(m, reason):
            closed += 1
            kind = js_libraries.closure_kind(reason)
            by_reason[kind] = by_reason.get(kind, 0) + 1
    if closed:
        logger.info('reconcile_library_provenance closed %d of %d library matches (%d open tech matches looked at): %s', closed, looked,
                    len(batch), ', '.join(f'{kind} {count}' for kind, count in sorted(by_reason.items())))
    return {'reviewed': len(batch), 'libraries': looked, 'closed': closed, 'closed_by_reason': by_reason}


@app.task(name='queue_hot_validations', bind=False, queue='cve_feed_queue')
def queue_hot_validations():
    from cveFeed import fix_retest
    from cveFeed.hot_validation import sweep
    stats = sweep()
    try:
        stats['retests'] = fix_retest.sweep()['queued']  # the retests that could not tell and are due (a day or more apart): queued, not run here
    except Exception:  # noqa: BLE001 - a retest sweep never stops the validation sweep
        logger.exception('retest sweep failed')
    return stats


@app.task(name='retest_fixed_finding', bind=False, queue='validation_priority_queue')
def retest_fixed_finding(retest_id):
    """Re-run, on a Sentinel, the check that proved a finding that was marked fixed (``cveFeed.fix_retest``). The finding and project come from the
    stored retest, never from an argument."""
    from cveFeed import fix_retest
    try:
        from agentapi import once_a_day
        with once_a_day.person():  # a person marked it fixed or pressed Retest: the answer must be from now, never the one stored before the fix
            return fix_retest.run(retest_id)
    except Exception as exc:  # noqa: BLE001 - never a task failure; the sweep tries a retest that could not finish again
        logger.exception('retest %s failed', retest_id)
        from django.utils import timezone

        from cveFeed.models import FixRetest
        job = FixRetest.objects.filter(pk=retest_id, status__in=('queued', 'running')).first()
        if job is not None:
            fix_retest._settle_not_verified(job, f'the retest failed ({type(exc).__name__})', None, '', timezone.now())
        return {'error': 'retest failed'}


def _skip_automatic_validation(job, progress, reason):
    """A changed/closed finding is superseded work, not a broken validation worker."""
    from django.utils import timezone
    from cveFeed import activity
    from cveFeed.models import AutomaticValidation

    result = {'check_state': 'not_run', 'ai_state': 'not_run', 'reason': reason,
              'next_action': 'current evidence is eligible for the next validation sweep' if reason == 'evidence_changed'
                             else HOST_ONLY_SCOPE_TEXT if reason == 'host_only_scope'
                             else 'validation requires an open eligible finding'}
    AutomaticValidation.objects.filter(pk=job.pk, status='running').update(
        status='skipped', result=result, error='', next_attempt_at=None, finished_at=timezone.now())
    activity.settle(progress, 'done', f'Automatic validation #{job.pk} skipped: {reason.replace("_", " ")}',
                    check_state='not_run', ai_state='not_run', reason=reason)
    return result


@app.task(name='automatic_validate_finding', bind=False, queue='validation_priority_queue')
def automatic_validate_finding(job_id):
    """Review a persisted non-CVE finding; its owning project and target are never task arguments."""
    from django.utils import timezone
    from cveFeed import activity, hot_validation, triage, validation
    from cveFeed.validation_authority import by_person, require_authority
    from cveFeed.diagnostics import worker_failure
    from cveFeed.models import AutomaticValidation, Triage
    from targetApp.target_types import scannable_hosts

    job = AutomaticValidation.objects.filter(pk=job_id, status='queued').first()
    if not job or not AutomaticValidation.objects.filter(pk=job_id, status='queued').update(
            status='running', started_at=timezone.now()):
        return {'skipped': 'request is no longer queued'}
    label = 'Manual' if job.source == 'manual' else 'Automatic'
    progress = activity.log('validate', f'{label} validation #{job.pk} running for finding #{job.triage_id}',
                            project=job.project_id, status='running', job_id=job.pk, finding_id=job.triage_id)
    stage = 'load_finding'
    try:
        # With no AI model connected the review can only say "unavailable": that was four activity lines per finding on the dashboard feed. The run
        # keeps its one line (the one above, settled at the end with the whole outcome) and the two progress lines are not written.
        ai_connected = bool(triage._resolve_provider(False))
        require_authority(job)
        from cveFeed.conductor import bounty_blocked_projects
        if not by_person(job) and job.project_id in bounty_blocked_projects():  # only a person's own request runs in a bug bounty project that has not confirmed automated testing
            return _skip_automatic_validation(job, progress, 'bounty_not_confirmed')
        row = Triage.objects.get(pk=job.triage_id, project_id=job.project_id)
        fresh_row = Triage.objects.select_related(
            'match__cve_entry', 'vulnerability__target_domain', 'route', 'hygiene__domain').get(pk=row.pk)
        if not (hot_validation.manual_eligible(fresh_row) if job.source in ('manual', 'host_review') else hot_validation.tier_for(fresh_row)):  # the host review may ask for a finding the sweep would not
            return _skip_automatic_validation(job, progress, 'no_longer_eligible')
        stage = f'load_{row.kind}'
        findings = triage.load_findings([row])
        if not findings:
            return _skip_automatic_validation(job, progress, 'finding_removed')
        finding = findings[0]
        stage = f'describe_{row.kind}'
        pairs = triage.track([finding])
        if not pairs or pairs[0][0].project_id != job.project_id or pairs[0][0].signature != job.signature:
            return _skip_automatic_validation(job, progress, 'evidence_changed')
        row, described = pairs[0]
        stage = 'scope_check'
        if row.host and not scannable_hosts([row.host], project=job.project_id):
            return _skip_automatic_validation(job, progress, 'out_of_scope')
        from targetApp.models import narrowed_names
        if row.host and narrowed_names(job.project_id, [row.host]):  # held only under a target that is now exactly one host
            return _skip_automatic_validation(job, progress, 'host_only_scope')
        # A person gets a fresh answer, also where a shared verdict exists. Work the system started asks nothing twice: evidence that did not change
        # has its answer already, and something new the checks below read is asked about (``triage.ask_about_checks``).
        if by_person(job):
            triage.request_fresh_review(row, described, triage.person_nonce(job))
            row, described = triage.track([finding])[0]
        AutomaticValidation.objects.filter(pk=job.pk, status='running').update(signature=row.signature)
        check_state = 'no_check'
        checks = {'ran': 0, 'reused': 0, 'no_check': 1}
        stage = 'approved_checks'
        if row.kind in validation.PLANNED_KINDS:
            if ai_connected:
                activity.log('validate', f'Automatic validation #{job.pk}: running approved checks',
                             project=job.project_id, job_id=job.pk, finding_id=row.pk)
            require_authority(job)
            checks = validation.run_validation(job.project_id, [row.pk], unattended=not by_person(job))
            row.refresh_from_db()
            check_state = ('no_check' if checks.get('no_check') and not checks.get('ran') else
                           'observed' if row.validation_status == 'observed' else
                           'checked' if checks.get('ran') or checks.get('reused') else 'not_run')
        elif ai_connected:
            activity.log('validate', f'Automatic validation #{job.pk}: no approved external check for {row.kind}',
                         project=job.project_id, job_id=job.pk, finding_id=row.pk, check_state='no_check')
        findings = triage.load_findings([row])
        row, described = triage.track(findings)[0]
        if not by_person(job) and triage.ask_about_checks(row, described):  # the checks read something new: asked about, with the reading in the prompt
            row, described = triage.track(findings)[0]
        stage = 'ai_review'
        if ai_connected:
            activity.log('confirm', f'Automatic validation #{job.pk}: AI review started', project=job.project_id,
                         job_id=job.pk, finding_id=row.pk)
        require_authority(job)
        ai = triage.run_triage([(row, described)])
        row.refresh_from_db()
        ai_state = ('failed' if ai.get('errors') or row.status == 'error' else
                    'unavailable' if ai.get('not_triaged') or row.status == 'not_triaged' else
                    'queued' if ai.get('asked') else  # the AI reviewer container answers it; the triage applies it when it lands
                    'deferred' if ai.get('queued') or row.status == 'pending' else 'completed')
        ai_job = triage.open_job_id(described['kind'], described['signature']) if ai_state in ('queued', 'deferred') else None
        result = {'checks': checks, 'check_state': check_state, 'ai': ai, 'ai_state': ai_state,
                  'classification': row.classification, 'validation_status': row.validation_status,
                  'priority': job.priority}
        broken = any(checks.get(key) for key in ('failed', 'blocked')) or ai_state == 'failed'
        capped_only = bool(checks.get('capped')) and not broken
        failed = broken or capped_only
        status = 'failed' if failed else 'completed'
        if capped_only:
            result['deferred_by_cap'] = True  # retried once the per-day caps reset, without spending an attempt
        retry_at = hot_validation.retry_after(job.attempts, capped_only) if failed else None  # None once the attempts are spent
        AutomaticValidation.objects.filter(pk=job.pk, status='running').update(
            status=status, result=result, finished_at=timezone.now(), ai_job_id=ai_job,
            next_attempt_at=retry_at, error='a check or AI review failed or was deferred by a cap' if failed else '')
        if ai_job:
            triage.settle_if_done(ai_job)
        line_status, outcome = hot_validation.line_outcome(checks, check_state, ai_state, capped_only)
        activity.settle(progress, line_status,
                        f'Automatic validation #{job.pk} {outcome}: checks {check_state}; ' +
                        ('no AI model is connected, so no AI review' if not ai_connected and ai_state == 'unavailable' else f'AI {ai_state}'),
                        check_state=check_state, ai_state=ai_state)
        return result
    except Exception as exc:
        diagnostic = worker_failure(exc, stage=stage, job_id=job.pk, finding_id=job.triage_id,
                                    finding_kind=getattr(row, 'kind', None) if 'row' in locals() else None)
        logger.error('automatic validation %s failed at %s (%s; diagnostic %s)',
                     job.pk, stage, diagnostic['category'], diagnostic['id'])
        retry_at = hot_validation.retry_after(job.attempts)
        AutomaticValidation.objects.filter(pk=job.pk, status='running').update(
            status='failed', error=f'{stage}: {diagnostic["category"]}; diagnostic {diagnostic["id"]}',
            result={'ai_state': 'failed', 'diagnostic': diagnostic}, next_attempt_at=retry_at, finished_at=timezone.now())
        activity.settle(progress, 'failed', f'Automatic validation #{job.pk} failed at {stage} ({diagnostic["category"]}); diagnostic {diagnostic["id"]}',
                        stage=stage, diagnostic=diagnostic, retry_at=retry_at.isoformat() if retry_at else None)
        return {'error': 'automatic validation failed', 'diagnostic': diagnostic,
                'retry_at': retry_at.isoformat() if retry_at else None}


@app.task(name="triage_pending", bind=False, queue="cve_feed_queue")
def triage_pending(project_id=None):
    """Triage the findings that still wait (queued over a cap, a provider error, no provider before): one project, or all, oldest
    first and within the triage caps (see cveFeed.triage.sweep)."""
    from cveFeed import triage
    try:
        return triage.sweep(project_id)
    except Exception as exc:  # noqa: BLE001
        logger.exception("triage sweep failed")
        return {"error": str(exc)[:200]}


@app.task(name="triage_sweep", bind=False, queue="cve_feed_queue")
def triage_sweep():
    """Daily: triage the waiting findings of every project, one project at a time so the per-project cap is honoured. Idempotent: a
    second sweep inside half an hour (or while another runs) does nothing."""
    from cveFeed import ledger
    from dashboard.models import Project
    if not ledger.sweep_claim("triage", 1800):
        return {"projects": 0, "skipped": "another sweep is running"}
    done = 0
    for project_id in Project.objects.values_list("id", flat=True):
        triage_pending(project_id)
        done += 1
    return {"projects": done}


@app.task(name="validate_sweep", bind=False, queue="cve_feed_queue")
def validate_sweep():
    """Daily: queue the validation checks that are due, one task per project: findings never checked, checks over a cap earlier,
    failed ones whose retry time has come, and findings last validated longer ago than CVENGINE_TTL_VALIDATE (24 hours)."""
    from cveFeed import ledger, validation
    from dashboard.models import Project
    if not ledger.sweep_claim("validate", 1800):
        return {"queued": 0, "skipped": "another sweep is running"}
    queued = 0
    from cveFeed.conductor import bounty_blocked_projects
    for project_id in Project.objects.exclude(pk__in=bounty_blocked_projects()).values_list("id", flat=True):  # not a bug bounty project that has not confirmed automated testing
        ids = validation.due_ids(project_id)
        if ids:
            validate_findings.delay(project_id, ids)
            queued += 1
    return {"queued": queued}


@app.task(name="keep_findings", bind=False, queue="cve_feed_queue")
def keep_findings(scan_id, tries=1):
    """The findings that could not be moved when scan ``scan_id`` ended (``cveFeed.kept_findings.carry``, which queues this). At most five times; the next scan
    of the host moves them as well."""
    from cveFeed import kept_findings
    from startScan.models import ScanHistory
    scan = ScanHistory.objects.select_related('domain').filter(pk=scan_id).first()
    if scan is None:
        return {'status': 'gone'}
    try:
        return {'status': 'done', 'kept': kept_findings.keep_now(scan)}
    except Exception:  # noqa: BLE001
        logger.exception('the findings of scan %s could not be moved (try %s)', scan_id, tries)
        if tries < 5:
            keep_findings.apply_async((scan_id, tries + 1), countdown=300 * tries)
        return {'status': 'failed', 'tries': tries}


@app.task(name="run_hygiene", bind=False, queue="cve_feed_queue")
def run_hygiene_task(domain_id):
    """Certificate, TLS and SPF/DKIM/DMARC review of one target (see cveFeed.hygiene)."""
    from cveFeed.hygiene import run_hygiene
    result = run_hygiene(domain_id)
    from cveFeed import archive_urls
    archive_urls.run_for_domain(domain_id)  # passive and weekly (ledger); never raises
    return result


HYGIENE_SWEEP_MAX = 500


@app.task(name="run_hygiene_all", bind=False, queue="cve_feed_queue")
def run_hygiene_all():
    """Daily sweep: queue a hygiene check for each target not checked in the last 24 hours, oldest first, up to
    HYGIENE_SWEEP_MAX, so expiring certificates are caught before they expire."""
    from cveFeed import ledger
    from targetApp.models import Domain
    if not ledger.sweep_claim('hygiene', 1800):
        return {"queued": 0, "skipped": "another sweep is running"}
    from cveFeed.conductor import bounty_blocked_projects
    due = ledger.stale_first('hygiene', Domain.objects.exclude(project_id__in=bounty_blocked_projects()).exclude(discovery_mode=Domain.DISCOVERY_MANUAL)  # a manual only target is not touched on its own
                             .values_list("id", "name", "project_id"))  # not a bug bounty project that has not confirmed automated testing
    for domain_id, _name, _project in due[:HYGIENE_SWEEP_MAX]:
        run_hygiene_task.delay(domain_id)
    return {"queued": min(len(due), HYGIENE_SWEEP_MAX), "due": len(due)}


@app.task(name="watch_certificate_transparency", bind=True, queue="ctwatch_queue")
def watch_certificate_transparency(self, domain_id):
    """Check one target against crt.sh (Cert Spotter when crt.sh cannot answer) for hosts not already known (see cveFeed.ctmonitor). When no source could be reached
    (rate limit, timeout) the check is tried again later instead of the target being skipped. It has a queue of its own, off the
    feed queue that runs the work conductor, the reaper and the Sentinel feed: hundreds of lookups wait behind one shared rate limit,
    and a lookup that would sleep longer than a moment inside a slot goes back to the queue instead (``ctmonitor.CtBusy``).
    Every publish carries a lifetime (``expires``, kept by the retries) and a per-domain marker (``cveFeed.ct_queue``): the marker is
    cleared here once the lookup ends for good, and a lookup that ends in failure is remembered so the sweep stops re-queuing it."""
    import random

    from cveFeed import ct_queue
    from cveFeed.ctmonitor import CtBusy, run_ct_watch
    retrying = False
    try:
        try:
            result = run_ct_watch(domain_id)
        except CtBusy as busy:  # waiting for crt.sh's pacing is not a failure: it is asked again when the slot is due, with no slot held meanwhile
            retrying = True
            raise self.retry(exc=busy, countdown=int(busy.wait) + random.randint(1, 60), max_retries=None)
        except Exception:  # a target the lookup cannot handle (a timeout, a reply it cannot read): not at the head of every sweep
            ct_queue.record_failure(domain_id)
            raise
        if result.get("failed"):
            delay = 600 * (self.request.retries + 1)
            # a retry that would start after the message's lifetime is dropped unseen by the worker, so this failure is the last this
            # lookup will see: record it now (the sweep's messages live about 20 minutes, the retries wait 10, 20 and 30)
            if self.request.retries < 3 and not ct_queue.expires_within(self.request.expires, delay):
                retrying = True
                raise self.retry(countdown=delay, max_retries=3)
            ct_queue.record_failure(domain_id)
        return result
    finally:
        if not retrying:  # a retry is the same lookup still on its way: its marker stays
            ct_queue.clear(domain_id)


@app.task(name="watch_certificates_all", bind=False, queue="cve_feed_queue")
def watch_certificates_all():
    """Periodic sweep: every target is "subscribed" to certificate-transparency monitoring this way. Targets checked in the
    last 24 hours are skipped; the rest go oldest first, as many as fit in one interval (a check starts every ~3 seconds).
    It is bounded: nothing is queued while ``ctwatch_queue`` holds ``CVENGINE_CT_BACKLOG_MAX`` messages, a sweep adds at most the room
    left under that cap, a target already queued or that recently failed for good is left out, and every message expires."""
    from cveFeed import ct_queue, ledger
    from dashboard.models import SystemTimings
    from targetApp.models import Domain
    from targetApp.shared_domains import is_provider_domain
    from targetApp.target_types import IP, classify_target
    window = SystemTimings.current().ct_watch_minutes * 60
    size = max(1, window // 3)
    cap = ct_queue.backlog_max(size)
    waiting = ct_queue.backlog()
    if waiting is not None and waiting >= cap:  # the consumer is behind: more lookups would only lengthen the line
        return {"queued": 0, "skipped": f"ctwatch_queue already holds {waiting} (cap {cap})", "backlog": waiting, "cap": cap}
    if not ledger.sweep_claim('ct-watch', int(window * 0.8)):
        return {"queued": 0, "skipped": "another sweep is running"}
    # crt.sh has nothing on a bare IP, so only names are asked about
    # nor on a bare shared provider domain (jfrog.com): a tenant's host under it is watched, the provider's whole tree is not
    from cveFeed.conductor import bounty_blocked_projects
    blocked = bounty_blocked_projects()  # a bug bounty project that has not confirmed automated testing is not watched on its own
    # nor on a target added as exactly one host (=example.com, scope_mode 'host'): no name under it would be taken, so there is nothing to look for
    rows = [r for r in Domain.objects.exclude(scope_mode=Domain.SCOPE_HOST).values_list("id", "name", "project_id")
            if classify_target(r[1]) != IP and not is_provider_domain(r[1]) and r[2] not in blocked]
    due = ledger.stale_first('ct-watch', rows)
    failed = ct_queue.recently_failed(due)
    candidates = [r[0] for r in due if r[0] not in failed]
    room = cap if waiting is None else cap - waiting
    # oldest first, as many as fit in one interval and under the cap; a domain already on its way is skipped without using a place,
    # and each lookup starts a couple of seconds after the last (crt.sh blocks a burst)
    queued = ct_queue.queue_lookups(candidates, lifetime=window, limit=min(size, room))
    return {"queued": len(queued), "due": len(due), "backlog": waiting, "cap": cap,
            "not_queued": len(candidates) - len(queued), "recently_failed": len(failed)}  # not_queued: already on its way, or past the batch and the cap's room


def _add_celery_id(queryset, task_id):
    """Record ``task_id`` among the scan's Celery task ids, keeping the ones already there. A duplicate delivery of a running scan's
    message (the queue gave it back after a worker restart) used to replace the list, so the live task's id was lost: the reaper, which
    keeps a scan whose ids include a live task, then closed it as failed while it still ran, and a Stop revoked the wrong task."""
    from django.contrib.postgres.fields import ArrayField
    from django.db.models import CharField, F, Func, Value
    queryset.exclude(celery_ids__contains=[task_id]).update(
        celery_ids=Func(F('celery_ids'), Value(task_id), function='array_append', output_field=ArrayField(CharField(max_length=100))))


DUPLICATE_RETRIES = 3  # times a discovery message that found its own scan's lock held is asked again (run_bbot_discovery)


@app.task(name="run_bbot_discovery", bind=True, queue="discovery_queue", acks_late=True, reject_on_worker_lost=True)
def run_bbot_discovery(self, scan_id, mode="standard"):
    """Discover the scan's target (on a Sentinel), then run the scan stages over what was found (see cveFeed.discovery)."""
    from cveFeed.discovery import run_pipeline
    from startScan.models import ScanHistory
    if self.request.id:  # a stop revokes these ids; a task still queued has none yet and is skipped when it starts
        _add_celery_id(ScanHistory.objects.filter(pk=scan_id), self.request.id)
    out = run_pipeline(scan_id, mode)
    if out.get('status') == 'duplicate' and self.request.id and self.request.retries < DUPLICATE_RETRIES:
        # The queue gave this message back after a worker was killed (acks_late), and the dead worker's lock on the target is still alive for up
        # to LOCK_TTL seconds: acking it would leave the scan "running" with nothing behind it. Ask again once that lock would have expired; if
        # it was a live twin instead, the scan has ended by then (or it is still running and this asks again, a few times).
        from cveFeed.discovery import LOCK_TTL
        raise self.retry(countdown=LOCK_TTL + 15, max_retries=DUPLICATE_RETRIES)
    return out


@app.task(name="run_internal_scan", bind=True, queue="discovery_queue", acks_late=True, reject_on_worker_lost=True)
def run_internal_scan(self, scan_id):
    """Scan an internal target through a Sentinel inside its network, never from this server (see cveFeed.internal_scan)."""
    from cveFeed import internal_scan
    from startScan.models import ScanHistory
    from cveFeed.discovery import FAILED, SUCCESS
    if self.request.id:  # a redelivered message for a scan that already ended keeps the id of the task that ran it
        ScanHistory.objects.filter(pk=scan_id).exclude(scan_status__in=(FAILED, SUCCESS)).update(celery_ids=[self.request.id])
    return internal_scan.run(scan_id)


@app.task(name="internal_scan_sweep", bind=False, queue="cve_feed_queue")
def internal_scan_sweep():
    """Daily: queue an internal scan of every declared-internal target not scanned inside CVENGINE_INTERNAL_SCAN_DAYS (default 7), in
    projects where a live network:internal Sentinel could take the work."""
    from cveFeed import internal_scan
    return internal_scan.sweep()


@app.task(name="run_internal_discovery", bind=False, queue="discovery_queue")
def run_internal_discovery(range_id):
    """Sweep one declared internal range for live hosts through a Sentinel inside it (``cveFeed.internal_discovery``). It waits on a Sentinel for each
    of up to 64 chunks, so it runs on the discovery queue like ``run_internal_scan``: on the four-slot feed queue a few ranges would keep the
    conductor, the Sentinel feed and the reaper from running for hours."""
    from cveFeed import internal_discovery
    return internal_discovery.discover_range(range_id)


@app.task(name="internal_discovery_sweep", bind=False, queue="cve_feed_queue")
def internal_discovery_sweep():
    """Daily: queue a host discovery of every declared internal range not swept inside CVENGINE_INTERNAL_DISCOVERY_DAYS (default 7), in
    projects where a live network:internal Sentinel that declares ``discover`` could take the work."""
    from cveFeed import internal_discovery
    return internal_discovery.sweep()


DEEP_SWEEP_MAX = 50  # apexes queued per run (CVENGINE_DEEP_SWEEP_MAX)
DEEP_SWEEP_PER_PROJECT = 10  # of them, at most this many for one project (CVENGINE_DEEP_SWEEP_PER_PROJECT)


@app.task(name="deep_scan_apexes", bind=False, queue="cve_feed_queue")
def deep_scan_apexes():
    """Daily: queue a deep discovery of every apex domain (``example.com``, ``example.co.uk``) that has not had one inside
    the week (CVENGINE_TTL_BBOT_DEEP). The apex is the registrable domain of each domain target, per project, and is added
    as a target when only its subdomains were. Oldest first, at most CVENGINE_DEEP_SWEEP_MAX per run, and an apex whose
    discovery is already queued or running counts as covered. Deep discovery is the thorough one: everything else is
    discovered in standard mode.

    Scope: only an apex the user plausibly owns is promoted. A host-scoped target (a tenant on a shared provider domain such
    as ``acme.jfrog.com``, a shared domain added directly, or scope_mode='host') is skipped entirely: it is covered by
    normal discovery and the provider's apex (``jfrog.com``) is never created or scanned. scope_mode='parent' forces the
    promotion for a user who really controls the parent."""
    from django.utils import timezone

    from cveFeed import activity, ledger
    from cveFeed.counts import running_window
    from cveFeed.discovery import HOST_PIPELINE_TASK, QUEUED, RUNNING, start_discoveries
    from startScan.models import ScanHistory
    from targetApp.models import Domain
    from targetApp.shared_domains import effective_apex, is_shared_apex
    from targetApp.target_types import DOMAIN, apex_domain, classify_target

    try:
        cap = max(1, int(os.environ.get("CVENGINE_DEEP_SWEEP_MAX", DEEP_SWEEP_MAX)))
    except ValueError:
        cap = DEEP_SWEEP_MAX
    if not ledger.sweep_claim("deep-apex", 1800):
        return {"queued": 0, "skipped": "another sweep is running"}
    from cveFeed.models import BountyEngagement
    # a bug bounty project is never widened to a parent domain (the program's scope names what may be tested, and a Domain target counts as
    # a person's confirmation of it) and, until its owner confirmed automated testing, not deep-scanned either
    engaged = set(BountyEngagement._base_manager.values_list("project_id", flat=True))
    rows = list(Domain.objects.exclude(project=None).exclude(project_id__in=engaged).values_list("id", "name", "project_id", "scope_mode", "discovery_mode").order_by("id"))
    own = {(project_id, name): domain_id for domain_id, name, project_id, _mode, _disc in rows}  # a project's own row for a name
    # a target added as passive, or as "just add it", was never meant to be scanned deeply: it adds nothing to the sweep, and its own apex row is not scanned by it
    held = (Domain.DISCOVERY_PASSIVE, Domain.DISCOVERY_MANUAL)
    held_apex = {(project_id, name) for _domain_id, name, project_id, _mode, disc in rows if disc in held}
    from cveFeed.exclusions import excluded_names
    banned_by_project = {}  # project id -> the names its organization excluded for good (one read per project)

    def excluded(project_id, name):
        if project_id not in banned_by_project:
            banned_by_project[project_id] = excluded_names(project_id)
        return name.lower().rstrip(".") in banned_by_project[project_id]
    wanted = {}  # (project id, apex) -> the project's own Domain row for it, if there is one
    forced = set()  # apexes a target asked for with scope_mode='parent': promoted even when on the shared list
    for _domain_id, name, project_id, mode, disc in rows:
        if classify_target(name) != DOMAIN or mode == Domain.SCOPE_HOST or disc in held:
            continue  # scope_mode='host': never promoted to a parent
        if mode == Domain.SCOPE_PARENT:
            apex = apex_domain(name)
            if apex:
                forced.add((project_id, apex))
        else:
            # A tenant on a shared provider domain (acme.jfrog.com), or a shared domain added directly (jfrog.com), is
            # host scoped: it has no ownable parent, so the sweep skips it (normal discovery covers it) and never
            # creates or scans the provider's apex.
            apex, host_scoped = effective_apex(name)
            if host_scoped:
                continue
        if apex and (project_id, apex) not in held_apex and not excluded(project_id, apex):  # an excluded apex is never promoted, queued or scanned
            wanted.setdefault((project_id, apex), own.get((project_id, apex)))
    due = ledger.stale_first("bbot-deep", [(key, key[1], key[0]) for key in wanted])
    busy = set(ScanHistory.objects.filter(
        scan_status__in=(QUEUED, RUNNING), start_scan_date__gte=timezone.now() - running_window(),
        domain__name__in={key[1] for key in wanted}).exclude(tasks__contains=[HOST_PIPELINE_TASK]).values_list("domain__name", "domain__project_id"))
    try:
        per_project = max(1, int(os.environ.get("CVENGINE_DEEP_SWEEP_PER_PROJECT", DEEP_SWEEP_PER_PROJECT)))
    except ValueError:
        per_project = DEEP_SWEEP_PER_PROJECT
    todo, taken = [], {}
    for key, apex, project_id in due:  # oldest first, but one project's apexes cannot fill the whole run: the others wait behind them otherwise
        if (apex, project_id) in busy or taken.get(project_id, 0) >= per_project:
            continue
        taken[project_id] = taken.get(project_id, 0) + 1
        todo.append(key)
        if len(todo) >= cap:
            break
    domains, skipped = [], 0
    for project_id, apex in todo:
        domain = Domain.objects.filter(pk=wanted[(project_id, apex)]).first() if wanted[(project_id, apex)] else None
        if domain is not None and excluded(project_id, domain.name):
            skipped += 1
            continue
        if domain is None:
            if (project_id, apex) not in forced and is_shared_apex(apex):  # belt and braces: a provider apex is never created
                skipped += 1
                continue
            from targetApp.models import org_domains
            if org_domains(project_id).filter(name=apex).exists():  # names are unique within an organization: another project of it holds this
                skipped += 1
                continue
            domain = Domain.objects.create(name=apex, project_id=project_id, insert_date=timezone.now(),
                                           description="Added for the weekly deep discovery of its subdomains")
        domains.append(domain)
    from cveFeed.discovery import without_refused
    domains = without_refused(domains)  # a target the private-address guard refused lately is not queued again by the weekly sweep
    scans = start_discoveries(domains, "deep", quiet=True) if domains else []
    for project_id in {d.project_id for d in domains}:
        count = sum(1 for d in domains if d.project_id == project_id)
        activity.log("discovery", f"Weekly deep discovery: queued {count} apex domain{'s' if count != 1 else ''}", project=project_id)
    return {"queued": len(scans), "due": len(due), "skipped": skipped}


@app.task(name="work_conductor", bind=False, queue="cve_feed_queue")
def work_conductor():
    """Every minute: keep the discovery queue topped up with the most overdue targets (see cveFeed.conductor)."""
    from cveFeed import conductor
    return conductor.keep_work_queued()


@app.task(name="host_pipeline", bind=True, queue="discovery_queue")
def host_pipeline(self, domain_id, names, by_person=False):
    """New hosts of a target (found by certificate transparency or named by an agent) through nmap, the exposure check,
    nuclei and correlation, without a bbot run (see cveFeed.discovery.run_host_pipeline). ``by_person`` is set only by a rescan a
    person asked for; everything else is held to the bug bounty confirmation."""
    from cveFeed.discovery import run_host_pipeline
    return run_host_pipeline(domain_id, names, celery_id=self.request.id, by_person=by_person)


@app.task(name='assess_host', bind=True, queue='discovery_queue')
def assess_host(self, assessment_id, front=False):
    """Execute one stored, scope-checked host assessment; the broker carries no target text. ``front``: a person asked for it
    (``host_assessment.PERSON_PRIORITY``), so it is never put off for the scans' share of the pool."""
    from cveFeed import host_assessment
    if not host_assessment.still_queued([assessment_id]):
        return {'status': 'dropped', 'reason': 'the assessment already ended'}  # FC-4: its row is stopped, done, failed or gone: nothing to put off
    if not front and host_assessment.over_share() and host_assessment.deferral_count(self.request.id) <= host_assessment.SHARE_DEFER_LIMIT:  # a scan waits and assessments already hold their share of the pool: look again shortly (the row stays queued)
        assess_host.apply_async(args=[assessment_id], task_id=self.request.id, countdown=host_assessment.SHARE_DEFER_SECONDS, queue='discovery_queue', priority=host_assessment.ASSESS_PRIORITY)
        return {'status': 'deferred', 'reason': 'scans are waiting and host assessments hold their share of the discovery pool'}
    return host_assessment.execute(assessment_id, celery_id=self.request.id)


@app.task(name='assess_hosts', bind=True, queue='discovery_queue')
def assess_hosts(self, assessment_ids):
    """Execute a batch of stored, scope-checked host assessments of one target as one pipeline run (each host keeps its own row and outcome);
    the broker carries no target text, only row ids. The time limit is the discovery queue's, as for ``assess_host``."""
    from cveFeed import host_assessment
    if not host_assessment.still_queued(assessment_ids):
        return {'status': 'dropped', 'reason': 'the assessments already ended'}
    if host_assessment.over_share() and host_assessment.deferral_count(self.request.id) <= host_assessment.SHARE_DEFER_LIMIT:
        assess_hosts.apply_async(args=[assessment_ids], task_id=self.request.id, countdown=host_assessment.SHARE_DEFER_SECONDS, queue='discovery_queue', priority=host_assessment.ASSESS_PRIORITY)
        return {'status': 'deferred', 'reason': 'scans are waiting and host assessments hold their share of the discovery pool'}
    return host_assessment.execute_batch(assessment_ids, celery_id=self.request.id)


@app.task(name="retest_hosts", bind=True, queue="discovery_queue")
def retest_hosts(self, domain_id, names, source_scan_id=None, deferred_ids=None):
    """Hosts that just changed, through the host pipeline again with the CVE checks forced (see cveFeed.retest). Hosts that only waited for a scanner, or for
    the once-a-day guard, go through it for what is still due and nothing else."""
    from django.utils import timezone
    from cveFeed import retest as retest_rules
    from cveFeed.discovery import run_host_pipeline
    from cveFeed.models import DeferredRetest
    from cveFeed import scanner_wait
    from cveFeed.bounty_gate import Gate
    from targetApp.models import Domain
    person = scanner_wait.persons_scan(deferred_ids)  # a run a person asked for waited for a scanner: the second try is still that person's request
    if person is None and Gate().project_blocked(Domain.objects.values_list('project_id', flat=True).filter(pk=domain_id).first()):  # a bug bounty project that has not confirmed automated testing
        DeferredRetest.objects.filter(pk__in=deferred_ids or [], domain_id=domain_id).update(status='failed', updated_at=timezone.now())
        return {'status': 'skipped', 'error': 'the bug bounty engagement has not confirmed automated testing'}
    rows = list(DeferredRetest.objects.filter(pk__in=deferred_ids or [], domain_id=domain_id,
                                              status__in=['dispatching', 'queued']))
    if deferred_ids and len(rows) != len(set(deferred_ids)):
        return {'status': 'skipped', 'error': 'retest request is stale'}
    if rows and DeferredRetest.objects.filter(pk__in=[r.pk for r in rows], status__in=['dispatching', 'queued']).update(
            status='running', updated_at=timezone.now()) != len(rows):
        return {'status': 'skipped', 'error': 'retest request was already claimed'}
    changed = [r for r in rows if r.signature not in retest_rules.WITHOUT_CHANGE]  # none: the hosts only waited, for a scanner or for the guard's 24 hours
    due_only = bool(rows) and (not changed or max(r.attempts for r in changed) > 1)  # a second try of a changed host does what the first left due
    changed_at = min(r.created_at for r in changed).isoformat() if changed else None
    then = ('retest.finish', {'domain_id': domain_id, 'names': list(names), 'row_ids': [r.pk for r in rows], 'deferred_ids': list(deferred_ids or [])})
    try:
        outcome = run_host_pipeline(domain_id, names, celery_id=self.request.id, retest=True, source_scan_id=source_scan_id, then=then,
                                    due_only=due_only, changed_at=changed_at,
                                    by_person=person is not None, initiated_by_id=person.initiated_by_id if person else None)
    except Exception as exc:
        logger.exception('retest host pipeline failed')
        outcome = {'status': 'failed', 'error': str(exc)[:200]}
    from agentapi import stage_runs
    if stage_runs.is_waiting(outcome):  # the stages wait on Sentinels without this worker: the callback records the outcome
        return outcome
    return _finish_retest(outcome, **then[1])


def _finish_retest(outcome, domain_id, names, row_ids, deferred_ids):
    """What ``retest_hosts`` does with the pipeline's outcome (also its continuation when the stages waited on Sentinels)."""
    from datetime import timedelta
    from django.utils import timezone
    from cveFeed.discovery import NOT_RUN, SUCCESS
    from cveFeed.models import DeferredRetest
    from cveFeed import ledger, retest
    from cveFeed import scanner_wait as retest_scanner_wait
    rows = list(DeferredRetest.objects.filter(pk__in=row_ids)) if row_ids else []
    if rows:
        good = outcome.get('status') == SUCCESS and not outcome.get('error')
        waited = [r.pk for r in rows if outcome.get('status') == NOT_RUN or (outcome.get('scanner_waited') and r.signature == retest_scanner_wait.SIGNATURE)]
        if waited:  # hosts queued again because a scanner was missing, and it was missing again: they stay pending, without spending an attempt
            DeferredRetest.objects.filter(pk__in=waited).update(status='pending', attempts=retest.HAD_A_TURN, next_attempt_at=retest.next_wait(rows),
                                                                updated_at=timezone.now())
            rows = [r for r in rows if r.pk not in set(waited)]
        if not rows:
            pass
        elif good:
            DeferredRetest.objects.filter(pk__in=[r.pk for r in rows]).update(status='done', updated_at=timezone.now())
            ledger.record(retest.RETEST_SERVICE, [r.host for r in rows], rows[0].project_id, outcome.get('scan_id'))
        else:
            for row in rows:
                if row.attempts >= 3:
                    status, next_at = 'failed', timezone.now()
                else:
                    status, next_at = 'pending', timezone.now() + timedelta(minutes=5 * (2 ** max(0, row.attempts - 1)))
                DeferredRetest.objects.filter(pk=row.pk).update(status=status, next_attempt_at=next_at, updated_at=timezone.now())
    elif not deferred_ids:
        from targetApp.models import Domain
        project_id = Domain.objects.values_list('project_id', flat=True).get(pk=domain_id)
        ledger.record(retest.RETEST_SERVICE, names, project_id, outcome.get('scan_id'),
                      status='done' if outcome.get('status') == SUCCESS and not outcome.get('error') else 'failed')
    return outcome


def _register_retest():
    from agentapi import stage_runs
    stage_runs.continuation('retest.finish')(_finish_retest)


_register_retest()


@app.task(name="retest_sweep", bind=False, queue="cve_feed_queue")
def retest_sweep():
    from cveFeed import retest
    return retest.sweep()


@app.task(name='weekly_deep_nuclei', bind=False, queue='cve_feed_queue')
def weekly_deep_nuclei():
    """Pace one current, in-scope host through the approved broad template set.

    Beat calls this every ten minutes. A global renewable claim prevents a slow run
    from overlapping another. The cursor and successful-only seven-day ledger make
    progress durable without queuing thousands of deep jobs at once.
    """
    from cvengine_scanner import flags as scan_flags

    from cveFeed import ledger, nuclei_scan
    from cveFeed.correlation import latest_scan_q
    from cveFeed.models import BackgroundCursor, HostState
    from django.db.models import Exists, OuterRef
    from startScan.models import Subdomain
    from targetApp.target_types import scannable_hosts
    from django.db import transaction
    from django.utils import timezone

    from agentapi import stage_runs
    if stage_runs.enabled() and stage_runs.busy('nuclei.weekly'):  # the last host still waits on Sentinels: one deep run at a time
        return {'status': 'busy'}
    with ledger.claim('weekly-deep-nuclei', 'global') as won:
        if not won:
            return {'status': 'busy'}
        with transaction.atomic():
            cursor, _ = BackgroundCursor.objects.select_for_update().get_or_create(lane='weekly_nuclei')
            archived = HostState.objects.filter(project_id=OuterRef('target_domain__project_id'), host=OuterRef('name'),
                                                archived_at__isnull=False)
            from cveFeed.bounty_gate import Gate
            gate = Gate()  # a bug bounty project that has not confirmed automated testing is not swept; a host outside its scope is never a target
            from targetApp.models import Domain
            base = Subdomain.objects.filter(scan_history__scan_status=2, target_domain__project__isnull=False).exclude(
                target_domain__project_id__in=gate.blocked).exclude(target_domain__discovery_mode=Domain.DISCOVERY_MANUAL).filter(latest_scan_q()).filter(~Exists(archived)).select_related(
                'scan_history__domain', 'target_domain').order_by('pk')
            rows = list(base.filter(pk__gt=cursor.last_pk)[:100])
            if not rows:
                cursor.last_pk = 0
                rows = list(base[:100])
            if not rows:
                cursor.save(update_fields=['last_pk', 'updated_at'])
                return {'status': 'no_inventory'}
        try:
            revision = nuclei_scan.approved_revision()  # the policy and the scanner library's template index: the server keeps no templates
        except Exception:
            logger.exception('weekly deep Nuclei has no template index to plan from')
            return {'status': 'failed', 'error': 'the installed Sentinel library has no nuclei template index'}
        host_service = f'nuclei-deep-host:{revision}'
        target_service = f'nuclei-deep-target:{revision}'
        forms = {}  # project id -> whether a Sentinel of it can take the full judged set (else the pass is the smaller one every Sentinel can follow)
        for sub in rows:
            project_id = sub.target_domain.project_id
            if sub.name in ledger.fresh(host_service, [sub.name], project_id):
                continue
            # a pass with the smaller set covers the host until a Sentinel can take the full one: then it is due again, a day after that pass at the earliest
            small = f'{host_service}:{nuclei_scan.SMALL_SET}'
            if project_id not in forms:
                forms[project_id] = nuclei_scan.full_set(sub.target_domain.project)
            if sub.name in ledger.fresh(small, [sub.name], project_id):
                ran = ledger.last_run(small, [sub.name], project_id).get(sub.name.lower())
                if not forms[project_id] or (ran and ran > timezone.now() - timezone.timedelta(days=1)):
                    continue
            if not scannable_hosts([sub.name], project=project_id) or gate.refusal(project_id, sub.name):
                continue
            hostnames, _ips, ports = nuclei_scan.scan_targets(sub.scan_history)
            if sub.name not in hostnames:
                continue
            targets = [sub.name] + [f'{sub.name}:{port}' for host, port in sorted(ports)
                                    if host == sub.name and port not in scan_flags.NUCLEI_DEFAULT_PORTS][:20]
            BackgroundCursor.objects.filter(lane='weekly_nuclei').update(last_pk=sub.pk, updated_at=timezone.now())
            from agentapi import stage_runs
            # the host's chunks wait on Sentinels without holding this worker (agentapi.stage_runs): the callback finishes the host
            form = '' if forms[project_id] else f':{nuclei_scan.SMALL_SET}'
            context = {'sub_id': sub.pk, 'targets': targets, 'host_service': host_service + form, 'target_service': target_service + form}
            return stage_runs.run('nuclei.weekly', context, first=lambda: _weekly_deep_host(context), project=project_id,
                                  scan=sub.scan_history_id)
        BackgroundCursor.objects.filter(lane='weekly_nuclei').update(last_pk=rows[-1].pk, updated_at=timezone.now())
        return {'status': 'no_due_host', 'reviewed': len(rows)}


def _weekly_deep_host(context):
    """One host of the weekly deep Nuclei pass (``weekly_deep_nuclei``), and the completion callback of one that waited on Sentinels."""
    from cveFeed import activity, ledger, nuclei_scan
    from cvengine import resources
    from startScan.models import Subdomain
    sub = Subdomain.objects.select_related('scan_history', 'target_domain').filter(pk=context['sub_id']).first()
    if sub is None:
        return {'status': 'skipped', 'skipped': 'the host is gone'}
    project_id, targets = sub.target_domain.project_id, context['targets']
    host_service, target_service = context['host_service'], context['target_service']
    run = activity.log('run_check', f'Weekly deep Nuclei checking {sub.name} ({len(targets)} targets)',
                       project=project_id, status='running', scan_id=sub.scan_history_id)
    try:
        from agentapi import sentinel_dispatch
        stream = sentinel_dispatch.wrap_nuclei_stream(sub.scan_history, 'nuclei_deep')
        outcome = nuclei_scan.run_nuclei(sub.scan_history_id, targets=targets, service_override=target_service, stream=stream)
        if outcome.get('skipped'):  # no scanner could take the work: the host is not marked checked, and is due again when the cursor returns to it
            activity.settle(run, 'done', f'Weekly deep Nuclei on {sub.name} is waiting: {outcome["skipped"]}')
            return {'status': 'skipped', 'host': sub.name, 'skipped': outcome['skipped']}
        if outcome.get('error'):
            activity.settle(run, 'failed', f'Weekly deep Nuclei failed on {sub.name}: {str(outcome["error"])[:180]}')
            return {'status': 'failed', 'host': sub.name, 'error': 'Nuclei execution failed'}
        ledger.record(host_service, [sub.name], project_id, sub.scan_history)
        activity.settle(run, 'done', f'Weekly deep Nuclei completed on {sub.name}: {outcome.get("findings", 0)} new findings')
        return {'status': 'done', 'host': sub.name, 'targets': len(targets), 'findings': outcome.get('findings', 0)}
    except resources.ScannerUnavailable as exc:  # the wrap found no scanner for this kind (and it may not run here): wait, do not fail
        logger.warning('weekly deep Nuclei on host %s is waiting for a scanner: %s', sub.pk, exc)
        message = f'no scanner could take this work ({exc.kind}); the host stays due until one can'
        activity.settle(run, 'done', f'Weekly deep Nuclei on {sub.name} is waiting: {message}')
        return {'status': 'skipped', 'host': sub.name, 'skipped': message}
    except Exception:
        logger.exception('weekly deep Nuclei failed on host %s', sub.pk)
        activity.settle(run, 'failed', f'Weekly deep Nuclei failed on {sub.name}; see worker diagnostics')
        return {'status': 'failed', 'host': sub.name, 'error': 'Nuclei execution failed'}


def _register_weekly():
    from agentapi import stage_runs
    stage_runs.adapter('nuclei.weekly', queue='cve_feed_queue')(_weekly_deep_host)


_register_weekly()


@app.task(name="background_full_scan", bind=False, queue="cve_feed_queue")
def background_full_scan():
    """Every few minutes: sweep all 65,535 TCP ports of the one in-scope IP that was swept longest ago (never-swept first), under
    the lowest-priority heavy job, and let only one such sweep run at a time (see cveFeed.fullscan). CVENGINE_FULLSCAN=0 turns it off."""
    from cveFeed import fullscan, port_ask, udp_scan
    result = fullscan.run()
    udp_scan.kick()  # the UDP sweep rides this firing, on a queue and a switch of its own
    port_ask.kick()  # and so does the run that asks open ports what runs there
    return result


@app.task(name='ask_open_ports', bind=False, queue='vhost_queue')
def ask_open_ports():
    """Queued by the background full scan's firing: ask the open ports nobody asked yet, and the ones set aside a week ago, what runs there, in small
    batches (see ``cveFeed.port_ask``). It waits on scanners, so it runs beside the other slow sweeps and never holds up the feed workers."""
    from cveFeed import port_ask
    return port_ask.run()


@app.task(name='udp_scan_sweep', bind=False, queue='udp_queue')
def udp_scan_sweep():
    """Queued by the background full scan's firing: UDP-scan the in-scope IPs that are due, one at a time, slowly (see ``cveFeed.udp_scan``).
    It has a queue of its own so a sweep that waits on silent UDP ports never holds up the feed workers."""
    from cveFeed import udp_scan
    return udp_scan.run()


@app.task(name="check_for_updates", bind=False, queue="cve_feed_queue")
def check_for_updates():
    """Twice a day: ask GitHub whether a newer version exists. An administrator decides whether to apply it
    (banner + Settings > Updates). Nothing is approved from here unless they chose Automatic there; the default is Manual."""
    from cveFeed import updater
    from cveFeed.models import UpdateSettings
    row = UpdateSettings.current()
    if not row.enabled:
        return {"status": "disabled"}
    before = row.latest_sha
    updater.check(row)
    state = updater.state(row)
    if state["status"] == "available" and row.latest_sha != before:
        from dashboard.models import AuditLog
        AuditLog.objects.create(actor=None, actor_name="updater", action="update.available", target=row.latest_sha[:7],
                                detail={"message": row.latest_message, "behind_by": row.behind_by})
    if updater.auto_approve(row):  # only when the administrator chose Automatic in Settings > Updates; the default is Manual
        from dashboard.models import AuditLog
        AuditLog.objects.create(actor=None, actor_name="updater", action="update.approved", target=row.latest_sha[:7],
                                detail={"message": row.latest_message, "behind_by": row.behind_by, "mode": "automatic"})
        state = updater.state(row)
    return {"status": state["status"], "latest": state["latest"]}


FEED_SENTINELS_LOCK = "cvengine:feed_sentinels:lock"
FEED_SENTINELS_LOCK_SECONDS = 600  # a worker that dies mid-run leaves the lock for this long


@app.task(name="feed_sentinels", bind=False, queue="cve_feed_queue")
def feed_sentinels():
    """Every minute: keep twice the Sentinels' slots of work queued behind what they are running (see ``cveFeed.coverage_topup.feed_sentinels``)."""
    from django.core.cache import cache

    from cveFeed import coverage_topup
    # One at a time: it is scheduled every minute, and a run that takes longer than a minute must not stack another behind itself. On 11/10 four of them
    # sat in the CVE-feed lane at once, each in the same slow query, and everything else on that lane waited behind them.
    if not cache.add(FEED_SENTINELS_LOCK, 1, FEED_SENTINELS_LOCK_SECONDS):
        return {'skipped': 'the previous run is still going'}
    try:
        return coverage_topup.feed_sentinels()
    finally:
        cache.delete(FEED_SENTINELS_LOCK)


@app.task(name="work_planner_tick", bind=False, queue="cve_feed_queue", time_limit=120, soft_time_limit=100)
def work_planner_tick(kick=False):
    """Every minute (and 3 seconds after a planned batch ends): keep the Sentinels busy with checks that are due, when slots are idle and the queue is
    shallow (``cveFeed.work_planner``). Deterministic, cheap, no AI. A second tick while one runs returns at once."""
    from cveFeed import work_planner
    return work_planner.run(kick=kick)


@app.task(name="work_planner_census", bind=False, queue="cve_feed_queue", time_limit=900, soft_time_limit=840)
def work_planner_census():
    """Every five minutes: count the checks that are due, per project (``cveFeed.work_planner.census``), for the planner's tick and the Scanners page.
    Read-only."""
    from cveFeed import work_planner
    data = work_planner.census()
    return {kind: sum(e['kinds'][kind]['due'] for e in data['projects'].values()) for kind in work_planner.specs()}


@app.task(name="work_planner_batch", bind=False, queue="planner_queue", time_limit=7200, soft_time_limit=7000)
def work_planner_batch(batch_id):
    """One batch of due checks the planner chose, run through the same entry the scan stage uses (``cveFeed.work_planner.execute_batch``): one Sentinel task
    at a time, waited for here. When it ends the planner is asked for the next batch."""
    from cveFeed import work_planner
    result = None
    try:
        result = work_planner.execute_batch(batch_id)
        return result
    finally:
        if not (isinstance(result, dict) and result.get('sent') == 0):  # a batch that sent nothing freed no slot: no tick for it
            work_planner.kick()


@app.task(name="ensure_builtin_scanner", bind=False, queue="cve_feed_queue")
def ensure_builtin_scanner():
    """Every few minutes: keep the built-in scanner's enrollment ready (a no-op unless CVENGINE_BUILTIN_SCANNER is on; see ``agentapi.builtin_scanner``)."""
    from agentapi import builtin_scanner, sentinel_autoupdate
    try:
        sentinel_autoupdate.sweep()  # a Sentinel asked to update that never came back is flagged here (it sends no heartbeat that would settle the request)
    except Exception:  # noqa: BLE001 - never stops the enrollment from being kept ready
        logger.exception('the Sentinel update sweep failed')
    return builtin_scanner.ensure()


@app.task(name="ensure_reviewer_token", bind=False, queue="cve_feed_queue")
def ensure_reviewer_token():
    """Every few minutes: keep the AI reviewer container's token written and current (``agentapi.builtin_reviewer``; CVENGINE_REVIEWER=0
    revokes it)."""
    from agentapi import builtin_reviewer
    return builtin_reviewer.ensure()


@app.task(name="status_warm_rows", bind=False, queue="cve_feed_queue", time_limit=600, soft_time_limit=540)
def status_warm_rows(project_ids, token=None):
    """Count the system status's project rows that did not fit its time budget (right after a restart) and keep them: ``agentapi.system_status.warm_project_rows``."""
    from agentapi import system_status
    return system_status.warm_project_rows(project_ids, token)


@app.task(name="reviewer_ops_checks", bind=False, queue="cve_feed_queue", time_limit=600, soft_time_limit=540)
def reviewer_ops_checks():
    """Every half hour: the operations checks of docs/AI-REVIEWER.md, raising and resolving the admin alerts (``cveFeed.reviewer``). No AI is
    involved; the reviewer container adds its diagnosis a few times a day. While a client address notice is open its check runs again here, at
    most once an hour, so the notice clears itself soon after the host nginx lines are installed (``cveFeed.client_address.recheck_if_open``)."""
    from cveFeed import client_address, finding_hosts, reviewer
    try:
        finding_hosts.refresh()  # first, so the status the checks read (and every status call after) finds the count ready
    except Exception:  # noqa: BLE001 - the checks below must still run; the status then shows the last count
        logger.warning('reviewer ops checks: the finding hosts count failed', exc_info=True)
    result = reviewer.run_ops_checks()
    client_address.recheck_if_open()
    return result


@app.task(name="apply_ai_job", bind=False, queue="cve_feed_queue", time_limit=900, soft_time_limit=840)
def apply_ai_job(job_id):
    """The AI reviewer container answered one of the pipeline's AI jobs: continue its stage (``cveFeed.ai_jobs.apply``)."""
    from cveFeed import ai_jobs
    return ai_jobs.apply(job_id)


@app.task(name="ai_jobs_housekeeping", bind=False, queue="cve_feed_queue", time_limit=900, soft_time_limit=840)
def ai_jobs_housekeeping():
    """Every five minutes: leases that ran out go back to the queue, answers whose task was lost are applied, jobs never answered within
    a week expire and their stage asks again (``cveFeed.ai_jobs.housekeeping``)."""
    from cveFeed import ai_jobs
    out = ai_jobs.housekeeping()
    try:
        from cveFeed import validation_plan
        out['plans_nudged'] = validation_plan.nudge_parked()  # validation requests whose AI plan is late go on with the deterministic one
    except Exception:  # noqa: BLE001 - housekeeping only
        logger.warning('could not nudge the validation requests waiting for their plan', exc_info=True)
    from cveFeed import ai_outcomes, ledger
    if ledger.sweep_claim('ai_outcomes', ai_outcomes.HOUR_CLAIM):
        ai_outcomes_hourly.delay()
    return out


@app.task(name="ai_outcomes_hourly", bind=False, queue="cve_feed_queue", time_limit=900, soft_time_limit=840)
def ai_outcomes_hourly():
    """Once an hour (from ``ai_jobs_housekeeping``): what was decided in each project, as one line in its activity feed (``cveFeed.ai_outcomes``)."""
    from cveFeed import ai_outcomes
    return ai_outcomes.hourly()


@app.task(name="host_review_sweep", bind=False, queue="cve_feed_queue", time_limit=900, soft_time_limit=840)
def host_review_sweep():
    """Every ten minutes: queue the AI review of the hosts whose state changed (``cveFeed.host_review.sweep``): a few hosts a run, within the daily caps,
    nothing while scanning is paused. The reviewer container asks the model; a Celery task applies the answer."""
    from cveFeed import host_review
    return host_review.sweep()


@app.task(name="validate_template_drafts", bind=False, queue="cve_feed_queue", time_limit=900, soft_time_limit=840)
def validate_template_drafts():
    """Every five minutes: AI-written template drafts go through the automatic gates (``cveFeed.templatevalidate``): they are validated,
    rejected with a reason, or expired. Queues AI jobs for the reviewer container and Sentinel tasks, runs nothing itself."""
    from cveFeed import templatevalidate
    return templatevalidate.run_pending()


@app.task(name="refresh_sentinel_version", bind=False, queue="cve_feed_queue")
def refresh_sentinel_version():
    """A few times a day (and once when a page finds nothing cached): ask GitHub for the latest Sentinel client version and how far behind each
    reported version is, for the version column of the Sentinels page (see ``agentapi.sentinel_version``)."""
    from agentapi import sentinel_version
    out = sentinel_version.refresh()
    return {"latest": (out.get("sha") or "")[:12], "error": out.get("error", "")}


@app.task(name='runzero_sync_due', bind=False, queue='cve_feed_queue')
def runzero_sync_due():
    """Queue a runZero sync for every project with a token that is due one (CVENGINE_RUNZERO_SYNC_HOURS, default 6). Starts are
    spread a few seconds apart: runZero limits how fast one source address may call it."""
    from cveFeed import runzero_sync
    ids = runzero_sync.due_project_ids()
    for i, project_id in enumerate(ids):
        runzero_sync_project.apply_async(args=[project_id], countdown=i * 5)
    return {'queued': len(ids)}


@app.task(name='runzero_sync_project', bind=False, queue='cve_feed_queue')
def runzero_sync_project(project_id):
    from cveFeed import runzero_sync
    from dashboard.models import Project
    project = Project.objects.filter(pk=project_id).first()
    return runzero_sync.sync_project(project) if project else {'state': 'error', 'error': 'project not found', 'counts': {}}


@app.task(name="author_cve_detections", bind=False, queue="cve_feed_queue")
def author_cve_detections():
    """Every 30 minutes: write the shared detection record of every CVE that has none (hottest first, so new CVEs and the back
    catalogue are covered the same way), refresh rules-written checks whose CVE changed, and spend the daily AI budget on the
    CVEs attackers use. See cveFeed.detection and cveFeed.detection_author."""
    from cveFeed import ai_jobs, check_bank, detection_author
    bank = check_bank.run_scheduled()  # records another server's model already wrote, before this server's model is asked (docs/CHECK-BANK.md)
    rules_first = detection_author.author_all_rules()  # the whole back catalogue by itself after an update, not a small batch per run
    out = detection_author.author_pending(ai_jobs.ai_on())  # the model's questions are queued for the AI reviewer container
    out['rules_first'] = rules_first
    out['check_bank'] = bank
    if ai_jobs.ai_on():  # the product name mappings (cveFeed.alias_author) ride the same schedule, in their own time boxed task
        author_product_aliases.apply_async()
    from cveFeed import locality
    locality.refresh(limit=100000)
    out['local_closed'] = locality.close_local_matches()  # a CVE the model just judged local-only is never a finding
    from cveFeed import match_policy
    out['no_evidence_closed'] = match_policy.close_policy_matches()
    try:  # the system status shows this progress; counting the catalogue there ran past the status probe's budget
        from django.core.cache import cache
        cache.set('cvengine:cve-guidance-progress', detection_author.progress(), 6 * 3600)
    except Exception:  # noqa: BLE001 - the status falls back to a plain count
        logger.exception('could not cache the detection guidance progress')
    return out


@app.task(name="author_product_aliases", bind=False, queue="cve_feed_queue", time_limit=600, soft_time_limit=540)
def author_product_aliases():
    """Queued by every CVE guidance run (``author_cve_detections``, every 30 minutes): ask the model about the most valuable CVE product names no
    rule connects to a scanned name, within the day's cap, the check writing reserve and the dollar limits (cveFeed.alias_author.run). Time
    boxed: the candidate walk stops after ``alias_author.RUN_SECONDS``."""
    from django.core.cache import cache

    from cveFeed import alias_author
    if not cache.add('cvengine:alias-author-run', 1, 900):
        return {'state': 'skipped', 'why': 'a run is already going'}
    try:
        return alias_author.run()
    finally:
        cache.delete('cvengine:alias-author-run')


@app.task(name="build_cve_seed", bind=False, queue="cve_feed_queue", time_limit=3600, soft_time_limit=3300)
def build_cve_seed(user_id=None):
    """Settings > CVE catalog seed > Create seed file: write the whole catalog with its shared detection records to the private seed folder,
    scrubbed of anything of this instance (cveFeed.seed_scrub). The page polls the progress this records (cveFeed.seed_admin)."""
    from cveFeed import seed_admin
    return {"count": seed_admin.run_export(user_id)}


@app.task(name="import_cve_seed_file", bind=False, queue="cve_feed_queue", time_limit=3600, soft_time_limit=3300)
def import_cve_seed_file(path, user_id=None, verified=False):
    """Settings > CVE catalog seed > Import a seed file: the upload an App Admin made, checked and imported like the command line does."""
    from cveFeed import seed_admin
    return {"created": seed_admin.run_import(path, user_id, verified)}


@app.task(name="write_cve_guidance_now", bind=False, queue="cve_feed_queue")
def write_cve_guidance_now(count=200):
    """An administrator asked the model to write guidance for the next ``count`` CVEs now (Settings > AI model), whatever is left of the
    day's budget. Matchable CVEs first. Works in rounds of 50 so progress shows and a stop request is honoured between rounds."""
    from cveFeed import activity, ai_jobs, detection_author
    if not ai_jobs.ai_on():
        return {'written': 0, 'error': 'no AI provider is configured'}
    detection_author.author_rules(batch=5000)
    done, count = 0, max(1, min(int(count), 5000))
    handle = activity.log('inventory', f'Writing CVE guidance for up to {count} CVEs', status='running')
    try:
        while done < count:
            wrote = detection_author.author_with_ai(per_run=min(50, count - done), within_budget=False)
            if not wrote:
                break
            done += wrote
    finally:
        activity.settle(handle, 'done', message=f'Asked the AI reviewer container for CVE guidance on {done} CVEs')
    from cveFeed import locality
    locality.refresh()
    locality.close_local_matches()
    return {'written': done}


@app.task(name="report_resources", bind=False, queue="cve_feed_queue")
def report_resources():
    """Every 30 seconds: publish this container's memory and budget so Settings > Resources (served by another
    container) can show it. See cvengine/resources.py."""
    from cvengine import resources
    resources.report_state()
    from cveFeed import scan_concurrency
    scan_concurrency.reconcile()  # republish the saved scan concurrency and resize the discovery worker if it differs (never raises)
    from cveFeed import tunables
    tunables.reconcile()  # republish the other configMaxxing tunables, so a flushed Redis heals (never raises)
    from cveFeed import autotune
    autotune.reconcile()  # republish the auto-tuned numbers (empty unless the mode is Auto), so a flushed Redis heals (never raises)
    from cveFeed import db_stats
    db_stats.analyze_if_needed()  # table statistics lost in a crash or never refreshed (one cheap read; never raises)
    from cveFeed import scoring
    scoring.rescore_if_heat_cap_changed()  # a heat policy saved on configMaxxing reaches the stored host scores (one GETSET; never raises)
    try:  # ...and the switch pages nothing: what is fire under the new rule is marked as announced (one cheap read when nothing changed)
        from cveFeed import notify
        notify.baseline_heat_policy()
    except Exception:  # noqa: BLE001 - the next tick tries again
        logger.exception('could not baseline the fire pages for the heat rule')
    return {}


@app.task(name="autotune", bind=False, queue="cve_feed_queue")
def autotune_task():
    """Every ten minutes: one auto-tuning round (cveFeed.autotune): measure, then move (mode Auto) or recommend (mode Suggest) the throughput
    settings of configMaxxing that no person pinned, one bounded step at a time. Changes nothing while scanning is paused or updating."""
    from cveFeed import autotune
    return autotune.run()


@app.task(name="apply_scan_concurrency", bind=False, queue="cve_feed_queue")
def apply_scan_concurrency():
    """After a save on Settings, configMaxxing: resize the running discovery worker to the saved value with celery's ``autoscale`` remote
    control (the other numbers are read live by the workers). report_resources does the same every 30 seconds."""
    from cveFeed import scan_concurrency
    result = scan_concurrency.apply_discovery()
    try:
        scan_concurrency.apply_lanes()
    except Exception:  # noqa: BLE001 - the 30 second tick tries the lanes again
        pass
    return result


PRUNE_ROUNDS, PRUNE_BATCH = 20, 5000


@app.task(name="prune_asset_changes", bind=False, queue="cve_feed_queue")
def prune_asset_changes():
    """Daily: drop AssetChange rows older than CVENGINE_CHANGES_RETENTION_DAYS (default 90), 5000 ids at a time."""
    from datetime import timedelta

    from django.utils import timezone

    from cveFeed.models import AssetChange
    try:
        days = max(1, int(os.environ.get("CVENGINE_CHANGES_RETENTION_DAYS", 90)))
    except ValueError:
        days = 90
    cutoff = timezone.now() - timedelta(days=days)
    deleted = 0
    for _ in range(PRUNE_ROUNDS):
        ids = list(AssetChange.objects.filter(detected_at__lt=cutoff).values_list("id", flat=True)[:PRUNE_BATCH])
        if not ids:
            break
        AssetChange.objects.filter(id__in=ids).delete()
        deleted += len(ids)
    return {"deleted": deleted}


@app.task(name="reap_stuck_jobs", bind=False, queue="cve_feed_queue")
def reap_stuck_jobs():
    """Every 15 minutes: fail host assessments, validation jobs, scans and AI activity rows a lost worker left queued or running (cveFeed.reaper)."""
    from cveFeed import broker_recovery
    with broker_recovery.shared_probe():  # the broker and the workers are asked once for the whole run, not once for each of its decisions
        return _reap_stuck_jobs()


def _reap_stuck_jobs():
    from cveFeed import activity, reaper, tenant_delete
    try:
        tenant_delete.resume()  # a project or organization deletion whose run was lost (a restart, a timeout) is queued again
    except Exception:  # noqa: BLE001 - the reaper's own work below must run whatever this does
        logger.warning("could not resume the pending deletions", exc_info=True)
    counts = reaper.reap()
    if counts:
        activity.log('validate', 'Expired stuck jobs a restarted worker left behind: '
                     + ', '.join(f'{n} {key.replace(":", " ")}' for key, n in counts.items()), status='notice', **counts)  # clean-up after a restart, not a failure of anything
    orphaned = reaper.expire_orphaned_running()
    if orphaned:
        activity.log('discovery', 'Closed scans/assessments a restarted worker left running with no Celery task behind: '
                     + ', '.join(f'{n} {key}' for key, n in orphaned.items()), status='failed', **orphaned)
        counts.update({f'{key}:orphaned': n for key, n in orphaned.items()})
    stuck = reaper.expire_stuck_queued()  # before the redispatch below, so a row closed here is never sent again in the same tick
    if stuck:
        ids = [pk for pk, _ in stuck]
        activity.log('discovery', f'Closed {len(ids)} queued scan{"s" if len(ids) != 1 else ""} that nothing would ever start, marked failed with the reason '
                     f'(#{", #".join(map(str, ids[:10]))}{", ..." if len(ids) > 10 else ""}): {stuck[0][1]}', status='notice', scan_ids=ids[:50])
        counts['ScanHistory:queued_stuck'] = len(ids)
    again = reaper.redispatch_queued_assessments()
    if again:
        activity.log('discovery', f'Queued {again} host assessment{"s" if again != 1 else ""} again: their worker message was lost, most likely in a restart',
                     status='done', requeued=again)
        counts['HostAssessment:requeued'] = again
    from agentapi import stage_runs
    again_runs = stage_runs.tick()  # the minute tick's work too, in case beat itself was down: no stage run is left behind by a restart
    if again_runs:
        counts.update({f'StageRun:{key}': n for key, n in again_runs.items()})
    scans = reaper.redispatch_queued_scans()
    if scans:
        activity.log('discovery', f'Queued {scans} discovery scan{"s" if scans != 1 else ""} again: their worker message was lost, most likely in a restart',
                     status='done', requeued=scans)
        counts['ScanHistory:requeued'] = scans
    from agentapi import once_a_day
    left = once_a_day.file_left()  # results whose stage failed or was stopped before it stored them
    if left:
        counts['SentinelTask:filed'] = left
    return counts


@app.task(name='stage_run_resume', bind=False, queue='discovery_queue')
def stage_run_resume(run_id):
    """The completion callback of a stage that waited on Sentinels without its worker: continue it (``agentapi.stage_runs.resume``). Queued on
    the queue of the stage's own adapter (the discovery queue for a pipeline)."""
    from agentapi import stage_runs
    return stage_runs.resume(run_id)


@app.task(name='stage_run_drive', bind=False, queue='cve_feed_queue')
def stage_run_drive(run_id, guarded=False):
    """Keep the claim, queue and completion budgets of a waiting stage, as its blocking wait did (``agentapi.stage_runs.drive``). ``guarded``: this was the
    run's one pending delayed drive (``stage_runs._schedule_drive``); it is running now, so the next may be scheduled."""
    from agentapi import stage_runs
    if guarded:
        from django.core.cache import cache
        try:
            cache.delete(stage_runs.drive_key(run_id))
        except Exception:  # noqa: BLE001 - the key expires on its own
            pass
    return stage_runs.drive(run_id)


@app.task(name='stage_runs_tick', bind=False, queue='cve_feed_queue')
def stage_runs_tick():
    """Every minute: re-drive the stage runs a restart or a lost message left behind (``agentapi.stage_runs.tick``)."""
    from agentapi import stage_runs
    return stage_runs.tick()


BOOTSTRAP_LOCK = "cvengine:first-run-bootstrap"


SEED_BELOW = 5000  # an instance with fewer CVEs than this is offered the published seed (once a day at most)


@app.task(name="load_cve_seed", bind=False, queue="cve_feed_queue", time_limit=3600, soft_time_limit=3300)
def load_cve_seed():
    """Import the published CVE catalog (cveFeed.seed) so a new install starts with every CVE and its detection record instead of
    hydrating them one request at a time. Never fails the caller: offline, a bad checksum or a missing release is logged and the
    incremental feed carries on as before."""
    from cveFeed import activity, seed
    if not seed.seed_enabled():
        return {"skipped": "CVENGINE_CVE_SEED is off"}
    note = activity.log("feed", "Loading the published CVE catalog (all fire, smoke and ice CVEs with their detection records)", status="running")
    try:
        counts = seed.load_published_seed()
    except Exception as exc:  # noqa: BLE001 - the feed sync that follows still works without the seed
        logger.warning("could not load the published CVE seed: %s", exc)
        activity.settle(note, "failed", message="The published CVE catalog could not be loaded; the feed will build it up gradually")
        return {"loaded": False, "error": str(exc)[:200]}
    counts.pop("manifest", None)
    activity.settle(note, "done", message=f"Loaded {counts['created']} CVEs and {counts['detections']} detection records from the published catalog")
    if counts["created"]:
        from startScan.models import Subdomain
        if Subdomain.objects.exists():  # an instance with hosts needs the new CVEs checked against them
            correlate_cves.delay()
    return {"loaded": True, **counts}


def _threat_intel_never_read():
    """Whether this install has never read its threat intelligence: no source of ``cveFeed.intel.SOURCES`` and no ``feed:threat_intel``
    record (``feed_health``) has a time it was last checked. Any install that ran the hourly sync once has one, so an update or a restart
    never counts as a first start."""
    from cveFeed import feed_health, intel
    from cveFeed.models import IntelSource
    names = [*intel.SOURCES, feed_health.PREFIX + 'threat_intel']
    return not IntelSource.objects.filter(name__in=names, last_checked__isnull=False).exists()


@app.task(name="bootstrap_first_run", bind=False, queue="cve_feed_queue")
def bootstrap_first_run():
    """Once, when a brand-new install's workers come up: load the CVE feed and the threat intelligence now, instead of waiting for
    the first scheduled run (up to 30 minutes for the feed, an hour for threat intelligence), so the first dashboard already has
    CVEs, tiers and matches to show. The sync tasks go on to correlate and auto-fire by themselves. "First run" means the CVE
    table is empty, so an existing install (an update, a restart) never repeats it, and a first attempt that found no network
    simply tries again the next time a worker starts. A lock keeps several workers starting together from queuing it more than once.

    An install whose catalog was imported before its workers came up (``manage.py import_cve_seed`` during setup) has CVEs but has never
    read its threat intelligence: KEV additions, EPSS and exploit signals would wait for the first hourly run, and the dashboard's threats of
    the week would read as empty meanwhile. Such an install gets the same syncs now, threat intelligence first, without loading the seed again."""
    from celery import chain
    from django.core.cache import cache

    from cveFeed import activity
    if CVEEntry.objects.exists():
        if CVEEntry.objects.count() < SEED_BELOW and cache.add("cvengine:seed-offer", 1, timeout=24 * 3600):
            load_cve_seed.apply_async()  # an install that predates the seed and has only a few CVEs gets the catalog too
        if not _threat_intel_never_read():
            return {"skipped": "the CVE feed is already loaded"}
        if not cache.add(BOOTSTRAP_LOCK, 1, timeout=1800):
            return {"skipped": "a first-run load is already under way"}
        activity.log("feed", "First start with the CVE catalog already loaded: reading threat intelligence and the CVE feed now, "
                             "instead of waiting for the schedule")
        chain(sync_threat_intel.si(), sync_cve_now_feed.si(), backfill_cve_now_feed.si()).apply_async()
        return {"started": True, "catalog_loaded": True}
    if not cache.add(BOOTSTRAP_LOCK, 1, timeout=1800):
        return {"skipped": "a first-run load is already under way"}
    activity.log("feed", "First start: loading the CVE feed and threat intelligence now, instead of waiting for the schedule")
    chain(load_cve_seed.si(), sync_cve_now_feed.si(), sync_threat_intel.si(), backfill_cve_now_feed.si()).apply_async()
    return {"started": True}


@app.task(name="snapshot_daily_stats", bind=False, queue="cve_feed_queue")
def snapshot_daily_stats():
    """Daily: store one point-in-time snapshot per project (cveFeed.stats_history), so Settings and the dashboard can
    show trends (exposure over time, mean time-to-fix) that nothing else in the schema keeps a record of."""
    from cveFeed import stats_history
    return {'projects': stats_history.snapshot_all_projects()}


@app.task(name="evaluate_saved_searches", bind=False, queue="cve_feed_queue")
def evaluate_saved_searches():
    """Every ten minutes: run the saved searches whose time has come (cveFeed.saved_searches), alert on new matches and record
    each outcome. Bounded per run; one run at a time, so a slow run is not doubled by the next beat."""
    from django.core.cache import cache

    from cveFeed import saved_searches
    if not cache.add("cvengine:saved-searches", 1, timeout=900):
        return {"skipped": "another evaluation is running"}
    try:
        return saved_searches.evaluate_due()
    finally:
        cache.delete("cvengine:saved-searches")


@app.task(name="sync_zero_wire", bind=False, queue="cve_feed_queue", time_limit=300, soft_time_limit=240)
def sync_zero_wire():
    """Every six hours: read Cloudflare Radar's Zero Wire feed for the email reports (cveFeed.zero_wire). It fetches nothing while an App Admin has the switch
    off, and a failure is stored for the Reporting page and retried at the next run."""
    from cveFeed import zero_wire
    return zero_wire.sync()


@app.task(name="send_emergency_emails", bind=False, queue="report_queue", time_limit=900, soft_time_limit=840)
def send_emergency_emails():
    """Every minute: page the proven exposures not alerted yet (cveFeed.exposure_alerts), then send the emergency emails whose short hold has
    passed (cveFeed.emergency_email). One run at a time; each event is claimed before it is sent, so a repeated run never sends it twice."""
    from django.core.cache import cache

    from cveFeed import emergency_email
    if not cache.add("cvengine:emergency-emails", 1, timeout=900):
        return {"skipped": "another run is sending"}
    try:
        from cveFeed import exposure_alerts
        exposure_alerts.sweep()  # proven exposures that are not CVEs (an open database, a takeover, ...) become events first; never raises
        return emergency_email.send_due()
    finally:
        cache.delete("cvengine:emergency-emails")


@app.task(name="send_report_digests", bind=False, queue="report_queue", time_limit=3600, soft_time_limit=3300)
def send_report_digests():
    """Every 15 minutes: send the email reports whose time has come (cveFeed.report_digests), retry transient failures and expire sends a dead worker left
    half done. One run at a time; each report is claimed before it is sent, so a repeated run never sends a period twice."""
    from django.core.cache import cache

    from cveFeed import report_digests
    if not cache.add("cvengine:report-digests", 1, timeout=3600):
        return {"skipped": "another run is sending"}
    try:
        return report_digests.send_due()
    finally:
        cache.delete("cvengine:report-digests")


@app.task(name="send_report_test", bind=False, queue="report_queue", time_limit=1800, soft_time_limit=1700)
def send_report_test(subscription_id, user_id):
    """One test send of an email report to the person who asked (cveFeed.report_digests.send_test_by_id)."""
    from cveFeed import report_digests
    return report_digests.send_test_by_id(subscription_id, user_id)


@app.task(name="weekly_maintenance", bind=False, queue="cve_feed_queue")
def weekly_maintenance():
    """Weekly: archive the AI activity feed, AI call leases and AI usage rows past their retention to a tar.gz and delete them
    (cveFeed.maintenance). One run at a time; the outcome is a line in the activity log, failed if the archive could not be
    written, in which case nothing was deleted."""
    from django.core.cache import cache

    from cveFeed import activity, maintenance
    if not cache.add('cvengine:weekly-maintenance', 1, timeout=6 * 3600):
        return {'skipped': 'another maintenance run is in progress'}
    try:
        result = maintenance.run()
    except Exception as exc:  # noqa: BLE001 - reported, and retried next week; no row was deleted
        logger.exception('weekly maintenance failed')
        activity.log('feed', activity.diagnostic('Weekly log maintenance', f'{type(exc).__name__}: {exc}', type(exc).__name__),
                     status='failed')
        return {'error': type(exc).__name__}
    finally:
        cache.delete('cvengine:weekly-maintenance')
    try:
        from cveFeed import web_shot
        result['screenshot_files_removed'] = web_shot.sweep_orphans()  # picture files no row names (a project or target deleted with its rows)
    except Exception:  # noqa: BLE001 - housekeeping only
        logger.exception('screenshot file sweep failed')
    archived = sum(result['archived'].values())
    activity.log('feed', (f'Weekly log maintenance archived and removed {archived:,} log rows older than their retention '
                          f'({", ".join(f"{k} {v:,}" for k, v in result["archived"].items() if v)}) into '
                          f'{os.path.basename(result["archive"])}' if archived else
                          'Weekly log maintenance: no log rows were past their retention')
                 + (f'; {result["archives_removed"]} expired archive(s) deleted' if result['archives_removed'] else '')
                 + (f'; pruned {", ".join(f"{k} {v:,}" for k, v in result.get("pruned", {}).items() if v)}'
                    if any(result.get('pruned', {}).values()) else ''),
                 archived=result['archived'], deleted=result['deleted'])
    return result


@app.task(name="delete_tenant", bind=False, queue="cve_feed_queue", soft_time_limit=900, time_limit=1200)
def delete_tenant(kind, pk):
    """Delete a project or an organization an administrator deleted, in small batches (cveFeed.tenant_delete). Each run lasts a few minutes and
    queues the next one until the last row is gone; a run that is lost is queued again by reap_stuck_jobs."""
    from cveFeed import tenant_delete
    outcome = tenant_delete.run(kind, int(pk))
    if outcome == "more":
        tenant_delete.enqueue(kind, pk, countdown=5)
    return {"kind": kind, "id": pk, "outcome": outcome}


@app.task(name="prune_scan_history", bind=False, queue="cve_feed_queue")
def prune_scan_history():
    """Daily: delete the finished scans older than CVENGINE_SCAN_HISTORY_RETENTION_DAYS (180 by default, 0 keeps everything) that no longer
    back the current inventory (cveFeed.scan_retention). One run at a time, bounded in time; a large backlog is cleared over several days."""
    from django.core.cache import cache

    from cveFeed import activity, scan_retention
    if scan_retention.retention_days() is None:
        return {"skipped": "scan history retention is off"}
    if not cache.add("cvengine:scan-retention", 1, timeout=3 * 3600):
        return {"skipped": "another retention run is in progress"}
    try:
        result = scan_retention.run()
    except Exception as exc:  # noqa: BLE001 - reported, and retried tomorrow; each scan is deleted in its own transaction
        logger.exception("scan history retention failed")
        activity.log("feed", activity.diagnostic("Scan history retention", f"{type(exc).__name__}: {exc}", type(exc).__name__), status="failed")
        return {"error": type(exc).__name__}
    finally:
        cache.delete("cvengine:scan-retention")
    if result["scans"]:
        activity.log("feed", f'Scan history retention deleted {result["scans"]:,} scan(s) older than {result["days"]} days'
                     + ("" if result["complete"] else "; more are left for the next run"), deleted=result["scans"])
    return result


OS_PATH_RETRIES = 6  # tries after a daily check that found no scanner to take the survey (a Sentinel restart), before the next day's run
OS_PATH_RETRY_SECONDS = 30 * 60


@app.task(name='check_os_path', bind=False, queue='cve_feed_queue', time_limit=300, soft_time_limit=240)
def check_os_path(attempt=0):
    """Daily: measure whether the network path the built-in scanner scans from loses a scanner's malformed OS-detection probes (cveFeed.path_probe, a
    ``path_probe`` task on the built-in scanner), and keep the verdict where operating system detection reads it (cveFeed.os_detection). Two
    packets to each of at most eight hosts the scans already reach; waits for the scanner when it cannot take the work. A run that found no scanner
    to take it (the Sentinels were restarting) is tried again every half hour, up to ``OS_PATH_RETRIES`` times, instead of leaving the status on
    \"no scanner could take this work\" until the next day."""
    from datetime import timedelta
    from django.utils import timezone
    from cveFeed import os_detection, path_probe
    result = path_probe.check()
    retry = str(result.get('why') or '').startswith('no scanner could take this work') and int(attempt or 0) < OS_PATH_RETRIES
    if retry:
        result['retry_at'] = (timezone.now() + timedelta(seconds=OS_PATH_RETRY_SECONDS)).isoformat()
    stored = os_detection.record_path(result)
    if retry:
        try:
            check_os_path.apply_async(kwargs={'attempt': int(attempt or 0) + 1}, countdown=OS_PATH_RETRY_SECONDS)
        except Exception:  # noqa: BLE001 - the next daily run measures it anyway
            logger.warning('could not queue another operating system path check', exc_info=True)
    return stored


@app.task(name='generate_report', bind=True, queue='report_queue', time_limit=3600, soft_time_limit=3300)
def generate_report(self, export_id):
    """Make one queued PDF report (cveFeed.report_export, on ``report_queue``): read for the project as the user who asked, rendered in a child process,
    written under the report directory with a random name. The broker carries only the row id."""
    from cveFeed import report_export
    return report_export.execute(export_id, celery_id=self.request.id)


@app.task(name="rescore_all_hosts", bind=False, queue="cve_feed_queue")
def rescore_all_hosts(force=False):
    """Daily: recompute every host's score (the latest finished scan's hosts and the certificate watch's), per project, 500 at a
    time and at most MAX_RESCORE_HOSTS a project, least recently scored first, so "new this week" decays and CVE feed updates
    land on the score. ``force`` (a changed version-only heat cap, ``scoring.rescore_if_heat_cap_changed``) runs it even when another
    pass holds the sweep claim, and takes the claim afresh so the daily pass does not repeat it within the hour."""
    from django.db.models import F

    from cveFeed import ledger, scoring
    from cveFeed.correlation import latest_scan_q
    from dashboard.models import Project
    from startScan.models import Subdomain
    if not ledger.sweep_claim("rescore", 3600) and not force:
        return {"hosts": 0, "skipped": "another rescore is running"}
    if force:
        ledger.sweep_claim_renew("rescore", 3600)
    total = 0
    for project_id in Project.objects.values_list("id", flat=True):
        names = Subdomain.objects.filter(target_domain__project_id=project_id).filter(latest_scan_q()).order_by(
            F("scored_at").asc(nulls_first=True), "id").values_list("name", flat=True)[:scoring.MAX_RESCORE_HOSTS]
        try:
            total += scoring.rescore_hosts(project_id, list(dict.fromkeys(names)))
        except Exception:  # noqa: BLE001 - one project failing must not stop the others
            logger.exception("rescore failed for project %s", project_id)
    return {"hosts": total}


@app.task(name="expire_source_tokens", bind=False, queue="report_queue", time_limit=300, soft_time_limit=240)
def expire_source_tokens():
    """Every 15 minutes: delete the stored credential of every connected source whose expiry has passed (cveFeed.sources.expire_due; a read
    of a credential deletes an expired one too, so none is ever handed out between two runs), then hand each source that is due to a Sentinel
    (cveFeed.source_scan.sweep: a scan a person asked for, or one whose last scan is older than its TTL)."""
    from cveFeed import source_scan, sources
    return {"deleted": sources.expire_due(), "queued": source_scan.sweep()}
