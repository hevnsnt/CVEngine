"""Second review: the first days of the AI after the update, for a project of the measured shape at a quarter of its size, with a fake provider and fake scanners.

The caps are those the measured server must have had (its calls a day, PLAN.md), at a quarter: triage 2,000, plans 1,000, records 2,200, finding reviews 1,700, host
reviews 500. Every ten minutes: the validation sweep and its requests, the container (up to 60 jobs and 10 finding reviews), the host review sweep; the triage sweep once an
hour, the record author twice, the hourly line once. The clock is moved, nothing sleeps."""
import json
from collections import Counter
from datetime import timedelta, timezone as dt_timezone
from unittest import mock

from django.core.cache import cache
from django.utils import timezone

from cveFeed import ai_jobs, ai_outcomes, detection_author, host_review, hot_validation, proof, reviewer, tasks, templategen, triage, validation
from cveFeed.models import AgentActivity, AIJob, AIPriceRate, AIUsage, CVEEntry, CVEMatch, FindingReview, OnDemandValidation, ReviewerSettings, Triage
from tests import ai_queue
from tests.test_cve_guidance import answer as record_answer
from tests.test_proof_path import exchange
from tests.zz_measured_server import Shape
from tests.test_triage import reply

DAYS, TICK = 3, 10
REAL_NOW = timezone.now


class Clock:
    def __init__(self):
        self.at = (timezone.now() + timedelta(days=1)).astimezone(dt_timezone.utc).replace(hour=0, minute=1, second=0, microsecond=0)

    def __call__(self):
        self.at += timedelta(milliseconds=1)
        return self.at


class FirstDay(Shape):
    SCALE, DAYS = 0.25, DAYS

    def configure(self):
        ai_queue.configure('anthropic', plan_daily_total=self.n(1000), plan_daily_per_project=self.n(1000), cve_guidance_daily=self.n(2200))
        ReviewerSettings.objects.update_or_create(pk=ReviewerSettings.current().pk, defaults={
            'enabled': True, 'auto_close': True, 'host_review_enabled': True, 'host_review_auto_close': True, 'review_daily_max': self.n(1700), 'host_review_daily_max': self.n(500)})
        AIPriceRate.objects.create(provider='anthropic', model='m', input_per_million_usd=3, output_per_million_usd=15, source_url='https://example.com', as_of='2026-01-01')

    def text_for(self, job, row):
        context = row.context or {}
        if row.kind == 'triage':
            return reply('needs_validation')
        if row.kind == 'validation_plan':
            return json.dumps({'check_kinds': sorted(set(context.get('checks') or [])), 'generate_template': False, 'reason': 'These checks read the version and the flaw.'})
        if row.kind == 'cve_detection':
            return json.dumps({'schema': 'precond-rule-v1', 'requires': []}) if context.get('precond') else record_answer()
        if row.kind == 'host_review':
            refs = row.packet['schema']['properties']['findings']['items']['properties']['ref']['enum']
            return json.dumps({'findings': [{'ref': r, 'verdict': 'true_open', 'confidence': 'medium', 'reason_code': 'plausible_exposure', 'same_as': '',
                                             'note': 'Nothing in the evidence rules it out.'} for r in refs],
                               'next_step': {'action': 'none', 'target': '', 'reason_code': 'nothing_to_do', 'note': ''}, 'host_note': 'Read together, nothing stands out.'})
        return 'no'

    def container(self):
        for _ in range(3):
            batch = ai_jobs.next_jobs(20)
            for job in batch:
                row = AIJob.objects.get(pk=job['id'])
                kind = 'precondition' if (row.context or {}).get('precond') else row.kind
                self.calls.append((self.now.at, kind, row.priority))
                if row.attempt > 1:
                    self.repairs[kind] += 1
                ai_jobs.submit(job['id'], {'lease': job['lease'], 'provider': 'anthropic', 'model': 'm', 'text': self.text_for(job, row),
                                           'calls': [{'status': 'succeeded', 'model': 'm', 'input_tokens': 3000, 'output_tokens': 300}]})
                ai_jobs.apply(job['id'])
            if not batch:
                break
        for packet in reviewer.next_packets(10):
            row = Triage.objects.select_related('match__cve_entry').get(pk=int(packet['ref'][1:]))
            urgent = bool(row.match_id and row.match.cve_entry.kev)
            self.calls.append((self.now.at, 'finding_review', 0 if urgent else 5))
            reviewer.apply_verdict(packet['ref'], {'review_key': packet['review_key'], 'verdict': 'true_open', 'confidence': 'medium', 'reason_code': 'plausible_exposure',
                                                   'note': 'Nothing in the evidence rules it out.', 'model': 'm'})
            reviewer.record_usage({'stage': 'finding_review', 'provider': 'anthropic', 'model': 'm', 'status': 'succeeded', 'ref': packet['ref'], 'input_tokens': 3000,
                                   'output_tokens': 300})

    def scanners(self):
        """The flaw answers on one host in ten of one KEV CVE; one hidden version in three is read now; a stated version is read again as it was."""
        proven = self.kev[0].cve_id

        def nmap(check):
            n = int(check['params']['ip'].split('.')[2]) * 250 + int(check['params']['ip'].split('.')[3])
            port = self.ports.get(check['params']['ip'], '')
            version = port or (f'1.{27 if n % 6 else 20}.1' if n % 3 == 0 else '')
            return {'status': 'observed', 'summary': f'nmap reports nginx {version}'.strip() + ' (method probed)', 'output_excerpt': 'nginx', 'observed': {'product': 'nginx', 'version': version}}

        def template(path, hosts, **kw):
            hit = int(hosts[0].split('.')[0][1:]) % 10 == 0
            return [{'host': hosts[0], 'vulnerable': hit, 'template_evidence': templategen.BEHAVIOR_EVIDENCE, 'evidence': templategen.BEHAVIOR_EVIDENCE,
                     **({'hit': {**exchange(hosts[0]), 'template-id': 'lab-check'}} if hit else {})}]
        real = validation.resolve_template
        silent = {'status': 'no_match', 'summary': 'the page names no version', 'output_excerpt': ''}
        return [mock.patch.dict(validation.RUNNERS, {'nmap_sv': nmap, 'fact_probe': lambda c: dict(silent), 'http_head': lambda c: dict(silent), 'script_read': lambda c: dict(silent)}),
                mock.patch.object(templategen, '_test_chunk', side_effect=template), mock.patch.object(templategen, 'with_evidence', side_effect=lambda path, rows: rows),
                mock.patch.object(validation, 'resolve_template', side_effect=lambda cve_id: ('/rs2/lab-check.yaml', '') if cve_id == proven else real(cve_id)),
                mock.patch('cveFeed.validation_gate.scanner_ready', return_value=True), mock.patch('targetApp.target_types.is_scannable_ip', return_value=True),
                mock.patch('targetApp.target_types.scannable_hosts', side_effect=lambda hosts, project=None: list(hosts)), mock.patch('cveFeed.notify._send', return_value=False),
                mock.patch('cveFeed.tasks.validate_match_on_demand.apply_async'), mock.patch('cveFeed.tasks.automatic_validate_finding.apply_async'),
                mock.patch('cveFeed.tasks.triage_pending.delay'), mock.patch('cveFeed.tasks.apply_ai_job.apply_async'), mock.patch('cveFeed.tasks.apply_fp_rules.delay')]

    def facets(self, **where):
        rows = CVEMatch.objects.filter(remediation_status='open', **where).annotate(f=proof.facet_expr()).values_list('f', flat=True)
        return dict(Counter(rows))

    def model_clock(self):
        """A model field with ``default=timezone.now`` holds the real function: the moved clock is put there too, or every daily cap counts from the wrong day."""
        from django.apps import apps

        def put(field, value):
            field.default = value
            field.__dict__.pop('_get_default', None)
        for model in apps.get_models(include_auto_created=True):
            for field in model._meta.concrete_fields:
                if field.default is REAL_NOW:
                    put(field, self.now)
                    self.addCleanup(put, field, REAL_NOW)

    def kev_states(self):
        kev = CVEMatch.objects.filter(cve_entry__kev=True, remediation_status='open').select_related('cve_entry', 'subdomain__target_domain', 'triage')
        said = Counter()
        for m in kev:
            state = proof.decide(m, getattr(m, 'triage', None), proof.LIGHT)
            said[(state['state'], (state['fact'] or {}).get('key', ''))] += 1
        return dict(said), 'never validated', kev.filter(triage__validated_at__isnull=True).count()

    def test_three_days(self):
        self.configure()
        self.calls, self.repairs, self.now = [], Counter(), Clock()
        start = self.now.at
        cache.clear()
        self.ports = {ip: v for ip, v in CVEMatch.objects.exclude(matched_version='').values_list('evidence__ip', 'matched_version')}
        print('RS2-DAY seeded', {'hosts': len(self.subs), 'open': self.facets(), 'kev': self.facets(cve_entry__kev=True), 'pending': Triage.objects.filter(status='pending').count()}, flush=True)
        patches = [*self.scanners(), mock.patch('django.utils.timezone.now', side_effect=self.now),
                   mock.patch.object(triage, 'cap', side_effect=lambda name: {'TRIAGE_MAX_PER_PROJECT_DAY': self.n(2000), 'TRIAGE_MAX_PER_DAY': self.n(2000), 'TRIAGE_MAX_PER_RUN': self.n(400)}[name])]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.model_clock()
        failures, validations = Counter(), Counter()
        for tick in range(self.DAYS * 24 * 60 // TICK):
            if tick % 36 == 0:
                print('RS2-TICK', tick, len(self.calls), dict(Counter(c[1] for c in self.calls)), flush=True)
            if tick % 144 == 0:
                print('RS2-DAY state at the start of day', tick // 144 + 1, {'open': self.facets(), 'kev': self.kev_states(),
                                                                          'triage': dict(Counter(Triage.objects.values_list('status', flat=True)))}, flush=True)
            self.now.at = start + timedelta(minutes=tick * TICK)
            minute = self.now.at.minute // 10
            if tick and self.now.at.hour == 0 and minute == 0:  # the daily feed sync writes every matched CVE again, with the same words
                for cve in CVEEntry.objects.filter(pk__in=[c.pk for c in (*self.kev, *self.other)]):
                    cve.save()
            sweep = hot_validation.sweep()
            validations['proof'] += sweep['proof']
            for pk in list(OnDemandValidation.objects.filter(status='queued').order_by('priority', 'pk').values_list('pk', flat=True)[:20]):
                out = tasks.validate_match_on_demand(pk)
                if 'error' in out:
                    failures[str(out['error'])[:80] + str(out.get('diagnostic', {}).get('category', ''))] += 1
            if minute == 4:
                triage.sweep(self.project.pk)
            if minute in (1, 4):
                detection_author.author_pending(ai=True)
            host_review.sweep()
            self.container()
            if minute == 5:
                ai_outcomes.hourly()
        print('RS2-DAY task errors', dict(failures), 'repairs', dict(self.repairs), flush=True)
        for day in range(self.DAYS):
            mine = [c for c in self.calls if start + timedelta(days=day) <= c[0] < start + timedelta(days=day + 1)]
            kinds = Counter(k for _t, k, _p in mine)
            top = Counter(k for _t, k, p in mine if p <= 1)
            print(f'RS2-DAY {day + 1}: calls {len(mine)} {dict(kinds)}; undecided KEV or exploited {sum(top.values())} {dict(top)}', flush=True)
        first = {}
        for at, kind, priority in self.calls:
            first.setdefault((kind, priority), int((at - start).total_seconds() // 60))
        print('RS2-DAY first minute of each', sorted(((m, k, p) for (k, p), m in first.items())), flush=True)
        last_top = max((c[0] for c in self.calls if c[2] <= 1 and c[0] < start + timedelta(days=1)), default=start)
        print('RS2-DAY last urgent call of day 1 at minute', int((last_top - start).total_seconds() // 60), flush=True)
        print('RS2-DAY end', {'open': self.facets(), 'kev': self.facets(cve_entry__kev=True), 'triage': dict(Counter(Triage.objects.values_list('status', flat=True)))}, flush=True)
        print('RS2-DAY kev decided', self.kev_states(), flush=True)
        day1 = AgentActivity.objects.filter(created_at__gte=start, created_at__lt=start + timedelta(days=1))
        day3 = AgentActivity.objects.filter(created_at__gte=start + timedelta(days=2))
        for label, rows in (('day 1', day1), ('day 3', day3)):
            print(f'RS2-FEED {label} rows', rows.count(), dict(Counter(rows.values_list('kind', 'status'))), flush=True)
        for text in list(day1.filter(message__startswith='Last hour').order_by('id').values_list('message', flat=True))[:3]:
            print('RS2-FEED line', text, flush=True)
        import re
        print('RS2-FEED day 1 most', Counter(re.sub(r'h\d+\.example\.com|CVE-[\d-]+|#?\d[\d,.]*', '*', m)[:120] for m in day1.values_list('message', flat=True)).most_common(12), flush=True)
        numbers = ai_outcomes.effectiveness(self.project.pk)['periods'][-1]
        ledger = AIUsage.objects.filter(project=self.project).count()
        print('RS2-NUM', {k: numbers[k] for k in ('calls', 'usd', 'proven', 'ruled_out', 'decisions', 'calls_per_decision', 'usd_per_decision')}, 'ledger', ledger,
              'reviews', FindingReview.objects.filter(host_review__isnull=True).count(), flush=True)
        quiet = [c for c in self.calls if c[0] >= start + timedelta(days=2) and c[1] != 'cve_detection']
        self.assertEqual(numbers['calls'], ledger)
        self.assertLess(len(quiet), len([c for c in self.calls if c[0] < start + timedelta(days=1)]) / 5, Counter(c[1] for c in quiet))
