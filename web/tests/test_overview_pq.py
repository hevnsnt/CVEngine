"""The Overview's Post-quantum readiness row (cveFeed.crypto_readiness.overview, served as ``pq_readiness`` by GET /cve/api/overview and drawn by
static/cve/overview.js in the Health group). The readings are the recorded handshakes of tests/test_crypto_readiness.py.

What it must hold: one count per state, adding up to the internet-facing TLS terminators; the hosts of each state with what was measured and when, broken
today first and classical only next; the project's own hosts only; one sentence when nothing is measured, naming older Sentinels only when the data shows
them; and no figure anywhere else on the Overview moves because of it (the planning finding is outside every actionable count)."""
import json
import random
from unittest import mock

from django.core.cache import cache
from django.test import Client, SimpleTestCase
from django.utils import timezone

from agentapi.auth import create_token
from agentapi.models import Agent, SentinelTask
from cveFeed import counts, crypto_readiness as cr, overview, situations, tls_audit
from cveFeed.models import HygieneFinding
from targetApp.models import Domain
from tests.test_crypto_readiness import TESTSSL, Base, group, handshake, single

STATES = ('ready', 'supported', 'classical', 'broken', 'not_measured')


class RowBase(Base):
    def setUp(self):
        super().setUp()
        cache.clear()

    def row(self):
        return cr.overview([self.project.pk])

    def all_states(self):
        """One internet-facing terminator in each state, and one internal one that is not part of the row."""
        self.audit('pq.example.com', 'hybrid', ip='203.0.113.21')                    # ready
        self.audit('pref.example.com', 'pref', ip='203.0.113.22', sentinel=False)    # supported: no handshake, hybrid group found
        self.audit('www.example.com', 'classic', ip='203.0.113.23')                  # classical
        self.audit('old.example.com', 'weak', ip='203.0.113.24')                     # broken today
        self.audit('new.example.com', 'classic', ip='203.0.113.25', sentinel=False)  # not measured
        self.audit('intra.example.com', 'classic', ip='10.1.2.3')                    # internal: never in the row
        cr.refresh_findings(self.project.pk)


class StateTests(RowBase):
    def test_each_state_is_counted_and_the_counts_add_up_to_the_terminators(self):
        self.all_states()
        r = self.row()
        self.assertEqual(r['counts'], {s: 1 for s in STATES})
        self.assertEqual(sum(r['counts'].values()), r['total'])
        self.assertEqual(r['total'], 5)  # the internal terminator is left out: harvest now, decrypt later needs internet traffic
        self.assertEqual(r['measured'], 4)
        self.assertEqual(r['sentence'], '5 internet-facing TLS terminators: 1 post-quantum ready, 1 hybrid supported, 1 classical only, 1 broken today, '
                                        '1 not measured.')
        self.assertEqual(r['empty'], '')
        json.dumps(r)  # shared through the Overview's cache: plain JSON

    def test_broken_today_comes_first_then_classical_only(self):
        self.all_states()
        groups = self.row()['groups']
        self.assertEqual([g['state'] for g in groups], ['broken', 'classical', 'supported', 'ready', 'not_measured'])
        self.assertEqual([g['n'] for g in groups], [1, 1, 1, 1, 1])
        self.assertTrue(all(g['label'] and g['help'] for g in groups))

    def test_each_host_says_its_port_what_was_measured_and_when(self):
        self.all_states()
        by = {g['state']: g['rows'][0] for g in self.row()['groups']}
        self.assertEqual(by['ready']['host'], 'pq.example.com:443 (203.0.113.21)')
        self.assertEqual((by['ready']['port'], by['ready']['service']), (443, 'TLS'))
        self.assertEqual(by['ready']['measured'], 'The server selected X25519MLKEM768 when a client offered X25519MLKEM768 first')
        self.assertEqual(by['classical']['measured'], 'The server selected X25519 when a client offered X25519MLKEM768 first')
        self.assertTrue(by['broken']['measured'].startswith('Offers TLS 1.0'), by['broken']['measured'])
        for state, row in by.items():
            self.assertTrue(row['measured_at'] and row['measured_at'][:4].isdigit(), state)

    def test_broken_today_links_to_its_own_finding_and_classical_to_the_planning_one(self):
        self.all_states()
        by = {g['state']: g['rows'][0] for g in self.row()['groups']}
        broken_id = int(by['broken']['href'].rsplit('-', 1)[1])
        broken = HygieneFinding.objects.get(pk=broken_id)
        self.assertIn(broken.check_name, cr.BROKEN_CHECKS)  # a real finding, already counted with the others
        self.assertEqual(by['broken']['href'], f'/cve/cr-p/vulns/#hygiene-{broken_id}')
        planning = HygieneFinding.objects.get(domain__project=self.project, check_name=cr.CHECK, status='open')
        self.assertEqual(by['classical']['href'], f'/cve/cr-p/vulns/#hygiene-{planning.pk}')
        self.assertEqual(by['ready']['href'], '')

    def test_a_long_list_stops_at_ten_with_a_link_to_the_rest(self):
        rows = group([single(f'n{i:02}.example.com', ip=f'203.0.113.{100 + i}', project_id=self.project.pk) for i in range(13)])
        r = cr.overview([self.project.pk], rows=rows)
        g = r['groups'][0]
        self.assertEqual((g['state'], g['n'], len(g['rows']), g['more']), ('classical', 13, cr.OVERVIEW_ROWS, 3))
        self.assertEqual(g['more_href'], '/cve/cr-p/crypto/?state=classical')
        self.assertEqual(r['page_href'], '/cve/cr-p/crypto/')

    def test_why_it_matters_and_the_docs_link(self):
        r = self.row()
        self.assertEqual(r['why'], cr.WHY)
        self.assertEqual(r['docs_url'], 'https://github.com/hevnsnt/CVEngine/blob/HEAD/docs/CRYPTO-READINESS.md')


class SumTests(SimpleTestCase):
    def test_the_counts_always_add_up_to_the_internet_facing_tls_terminators(self):
        rng = random.Random(20261206)
        kex = ('ready', 'supported', 'classical', 'not_measured')
        for _ in range(40):
            singles = []
            for i in range(rng.randint(0, 30)):
                state = rng.choice(kex)
                singles.append(single(f'h{i}.example.com', ip=rng.choice(('203.0.113.', '10.0.0.')) + str(i), port=rng.choice((443, 8443)),
                                      service=rng.choice(('tls', 'tls', 'ssh')), kex_state=state, group='X25519MLKEM768' if state == 'ready' else 'X25519',
                                      broken=['offers TLS 1.0'] if rng.random() < 0.2 else []))
            rows = group(singles)
            with mock.patch.object(cr, 'older_sentinels', return_value=0), \
                    mock.patch('cveFeed.models.HygieneFinding.objects') as hf:
                hf.filter.return_value.values_list.return_value = []
                r = cr.overview([1], rows=rows, slugs={1: 'acme'})
            wanted = [g for g in rows if g['service'] == 'tls' and g['internet']]
            self.assertEqual(r['total'], len(wanted))
            self.assertEqual(sum(r['counts'].values()), r['total'])
            self.assertEqual(sum(g['n'] for g in r['groups']), r['total'])
            self.assertEqual(r['measured'], r['total'] - r['counts']['not_measured'])

    def test_the_handshake_contract_is_one_the_server_knows(self):
        from agentapi import sentinel_contract
        self.assertLessEqual(cr.KEX_CONTRACT, sentinel_contract.version())

    def test_the_dates_in_why_it_matters_are_quoted_from_the_docs(self):
        import os
        doc = open(os.path.join(os.path.dirname(__file__), '..', '..', 'docs', 'CRYPTO-READINESS.md'), encoding='utf-8').read()
        for quoted in ('December 31, 2030', 'after 2030', 'after 2035', 'Executive Order 14412', 'NIST IR 8547'):
            self.assertIn(quoted, doc)
        for quoted in ('December 31, 2030', 'after 2030', 'after 2035', 'NIST IR 8547', 'EO 14412'):
            self.assertIn(quoted, cr.WHY)


class EmptyTests(RowBase):
    def sentinel(self, contract):
        token, _ = create_token(self.member, f'pq-sentinel-{contract}')
        agent = Agent.objects.create(token=token, name=f'pq-{contract}', kind='scanner', status='active',
                                     info={} if contract is None else {'contract_version': contract})
        SentinelTask.objects.create(project=self.project, kind='testssl', status='done', agent=agent, finished_at=timezone.now())
        return agent

    def test_nothing_audited_says_not_measured_yet_in_one_sentence(self):
        r = self.row()
        self.assertEqual((r['total'], r['groups'], r['sentence']), (0, [], ''))
        self.assertEqual(r['empty'], 'Not measured yet, because no TLS audit in the last 45 days has measured the key exchange of a host here.')
        self.assertNotIn('update', r['empty'].lower())

    def test_only_older_sentinels_say_update_your_sentinels(self):
        self.sentinel(14)
        self.audit('www.example.com', 'classic', sentinel=False)
        r = self.row()
        self.assertEqual((r['total'], r['measured'], r['older_sentinels']), (1, 0, 1))
        self.assertIn('update your Sentinels', r['empty'])

    def test_a_current_sentinel_never_says_update(self):
        self.sentinel(cr.KEX_CONTRACT)
        self.audit('www.example.com', 'classic', sentinel=False)
        r = self.row()
        self.assertEqual(r['older_sentinels'], 0)
        self.assertTrue(r['empty'].startswith('Not measured yet'))

    def test_a_sentinel_that_never_said_its_contract_is_older(self):
        self.sentinel(None)
        self.assertEqual(cr.older_sentinels([self.project.pk]), 1)

    def test_another_projects_old_sentinel_is_not_this_projects_reason(self):
        token, _ = create_token(self.outsider, 'pq-other')
        agent = Agent.objects.create(token=token, name='pq-other', kind='scanner', status='active', info={'contract_version': 9})
        SentinelTask.objects.create(project=self.other, kind='testssl', status='done', agent=agent, finished_at=timezone.now())
        self.assertEqual(cr.older_sentinels([self.project.pk]), 0)

    def test_some_measured_and_some_not_names_the_older_sentinels_in_a_note(self):
        self.sentinel(14)
        self.audit('www.example.com', 'classic')
        self.audit('new.example.com', 'classic', ip='203.0.113.80', sentinel=False)
        r = self.row()
        self.assertEqual(r['empty'], '')
        self.assertIn('older than the key exchange probe', r['note'])


class TenancyTests(RowBase):
    def other_audit(self, host, server):
        domain = Domain.objects.create(name='other.test', project=self.other, insert_date=timezone.now())
        items = TESTSSL[server]
        result = tls_audit.evaluate(items, f'{host}:443')
        tls_audit.record_observations(self.other.pk, domain.pk, host, 443, result, '203.0.113.99', items=items, key_exchange=handshake(server))
        tls_audit.store(domain, host, 443, result, f'{host}:443')

    def get(self, user, project):
        c = Client()
        c.force_login(user)
        r = c.get('/cve/api/overview', {'project': project})
        self.assertEqual(r.status_code, 200, r.content)
        return r.json()['pq_readiness']

    def test_another_projects_hosts_are_never_shown(self):
        self.audit('www.example.com', 'classic')
        self.other_audit('secret.other.test', 'weak')
        for project in (self.project.slug, '_all'):
            cache.clear()
            pq = self.get(self.member, project)
            text = json.dumps(pq)
            self.assertIn('www.example.com', text)
            self.assertNotIn('secret.other.test', text)
            self.assertEqual(pq['total'], 1)
        cache.clear()
        theirs = self.get(self.outsider, '_all')
        self.assertNotIn('www.example.com', json.dumps(theirs))
        self.assertEqual(theirs['counts']['broken'], 1)


class NotAnActionableCounterTests(RowBase):
    """The row is a planning view. It must not move Needs you now, Fix first, the tiles, the status sentence or the hygiene counts."""

    NOW = timezone.now()

    def front(self):
        cache.clear()
        b = overview.build([self.project.pk], live={'hosts': 0, 'exposed_hosts': 0}, now=self.NOW)
        return {k: b[k] for k in ('status', 'fix_first', 'kpis', 'what_changed')}

    def figures(self):
        qs = HygieneFinding.objects.filter(domain__project=self.project)
        groups, _hosts = situations.ranked([self.project.pk])
        return {'hygiene_actionable': counts.actionable_hygiene(qs).count(), 'needs': overview.host_counts(groups)['needs'],
                'situations': len(groups)}

    def test_filing_the_planning_findings_changes_no_other_figure(self):
        for i in range(6):
            self.audit(f'n{i}.example.com', 'classic', ip=f'203.0.113.{40 + i}')
        before, figures = self.front(), self.figures()
        cr.refresh_findings(self.project.pk)
        self.assertEqual(HygieneFinding.objects.filter(check_name=cr.CHECK, status='open').count(), 6)
        self.assertEqual(self.front(), before)
        self.assertEqual(self.figures(), figures)
        self.assertNotIn(cr.CHECK, json.dumps(before))
        self.assertEqual(cr.overview([self.project.pk])['counts']['classical'], 6)

    def test_whatever_the_row_says_the_rest_of_the_overview_is_the_same(self):
        self.audit('www.example.com', 'classic')
        cr.refresh_findings(self.project.pk)
        plain = self.front()
        loud = {'total': 999, 'measured': 999, 'counts': {s: 999 for s in STATES}, 'groups': [], 'empty': '', 'note': ''}
        with mock.patch.object(cr, 'overview', return_value=loud):
            cache.clear()
            built = overview.build([self.project.pk], live={'hosts': 0, 'exposed_hosts': 0}, now=self.NOW)
        self.assertEqual(built['pq_readiness'], loud)
        self.assertEqual({k: built[k] for k in plain}, plain)

    def test_a_failure_of_the_row_never_fails_the_overview(self):
        with mock.patch.object(cr, 'overview', side_effect=RuntimeError('boom')):
            cache.clear()
            built = overview.build([self.project.pk], live={'hosts': 0, 'exposed_hosts': 0})
        self.assertIsNone(built['pq_readiness'])
        self.assertIn('fix_first', built)
