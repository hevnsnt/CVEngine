"""Final review, part 1 (d08ecff2). Every test states the rule; a failing one is a defect. No scanner is run and nothing is sent."""
import hashlib
import os
import re
from pathlib import Path
from unittest import mock

from django.contrib.auth.models import User
from django.db import IntegrityError, connection, transaction
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from agentapi import sentinel_broker, sentinel_stream
from agentapi.auth import create_token
from agentapi.models import Agent, ScannerWork, SentinelTask
from cveFeed import held_templates, route_auth, safe_tools, secret_rules, service_intel, templategen, tls_audit, validation, web_shot
from cveFeed.models import AIUsage, FindingDecision
from startScan.models import IpAddress, Port, ScanHistory, Subdomain, Vulnerability
from tests.test_proof_path import Base
from tests.test_safe_tools import Shipped

ROOT = Path(__file__).resolve().parents[2]
TEXTS = ROOT / 'fa_nt'


class TemplateTests(Shipped, TestCase):
    def test_a1_the_couchdb_check_that_signs_in_with_the_default_cookie_and_connects_to_9100_is_held(self):
        with mock.patch('agentapi.ai_checks.builtin_in_use', return_value=True):  # every install as shipped has the built-in scanner
            path, why = validation.resolve_template('CVE-2022-24706')
            checks, _notes = validation.plan_checks({'kind': 'cve_match', 'host': 'db.example.com', 'cve_id': 'CVE-2022-24706', 'project_id': 1}, 'sig', (path, why))
            print('FA a1 planned', [(c['kind'], c['target']) for c in checks])
        print('FA a1', repr(path), repr(why), templategen.installed_relative(path) if path else '')
        self.assertEqual(path, '')

    def test_a2_templates_whose_own_verdict_says_they_try_a_sign_in_are_held(self):
        runs = [p for p, v in held_templates.judgments().items() if 'tries a sign-in' in v['why'] and not held_templates.held(p)]
        print('FA a2', runs)
        self.assertEqual(runs, [])

    def test_a3_the_same_request_has_the_same_verdict(self):
        """Every running installed template whose address holds a request the gate for written checks refuses."""
        out = []
        for path in held_templates.template_index_paths() if hasattr(held_templates, 'template_index_paths') else _index():
            if held_templates.held(path) or not path.startswith('http/') or not (TEXTS / path).exists():
                continue
            text = (TEXTS / path).read_text(errors='replace')
            try:
                addresses, _whole = held_templates._addresses(text)
            except Exception:  # noqa: BLE001
                continue
            sent = held_templates._plain('\n'.join(addresses))
            out += [(path, part, other) for part, other in held_templates._REQUESTS if part in sent and other != path]
        for row in out:
            print('FA a3', row)
        self.assertEqual(out, [])

    def test_a4_langflow_auto_login(self):
        self.assertTrue(held_templates.held('http/cves/2026/CVE-2026-9198.yaml'))  # control
        self.assertTrue(held_templates.held('http/cves/2026/CVE-2026-9103.yaml'))

    def test_a5_what_the_settings_page_says_about_default_logins(self):
        runs = [p for p in _index() if 'default-logins/' in p and not held_templates.held(p)]
        page = (ROOT / 'web/static/cve/settings.js').read_text()
        print('FA a5 default-logins that run as shipped:', len(runs))
        self.assertFalse(not runs and 'The ones that only read a page with the password run.' in page)


def _index():
    from cvengine_scanner import template_index
    return list(template_index.load()['templates'])


class PortTests(Shipped, Base):
    def test_b1_default_discovery_cannot_send_http_or_tls_to_a_port_shodan_lists(self):
        """bbot 3.1.1: shodan_idb emits OPEN_TCP_PORT for every port InternetDB lists; the module http asks http:// and https:// on each (http.py, make_url_metadata)."""
        target = sentinel_stream.bbot_target(self.domain, 'standard', 3600)
        print('FA b1', target['presets'], target['modules'], target['exclude_modules'])
        self.assertTrue({'shodan_idb', 'http'} & set(target['exclude_modules']) or any('port' in k for k in target))

    def stored(self, number, **kw):
        sub = self.host('plc.example.com', '1.0', '192.0.2.10')
        ip = sub.ip_addresses.first()
        ip.ports.all().delete()
        ip.ports.add(Port.objects.create(**{'number': number, 'protocol': 'tcp', 'state': 'open', **kw}))
        return Subdomain.objects.prefetch_related('ip_addresses__ports').get(pk=sub.pk), ip

    def test_b2_no_web_read_of_an_industrial_port(self):
        sub, _ip = self.stored(20000, service_name='http', product='MiniServ', version='1.0')  # as 1.5.6.1 stored it
        self.assertTrue(safe_tools.syn_only(20000))
        print('FA b2 route/probe bases', route_auth.web_bases(sub), 'screenshots', web_shot.web_targets(sub))
        self.assertEqual(route_auth.web_bases(sub), [])
        self.assertEqual(web_shot.web_targets(sub), [])

    def test_b3_no_tls_audit_of_an_industrial_port(self):
        port = Port(number=44818, service_name='ssl/unknown', protocol='tcp', state='open')
        print('FA b3', tls_audit.tls_ports({44818: port}))
        self.assertEqual(tls_audit.tls_ports({44818: port}), [])

    def test_b4_an_old_script_answer_is_not_filed_as_seen_again(self):
        sub, ip = self.stored(102, service_name='iso-tsap', extra={'scripts': {'s7-info': 'Module: 6ES7 315-2EH14-0AB0\n  Version: 3.2.6\n  System Name: SIMATIC 300'}})
        service_intel.record_service_findings(self.scan)
        first = Vulnerability.objects.filter(source='nmap').first()
        print('FA b4', first and (first.template_id, first.severity, first.open_status))
        self.assertIsNotNone(first)  # control: the fixture gives a finding
        long_ago = timezone.now() - timezone.timedelta(days=60)
        Vulnerability.objects.filter(pk=first.pk).update(last_seen_date=long_ago) if hasattr(first, 'last_seen_date') else None
        later = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=timezone.now(), scan_status=2)
        copy = Subdomain.objects.create(name=sub.name, target_domain=self.domain, scan_history=later, discovered_date=timezone.now())
        copy.ip_addresses.add(ip)
        service_intel.record_service_findings(later)  # nothing was asked on 102 since the update
        row = Vulnerability.objects.filter(source='nmap').order_by('-id').first()
        seen = {f.name: getattr(row, f.name) for f in row._meta.concrete_fields if 'seen' in f.name or 'date' in f.name}
        print('FA b4 after a scan that asked nothing:', row.scan_history_id == later.pk, seen)


class SentinelTests(Shipped, Base):
    def sentinel(self, contract, features=(), kinds=('nmap', 'wpscan', 'ssh_probe', 'openvas', 'nmap_udp')):
        boss = User.objects.create_superuser(f'o{contract}{len(features)}', 'o@example.test', 'x')
        token, _raw = create_token(boss, f't{contract}{len(features)}')
        return Agent.objects.create(token=token, name=f's{contract}', kind='scanner', status='active', scope={'orgs': [], 'projects': [self.project.slug], 'hosts': []},
                                    capabilities=list(kinds), last_seen=timezone.now(), info={'features': ['credential_filter', *features], 'contract_version': contract})

    def test_c1_the_card_of_a_pr_166_build_says_that_its_nmap_probes_controllers(self):
        old = sentinel_broker.kind_report(self.sentinel(15))
        build = sentinel_broker.kind_report(self.sentinel(16))
        self.assertEqual(old['nmap']['note'], safe_tools.NMAP_NOTE)  # control
        self.assertEqual(build['wpscan']['state'], 'outdated')       # control: the risky work is kept from it
        print('FA c1', build['nmap'])
        self.assertEqual(build['nmap']['note'], safe_tools.NMAP_NOTE)


class SecretsTests(Shipped, Base):
    def test_d1_a_secrets_task_of_the_version_before_with_own_rules_still_names_the_rules_the_server_sends(self):
        text = "rules:\n- name: Own\n  id: custom.own\n  pattern: 'own_[a-z]{20}'\n"
        row = secret_rules.current()
        row.rules_yaml = text
        row.save()
        queued = hashlib.sha256(text.encode()).hexdigest()  # what 1.5.6.1 put into rules_bundle_sha256
        print('FA d1', queued[:12], secret_rules.bundle()[1][:12])
        self.assertEqual(queued, secret_rules.bundle()[1])


class RollbackTests(Base):
    """docs/UPGRADE.md: "A rollback needs no migration undone: older code ignores the new tables". 1.5.6.1 does not know the new foreign keys, so its deletes leave the
    rows behind and the database refuses them. The SQL is what Django sends for ``SentinelTask._base_manager.filter(pk__in=ids).delete()`` (v1.5.6.1 sentinel_broker.py:2196)
    once the relations of 1.5.6.1 are cleared."""

    def test_e1_the_weekly_cleanup_of_1561_can_delete_an_old_task(self):
        task = SentinelTask.objects.create(project=self.project, kind='nmap', target={}, status='done', finished_at=timezone.now())
        ScannerWork.objects.create(key='o1|nmap|x|192.0.2.1', kind='nmap', unit='192.0.2.1', task=task, finished_at=timezone.now())
        self.old_delete('agentapi_sentineltask', task.pk)

    def test_e2_1561_can_delete_a_project(self):
        from dashboard.models import Project
        project = Project.objects.create(name='Gone', slug='gone', org=self.org, insert_date=timezone.now())
        self.old_delete('dashboard_project', project.pk, keep=True)  # control: with no new row it goes
        FindingDecision.objects.create(project=project, key='k')
        self.old_delete('dashboard_project', project.pk)

    def test_e3_1561_can_delete_a_project_the_ai_worked_for(self):
        from dashboard.models import Project
        project = Project.objects.create(name='Gone', slug='gone', org=self.org, insert_date=timezone.now())
        AIUsage.objects.create(provider='anthropic', stage='triage', status='succeeded', project=project)
        self.old_delete('dashboard_project', project.pk)

    def old_delete(self, table, pk, keep=False):
        class Undo(Exception):
            pass
        problem = ''
        try:
            with transaction.atomic():
                with connection.cursor() as cursor:
                    cursor.execute(f'DELETE FROM {table} WHERE id = %s', [pk])
                    cursor.execute('SET CONSTRAINTS ALL IMMEDIATE')
                if keep:
                    raise Undo
        except Undo:
            pass
        except IntegrityError as exc:
            problem = str(exc).splitlines()[0]
        print('FA e', table, problem or 'deleted')
        self.assertEqual(problem, '')


class SwitchTests(SimpleTestCase):
    SWITCHES = ('CVENGINE_ALLOW_OWNER_HELD_CHECKS', 'CVENGINE_ALLOW_UNJUDGED_CHECKS', *safe_tools.DOES)

    def test_f1_every_switch_is_named_in_the_env_example_and_nothing_sets_one(self):
        env = (ROOT / '.env.example').read_text()
        for name in self.SWITCHES:
            self.assertNotRegex(env, rf'(?m)^{name}=(?!0?\s*$)', name)
            for compose in ROOT.glob('docker-compose*.yml'):
                self.assertNotIn(name, compose.read_text(), compose.name)

    def test_f2_words(self):
        from cveFeed import outside_checks
        for word, on in (('false', False), ('0', False), ('', False), (' 1 ', True), ('yes', True)):
            with mock.patch.dict(os.environ, {s: word for s in self.SWITCHES}):
                got = {s: safe_tools.allowed(s) for s in safe_tools.DOES}
                got.update(owner=outside_checks.owner_allows(), unjudged=outside_checks.unjudged_allowed())
                self.assertEqual(set(got.values()), {on}, (word, got))

    def test_f3_the_sign_in_switch_that_is_off_wins_over_the_other_two(self):
        with mock.patch.dict(os.environ, {'CVENGINE_ALLOW_OWNER_HELD_CHECKS': '1', 'CVENGINE_ALLOW_UNJUDGED_CHECKS': '1', safe_tools.TEMPLATE_LOGINS: '0'}):
            runs = [p for p in _index() if held_templates.state(p)[0] == held_templates.LOGIN and not held_templates.held(p)]
        print('FA f3 sign-in templates that run with CVENGINE_TEMPLATE_LOGINS=0:', len(runs))
        self.assertEqual(runs, [])


class DocTests(SimpleTestCase):
    def test_g1_pipeline_does_not_say_that_controllers_are_asked_as_shipped(self):
        text = (ROOT / 'docs/PIPELINE.md').read_text()
        said = re.search(r'The fingerprint pass runs nmap.s identity scripts on their ports: Siemens S7 \(102\)[^.]*\.', text)
        self.assertIsNone(said, said and said.group(0))
