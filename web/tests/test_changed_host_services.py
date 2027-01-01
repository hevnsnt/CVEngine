"""Every service a stage writes to the ledger is either read again when its host changed (``ledger.READ_AGAIN``) or in the written list of the ones that
are not, with the reason (``ledger.NOT_READ_AGAIN``). The services are collected from the source, so a new one that nobody thought about fails here: a name
missing from both lists was a week in which the web ports of a changed host were not read."""
import ast
import importlib
import re
from datetime import timedelta
from pathlib import Path

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from cveFeed import discovery, ledger
from cveFeed.models import ServiceRun
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import ScanHistory, Subdomain
from targetApp.models import Domain

WEB = Path(ledger.__file__).resolve().parent.parent
# calls whose service is a value handed over at run time: what it can be, read by a person. The walk says so when a new one appears
HANDED_OVER = {
    ('cveFeed/fix_retest.py', "check['service']"): {'validate'},
    ('cveFeed/validation.py', "check['service']"): {'validate'},
    ('cveFeed/tasks.py', 'host_service'): {'nuclei-deep-host'},
    ('cveFeed/nuclei_scan.py', 'service'): {'nuclei', 'nuclei-light', 'nuclei-cve', 'nuclei-deep-target', 'nuclei-netdetect'},
    ('cveFeed/nuclei_scan.py', 'ledger.nocheck_service(service)'): {'nuclei-nocheck', 'nuclei-netdetect-nocheck'},
    ('cveFeed/nuclei_scan.py', 'ledger.failed_service(service)'): {'nuclei-failed', 'nuclei-netdetect-failed'},
    # the same service with the owner's switch after a colon (safe_tools.done_with): it only narrows the row beside it, which a change reopens
    ('cveFeed/ssh_scan.py', 'safe_tools.done_with(SERVICE, KIND)'): {'ssh-probe'},
    ('cveFeed/wpscan_scan.py', 'with_active'): {'wpscan'},
    ('cveFeed/wpscan_scan.py', "safe_tools.done_with(THOROUGH_SERVICE, 'wpscan_thorough')"): {'wpscan-thorough'},
}
FORCED_BY_A_RETEST = re.compile(r'(\w+)\.\w+\(scan_id[^()]*(?:force=again|\*\*(?:rdp|waf|route|probe|wp|n2s)_kwargs)')
# written by a module a re-test forces, by another path of it that no re-test runs
ANOTHER_PATH = {'wpscan-thorough', 'wpscan-thorough-partial', 'secrets-validate'}


class Unknown(Exception):
    pass


def _values(node, module, function):
    """The service names ``node`` can stand for, as far as the source says them (what follows a ``:`` may be cut)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value}
    if isinstance(node, ast.JoinedStr) and node.values:
        first = node.values[0]
        return _values(first.value if isinstance(first, ast.FormattedValue) else first, module, function)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        try:
            ends = _values(node.right, module, function)
        except Unknown:
            ends = {''}
        return {start + end for start in _values(node.left, module, function) for end in ends}
    if isinstance(node, ast.IfExp):
        return _values(node.body, module, function) | _values(node.orelse, module, function)
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        for package in ('cveFeed', 'agentapi'):
            try:
                value = getattr(importlib.import_module(f'{package}.{node.value.id}'), node.attr, None)
            except ImportError:
                continue
            if isinstance(value, str):
                return {value}
    if isinstance(node, ast.Name):
        if isinstance(value := getattr(module, node.id, None), str):
            return {value}
        given = [n.value for n in ast.walk(function) if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == node.id for t in n.targets)]
        if given:
            return set().union(*(_values(value, module, function) for value in given))
    if isinstance(node, ast.Call) and ast.unparse(node.func).split('.')[-1] == 'nuclei_tag_service':
        return {'nuclei'}
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):  # a helper of the same module that builds the name
        source = next((n for n in ast.walk(ast.parse(Path(module.__file__).read_text())) if isinstance(n, ast.FunctionDef) and n.name == node.func.id), None)
        if source is not None:
            return set().union(*(_values(n.value, module, source) for n in ast.walk(source) if isinstance(n, ast.Return)))
    raise Unknown(ast.unparse(node))


def written():
    """``({service: {file, ...}}, [calls that name no service the walk can read])`` over every ``ledger.record`` of the product."""
    out, unknown = {}, []
    for path in sorted([*(WEB / 'cveFeed').rglob('*.py'), *(WEB / 'agentapi').rglob('*.py')]):
        text = path.read_text()
        if 'ledger.record(' not in text or 'migrations' in path.parts:
            continue
        name, tree = str(path.relative_to(WEB)), ast.parse(text)
        module = importlib.import_module(name[:-3].replace('/', '.'))
        functions = [n for n in tree.body if isinstance(n, ast.FunctionDef)] + [n for c in tree.body if isinstance(c, ast.ClassDef) for n in c.body if isinstance(n, ast.FunctionDef)]
        for function in functions:
            for call in ast.walk(function):
                if not (isinstance(call, ast.Call) and ast.unparse(call.func) == 'ledger.record'):
                    continue
                said = ast.unparse(call.args[0])
                try:
                    found = HANDED_OVER.get((name, said)) or _values(call.args[0], module, function)
                except Unknown:
                    unknown.append((name, function.name, said))
                    continue
                for service in found:
                    out.setdefault(service.split(':')[0], set()).add(name)
    return out, unknown


def is_read_again(service):
    return service in ledger.READ_AGAIN or any((service + ':').startswith(p) for p in ledger.READ_AGAIN_PREFIXES)


def unplaced(services):
    return sorted(s for s in services if not is_read_again(s) and s not in ledger.NOT_READ_AGAIN)


class ListTests(SimpleTestCase):
    def test_every_service_a_stage_writes_is_read_again_or_has_a_reason(self):
        found, unknown = written()
        self.assertEqual(unknown, [], 'name what these can be in HANDED_OVER')
        self.assertGreater(len(found), 40)  # the walk really read the product
        self.assertEqual(unplaced(found), [], 'add it to ledger.READ_AGAIN, or to ledger.NOT_READ_AGAIN with the reason')

    def test_every_service_with_a_window_is_placed_too(self):
        self.assertEqual(unplaced(ledger.DEFAULT_TTL_HOURS), [])
        found, _unknown = written()
        self.assertEqual(sorted(s for s in found if s not in ledger.DEFAULT_TTL_HOURS), [], 'a service with no window of its own')

    def test_no_service_is_in_both_lists_and_every_reason_is_said(self):
        self.assertEqual([s for s in ledger.NOT_READ_AGAIN if is_read_again(s)], [])
        self.assertTrue(all(len(why) > 8 for why in ledger.NOT_READ_AGAIN.values()))

    def test_what_a_retest_forces_is_never_an_exception(self):
        """The stages a re-test runs with ``force``: whatever they write must be due again after a try that found no scanner."""
        source = Path(discovery.__file__).read_text()
        modules = {f'cveFeed/{m}.py' for m in FORCED_BY_A_RETEST.findall(source)}
        self.assertLessEqual({'cveFeed/version_sources.py', 'cveFeed/ssh_scan.py', 'cveFeed/secrets_scan.py', 'cveFeed/java_runtime.py', 'cveFeed/rdp_shot.py',
                              'cveFeed/probes.py', 'cveFeed/wpscan_scan.py', 'cveFeed/route_auth.py', 'cveFeed/waf_fingerprint.py',
                              'cveFeed/node2shell_scan.py', 'cveFeed/network_detection.py'}, modules)
        found, _unknown = written()
        forced = {s for s, files in found.items() if files & modules}
        self.assertEqual(sorted(s for s in forced - ANOTHER_PATH if not is_read_again(s)), [])


class ReopenTests(TestCase):
    def test_each_service_of_the_list_is_due_again_after_a_change(self):
        now = timezone.now()
        project = Project.objects.create(name='R', slug='r', insert_date=now, org=Org.objects.create(name='R', slug='r'))
        domain = Domain.objects.create(name='example.com', project=project, insert_date=now)
        engine = EngineType.objects.create(engine_name='r', yaml_configuration='x', default_engine=True)
        scan = ScanHistory.objects.create(domain=domain, scan_type=engine, start_scan_date=now, scan_status=2, tasks=[], results_dir='x')
        Subdomain.objects.create(name='www.example.com', target_domain=domain, scan_history=scan)
        for service in ledger.READ_AGAIN:
            ledger.record(service, ['www.example.com', 'www.example.com|https://www.example.com:8443', 'other.example.com'], project.pk, at=now - timedelta(hours=2))
        ledger.reopen(scan, now)
        rows = ServiceRun.objects.filter(status='due').values_list('service', 'asset')
        self.assertEqual({s for s, _a in rows}, set(ledger.READ_AGAIN))
        self.assertEqual({a for _s, a in rows}, {'www.example.com', 'www.example.com|https://www.example.com:8443'})
