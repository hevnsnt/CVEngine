"""`manage.py ai_compare` runs in the web image and imports the AI reviewer package (cvengine_reviewer), which lives in reviewer/, outside the
web image's build context. The image carries a copy from the `reviewer` build context (web/Dockerfile), so every build of the image must pass
that context, and every module ai_compare imports (with what those import) must be in the package and need nothing outside the standard
library. Read from the files, so no Docker and no network is needed; the image build in CI then runs reviewer_modules() inside the image."""
import ast
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

ROOT = Path(__file__).resolve().parents[2]
AI_COMPARE = ROOT / 'web' / 'cveFeed' / 'ai_compare.py'
PACKAGE = ROOT / 'reviewer' / 'cvengine_reviewer'
DOCKERFILE = ROOT / 'web' / 'Dockerfile'
COMPOSE = ('docker-compose.yml', 'docker-compose.dev.yml')
PKG = 'cvengine_reviewer'


def _import_time_nodes(tree):
    """The nodes that run when a module is imported: everything but the bodies of functions (a lazy import there needs nothing at import)."""
    todo = list(tree.body)
    while todo:
        node = todo.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            todo.extend(ast.iter_child_nodes(node))


def package_imports(path, anywhere=False):
    """``(modules of the package, other top-level modules)`` a source file imports when it is imported (``anywhere``: in any function too)."""
    own, other = set(), set()
    tree = ast.parse(path.read_text(encoding='utf-8'))
    for node in (ast.walk(tree) if anywhere else _import_time_nodes(tree)):
        if isinstance(node, ast.ImportFrom) and node.module:
            if node.level:
                continue
            if node.module == PKG:
                own.update(alias.name for alias in node.names)
            elif node.module.startswith(PKG + '.'):
                own.add(node.module.split('.')[1])
            else:
                other.add(node.module.split('.')[0])
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith(PKG + '.'):
                    own.add(alias.name.split('.')[1])
                elif alias.name != PKG:
                    other.add(alias.name.split('.')[0])
    return own, other


def needed_modules():
    """Every module of the package that ai_compare imports, directly or through another module of the package."""
    todo, seen = set(package_imports(AI_COMPARE, anywhere=True)[0]), set()
    while todo:
        name = todo.pop()
        seen.add(name)
        path = PACKAGE / f'{name}.py'
        if path.is_file():
            todo |= package_imports(path)[0] - seen
    return seen


@unittest.skipUnless(AI_COMPARE.is_file() and PACKAGE.is_dir(), 'needs the repository checkout (reviewer/ beside web/)')
class ReviewerModulesInImageTests(unittest.TestCase):
    def test_every_module_ai_compare_needs_is_in_the_package_and_standard_library_only(self):
        needed = needed_modules()
        self.assertTrue({'jobs', 'guard', 'prompts'} <= needed, needed)
        for name in sorted(needed):
            path = PACKAGE / f'{name}.py'
            self.assertTrue(path.is_file(), f'ai_compare needs {PKG}.{name}, which is not in reviewer/{PKG}')
            outside = package_imports(path)[1] - set(sys.stdlib_module_names) - {'__future__'}
            self.assertFalse(outside, f'{PKG}.{name} imports {sorted(outside)}: the web image carries the package without its dependencies')

    def test_dockerfile_copies_the_package_from_the_reviewer_context_and_imports_it(self):
        text = DOCKERFILE.read_text(encoding='utf-8')
        self.assertRegex(text, r'(?m)^FROM scratch AS reviewer$')
        self.assertRegex(text, r'(?m)^COPY --from=reviewer cvengine_reviewer /opt/cvengine-reviewer/cvengine_reviewer$')
        self.assertIn("'/opt/cvengine-reviewer\\\\n'", text)  # the .pth line that puts it on the path
        check = re.search(r'from cvengine_reviewer import ([\w, ]+);', text)
        assert check, 'the build no longer imports the package once it is in'
        self.assertTrue(set(package_imports(AI_COMPARE, anywhere=True)[0]) <= {n.strip() for n in check.group(1).split(',')})
        # the stage the context replaces comes before the final stage, and the copy lands in the final one
        stages = [m.start() for m in re.finditer(r'(?m)^FROM ', text)]
        self.assertLess(text.index('FROM scratch AS reviewer'), stages[-1])
        self.assertGreater(text.index('COPY --from=reviewer'), stages[-1])

    @unittest.skipUnless(yaml, 'needs PyYAML')
    def test_every_compose_build_of_the_web_image_passes_the_reviewer_context(self):
        for name in COMPOSE:
            assert yaml
            services = yaml.safe_load((ROOT / name).read_text(encoding='utf-8'))['services']
            built = 0
            for service, spec in services.items():
                build = spec.get('build')
                if build is None:
                    continue
                context = build if isinstance(build, str) else build.get('context')
                if str(context).rstrip('/') not in ('./web', 'web'):
                    continue
                built += 1
                self.assertIsInstance(build, dict, f'{name} {service}: the short build form cannot pass the reviewer context')
                self.assertEqual((build.get('additional_contexts') or {}).get('reviewer'), './reviewer', f'{name} {service}')
            self.assertGreater(built, 0, name)

    def test_image_workflows_pass_the_reviewer_context(self):
        pr = (ROOT / '.github' / 'workflows' / 'build-pr.yml').read_text(encoding='utf-8')
        self.assertRegex(pr, r'context: web/\n\s+build-contexts: reviewer=reviewer\b')
        self.assertIn('from cveFeed.ai_compare import reviewer_modules', pr)  # the image build step runs it inside the image
        release = (ROOT / '.github' / 'workflows' / 'release-images.yml').read_text(encoding='utf-8')
        web_rows = [row for row in re.findall(r'- \{name: web,[^}]*\}', release) if 'context: web' in row]
        self.assertEqual(len(web_rows), 2)
        for row in web_rows:
            self.assertIn('contexts: reviewer=reviewer', row)
        self.assertIn('build-contexts: ${{ matrix.contexts', release)

    def _run(self, code, extra_path):
        env = {k: v for k, v in os.environ.items() if k != 'PYTHONPATH'}
        if extra_path:
            env['PYTHONPATH'] = extra_path
        return subprocess.run([sys.executable, '-S', '-c', code], capture_output=True, text=True, env=env, timeout=60)

    def test_reviewer_modules_without_a_checkout_uses_the_installed_copy_or_says_how_to_fix_it(self):
        """The image's layout: /usr/src/app/cveFeed/ai_compare.py with no reviewer/ two folders up."""
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / 'src' / 'app' / 'cveFeed'
            app.mkdir(parents=True)
            (app / '__init__.py').write_text('')
            (app / 'ai_compare.py').write_text(AI_COMPARE.read_text(encoding='utf-8'))
            installed = Path(tmp) / 'opt' / 'cvengine-reviewer'
            (installed / PKG).mkdir(parents=True)
            for path in PACKAGE.glob('*.py'):
                (installed / PKG / path.name).write_text(path.read_text(encoding='utf-8'))
            code = ('import sys; sys.path.insert(0, %r); from cveFeed.ai_compare import reviewer_modules; '
                    'jobs, guard, prompts = reviewer_modules(); print(jobs.__file__)') % str(app.parent)
            ok = self._run(code, str(installed))
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertTrue(ok.stdout.strip().startswith(str(installed)), ok.stdout)
            missing = self._run(code, '')
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn('build context', missing.stderr)

    def test_a_checkout_prefers_its_own_reviewer_folder(self):
        code = ('import sys; sys.path.insert(0, %r); from cveFeed.ai_compare import reviewer_modules; '
                'jobs, guard, prompts = reviewer_modules(); print(jobs.__file__)') % str(ROOT / 'web')
        run = self._run(code, '')
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(run.stdout.strip().startswith(str(PACKAGE)), run.stdout)
