"""Host-side scripts that run as root: the state helper's OpenVAS actions, the installer checks and the workflows. Skipped inside the web
container, where only ./web is mounted."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / 'scripts'
HAVE_SCRIPTS = SCRIPTS.joinpath('update-state.py').is_file()


@unittest.skipUnless(HAVE_SCRIPTS, 'needs the repository scripts directory')
class OpenvasStateTests(unittest.TestCase):
    """The OpenVAS switch runs as root on a directory the web container can write: it must never follow a link planted there."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / 'web').mkdir()
        self.victim = self.tmp / 'host-only'
        self.victim.write_text('keep me')

    def state(self, *args):
        return subprocess.run(['python3', '-I', str(SCRIPTS / 'update-state.py'), *args], cwd=self.tmp, capture_output=True, text=True)

    def test_a_published_state_file_replaces_a_planted_link_instead_of_writing_through_it(self):
        for name in ('.updater-heartbeat', '.updater-heartbeat.tmp'):
            (self.tmp / 'web' / name).symlink_to(self.victim)
        result = self.state('heartbeat')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.victim.read_text(), 'keep me')
        published = self.tmp / 'web' / '.updater-heartbeat'
        self.assertFalse(published.is_symlink())
        self.assertIn('at', json.loads(published.read_text()))

    def test_a_hard_linked_destination_is_replaced_not_written(self):
        os.link(self.victim, self.tmp / 'web' / '.updater-heartbeat')
        self.assertEqual(self.state('heartbeat').returncode, 0)
        self.assertEqual(self.victim.read_text(), 'keep me')

    def test_a_long_phase_detail_is_cut_not_refused(self):
        # a refused write left the Update screen on "applying" for good when a deploy's reason ran past 200 characters
        result = self.state('phase', 'failed', 'x ' * 150)
        self.assertEqual(result.returncode, 0, result.stderr)
        detail = json.loads((self.tmp / 'web' / '.update-phase.json').read_text())['detail']
        self.assertLessEqual(len(detail), 200)
        self.assertTrue(detail.endswith('...'))

    def test_the_old_openvas_actions_are_gone(self):
        # the in-stack OpenVAS add-on and its host switch are gone (OpenVAS runs on a Sentinel): update-state.py no longer takes their actions
        for action in ('openvas-wanted', 'openvas-applied', 'openvas-restarted', 'openvas-log'):
            self.assertNotIn(f"'{action}'", (SCRIPTS / 'update-state.py').read_text(), action)

    def test_the_scanner_update_marker_replaces_a_planted_link_and_the_watcher_acts_on_the_request_once(self):
        (self.tmp / 'web' / '.scanner-update-done').symlink_to(self.victim)
        result = self.state('scanner-update-done')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.victim.read_text(), 'keep me')
        published = self.tmp / 'web' / '.scanner-update-done'
        self.assertFalse(published.is_symlink())
        self.assertIsInstance(json.loads(published.read_text())['at'], int)
        watch = (SCRIPTS / 'update-watch.sh').read_text()
        self.assertIn('web/.scanner-update-requested -nt web/.scanner-update-done', watch)  # newer than the marker: one run per request
        self.assertIn('[ ! -L web/.scanner-update-requested ]', watch)  # a link planted by the container is never acted on
        self.assertIn('scripts/update-state.py scanner-update-done', watch)  # the marker is published, never redirected into the shared mount

    def test_the_running_build_is_read_without_following_a_planted_link(self):
        # security review 1.3.4 (sentinel-1): apply-update.sh read web/.commit with head, so a link to a host file put its first line into
        # the update log the app is shown
        sha = 'a' * 40
        commit = self.tmp / 'web' / '.commit'
        commit.write_text(sha.upper() + '\n')
        self.assertEqual(self.state('built').stdout.strip(), sha)
        commit.write_text('root:$6$secret:19000:0:99999:7:::\n')
        self.assertEqual(self.state('built').stdout.strip(), '')
        commit.unlink()
        self.victim.write_text(sha + '\n')
        commit.symlink_to(self.victim)
        self.assertEqual(self.state('built').stdout.strip(), '')
        self.assertNotIn('head -n1 web/.commit', (SCRIPTS / 'apply-update.sh').read_text())

    def test_nothing_outside_the_publisher_writes_into_web(self):
        watch = (SCRIPTS / 'update-watch.sh').read_text()
        self.assertNotRegex(watch, r'>>?\s*"?web/')  # a plain redirection into the shared mount follows links, as root


@unittest.skipUnless(HAVE_SCRIPTS, 'needs the repository scripts directory')
class RedisPasswordTests(unittest.TestCase):
    """scripts/redis-password.sh: an installation without a broker password gets one from `make up` and every update, headless (security
    review 1.3.4: the host network overlay publishes the broker on the host's loopback, where an open one runs anything as root)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def ensure(self, env_file=''):
        script = f'. {SCRIPTS / "redis-password.sh"} && cvengine_ensure_redis_password "$1"'
        return subprocess.run(['bash', '-c', script, 'x', env_file], cwd=self.tmp, capture_output=True, text=True).returncode

    def value(self, name='.env'):
        lines = [l for l in (self.tmp / name).read_text().splitlines() if l.startswith('REDIS_PASSWORD=')]
        return lines[-1].split('=', 1)[1] if lines else None

    def test_an_empty_password_is_generated_once(self):
        (self.tmp / '.env').write_text('POSTGRES_PASSWORD=x\nREDIS_PASSWORD=\nOTHER=y\n')
        os.chmod(self.tmp / '.env', 0o600)
        self.assertEqual(self.ensure(), 0)
        password = self.value()
        self.assertRegex(password, r'^[A-Za-z0-9]{32}$')
        self.assertIn('POSTGRES_PASSWORD=x\n', (self.tmp / '.env').read_text())
        self.assertEqual(oct((self.tmp / '.env').stat().st_mode & 0o777), '0o600')  # rewritten in place
        self.assertEqual(self.ensure(), 1)  # already has one: nothing changes, nothing is recreated
        self.assertEqual(self.value(), password)

    def test_the_env_file_is_read_from_the_compose_command_line(self):
        # the updater keeps its layout in a COMPOSE array (scripts/apply-update.sh resolve_layout), not in a variable of its own: the
        # password has to reach the --env-file Compose reads, or Redis is recreated without one (the 1.3.4 overlay rehearsal)
        script = f'. {SCRIPTS / "redis-password.sh"} && cvengine_compose_env_file "$@"'
        run = lambda *args: subprocess.run(['bash', '-c', script, 'x', *args], capture_output=True, text=True).stdout.strip()
        self.assertEqual(run('docker', 'compose', '--env-file', '.env.vps', '-p', 'cvengine', '-f', 'docker-compose.yml'), '.env.vps')
        self.assertEqual(run('docker', 'compose', '-f', 'docker-compose.yml'), '')
        for name in ('update-deploy.sh', 'apply-update.sh'):
            text = (SCRIPTS / name).read_text()
            self.assertIn('cvengine_ensure_redis_password "$(cvengine_compose_env_file "${compose[@]}")"', text, name)
            self.assertNotIn('COMPOSE_ENV_FILE:-', text, name)

    def test_a_missing_line_is_added(self):
        (self.tmp / '.env').write_text('OTHER=y')  # no trailing newline
        self.assertEqual(self.ensure(), 0)
        self.assertIn('OTHER=y\nREDIS_PASSWORD=', (self.tmp / '.env').read_text())

    def test_the_overlay_env_file_gets_the_same_password(self):
        (self.tmp / '.env').write_text('REDIS_PASSWORD=\n')
        (self.tmp / '.env.vps').write_text('REDIS_PASSWORD=\n')
        self.assertEqual(self.ensure('.env.vps'), 0)
        self.assertEqual(self.value('.env'), self.value('.env.vps'))
        # .env already has one and Compose reads another file: that file gets it, the password is not changed
        (self.tmp / '.env.vps').write_text('X=1\n')
        password = self.value('.env')
        self.assertEqual(self.ensure('.env.vps'), 0)
        self.assertEqual((self.value('.env'), self.value('.env.vps')), (password, password))
        self.assertEqual(self.ensure('.env.vps'), 1)

    def test_every_start_path_uses_it(self):
        for name in ('update-deploy.sh', 'update.sh', 'apply-update.sh'):
            self.assertIn('cvengine_ensure_redis_password', (SCRIPTS / name).read_text(), name)
        self.assertIn('cvengine_ensure_redis_password', (SCRIPTS.parent / 'Makefile').read_text())
        self.assertNotIn('${REDIS_PASSWORD:?', (SCRIPTS.parent / 'docker-compose.hostnet.yml').read_text())


@unittest.skipUnless(HAVE_SCRIPTS and os.geteuid() == 0 and shutil.which('git'), 'needs root and git')
class RootOwnershipTests(unittest.TestCase):
    """cron and systemd start the updater as root with no SUDO_UID; git refuses another user's repository ("dubious ownership") unless told."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.env = {k: v for k, v in os.environ.items() if k != 'SUDO_UID'}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
        (self.tmp / 'scripts').mkdir()
        (self.tmp / 'web').mkdir()
        for name in ('update-state.py', 'install-updater.sh', 'apply-update.sh', 'update-watch.sh'):
            shutil.copy(SCRIPTS / name, self.tmp / 'scripts' / name)
        subprocess.run(['git', 'init', '-q', str(self.tmp)], check=True, env=self.env)
        subprocess.run(['chown', '-R', '1000:1000', str(self.tmp)], check=True)

    def test_the_state_helper_finds_its_directory_in_a_checkout_owned_by_someone_else(self):
        result = subprocess.run(['python3', '-I', 'scripts/update-state.py', 'directory'], cwd=self.tmp, env=self.env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.strip().endswith('.git/cvengine-update'))

    def test_the_watcher_installs_when_it_can_start_the_way_cron_starts_it(self):
        stub = self.tmp / 'stub'
        stub.mkdir()
        (stub / 'crontab').write_text('#!/bin/sh\n[ "$1" = "-l" ] && exit 0\ncat > "$STUB_CRON"\n')
        (stub / 'crontab').chmod(0o755)
        env = {**self.env, 'PATH': f'{stub}:{os.environ["PATH"]}', 'STUB_CRON': str(self.tmp / 'cron'), 'CVENGINE_NO_START': '1'}
        result = subprocess.run(['bash', 'scripts/install-updater.sh'], cwd=self.tmp, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('update-watch.sh', (self.tmp / 'cron').read_text())


@unittest.skipUnless(HAVE_SCRIPTS, 'needs the repository scripts directory')
class InstallerCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / 'scripts').mkdir()
        shutil.copy(SCRIPTS / 'init-env.sh', self.tmp / 'scripts' / 'init-env.sh')
        shutil.copy(ROOT / '.env.example', self.tmp / '.env.example')
        self.stub = self.tmp / 'stub'
        self.stub.mkdir()
        self.env = {**os.environ, 'PATH': f'{self.stub}:{os.environ["PATH"]}', 'STUB_DIR': str(self.stub), 'CVENGINE_DETECT_IP': '10.1.2.3'}

    def docker(self, body):
        (self.stub / 'docker').write_text('#!/bin/sh\necho "docker $*" >> "$STUB_DIR/calls"\n' + body)
        (self.stub / 'docker').chmod(0o755)

    def init_env(self):
        result = subprocess.run(['bash', 'scripts/init-env.sh'], cwd=self.tmp, env=self.env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return (self.tmp / '.env').read_text()

    def redis_password(self, text):
        return [line.split('=', 1)[1] for line in text.splitlines() if line.startswith('REDIS_PASSWORD=')][-1]

    def test_another_stacks_redis_container_does_not_leave_a_new_install_with_an_open_broker(self):
        # the old test was "any container name on this host contains redis"; Compose's own labels say whose container it is
        self.docker('case "$*" in *"--filter"*) ;; *) echo myapp-redis-1; echo openvas-redis;; esac\nexit 0\n')
        self.assertNotEqual(self.redis_password(self.init_env()), '')

    def test_an_installation_with_its_own_redis_keeps_its_open_broker_until_make_redis_auth(self):
        self.docker('case "$*" in *"com.docker.compose.service=redis"*) echo abc123;; esac\nexit 0\n')
        self.assertEqual(self.redis_password(self.init_env()), '')
        self.assertIn('label=com.docker.compose.project.working_dir=', (self.stub / 'calls').read_text())

    def test_secrets_are_not_put_on_awks_command_line(self):
        for name in ('init-env.sh', 'enable-redis-auth.sh', 'rotate-field-key.sh'):
            text = (SCRIPTS / name).read_text()
            self.assertNotIn('-v value=', text, name)
            self.assertIn('ENVIRON["CVENGINE_AWK_VALUE"]', text, name)
        env = self.init_env()
        self.assertEqual(len(self.redis_password(env)), 24)

    def test_the_installer_refuses_a_compose_that_is_too_old_and_names_the_requirement(self):
        text = (ROOT / 'install.sh').read_text()
        self.assertIn('compose version --short', text)
        self.assertIn('needs 2.24 or newer', text)


@unittest.skipUnless(yaml and (ROOT / '.github' / 'workflows').is_dir(), 'needs PyYAML and the workflows')
class WorkflowTests(unittest.TestCase):
    def load(self, name):
        return yaml.safe_load((ROOT / '.github' / 'workflows' / name).read_text())

    def steps(self, workflow, job):
        return {step.get('name', ''): step for step in self.load(workflow)['jobs'][job]['steps']}

    def test_every_workflow_parses(self):
        for path in sorted((ROOT / '.github' / 'workflows').glob('*.yml')):
            self.assertIsInstance(yaml.safe_load(path.read_text()), dict, path.name)

    def test_a_pushed_tag_must_be_on_master_and_an_existing_tag_is_built_from_the_tag(self):
        text = (ROOT / '.github' / 'workflows' / 'release.yml').read_text()
        self.assertIn('compare/master...$SHA', text)  # the push event is checked, not only the manual run
        self.assertIn('refs/tags/$TAG', text)
        self.assertNotRegex(text, r'git archive[^\n]*\bHEAD\b')  # the archives are of the tag, not of whatever the checkout is on
        self.assertIn('git checkout --quiet "refs/tags/$TAG"', text)

    def test_a_recut_deletes_the_release_and_tag_only_on_a_manual_run_that_asks_for_it(self):
        workflow = self.load('release.yml')
        triggers = workflow.get('on') or workflow.get(True)
        self.assertIn('recut', triggers['workflow_dispatch']['inputs'])
        self.assertFalse(triggers['workflow_dispatch']['inputs']['recut']['default'])
        step = self.steps('release.yml', 'release')['♻️ Replace the existing release (re-cut only)']
        self.assertEqual(step['if'], "github.event_name == 'workflow_dispatch' && github.event.inputs.recut == 'true'")
        self.assertIn('gh release delete "$TAG" --yes --cleanup-tag', step['run'])
        names = list(self.steps('release.yml', 'release'))
        # it runs after the tag is resolved (master-only and version checks) and before the tag is created again
        self.assertLess(names.index('🏷️ Resolve the tag'), names.index('♻️ Replace the existing release (re-cut only)'))
        self.assertLess(names.index('♻️ Replace the existing release (re-cut only)'), names.index('🏷️ Create the tag (manual run only)'))

    def test_a_four_part_release_tag_builds_images_without_taking_the_previous_release_tag(self):
        # A release such as v1.5.3.1 follows v1.5.3: its images are tagged 1.5.3.1 and 1.5, never 1.5.3 (which names the release it follows)
        text = (ROOT / '.github' / 'workflows' / 'release-images.yml').read_text()
        shape = re.search(r"\[\[ \$TAG =~ (\S+) \]\]", text).group(1)
        for tag in ('v1.5.3', 'v1.5.3.1', 'v2.0.0', 'v10.12.3.4'):
            self.assertRegex(tag, shape)
        for tag in ('v1.5', '1.5.3', 'v1.5.3.1.2', 'v1.5.3-rc1', 'v1.5.3.x'):
            self.assertNotRegex(tag, shape)
        self.assertNotIn('${version%.*}', text)
        self.assertIn('-t "${IMAGE}:${version}" -t "${IMAGE}:${minor}"', text)
        line = next(x for x in text.splitlines() if x.strip().startswith('minor=')).split('  #')[0]
        for version, minor in (('1.5.3', '1.5'), ('1.5.3.1', '1.5')):
            out = subprocess.run(['bash', '-c', f'version={version}; {line.strip()}; echo "$minor"'], capture_output=True, text=True, check=True)
            self.assertEqual(out.stdout.strip(), minor)

    def test_the_tool_checks_send_a_token_for_the_github_api(self):
        for workflow in ('tool-release-gate.yml', 'tool-releases.yml', 'release.yml'):
            self.assertIn('GITHUB_TOKEN: ${{ github.token }}', (ROOT / '.github' / 'workflows' / workflow).read_text(), workflow)

    def test_a_model_change_without_a_migration_fails_the_build(self):
        steps = self.steps('build-pr.yml', 'security-tests')
        self.assertIn('makemigrations --check --dry-run', steps['No model change without its migration']['run'])


if __name__ == '__main__':
    unittest.main()
