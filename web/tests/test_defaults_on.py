"""Checks that are on by default (the defender-friction audit, items 7, 24, 26, 27 and 28) and the migrations that turn them on for an upgraded install."""
from importlib import import_module
from unittest import mock

from django.apps import apps as global_apps
from django.contrib.auth.models import User
from django.db import connection
from django.test import TestCase
from django.utils import timezone

from dashboard.models import AuditLog, Project, ScanPolicy


class DefaultsTests(TestCase):
    def test_new_rows_take_the_on_defaults(self):
        from cveFeed.models import ProjectSettings, TailscaleLink
        project = Project.objects.create(name='d', slug='d', insert_date=timezone.now())
        self.assertTrue(ScanPolicy.objects.create().allow_credential_checks)
        self.assertTrue(ScanPolicy.current().allow_credential_checks)
        self.assertTrue(ProjectSettings.objects.create(project=project).inventory_create_hosts)
        self.assertTrue(TailscaleLink(project=project).auto_scan)

    def test_a_project_with_no_settings_row_adds_a_reporting_host(self):
        from agentapi import inventory
        from cveFeed.models import ProjectSettings
        project = Project.objects.create(name='e', slug='e', insert_date=timezone.now())
        self.assertIs(inventory.project_policy(project)['create_hosts'], True)
        ProjectSettings.objects.create(project=project, inventory_create_hosts=False)
        self.assertIs(inventory.project_policy(project)['create_hosts'], False)

    def test_the_confirming_resolvers_are_on_and_node2shell_is_off_without_any_setting(self):
        import os

        from cveFeed import hygiene, node2shell_scan
        with mock.patch.dict('os.environ', {}):
            os.environ.pop('CVENGINE_NODE2SHELL', None)
            os.environ.pop('CVENGINE_HYGIENE_CONFIRM_RESOLVERS', None)
            self.assertFalse(node2shell_scan.enabled())  # it triggers the flaw it looks for (cveFeed.safe_tools)
            self.assertEqual(hygiene.confirm_resolvers(), ('1.1.1.1', '8.8.8.8'))


def _run(app, name):
    import_module(f'{app}.migrations.{name}').turn_on(global_apps, connection.schema_editor())


class MigrationTests(TestCase):
    """The data steps, run against the current models (their only reads and writes are the switch columns, the audit log and the answer table)."""

    def test_credential_checks_turn_on_unless_a_person_chose_off(self):
        ScanPolicy.objects.create(allow_credential_checks=False)
        _run('dashboard', '0042_credential_checks_on')
        self.assertTrue(ScanPolicy.current().allow_credential_checks)

    def test_a_settings_switch_entry_keeps_off(self):
        ScanPolicy.objects.create(allow_credential_checks=False)
        AuditLog.objects.create(action='scan_policy.allow_credential_checks', target='off')
        _run('dashboard', '0042_credential_checks_on')
        self.assertFalse(ScanPolicy.current().allow_credential_checks)

    def test_the_answer_no_keeps_off(self):
        from cveFeed.models import SetupAnswer
        ScanPolicy.objects.create(allow_credential_checks=False)
        SetupAnswer.objects.create(key='credential_checks', answer='off', answered_by=User.objects.create(username='q'))
        _run('dashboard', '0042_credential_checks_on')
        self.assertFalse(ScanPolicy.current().allow_credential_checks)

    def test_inventory_and_tailscale_switches_turn_on(self):
        from cveFeed.models import ProjectSettings, TailscaleLink
        project = Project.objects.create(name='f', slug='f', insert_date=timezone.now())
        ProjectSettings.objects.create(project=project, inventory_create_hosts=False)
        TailscaleLink.objects.create(project=project, auto_scan=False)
        _run('cveFeed', '0201_defaults_on')
        self.assertTrue(ProjectSettings.objects.get(project=project).inventory_create_hosts)
        self.assertTrue(TailscaleLink.objects.get(project=project).auto_scan)
