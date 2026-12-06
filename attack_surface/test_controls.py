"""Schedules, stop controls and worker-side connectivity, without lab scans."""
import subprocess
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

from django.core.exceptions import ValidationError
from django.test import TestCase, SimpleTestCase
from django.urls import reverse
from django.utils import timezone

from projects.models import ProjectDb
from user_management.models import Organization, UserProfile, UserRoles
from .cancellation import DiscoveryCancelled
from .forms import ScopeForm
from .models import Scope, DiscoveryRun, Asset, Service, Change
from .nmap_probe import discover_host
from .services import enqueue, execute, schedule_due, save_observations
from .timing import to_storage, to_local, utc_now


class ControlTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Controls")
        self.role = UserRoles.objects.create(role="Analyst")
        self.user = UserProfile.objects.create(organization=self.org, role=self.role, name="Analyst", email="controls@example.test")
        self.project = ProjectDb.objects.create(organization=self.org, project_name="DEV")
        self.scope = Scope.objects.create(project=self.project, name="VM", environment="DEV", target="192.168.50.10",
            discovery_mode="selected", ports="22,4000", http_ports="", https_ports="")
        self.client.force_login(self.user)

    def form_data(self, **extra):
        data = dict(name="New", project=self.project.pk, environment="UAT", target="192.168.50.20",
            discovery_mode="nmap", discovery_ports="1-65535", ports="", http_ports="", https_ports="",
            criticality="standard", exposure="unknown", interval_minutes=60, authorized=True,
            schedule_kind="interval", schedule_timezone="Asia/Ho_Chi_Minh")
        data.update(extra)
        return data

    def test_new_form_scope_requires_explicit_network_opt_in(self):
        form = ScopeForm(self.form_data(), organization=self.org)
        self.assertTrue(form.is_valid(), form.errors)
        scope = form.save()
        self.assertFalse(scope.monitoring_enabled)
        with self.assertRaises(ValidationError):
            enqueue(scope.pk)

    def test_interval_and_manual_requests_are_not_duplicated(self):
        self.scope.enabled = True
        self.scope.save()
        self.assertEqual(schedule_due(), 1)
        self.assertEqual(schedule_due(), 0)
        run, created = enqueue(self.scope.pk)
        self.assertFalse(created)
        self.assertEqual(run.source, "scheduled")

    def test_future_one_off_waits_and_due_one_off_is_consumed_once(self):
        self.scope.enabled = True
        self.scope.schedule_kind = "once"
        self.scope.scheduled_for = utc_now() + timedelta(hours=1)
        self.scope.save()
        self.assertEqual(schedule_due(), 0)
        Scope.objects.filter(pk=self.scope.pk).update(scheduled_for=utc_now() - timedelta(seconds=1))
        self.assertEqual(schedule_due(), 1)
        self.scope.refresh_from_db()
        self.assertFalse(self.scope.enabled)
        self.assertEqual(self.scope.runs.get().source, "one-time")
        self.scope.runs.update(status="complete")
        self.assertEqual(schedule_due(), 0)

    def test_due_one_off_is_not_lost_while_another_check_is_active(self):
        run, _ = enqueue(self.scope.pk, test_ports="22")
        self.scope.enabled, self.scope.schedule_kind = True, "once"
        self.scope.scheduled_for = utc_now() - timedelta(seconds=1)
        self.scope.save()
        self.assertEqual(schedule_due(), 0)
        self.scope.refresh_from_db()
        self.assertTrue(self.scope.enabled)
        run.status = "complete"
        run.save()
        self.assertEqual(schedule_due(), 1)

    def test_one_off_form_stores_vietnam_time_in_utc(self):
        local = (to_local(utc_now(), "Asia/Ho_Chi_Minh") + timedelta(days=1)).replace(second=0, microsecond=0)
        form = ScopeForm(self.form_data(enabled=True, schedule_kind="once", scheduled_local=local.strftime("%Y-%m-%dT%H:%M")), organization=self.org)
        self.assertTrue(form.is_valid(), form.errors)
        scope = form.save()
        self.assertEqual(scope.scheduled_local, local)
        self.assertEqual(scope.scheduled_for, to_storage(local, "Asia/Ho_Chi_Minh"))
        edit = ScopeForm(instance=scope, organization=self.org)
        self.assertEqual(edit.initial["scheduled_local"], local)

    def test_missing_or_past_one_off_is_rejected(self):
        for value in ("", "2001-01-01T12:00"):
            form = ScopeForm(self.form_data(enabled=True, schedule_kind="once", scheduled_local=value), organization=self.org)
            self.assertFalse(form.is_valid())
            self.assertIn("scheduled_local", form.errors)

    def test_disabled_scope_is_never_scheduled_or_executed(self):
        run, _ = enqueue(self.scope.pk)
        Scope.objects.filter(pk=self.scope.pk).update(enabled=True, monitoring_enabled=False)
        self.assertEqual(schedule_due(), 0)
        with patch("attack_surface.services.collect") as probe:
            execute(run.pk)
        probe.assert_not_called()
        run.refresh_from_db()
        self.assertEqual(run.status, "cancelled")

    def test_disable_endpoint_cancels_pending_and_requests_running_stop(self):
        run, _ = enqueue(self.scope.pk)
        url = reverse("attack_surface:toggle", args=[self.scope.pk])
        self.assertEqual(self.client.get(url).status_code, 405)
        self.client.post(url, {"monitoring_enabled": "0"})
        run.refresh_from_db()
        self.assertEqual(run.status, "cancelled")
        self.client.post(url, {"monitoring_enabled": "1"})
        run, _ = enqueue(self.scope.pk)
        run.status = "running"
        run.save()
        self.client.post(url, {"monitoring_enabled": "0"})
        # Re-enabling must not revoke the old run's cancellation.
        self.client.post(url, {"monitoring_enabled": "1"})
        run.refresh_from_db()
        self.assertTrue(run.cancel_requested)

    def test_late_results_after_pause_do_not_change_inventory(self):
        run, _ = enqueue(self.scope.pk)
        run.status = "running"
        run.cancel_requested = True
        run.save()
        save_observations(run.pk, [self.scope.target], [dict(address=self.scope.target, port=22, state="open", evidence={})])
        self.assertFalse(Asset.objects.exists())
        run.refresh_from_db()
        self.assertEqual(run.status, "cancelled")

    def test_connection_test_executes_on_worker_without_inventory_or_schedule_writes(self):
        run, _ = enqueue(self.scope.pk, self.user, test_ports="22,4000")
        self.scope.refresh_from_db()
        self.assertIsNone(self.scope.next_run_at)
        def probe(task):
            self.assertIsNone(task[3])  # No HTTP/TLS request, only a TCP handshake.
            return dict(address=task[0], port=task[1], state="open", evidence={"tcp_connected": True})
        with patch("attack_surface.services.probe_port", side_effect=probe), patch("attack_surface.services.collect_nmap") as nmap:
            execute(run.pk)
        nmap.assert_not_called()
        run.refresh_from_db()
        self.assertEqual((run.kind, run.status), ("connectivity", "complete"))
        self.assertTrue(run.vantage)
        self.assertEqual(len(run.observations), 2)
        self.assertEqual(run.configuration["test_ports"], [22, 4000])
        self.assertIn("database", run.discovery)
        self.assertFalse(Asset.objects.exists())
        self.assertFalse(Service.objects.exists())
        self.assertFalse(Change.objects.exists())
        page = self.client.get(reverse("attack_surface:run", args=[run.pk]))
        self.assertContains(page, "Connection test only")
        self.assertNotContains(page, "Nmap discovery coverage")

    def test_connection_timeout_is_not_reported_as_vm_offline(self):
        run, _ = enqueue(self.scope.pk, test_ports="22")
        with patch("attack_surface.services.probe_port", return_value=dict(address=self.scope.target, port=22, state="unknown", evidence={} )):
            execute(run.pk)
        run.refresh_from_db()
        self.assertEqual(run.status, "partial")
        self.assertIn("does not prove the VM is offline", str(run.warnings))

    def test_test_ports_must_be_bounded_and_in_scope(self):
        for value in ("80", "1-65535", "22,80,443,4000,8080,8443"):
            with self.assertRaises(ValidationError):
                enqueue(self.scope.pk, test_ports=value)
        self.assertFalse(DiscoveryRun.objects.exists())

    def test_connection_endpoints_enforce_organization_role_post_and_csrf(self):
        url = reverse("attack_surface:test_connections", args=[self.scope.pk])
        self.assertEqual(self.client.get(url).status_code, 405)
        other_org = Organization.objects.create(name="Other")
        other_project = ProjectDb.objects.create(organization=other_org, project_name="Other")
        other_scope = Scope.objects.create(project=other_project, name="Other VM", environment="DEV", target="192.168.50.25")
        self.assertEqual(self.client.post(reverse("attack_surface:test_connections", args=[other_scope.pk]), {"test_ports": "22"}).status_code, 404)
        viewer = UserRoles.objects.create(role="Viewer")
        self.user.role = viewer
        self.user.save()
        self.assertEqual(self.client.post(url, {"test_ports": "22"}).status_code, 403)
        self.user.role = self.role
        self.user.save()
        from django.test import Client
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.user)
        self.assertEqual(strict.post(url, {"test_ports": "22"}).status_code, 403)

    def test_connection_job_is_created_from_saved_configuration(self):
        response = self.client.post(reverse("attack_surface:test_connections", args=[self.scope.pk]), {"test_ports": "4000"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.scope.runs.get().kind, "connectivity")


class InterruptTests(SimpleTestCase):
    def test_nmap_process_is_terminated_when_stop_requested(self):
        process = MagicMock()
        process.__enter__.return_value = process
        process.poll.return_value = None
        with patch("attack_surface.nmap_probe.subprocess.Popen", return_value=process):
            with self.assertRaises(DiscoveryCancelled):
                discover_host("nmap", "192.168.50.10", {22}, "22", 30,
                    check_enabled=MagicMock(side_effect=DiscoveryCancelled("paused")))
        process.terminate.assert_called_once()
        process.wait.assert_called_with(timeout=3)

    def test_one_off_conversion_is_independent_of_server_local_timezone(self):
        local = datetime(2026, 12, 7, 22, 30)
        stored = to_storage(local, "Asia/Ho_Chi_Minh")
        self.assertEqual(stored.hour, 15)
        self.assertEqual(to_local(stored, "Asia/Ho_Chi_Minh"), local)
