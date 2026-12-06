"""Asset scope isolation and lifecycle; all network access is mocked."""
import errno
import io
import importlib
import socket
import uuid
from datetime import timedelta
from unittest.mock import MagicMock, patch

from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.apps import apps
from django.db import connection
from django.db.migrations.autodetector import MigrationAutodetector
from django.db.migrations.state import ProjectState
from django.test import Client, SimpleTestCase, TestCase, TransactionTestCase
from django.urls import reverse
from django.utils import timezone
from notifications.models import Notification

from projects.models import ProjectDb
from staticscanners.models import StaticScanResultsDb
from user_management.models import Organization, UserProfile, UserRoles

from .forms import ScopeForm
from .models import Asset, Change, DiscoveryRun, FindingLink, Scope, Service
from .probe import probe_port, resolve_targets, web_evidence
from .services import context_priority, enqueue, execute, expire_stalled_runs, save_observations, schedule_due
from .validation import ports, target


def observation(state="open", port=4000, address="192.168.50.10", headers=None):
    evidence = {"tcp_connected": True} if state == "open" else {"error": state}
    if headers is not None:
        evidence.update({"status": 200, "headers": headers})
    return {"address": address, "port": port, "state": state, "evidence": evidence}


class ScopeValidationTests(SimpleTestCase):
    def test_targets_and_resource_limits(self):
        self.assertEqual(target("192.168.50.10")[0], "192.168.50.10")
        self.assertEqual(target("vm-dev.lab")[0], "vm-dev.lab")
        for value in ("127.0.0.1", "169.254.169.254", "0.0.0.0", "192.168.0.0/16", "http://vm/path", "-x", "bad..host", "::ffff:192.168.50.10", "999.1.1.1"):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                target(value)
        self.assertEqual(ports("443,80,80"), [80, 443])
        for value in ("0", "65536", "1-65535", ",".join(map(str, range(1, 66)))):
            with self.assertRaises(ValidationError):
                ports(value)

    def test_hostname_dns_is_pinned_to_allowlist(self):
        scope = Scope(target="vm-dev.lab", allowed_networks="192.168.50.0/24", ports="4000", http_ports="4000", https_ports="")
        with patch("attack_surface.probe.socket.getaddrinfo", return_value=[(socket.AF_INET, 1, 6, "", ("192.168.50.10", 0))]):
            self.assertEqual(resolve_targets(scope), ["192.168.50.10"])
        with patch("attack_surface.probe.socket.getaddrinfo", return_value=[(socket.AF_INET, 1, 6, "", ("192.168.60.10", 0))]):
            with self.assertRaises(ValidationError):
                resolve_targets(scope)
        scope.allowed_networks = ""
        with self.assertRaises(ValidationError):
            resolve_targets(scope)

    def test_probe_timeout_is_not_a_closed_service(self):
        task = ("192.168.50.10", 4000, "vm.lab", None)
        for exception, state in ((socket.timeout("timed out"), "unknown"), (ConnectionRefusedError(errno.ECONNREFUSED, "refused"), "refused")):
            with patch("attack_surface.probe.socket.create_connection", side_effect=exception):
                self.assertEqual(probe_port(task)["state"], state)

    def test_http_evidence_discards_cookies_and_does_not_follow_redirects(self):
        raw = MagicMock()
        raw.__enter__.return_value = raw
        raw.recv.return_value = b"HTTP/1.1 302 Found\r\nLocation: http://other.invalid\r\nSet-Cookie: secret=value\r\nX-Frame-Options: DENY\r\n\r\nsecret body"
        with patch("attack_surface.probe.socket.create_connection", return_value=raw) as connect:
            result = web_evidence("192.168.50.10", 4000, "vm-dev.lab")
        connect.assert_called_once_with(("192.168.50.10", 4000), timeout=2.0)
        self.assertEqual(result["status"], 302)
        self.assertEqual(result["headers"], {"x-frame-options": "DENY"})
        self.assertNotIn("secret", str(result))
        self.assertIn(b"Host: vm-dev.lab:4000", raw.sendall.call_args.args[0])


class InventoryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.create(name="Organization A")
        cls.other_org = Organization.objects.create(name="Organization B")
        cls.role = UserRoles.objects.create(role="Analyst")
        cls.viewer_role = UserRoles.objects.create(role="Viewer")
        cls.user = UserProfile.objects.create(email="asm@example.test", name="Analyst", organization=cls.org, role=cls.role)
        cls.other = UserProfile.objects.create(email="other-asm@example.test", name="Other", organization=cls.other_org, role=cls.role)
        cls.viewer = UserProfile.objects.create(email="viewer-asm@example.test", name="Viewer", organization=cls.org, role=cls.viewer_role)
        cls.project = ProjectDb.objects.create(project_name="DEV project", organization=cls.org, total_vuln=35)
        cls.other_project = ProjectDb.objects.create(project_name="UAT other organization", organization=cls.other_org)

    def setUp(self):
        self.client.force_login(self.user)
        self.scope = Scope.objects.create(project=self.project, name="DEV VM", environment="DEV", target="192.168.50.10", ports="4000", http_ports="4000", https_ports="", owner="DEV team", discovery_mode="selected")

    def run_scan(self, rows=None, error=None, scope=None, notify=False):
        scope = scope or self.scope
        run, created = enqueue(scope.pk, self.user)
        self.assertTrue(created)
        with patch("attack_surface.services.collect", side_effect=error, return_value=(["192.168.50.10"], rows or [observation()])):
            if notify:
                with self.captureOnCommitCallbacks(execute=True):
                    execute(run.pk)
            else:
                execute(run.pk)
        run.refresh_from_db()
        return run

    def finding(self, project=None, **extra):
        project = project or self.project
        return StaticScanResultsDb.objects.create(project=project, organization=project.organization,
            scan_id=uuid.uuid4(), vuln_id=uuid.uuid4(), title="Unsafe call", scanner="Semgrep",
            severity="High", vuln_status="Open", false_positive="No", **extra)

    def test_repeat_scan_keeps_asset_and_service_identity(self):
        first = self.run_scan()
        asset, service = Asset.objects.get(), Service.objects.get()
        second = self.run_scan()
        self.assertEqual(Asset.objects.get().pk, asset.pk)
        self.assertEqual(Service.objects.get().pk, service.pk)
        self.assertEqual(first.status, "complete")
        self.assertEqual(second.changes.count(), 0)
        self.assertEqual(DiscoveryRun.objects.count(), 2)
        self.project.refresh_from_db()
        self.assertEqual(self.project.total_vuln, 35)

    def test_close_needs_two_refusals_and_reopens_same_service(self):
        self.run_scan()
        service = Service.objects.get()
        self.run_scan([observation("refused")])
        service.refresh_from_db()
        self.assertEqual(service.state, "open")
        closed = self.run_scan([observation("refused")])
        service.refresh_from_db()
        self.assertEqual(service.state, "closed")
        self.assertEqual(closed.changes.get().kind, "service_closed")
        opened = self.run_scan()
        self.assertEqual(Service.objects.get().pk, service.pk)
        self.assertEqual(opened.changes.get().kind, "service_reopened")

    def test_unknown_resets_refusal_confirmation_and_preserves_open(self):
        self.run_scan()
        self.run_scan([observation("refused")])
        unknown = self.run_scan([observation("unknown")])
        self.run_scan([observation("refused")])
        service = Service.objects.get()
        self.assertEqual(service.state, "open")
        self.assertEqual(service.refused_count, 1)
        self.assertEqual(unknown.status, "partial")
        self.assertEqual(Asset.objects.get().reachability, "no_open_ports")

    def test_failed_discovery_and_bad_batch_preserve_inventory(self):
        self.run_scan()
        finding = self.finding()
        before = (Asset.objects.get().last_seen, Service.objects.get().state)
        with self.assertLogs("attack_surface.services", level="ERROR"):
            failed = self.run_scan(error=OSError("DNS lookup failed"))
        self.assertEqual(failed.status, "failed")
        self.assertEqual((Asset.objects.get().last_seen, Service.objects.get().state), before)
        run = DiscoveryRun.objects.create(scope=self.scope, status="running")
        with self.assertRaises(ValueError):
            save_observations(run.pk, ["192.168.50.10"], [])
        finding.refresh_from_db()
        self.assertEqual(finding.vuln_status, "Open")
        self.assertEqual(Service.objects.count(), 1)

    def test_scope_and_project_boundaries_separate_same_ip(self):
        self.run_scan()
        second = Scope.objects.create(project=self.project, name="UAT VM", environment="UAT", target="192.168.50.10", ports="4000", http_ports="4000", https_ports="", discovery_mode="selected")
        self.run_scan(scope=second)
        self.run_scan([observation("refused")])
        self.run_scan([observation("refused")])
        self.assertEqual(Service.objects.get(asset__scope=second).state, "open")
        self.assertEqual(Asset.objects.count(), 2)

    def test_failed_run_breaks_consecutive_refusal_confirmation(self):
        self.run_scan()
        self.run_scan([observation("refused")])
        with self.assertLogs("attack_surface.services", level="ERROR"):
            self.run_scan(error=OSError("Network unavailable"))
        self.run_scan([observation("refused")])
        service = Service.objects.get()
        self.assertEqual((service.state, service.refused_count), ("open", 1))

    def test_dns_address_not_observed_keeps_inventory_and_resets_confirmation(self):
        self.scope.target = "vm.lab"
        self.scope.allowed_networks = "192.168.50.0/24"
        self.scope.save()
        self.run_scan()
        self.run_scan([observation("refused")])
        run, _ = enqueue(self.scope.pk)
        with patch("attack_surface.services.collect", return_value=(["192.168.50.11"], [observation(address="192.168.50.11")])):
            execute(run.pk)
        original = Asset.objects.get(address="192.168.50.10")
        service = original.services.get()
        self.assertEqual((original.reachability, service.state, service.refused_count, service.last_result), ("unknown", "open", 0, "not_checked"))
        self.assertEqual(Asset.objects.count(), 2)

    def test_notifications_are_org_scoped_and_only_for_changes(self):
        run = self.run_scan(notify=True)
        self.assertTrue(Notification.objects.filter(recipient=self.user, verb__contains="Attack surface").exists())
        self.assertFalse(Notification.objects.filter(recipient=self.other).exists())
        count = Notification.objects.count()
        self.run_scan(notify=True)
        self.assertEqual(Notification.objects.count(), count)
        self.assertEqual(run.changes.count(), 2)

    def test_queue_claim_schedule_and_expiry(self):
        first, created = enqueue(self.scope.pk)
        second, duplicate = enqueue(self.scope.pk)
        self.assertTrue(created)
        self.assertFalse(duplicate)
        self.assertEqual(first.pk, second.pk)
        self.assertFalse(execute(uuid.uuid4()))
        first.status = "running"
        first.started_at = timezone.now() - timedelta(minutes=50)
        first.save()
        self.assertEqual(expire_stalled_runs(), 1)
        self.scope.enabled = True
        self.scope.next_run_at = timezone.now() - timedelta(seconds=1)
        self.scope.save()
        self.assertEqual(schedule_due(), 1)
        self.assertEqual(schedule_due(), 0)

    def test_scope_coverage_locked_after_history_metadata_still_editable(self):
        self.run_scan()
        self.scope.owner = "Security team"
        self.scope.full_clean()
        self.scope.target = "192.168.50.11"
        with self.assertRaises(ValidationError):
            self.scope.full_clean()

    def test_security_headers_change_and_original_evidence_retained(self):
        first = self.run_scan([observation(headers={})])
        second = self.run_scan([observation(headers={"x-frame-options": "DENY"})])
        first.refresh_from_db()
        self.assertEqual(first.observations[0]["evidence"]["headers"], {})
        self.assertEqual(second.changes.get().kind, "http_headers_changed")

    def test_context_priority_is_separate_and_reads_live_fp_status(self):
        self.run_scan()
        finding = self.finding(identity_hash="a" * 64, dup_hash="legacy")
        self.scope.criticality, self.scope.exposure = "critical", "internet"
        self.scope.save()
        link = FindingLink.objects.create(asset=Asset.objects.get(), static_finding=finding, reason="DEV deployment")
        self.assertEqual(context_priority(link)["score"], 80)
        finding.refresh_from_db()
        self.assertEqual((finding.severity, finding.identity_hash, finding.dup_hash), ("High", "a" * 64, "legacy"))
        finding.false_positive, finding.vuln_status = "Yes", "Closed"
        finding.save()
        link = FindingLink.objects.select_related("static_finding").get(pk=link.pk)
        self.assertEqual(context_priority(link)["score"], 0)
        self.run_scan()
        finding.refresh_from_db()
        self.assertEqual((finding.false_positive, finding.vuln_status), ("Yes", "Closed"))

    def test_real_pages_render_with_navigation_and_escaped_evidence(self):
        run = self.run_scan([observation(headers={"x-frame-options": "<script>alert(1)</script>"})])
        asset = Asset.objects.get()
        for name, kwargs in (("index", {}), ("create", {}), ("scope", {"scope_id": self.scope.pk}),
                             ("edit", {"scope_id": self.scope.pk}), ("run", {"run_id": run.pk}), ("asset", {"asset_id": asset.pk})):
            with self.subTest(page=name):
                response = self.client.get(reverse("attack_surface:" + name, kwargs=kwargs))
                self.assertEqual(response.status_code, 200)
                self.assertNotContains(response, "<script>alert(1)</script>")
        self.assertEqual(self.client.get(reverse("attack_surface:index") + "?project=bad").status_code, 404)

    def test_form_rejects_cross_org_project_and_unauthorized_scope(self):
        data = {"name": "New scope", "project": self.project.pk, "environment": "DEV", "target": "192.168.50.15",
                "ports": "4000", "http_ports": "4000", "https_ports": "", "criticality": "standard", "exposure": "unknown", "interval_minutes": 60,
                "discovery_mode": "selected", "discovery_ports": "1-65535", "schedule_kind": "interval", "schedule_timezone": "Asia/Ho_Chi_Minh"}
        form = ScopeForm(data, organization=self.org)
        self.assertFalse(form.is_valid())
        data["authorized"] = True
        form = ScopeForm(data, organization=self.org)
        self.assertTrue(form.is_valid(), form.errors)
        data["project"] = self.other_project.pk
        self.assertFalse(ScopeForm(data, organization=self.org).is_valid())

    def test_permissions_org_isolation_csrf_and_safe_get(self):
        run = self.run_scan()
        asset = Asset.objects.get()
        self.client.force_login(self.other)
        for name, kwargs in (("scope", {"scope_id": self.scope.pk}), ("run", {"run_id": run.pk}), ("asset", {"asset_id": asset.pk})):
            self.assertEqual(self.client.get(reverse("attack_surface:" + name, kwargs=kwargs)).status_code, 404)
        self.client.force_login(self.viewer)
        self.assertEqual(self.client.get(reverse("attack_surface:index")).status_code, 200)
        queue_url = reverse("attack_surface:queue", args=[self.scope.pk])
        self.assertEqual(self.client.post(queue_url).status_code, 403)
        self.client.force_login(self.user)
        self.assertEqual(self.client.get(queue_url).status_code, 405)
        csrf_client = Client(enforce_csrf_checks=True)
        csrf_client.force_login(self.user)
        self.assertEqual(csrf_client.post(queue_url).status_code, 403)
        self.assertEqual(self.client.post(queue_url).status_code, 302)
        self.assertEqual(self.scope.runs.filter(status="pending").count(), 1)

    def test_finding_association_rejects_other_project_live_status_and_unlink(self):
        self.run_scan()
        asset = Asset.objects.get()
        finding = self.finding()
        url = reverse("attack_surface:asset", args=[asset.pk])
        data = {"action": "link", "kind": "static", "finding_id": str(finding.vuln_id), "reason": "This application is deployed here"}
        self.assertEqual(self.client.post(url, data).status_code, 302)
        link = FindingLink.objects.get()
        finding.vuln_status = "Closed"
        finding.save()
        response = self.client.get(url)
        self.assertContains(response, "Closed")
        self.assertContains(response, "Excluded")
        foreign = self.finding(project=self.other_project)
        data["finding_id"] = str(foreign.vuln_id)
        self.assertContains(self.client.post(url, data), "must belong to this asset")
        self.assertEqual(FindingLink.objects.count(), 1)
        self.assertEqual(self.client.post(reverse("attack_surface:unlink", args=[asset.pk, link.pk])).status_code, 302)
        self.assertTrue(StaticScanResultsDb.objects.filter(pk=finding.pk).exists())

    def test_worker_one_shot_processes_queue_without_touching_findings(self):
        enqueue(self.scope.pk)
        output = io.StringIO()
        with patch("attack_surface.services.collect", return_value=(["192.168.50.10"], [observation()])):
            call_command("monitor_attack_surface", stdout=output)
        self.assertIn("complete", output.getvalue())
        self.assertEqual(StaticScanResultsDb.objects.count(), 0)


class MigrationTests(TransactionTestCase):
    def test_real_initial_migration_creates_only_new_tables_and_matches_models(self):
        migration = importlib.import_module("attack_surface.migrations.0001_initial").Migration("0001_initial", "attack_surface")
        current = ProjectState.from_apps(apps)
        before = current.clone()
        new_models = [Scope, DiscoveryRun, Asset, Service, Change, FindingLink]
        for model in new_models:
            before.remove_model("attack_surface", model._meta.model_name)
        next_migration = importlib.import_module("attack_surface.migrations.0002_nmap_discovery").Migration("0002_nmap_discovery", "attack_surface")
        controls = importlib.import_module("attack_surface.migrations.0003_scope_controls").Migration("0003_scope_controls", "attack_surface")
        standalone = importlib.import_module("attack_surface.migrations.0004_standalone_scopes").Migration("0004_standalone_scopes", "attack_surface")
        expected = standalone.mutate_state(controls.mutate_state(next_migration.mutate_state(migration.mutate_state(before))))
        changes = MigrationAutodetector(expected, current)._detect_changes()
        self.assertNotIn("attack_surface", changes)
        legacy_tables = set(connection.introspection.table_names()) - {m._meta.db_table for m in new_models}
        with connection.schema_editor() as editor:
            for model in reversed(new_models):
                editor.delete_model(model)
        try:
            with connection.schema_editor() as editor:
                intermediate = migration.apply(before, editor)
            org = Organization.objects.create(name="Migration compatibility")
            project = ProjectDb.objects.create(organization=org, project_name="Existing project")
            legacy = intermediate.apps.get_model("attack_surface", "Scope").objects.create(
                project_id=project.pk, name="Existing narrow scope", environment="DEV", target="192.168.50.10", enabled=True)
            old_run = intermediate.apps.get_model("attack_surface", "DiscoveryRun").objects.create(scope_id=legacy.pk, status="complete")
            with connection.schema_editor() as editor:
                intermediate = next_migration.apply(intermediate, editor)
                intermediate = controls.apply(intermediate, editor)
                standalone.apply(intermediate, editor)
            migrated = Scope.objects.get(pk=legacy.pk)
            self.assertEqual((migrated.discovery_mode, migrated.enabled), ("selected", True))
            self.assertTrue(DiscoveryRun.objects.filter(pk=old_run.pk, scope_id=legacy.pk, status="complete").exists())
            self.assertEqual(migrated.organization_id, org.pk)
            self.assertEqual(migrated.project_id, project.pk)
            self.assertEqual(migrated.group_name, "")
            self.assertTrue(migrated.monitoring_enabled)
            self.assertEqual(migrated.schedule_kind, "interval")
            self.assertEqual(Scope(project=project).discovery_mode, "nmap")
            tables = set(connection.introspection.table_names())
            self.assertTrue(legacy_tables.issubset(tables))
            self.assertTrue({m._meta.db_table for m in new_models}.issubset(tables))
            with connection.cursor() as cursor:
                constraints = connection.introspection.get_constraints(cursor, DiscoveryRun._meta.db_table)
            self.assertIn("asm_one_active_run", constraints)
        finally:
            # Restore the isolated test schema even if applying the migration failed.
            existing = set(connection.introspection.table_names())
            with connection.schema_editor() as editor:
                for model in new_models:
                    if model._meta.db_table not in existing:
                        editor.create_model(model)
