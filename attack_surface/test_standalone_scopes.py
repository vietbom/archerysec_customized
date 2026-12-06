"""Standalone monitoring uses its own tenant boundary, inventory and lifecycle."""
from unittest.mock import patch

from django.core.exceptions import ValidationError
from django.test import TestCase
from django.urls import reverse
from notifications.models import Notification

from projects.models import ProjectDb
from user_management.models import Organization, UserProfile, UserRoles
from .forms import ScopeForm
from .models import Asset, Change, DiscoveryRun, FindingLink, Scope, Service
from .services import enqueue, execute, save_observations, schedule_due, send_change_notification
from .tests import observation


class StandaloneScopeTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Infrastructure")
        self.other_org = Organization.objects.create(name="Other organization")
        role = UserRoles.objects.create(role="Analyst")
        self.user = UserProfile.objects.create(organization=self.org, role=role, email="operator@example.test", name="Operator", is_active=True)
        self.other = UserProfile.objects.create(organization=self.other_org, role=role, email="other@example.test", name="Other", is_active=True)
        self.client.force_login(self.user)
        self.scope = Scope.objects.create(organization=self.org, name="Shared VM", group_name="Shared infrastructure",
            environment="OTHER", target="192.168.50.10", discovery_mode="selected", ports="4000", http_ports="4000", https_ports="")

    def record(self, state="open"):
        run, created = enqueue(self.scope.pk)
        self.assertTrue(created)
        run.status = "running"
        run.save(update_fields=["status"])
        save_observations(run.pk, [self.scope.target], [observation(state)])
        run.refresh_from_db()
        return run

    def test_create_without_project_through_ui_and_keep_custom_group(self):
        data = {"name": "Independent VM", "project": "", "group_name": "Operations", "environment": "OTHER",
                "target": "192.168.50.11", "discovery_mode": "selected", "discovery_ports": "1-65535", "ports": "22",
                "http_ports": "", "https_ports": "", "criticality": "standard", "exposure": "internal",
                "schedule_kind": "interval", "interval_minutes": 60, "schedule_timezone": "Asia/Ho_Chi_Minh", "authorized": True}
        response = self.client.post(reverse("attack_surface:create"), data)
        self.assertEqual(response.status_code, 302)
        scope = Scope.objects.get(name="Independent VM")
        self.assertIsNone(scope.project_id)
        self.assertEqual((scope.organization_id, scope.group_name), (self.org.pk, "Operations"))
        self.assertFalse(scope.monitoring_enabled)
        self.assertEqual(ProjectDb.objects.count(), 0)
        self.assertEqual(scope.runs.count(), 0)

    def test_project_callers_inherit_organization_and_cross_org_project_is_rejected(self):
        project = ProjectDb.objects.create(organization=self.org, project_name="NodeGoat")
        scope = Scope.objects.create(project=project, name="Linked VM", environment="DEV", target="192.168.50.12")
        self.assertEqual(scope.organization_id, self.org.pk)
        scope.organization = self.other_org
        with self.assertRaisesMessage(ValidationError, "scope's organization"):
            scope.full_clean()
        form = ScopeForm({"project": project.pk}, organization=self.other_org)
        self.assertFalse(form.is_valid())
        self.assertIn("project", form.errors)

    def test_schedule_and_worker_discovery_without_project(self):
        self.scope.enabled = True
        self.scope.save(update_fields=["enabled"])
        self.assertEqual(schedule_due(), 1)
        run = self.scope.runs.get()
        with patch("attack_surface.services.collect", return_value=([self.scope.target], [observation()])):
            self.assertTrue(execute(run.pk))
        run.refresh_from_db()
        self.assertEqual(run.status, "complete")
        self.assertEqual(Service.objects.get().port, 4000)
        response = self.client.post(reverse("attack_surface:test_connections", args=[self.scope.pk]), {"test_ports": "4000"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.scope.runs.get(status="pending").kind, "connectivity")

    def test_service_identity_closed_and_reopened_preserves_history(self):
        first = self.record()
        service = Service.objects.get()
        self.record()
        self.record("refused")
        self.record("refused")
        service.refresh_from_db()
        self.assertEqual(service.state, "closed")
        last = self.record()
        service.refresh_from_db()
        self.assertEqual(service.state, "open")
        self.assertEqual(Service.objects.count(), 1)
        self.assertTrue(first.changes.filter(kind="service_opened").exists())
        self.assertTrue(last.changes.filter(kind="service_reopened").exists())

    def test_standalone_notifications_use_scope_actor_and_same_org_recipients(self):
        run = self.record()
        send_change_notification(run.pk)
        notice = Notification.objects.get()
        self.assertEqual(notice.recipient_id, self.user.pk)
        self.assertEqual(notice.actor, self.scope)
        self.assertEqual(notice.data["url"], reverse("attack_surface:scope", args=[self.scope.pk]))

    def test_pages_display_group_and_hide_finding_link_action(self):
        run = self.record()
        asset = Asset.objects.get()
        for name, args in (("index", []), ("scope", [self.scope.pk]), ("asset", [asset.pk]), ("delete", [self.scope.pk])):
            response = self.client.get(reverse("attack_surface:" + name, args=args))
            self.assertContains(response, "Shared infrastructure")
        asset_url = reverse("attack_surface:asset", args=[asset.pk])
        self.assertNotContains(self.client.get(asset_url), "Link an existing finding")
        self.assertEqual(self.client.post(asset_url, {"action": "link"}).status_code, 403)
        self.assertEqual(FindingLink.objects.count(), 0)
        self.assertEqual(self.client.get(reverse("attack_surface:run", args=[run.pk])).status_code, 200)
        response = self.client.get(reverse("attack_surface:create"))
        self.assertContains(response, "Standalone monitoring (no scanner project)")
        self.assertContains(response, 'class="asm-editor-grid"')

    def test_organization_isolation_for_all_standalone_resources(self):
        run = self.record()
        asset = Asset.objects.get()
        self.client.force_login(self.other)
        self.assertNotContains(self.client.get(reverse("attack_surface:index")), self.scope.name)
        for name, args in (("scope", [self.scope.pk]), ("edit", [self.scope.pk]), ("asset", [asset.pk]),
                           ("run", [run.pk]), ("delete", [self.scope.pk])):
            self.assertEqual(self.client.get(reverse("attack_surface:" + name, args=args)).status_code, 404)
        for name in ("queue", "toggle", "test_connections", "delete"):
            self.assertEqual(self.client.post(reverse("attack_surface:" + name, args=[self.scope.pk])).status_code, 404)
        self.assertTrue(Scope.objects.filter(pk=self.scope.pk).exists())

    def test_deleting_scanner_project_preserves_monitoring_scope_and_history(self):
        project = ProjectDb.objects.create(organization=self.org, project_name="Linked project")
        self.scope.project = project
        self.scope.save(update_fields=["project"])
        run = self.record()
        project.delete()
        self.scope.refresh_from_db()
        self.assertIsNone(self.scope.project_id)
        self.assertEqual(self.scope.organization_id, self.org.pk)
        self.assertTrue(DiscoveryRun.objects.filter(pk=run.pk).exists())
        self.assertEqual(Service.objects.count(), 1)
        self.assertEqual(self.client.get(reverse("attack_surface:scope", args=[self.scope.pk])).status_code, 200)
        self.record()

    def test_standalone_scope_delete_removes_monitoring_records_only(self):
        project = ProjectDb.objects.create(organization=self.org, project_name="Unrelated security project")
        self.record()
        response = self.client.post(reverse("attack_surface:delete", args=[self.scope.pk]), {"confirm_delete": True})
        self.assertEqual(response.status_code, 302)
        for model in (Scope, DiscoveryRun, Asset, Service, Change):
            self.assertFalse(model.objects.exists())
        self.assertTrue(ProjectDb.objects.filter(pk=project.pk).exists())

    def test_group_can_change_after_history_but_org_and_project_cannot(self):
        self.record()
        self.scope.group_name = "New operational grouping"
        self.scope.full_clean()
        self.scope.save(update_fields=["group_name"])
        self.scope.organization = self.other_org
        with self.assertRaises(ValidationError):
            self.scope.full_clean()
