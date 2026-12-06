"""Deleting a scope affects only its monitoring records and stops queued work."""
import io
import uuid
from unittest.mock import patch

from django.core.management import call_command
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone

from projects.models import ProjectDb
from staticscanners.models import StaticScanResultsDb
from user_management.models import Organization, UserProfile, UserRoles
from webscanners.models import WebScanResultsDb

from .models import Asset, Change, DiscoveryRun, FindingLink, Scope, Service
from .services import enqueue, execute


class ScopeDeletionTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Deletion organization")
        self.project = ProjectDb.objects.create(organization=self.org, project_name="DEV", total_vuln=2)
        self.user = UserProfile.objects.create(organization=self.org, name="Analyst", email="delete@example.test",
            role=UserRoles.objects.create(role="Analyst"))
        self.scope = Scope.objects.create(project=self.project, name="DEV VM", environment="DEV", target="192.168.60.137",
            discovery_mode="selected", ports="4000", http_ports="4000", https_ports="", enabled=True)
        self.client.force_login(self.user)
        self.url = reverse("attack_surface:delete", args=[self.scope.pk])

    def inventory(self):
        now = timezone.now()
        run = DiscoveryRun.objects.create(scope=self.scope, status="complete", started_at=now, finished_at=now)
        asset = Asset.objects.create(scope=self.scope, address=self.scope.target, first_seen=now, last_seen=now, last_checked=now)
        Service.objects.create(asset=asset, port=4000, first_seen=now, last_seen=now, last_checked=now)
        Change.objects.create(run=run, asset=asset, kind="service_opened", port=4000, detail="TCP connection accepted")
        return run, asset

    def test_get_shows_confirmation_and_counts_without_changing_data(self):
        self.inventory()
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Delete scope permanently")
        self.assertEqual(response.context["counts"], dict(assets=1, services=1, runs=1, changes=1, links=0))
        self.assertTrue(Scope.objects.filter(pk=self.scope.pk).exists())
        self.scope.refresh_from_db()
        self.assertTrue(self.scope.enabled)

    def test_deletion_requires_confirmation_and_post(self):
        response = self.client.post(self.url, {})
        self.assertEqual(response.status_code, 200)
        self.assertIn("confirm_delete", response.context["form"].errors)
        self.assertTrue(Scope.objects.filter(pk=self.scope.pk).exists())
        self.assertEqual(self.client.put(self.url).status_code, 405)

    def test_confirmed_delete_removes_monitoring_rows_preserves_findings_and_project(self):
        _, asset = self.inventory()
        static = StaticScanResultsDb.objects.create(project=self.project, organization=self.org, scan_id=uuid.uuid4(),
            vuln_id=uuid.uuid4(), scanner="Semgrep", title="Static finding", severity="High", vuln_status="Open",
            false_positive="No", identity_hash="a" * 64, dup_hash="b" * 64)
        web = WebScanResultsDb.objects.create(project=self.project, organization=self.org, scan_id=uuid.uuid4(),
            vuln_id=uuid.uuid4(), scanner="Zap", title="Web finding", severity="Medium", vuln_status="Closed",
            false_positive="Yes", identity_hash="c" * 64, dup_hash="d" * 64)
        FindingLink.objects.create(asset=asset, static_finding=static, created_by=self.user, reason="DEV deployment")
        FindingLink.objects.create(asset=asset, web_finding=web, created_by=self.user, reason="DEV URL")
        response = self.client.post(self.url, {"confirm_delete": "on"})
        self.assertRedirects(response, reverse("attack_surface:index"))
        for model in (Scope, Asset, Service, DiscoveryRun, Change, FindingLink):
            self.assertFalse(model.objects.exists(), model.__name__)
        self.project.refresh_from_db()
        self.assertEqual(self.project.total_vuln, 2)
        static.refresh_from_db()
        web.refresh_from_db()
        self.assertEqual((static.vuln_status, static.false_positive, static.identity_hash), ("Open", "No", "a" * 64))
        self.assertEqual((web.vuln_status, web.false_positive, web.identity_hash), ("Closed", "Yes", "c" * 64))

    def test_pending_work_is_deleted_and_cannot_execute(self):
        run, _ = enqueue(self.scope.pk)
        self.client.post(self.url, {"confirm_delete": "on"})
        with patch("attack_surface.services.collect") as collect:
            self.assertFalse(execute(run.pk))
        collect.assert_not_called()

    def test_running_worker_stops_when_scope_deleted_and_command_continues(self):
        run, _ = enqueue(self.scope.pk)
        other = Scope.objects.create(project=self.project, name="Another VM", environment="DEV", target="192.168.60.138",
            discovery_mode="selected", ports="4000", http_ports="", https_ports="")
        other_run, _ = enqueue(other.pk)
        def collect(scope, check_enabled):
            if scope.pk == self.scope.pk:
                response = self.client.post(self.url, {"confirm_delete": "on"})
                self.assertEqual(response.status_code, 302)
                check_enabled()  # Missing job is a cancellation, not a worker crash.
                self.fail("A deleted scope must stop collection")
            return [other.target], [dict(address=other.target, port=4000, state="open", evidence={})]
        output = io.StringIO()
        with patch("attack_surface.services.collect", side_effect=collect):
            call_command("monitor_attack_surface", stdout=output)
        self.assertIn("%s: deleted" % run.pk, output.getvalue())
        other_run.refresh_from_db()
        self.assertEqual(other_run.status, "complete")
        self.assertFalse(DiscoveryRun.objects.filter(pk=run.pk).exists())

    def test_deleted_scope_after_collection_does_not_recreate_inventory(self):
        run, _ = enqueue(self.scope.pk)
        def collect(scope, **kwargs):
            self.client.post(self.url, {"confirm_delete": "on"})
            return [scope.target], [dict(address=scope.target, port=4000, state="open", evidence={})]
        with patch("attack_surface.services.collect", side_effect=collect):
            self.assertTrue(execute(run.pk))
        self.assertFalse(Asset.objects.exists())
        self.assertFalse(DiscoveryRun.objects.exists())

    def test_deletion_is_limited_to_organization(self):
        org = Organization.objects.create(name="Other organization")
        project = ProjectDb.objects.create(organization=org, project_name="Other")
        scope = Scope.objects.create(project=project, name="Other VM", environment="UAT", target="192.168.60.131")
        url = reverse("attack_surface:delete", args=[scope.pk])
        self.assertEqual(self.client.get(url).status_code, 404)
        self.assertEqual(self.client.post(url, {"confirm_delete": "on"}).status_code, 404)
        self.assertTrue(Scope.objects.filter(pk=scope.pk).exists())

    def test_viewer_cannot_delete_or_see_delete_links(self):
        self.user.role = UserRoles.objects.create(role="Viewer")
        self.user.save()
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.assertEqual(self.client.post(self.url, {"confirm_delete": "on"}).status_code, 403)
        self.assertNotContains(self.client.get(reverse("attack_surface:index")), "Delete scope")
        self.assertNotContains(self.client.get(reverse("attack_surface:scope", args=[self.scope.pk])), "Delete scope")

    def test_csrf_is_required_for_delete(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.user)
        self.assertEqual(client.post(self.url, {"confirm_delete": "on"}).status_code, 403)
        self.assertTrue(Scope.objects.filter(pk=self.scope.pk).exists())

    def test_delete_links_are_available_to_manager_and_name_is_escaped(self):
        for url in (reverse("attack_surface:index"), reverse("attack_surface:scope", args=[self.scope.pk])):
            self.assertContains(self.client.get(url), self.url)
        self.scope.name = "<script>alert(1)</script>"
        self.scope.save()
        response = self.client.get(self.url)
        self.assertNotContains(response, self.scope.name)
        self.assertContains(response, "&lt;script&gt;")
