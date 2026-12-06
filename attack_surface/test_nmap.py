"""Automatic discovery of previously undeclared ports; no live target scans."""
import copy
import subprocess
import uuid
from pathlib import Path
from unittest.mock import patch

from defusedxml.common import DefusedXmlException
from django.core.exceptions import ValidationError
from django.test import SimpleTestCase, TestCase
from notifications.models import Notification

from projects.models import ProjectDb
from staticscanners.models import StaticScanResultsDb
from user_management.models import Organization, UserProfile, UserRoles

from .forms import ScopeForm
from .models import Asset, DiscoveryRun, Scope, Service
from .nmap_probe import collect_nmap, discover_host, parse_report
from .services import enqueue, execute
from .validation import discovery_ports, port_spec

ADDRESS = "192.168.50.10"


def xml_report(opened=(22, 4000), selected="1-65535", address=ADDRESS, complete=True, timedout=False):
    count = len(discovery_ports(selected))
    entries = "".join('<port protocol="tcp" portid="%s"><state state="open" reason="syn-ack"/></port>' % port for port in opened)
    aggregated = '<extraports state="closed" count="%s"><extrareasons reason="conn-refused" count="%s"/></extraports>' % (count - len(opened), count - len(opened))
    finished = '<finished exit="success"/>' if complete else '<finished exit="error"/>'
    return ('<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap" version="7.80">'
            '<scaninfo type="connect" protocol="tcp" numservices="%s" services="%s"/>'
            '<host timedout="%s"><status state="up"/><address addr="%s" addrtype="ipv4"/>'
            '<ports>%s%s</ports></host><runstats>%s</runstats></nmaprun>' % (
                count, selected, "true" if timedout else "false", address, aggregated, entries, finished)).encode()


class NmapParsingTests(SimpleTestCase):
    def test_ranges_are_canonical_and_reject_arguments(self):
        self.assertEqual(len(discovery_ports("1-65535")), 65535)
        self.assertEqual(port_spec(discovery_ports("22,80,81,82,8080")), "22,80-82,8080")
        for value in ("0-65535", "65536", "100-1", "-sV", "22;echo hi", "1-2,", "1, 2 --script vuln"):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                discovery_ports(value)

    def test_complete_report_covers_all_ports_without_materializing_closed_rows(self):
        result = parse_report(xml_report(), ADDRESS, discovery_ports("1-65535"))
        self.assertEqual(result["open_ports"], [22, 4000])
        self.assertTrue(result["complete"])
        self.assertEqual(result["state_counts"], {"open": 2, "closed": 65533})

    def test_filtered_is_not_treated_as_open_or_closed_evidence(self):
        data = xml_report().replace(b'extraports state="closed"', b'extraports state="filtered"')
        result = parse_report(data, ADDRESS, discovery_ports("1-65535"))
        self.assertEqual(result["open_ports"], [22, 4000])
        self.assertEqual(result["state_counts"]["filtered"], 65533)

    def test_partial_and_timed_out_reports_keep_positive_observations(self):
        for data in (xml_report(complete=False), xml_report(timedout=True), xml_report().replace(b'count="65533"', b'count="1"')):
            result = parse_report(data, ADDRESS, discovery_ports("1-65535"))
            self.assertFalse(result["complete"])
            self.assertEqual(result["open_ports"], [22, 4000])

    def test_wrong_target_and_wrong_coverage_are_rejected(self):
        for data in (xml_report(address="192.168.50.99"), xml_report(selected="1-4000")):
            with self.assertRaises(ValueError):
                parse_report(data, ADDRESS, discovery_ports("1-65535"))

    def test_duplicate_ports_and_entities_are_rejected(self):
        with self.assertRaises(ValueError):
            parse_report(xml_report(opened=(22, 22)), ADDRESS, discovery_ports("1-65535"))
        with self.assertRaises(DefusedXmlException):
            parse_report(b'<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun scanner="nmap">&x;</nmaprun>', ADDRESS, {22})

    def test_command_uses_connect_scan_numeric_target_and_no_shell(self):
        def fake_run(command, **kwargs):
            self.assertEqual(command[-1], ADDRESS)
            self.assertIn("-sT", command)
            self.assertIn("-Pn", command)
            self.assertNotIn("--script", command)
            self.assertNotIn("shell", kwargs)
            self.assertEqual(command[command.index("-p") + 1], "1-65535")
            Path(command[command.index("-oX") + 1]).write_bytes(xml_report())
            return subprocess.CompletedProcess(command, 0, stderr=b"")
        with patch("attack_surface.nmap_probe.subprocess.run", side_effect=fake_run):
            result = discover_host("/usr/bin/nmap", ADDRESS, discovery_ports("1-65535"), "1-65535", 260)
        self.assertTrue(result["complete"])

    def test_subprocess_timeout_never_returns_complete_coverage(self):
        with patch("attack_surface.nmap_probe.subprocess.run", side_effect=subprocess.TimeoutExpired("nmap", 2)):
            result = discover_host("nmap", ADDRESS, {22}, "22", 2)
        self.assertFalse(result["complete"])

    def test_missing_nmap_does_not_silently_fall_back_to_selected_ports(self):
        with patch("attack_surface.nmap_probe.shutil.which", return_value=None):
            with self.assertRaisesMessage(RuntimeError, "Nmap is not installed"):
                collect_nmap(Scope(target=ADDRESS))


class AutomaticDiscoveryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.create(name="Nmap test organization")
        cls.role = UserRoles.objects.create(role="Analyst")
        cls.user = UserProfile.objects.create(organization=cls.org, role=cls.role, email="nmap@example.test", name="Analyst")
        cls.project = ProjectDb.objects.create(organization=cls.org, project_name="DEV", total_vuln=35)

    def setUp(self):
        self.scope = Scope.objects.create(project=self.project, name="DEV auto discovery", environment="DEV",
            target=ADDRESS, ports="22", http_ports="", https_ports="")

    def scan(self, opened=(22, 4000), complete=True, followup=None):
        result = parse_report(xml_report(opened=opened, complete=complete), ADDRESS, discovery_ports("1-65535"))
        def fake_probe(task):
            address, port, _, _ = task
            state = followup or ("open" if port in opened else "refused")
            return {"address": address, "port": port, "state": state,
                    "evidence": {"tcp_connected": True} if state == "open" else {"error": state}}
        run, created = enqueue(self.scope.pk, self.user)
        self.assertTrue(created)
        with patch("attack_surface.nmap_probe.shutil.which", return_value="/usr/bin/nmap"), \
             patch("attack_surface.nmap_probe.discover_host", return_value=copy.deepcopy(result)) as nmap, \
             patch("attack_surface.nmap_probe.probe_port", side_effect=fake_probe), \
             self.captureOnCommitCallbacks(execute=True):
            execute(run.pk)
        nmap.assert_called_once()
        self.assertEqual(nmap.call_args.args[3], "1-65535")
        run.refresh_from_db()
        return run

    def test_new_port_is_discovered_even_when_not_in_manual_list(self):
        first = self.scan()
        asset = Asset.objects.get()
        original = dict(asset.services.values_list("port", "pk"))
        self.assertEqual(set(original), {22, 4000})
        second = self.scan((22, 4000, 8080))
        self.assertEqual(set(asset.services.values_list("port", flat=True)), {22, 4000, 8080})
        self.assertEqual(asset.services.get(port=4000).pk, original[4000])
        self.assertEqual(second.changes.get().port, 8080)
        self.assertEqual(second.changes.get().kind, "service_opened")
        self.assertEqual(first.discovery["ports_per_host"], 65535)
        self.assertEqual(Asset.objects.count(), 1)
        self.project.refresh_from_db()
        self.assertEqual(self.project.total_vuln, 35)
        self.assertTrue(Notification.objects.filter(recipient=self.user, verb__contains="Attack surface").exists())

    def test_repeated_full_discovery_does_not_duplicate_or_notify_again(self):
        self.scan()
        count = Notification.objects.count()
        repeated = self.scan()
        self.assertEqual(Service.objects.count(), 2)
        self.assertEqual(repeated.changes.count(), 0)
        self.assertEqual(Notification.objects.count(), count)

    def test_discovered_service_closes_after_two_refusals_and_reopens(self):
        self.scan()
        service = Service.objects.get(port=4000)
        self.scan((22,))
        service.refresh_from_db()
        self.assertEqual((service.state, service.refused_count), ("open", 1))
        closed = self.scan((22,))
        service.refresh_from_db()
        self.assertEqual(service.state, "closed")
        self.assertEqual(closed.changes.get().kind, "service_closed")
        reopened = self.scan()
        self.assertEqual(Service.objects.get(port=4000).pk, service.pk)
        self.assertEqual(reopened.changes.get().kind, "service_reopened")

    def test_partial_discovery_imports_new_port_without_closing_old_service(self):
        self.scan()
        partial = self.scan((22, 8080), complete=False)
        self.assertEqual(partial.status, "partial")
        self.assertFalse(partial.discovery["complete"])
        self.assertEqual(Service.objects.get(port=4000).state, "open")
        self.assertEqual(Service.objects.get(port=4000).refused_count, 0)
        self.assertTrue(Service.objects.filter(port=8080).exists())
        self.scan((22, 8080))
        self.assertEqual(Service.objects.get(port=4000).state, "open")
        self.scan((22, 8080))
        self.assertEqual(Service.objects.get(port=4000).state, "closed")

    def test_positive_nmap_result_survives_inconclusive_followup(self):
        run = self.scan(followup="unknown")
        self.assertEqual(run.status, "partial")
        self.assertEqual(Service.objects.get(port=4000).state, "open")
        self.assertEqual(Service.objects.get(port=4000).evidence["source"], "nmap-connect")

    def test_fp_fingerprint_and_finding_lifecycle_are_unchanged(self):
        finding = StaticScanResultsDb.objects.create(project=self.project, organization=self.org,
            scan_id=uuid.uuid4(), vuln_id=uuid.uuid4(), scanner="Semgrep", title="Test finding", severity="High",
            vuln_status="Closed", false_positive="Yes", identity_hash="a" * 64, dup_hash="legacy", note="Keep this review")
        before = (finding.vuln_id, finding.vuln_status, finding.false_positive, finding.identity_hash, finding.dup_hash, finding.note)
        self.scan()
        self.scan((22, 8080))
        finding.refresh_from_db()
        self.assertEqual((finding.vuln_id, finding.vuln_status, finding.false_positive, finding.identity_hash, finding.dup_hash, finding.note), before)

    def test_new_scope_form_does_not_require_service_ports(self):
        data = {"name": "UAT discovery", "project": self.project.pk, "environment": "UAT", "target": "192.168.50.20",
                "discovery_mode": "nmap", "discovery_ports": "1-65535", "ports": "", "http_ports": "", "https_ports": "",
                "criticality": "standard", "exposure": "unknown", "interval_minutes": 60, "authorized": True,
                "schedule_kind": "interval", "schedule_timezone": "Asia/Ho_Chi_Minh"}
        form = ScopeForm(data, organization=self.org)
        self.assertTrue(form.is_valid(), form.errors)
        scope = form.save()
        self.assertEqual(scope.discovery_mode, "nmap")
        self.assertEqual(scope.ports, "")

    def test_nmap_scope_limit_and_out_of_range_http_settings(self):
        self.scope.target = "192.168.50.0/24"
        with self.assertRaises(ValidationError):
            self.scope.full_clean()
        self.scope.target = ADDRESS
        self.scope.discovery_ports = "1-100"
        self.scope.http_ports = "8080"
        with self.assertRaises(ValidationError):
            self.scope.full_clean()

    def test_existing_scope_cannot_silently_expand_coverage(self):
        self.scan()
        self.scope.discovery_ports = "1-10000"
        with self.assertRaises(ValidationError):
            self.scope.full_clean()
