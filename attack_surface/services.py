import logging
import socket
import shutil
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from notifications.signals import notify

from .models import Asset, Change, DiscoveryRun, Scope, Service
from .probe import collect, resolve_targets, probe_port
from .nmap_probe import collect_nmap
from .validation import ports, discovery_ports
from .timing import utc_now
from .cancellation import DiscoveryCancelled

logger = logging.getLogger(__name__)


@transaction.atomic
def enqueue(scope_id, user=None, source="manual", test_ports=None):
    scope = Scope.objects.select_for_update().get(pk=scope_id)
    if not scope.monitoring_enabled:
        raise ValidationError("Network checks are disabled for this scope. Enable the master switch first.")
    selected = None
    if test_ports is not None:
        selected = ports(test_ports)
        allowed = discovery_ports(scope.discovery_ports) if scope.discovery_mode == "nmap" else set(ports(scope.ports))
        if not selected or len(selected) > 5 or not set(selected).issubset(allowed):
            raise ValidationError("Test at most 5 TCP ports within this scope's approved ports/range.")
    active = scope.runs.filter(status__in=("pending", "running")).first()
    if active:
        return active, False
    scope.full_clean()
    run = DiscoveryRun.objects.create(scope=scope, requested_by=user, source=source,
        kind="connectivity" if selected is not None else "discovery",
        configuration={"test_ports": selected} if selected is not None else {})
    if selected is None and scope.schedule_kind == "interval":
        scope.next_run_at = timezone.now() + timedelta(minutes=scope.interval_minutes)
        scope.save(update_fields=["next_run_at"])
    return run, True


def cancel_scope_runs(scope):
    """Caller holds the scope lock. Running processes check this persistent flag."""
    scope.runs.filter(status="pending").update(status="cancelled", cancel_requested=True,
        finished_at=timezone.now(), error="Scope disabled before execution; no network checks performed.")
    scope.runs.filter(status="running").update(cancel_requested=True)


def schedule_due():
    count = 0
    ids = Scope.objects.filter(enabled=True, monitoring_enabled=True).filter(
        Q(schedule_kind="interval") & (Q(next_run_at__isnull=True) | Q(next_run_at__lte=timezone.now()))
        | Q(schedule_kind="once", scheduled_for__lte=utc_now())
    ).values_list("pk", flat=True)
    for scope_id in list(ids):
        with transaction.atomic():
            scope = Scope.objects.select_for_update().filter(pk=scope_id, enabled=True, monitoring_enabled=True).first()
            if not scope:
                continue
            due = (scope.scheduled_for is not None and scope.scheduled_for <= utc_now()) if scope.schedule_kind == "once" else (scope.next_run_at is None or scope.next_run_at <= timezone.now())
            if due:
                _, created = enqueue(scope.pk, source="one-time" if scope.schedule_kind == "once" else "scheduled")
                if created and scope.schedule_kind == "once":
                    scope.enabled = False  # Consume only when actually queued, not while busy.
                    scope.save(update_fields=["enabled"])
                count += created
    return count


def send_change_notification(run_id):
    # Notification failure must not roll back verified observations or stop the worker.
    try:
        run = DiscoveryRun.objects.select_related("scope__project").filter(pk=run_id).first()
        if run is None:
            return
        count = run.changes.count()
        if not count:
            return
        recipients = get_user_model().objects.filter(
            organization_id=run.scope.organization_id, is_active=True
        ).filter(Q(role__role__in=("Admin", "Analyst")) | Q(is_superuser=True))
        metadata = {"url": "/attack-surface/scopes/%s/" % run.scope_id, "run_id": str(run.pk)}
        for recipient in recipients:
            responses = notify.send(run.scope.project if run.scope.project_id else run.scope, recipient=recipient,
                                    verb="Attack surface: %s (%s), %s observed changes" % (
                                        run.scope.name, run.scope.environment, count))
            # Keep module metadata even when global notification extra data is
            # disabled; do not change settings for the other notification flows.
            for _, notices in responses:
                for notice in notices or []:
                    notice.data = metadata
                    notice.save(update_fields=["data"])
    except Exception:
        logger.exception("Asset change notification could not be delivered for run %s", run_id)


@transaction.atomic
def save_observations(run_id, addresses, observations, discovery=None):
    scope_id = DiscoveryRun.objects.values_list("scope_id", flat=True).get(pk=run_id)
    Scope.objects.select_for_update().get(pk=scope_id)
    run = DiscoveryRun.objects.select_for_update().select_related("scope").get(pk=run_id)
    if run.status != "running":
        return
    scope = run.scope
    if not scope.monitoring_enabled or run.cancel_requested:
        run.status, run.finished_at, run.error = "cancelled", timezone.now(), "Scope disabled; inventory preserved."
        run.save(update_fields=["status", "finished_at", "error"])
        return
    if scope.discovery_mode == "nmap":
        if not discovery or discovery.get("engine") != "nmap" or set(discovery.get("checked_ports", {})) != set(addresses):
            raise ValueError("Missing Nmap coverage information; inventory preserved.")
        expected = {(address, port) for address in addresses for port in discovery["checked_ports"][address]}
    else:
        expected = {(address, port) for address in addresses for port in ports(scope.ports)}
    seen = {(row["address"], row["port"]) for row in observations}
    if (not addresses or expected != seen or len(seen) != len(observations)
            or any(row["state"] not in ("open", "refused", "unknown") for row in observations)):
        raise ValueError("Incomplete or inconsistent discovery observations; inventory was preserved.")
    now = timezone.now()
    grouped = {address: [] for address in addresses}
    for row in observations:
        grouped[row["address"]].append(row)
    warnings = list(discovery.get("warnings", [])) if discovery else []
    allow_close = discovery is None or discovery.get("complete") is True
    if not allow_close:
        warnings.append("Incomplete Nmap discovery: positive observations imported; service closure skipped for this run.")
    previous = scope.runs.filter(kind="discovery").exclude(pk=run.pk).exclude(status__in=("pending", "running")).first()
    if previous and previous.status in ("failed", "cancelled"):
        # An interrupted run breaks the sequence of consecutive confirmations.
        Service.objects.filter(asset__scope=scope).update(refused_count=0)

    def changed(asset, kind, detail, port=None):
        Change.objects.create(run=run, asset=asset, kind=kind, port=port, detail=detail)

    for address, rows in grouped.items():
        opened = any(row["state"] == "open" for row in rows)
        uncertain = any(row["state"] == "unknown" for row in rows)
        if uncertain:
            warnings.append("%s: %s TCP checks were inconclusive; no closure inferred from these checks." % (
                address, sum(row["state"] == "unknown" for row in rows)))
        asset = Asset.objects.filter(scope=scope, address=address).first()
        if not asset and not opened:
            continue  # An address without observed services is not a discovered asset.
        if not asset:
            asset = Asset.objects.create(scope=scope, address=address,
                                         hostname=scope.target if "/" not in scope.target and scope.target != address else "",
                                         first_seen=now, last_seen=now, last_checked=now)
            changed(asset, "asset_discovered", "First TCP service observed from %s." % run.vantage)
        asset.last_checked = now
        asset.reachability = "observed" if opened else "unknown" if uncertain else "no_open_ports"
        if opened:
            asset.last_seen = now
        asset.save(update_fields=["last_checked", "reachability", "last_seen"])
        for row in rows:
            service = Service.objects.filter(asset=asset, port=row["port"]).first()
            evidence = row["evidence"]
            if row["state"] == "open":
                if not service:
                    service = Service.objects.create(asset=asset, port=row["port"], first_seen=now,
                                                     last_seen=now, last_checked=now, evidence=evidence)
                    changed(asset, "service_opened", "TCP connection confirmed from %s." % run.vantage, row["port"])
                else:
                    if service.state == "closed":
                        changed(asset, "service_reopened", "TCP service observed again.", row["port"])
                    old_headers = service.evidence.get("headers")
                    new_headers = evidence.get("headers")
                    if old_headers is not None and new_headers is not None and old_headers != new_headers:
                        changed(asset, "http_headers_changed", "Observed security headers changed; see run evidence.", row["port"])
                    old_tls, new_tls = service.evidence.get("tls"), evidence.get("tls")
                    if old_tls and new_tls and old_tls != new_tls:
                        changed(asset, "tls_observation_changed", "TLS verification or certificate expiry observation changed; see run evidence.", row["port"])
                    service.state = "open"
                    service.last_result = "open"
                    service.refused_count = 0
                    service.last_seen = now
                    service.last_checked = now
                    service.evidence = evidence
                    service.save()
                if evidence.get("error") or evidence.get("tls", {}).get("verified") is False:
                    warnings.append("%s:%s: HTTP/TLS verification needs review; TCP is open." % (address, row["port"]))
            elif service:
                service.last_checked = now
                service.last_result = row["state"]
                if row["state"] == "refused" and allow_close:
                    service.refused_count += 1
                    # Require two consecutive explicit refusals; a timeout is never a closure.
                    if service.refused_count >= 2 and service.state == "open":
                        service.state = "closed"
                        changed(asset, "service_closed", "Connection refused in two consecutive runs; this is a service observation, not a finding closure.", row["port"])
                else:
                    service.refused_count = 0
                service.save(update_fields=["last_checked", "refused_count", "state", "last_result"])
    # DNS drift/outages do not retire previously observed addresses or close their services.
    Asset.objects.filter(scope=scope).exclude(address__in=addresses).update(reachability="unknown")
    Service.objects.filter(asset__scope=scope).exclude(asset__address__in=addresses).update(
        refused_count=0, last_result="not_checked")
    if discovery:
        for address in addresses:
            Service.objects.filter(asset__scope=scope, asset__address=address).exclude(
                port__in=discovery["checked_ports"][address]).update(refused_count=0, last_result="not_checked")
    if not allow_close:
        Service.objects.filter(asset__scope=scope).update(refused_count=0)
    run.observations = observations
    run.warnings = warnings
    run.discovery = discovery or {}
    run.status = "partial" if warnings else "complete"
    run.finished_at = now
    run.configuration["resolved_addresses"] = addresses
    run.save()
    transaction.on_commit(lambda: send_change_notification(run.pk))


def execute(run_id):
    now = timezone.now()
    claimed = DiscoveryRun.objects.filter(pk=run_id, status="pending").update(
        status="running", started_at=now, vantage=socket.gethostname())
    if not claimed:
        return False
    try:
        run = DiscoveryRun.objects.select_related("scope").get(pk=run_id)
        def check_enabled():
            if not DiscoveryRun.objects.filter(pk=run_id, status="running", cancel_requested=False,
                                               scope__monitoring_enabled=True).exists():
                raise DiscoveryCancelled("Scope disabled or cancellation requested; inventory preserved.")
        check_enabled()
        run.scope.full_clean()
        test_ports = run.configuration.get("test_ports")
        run.configuration = {field: getattr(run.scope, field) for field in (
            "target", "allowed_networks", "ports", "http_ports", "https_ports", "environment", "discovery_mode", "discovery_ports")}
        run.configuration["probe"] = "nmap-connect-discovery-v1" if run.scope.discovery_mode == "nmap" else "tcp-connect/http-headers/tls-verify-v1"
        if run.kind == "connectivity":
            run.configuration.update(probe="tcp-connection-test-v1", test_ports=test_ports)
        run.save(update_fields=["configuration"])
        if run.kind == "connectivity":
            # Same worker, database and resolver as discovery, without inventory writes.
            addresses = resolve_targets(run.scope)
            if len(addresses) > 16:
                raise ValueError("Connection tests support up to 16 addresses; create a smaller scope.")
            allowed = discovery_ports(run.scope.discovery_ports) if run.scope.discovery_mode == "nmap" else set(ports(run.scope.ports))
            if not test_ports or len(test_ports) > 5 or not set(test_ports).issubset(allowed):
                raise ValueError("Invalid connection test ports.")
            rows = []
            for address in addresses:
                for port in test_ports:
                    check_enabled()
                    rows.append(probe_port((address, port, address, None)))
            with transaction.atomic():
                Scope.objects.select_for_update().get(pk=run.scope_id)
                check_enabled()
                run.configuration["resolved_addresses"] = addresses
                run.discovery = {"engine": "connection-test", "nmap_available": bool(shutil.which("nmap")),
                    "database": "Worker read and wrote the shared application database.",
                    "note": "Open = TCP accepted; refused = endpoint rejected; unknown = reachability not confirmed. No authentication or full discovery was tested."}
                run.observations = rows
                run.status = "complete" if any(row["state"] == "open" for row in rows) else "partial"
                run.warnings = [] if run.status == "complete" else ["No tested TCP port accepted a connection. Check the target, listening ports, routing and firewall; this does not prove the VM is offline."]
                run.finished_at = timezone.now()
                run.save()
        elif run.scope.discovery_mode == "nmap":
            known = Service.objects.filter(asset__scope=run.scope).values_list("asset__address", "port")
            batch = collect_nmap(run.scope, known_services=known, check_enabled=check_enabled)
            save_observations(run.pk, batch.addresses, batch.observations, batch.summary)
        else:
            addresses, observations = collect(run.scope, check_enabled=check_enabled)
            save_observations(run.pk, addresses, observations)
    except (Scope.DoesNotExist, DiscoveryRun.DoesNotExist):
        # An authorized scope deletion may race with a claimed job or final save.
        # Do not recreate its rows or stop the worker's queue processing.
        pass
    except DiscoveryCancelled as exc:
        DiscoveryRun.objects.filter(pk=run_id, status="running").update(
            status="cancelled", finished_at=timezone.now(), error=str(exc)[:2000])
    except Exception as exc:
        logger.exception("Discovery run %s failed", run_id)
        DiscoveryRun.objects.filter(pk=run_id, status="running").update(
            status="failed", finished_at=timezone.now(), error=str(exc)[:2000])
    return True


def expire_stalled_runs():
    return DiscoveryRun.objects.filter(status="running", started_at__lt=timezone.now() - timedelta(minutes=45)).update(
        status="failed", finished_at=timezone.now(), error="Worker interrupted or exceeded 45 minutes. Inventory preserved; queue a new run.")


def context_priority(link):
    finding = link.finding
    if finding.vuln_status != "Open" or finding.false_positive in ("Yes", "Duplicate") or finding.vuln_duplicate == "Yes":
        return {"score": 0, "label": "Excluded", "reason": "Closed, false positive or duplicate finding."}
    base = {"Critical": 80, "High": 60, "Medium": 40, "Low": 20, "Informational": 5, "Information": 5}.get(finding.severity, 0)
    criticality = {"standard": 0, "important": 5, "critical": 10}[link.asset.scope.criticality]
    exposure = 10 if link.asset.scope.exposure == "internet" else 0
    score = min(100, base + criticality + exposure)
    return {"score": score, "label": "Urgent" if score >= 80 else "High" if score >= 60 else "Normal",
            "reason": "Severity %s: %s + asset criticality: %s + declared Internet exposure: %s. Exposure is user-declared; unknown adds 0. This is triage priority, not exploit verification." % (finding.severity, base, criticality, exposure)}
