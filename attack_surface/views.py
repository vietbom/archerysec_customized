from urllib.parse import urlencode
from uuid import UUID

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.paginator import Paginator
from django.db import transaction
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST, require_http_methods

from staticscanners.models import StaticScanResultsDb
from webscanners.models import WebScanResultsDb

from .forms import ConnectionForm, DeleteScopeForm, LinkForm, OwnerForm, ScopeForm
from .models import Asset, Change, DiscoveryRun, FindingLink, Scope, Service
from .services import cancel_scope_runs, context_priority, enqueue
from .validation import discovery_ports, ports


def can_manage(user):
    return user.is_active and user.organization_id is not None and (user.is_superuser or str(user.role) in ("Admin", "Analyst"))


def check_write(request):
    if not can_manage(request.user):
        raise PermissionDenied


def scoped(request):
    return Scope.objects.filter(organization=request.user.organization)


@login_required
def index(request):
    scopes = scoped(request).select_related("project")
    project = request.GET.get("project", "")
    if project:
        try:
            project = UUID(project)
        except ValueError:
            raise Http404
        scopes = scopes.filter(project__uu_id=project)
    return render(request, "attack_surface/index.html", {
        "scopes": scopes, "asset_count": Asset.objects.filter(scope__in=scopes).count(),
        "service_count": Service.objects.filter(asset__scope__in=scopes, state="open").count(),
        "changes": Change.objects.filter(run__scope__in=scopes).select_related("asset__scope")[:15],
        "can_manage": can_manage(request.user),
    })


@login_required
@transaction.atomic
def scope_form(request, scope_id=None):
    check_write(request)
    query = scoped(request).select_for_update() if request.method == "POST" else scoped(request)
    scope = get_object_or_404(query, pk=scope_id) if scope_id else Scope(created_by=request.user, organization=request.user.organization)
    old_schedule = (scope.enabled, scope.schedule_kind, scope.interval_minutes, scope.monitoring_enabled)
    form = ScopeForm(request.POST or None, instance=scope, organization=request.user.organization)
    if request.method == "POST" and form.is_valid():
        scope = form.save()
        if not scope.monitoring_enabled:
            cancel_scope_runs(scope)
        elif old_schedule != (scope.enabled, scope.schedule_kind, scope.interval_minutes, scope.monitoring_enabled):
            scope.next_run_at = None
            scope.save(update_fields=["next_run_at"])
        messages.success(request, "Scope saved. Use Test connections before discovery. Network checks require the asset worker.")
        return redirect("attack_surface:scope", scope_id=scope.pk)
    return render(request, "attack_surface/scope_form.html", {"form": form, "scope": scope})


@login_required
def scope_detail(request, scope_id):
    scope = get_object_or_404(scoped(request).select_related("project"), pk=scope_id)
    allowed = discovery_ports(scope.discovery_ports) if scope.discovery_mode == "nmap" else set(ports(scope.ports))
    suggested = sorted(allowed.intersection({22, 443, 4000})) or sorted(allowed)[:1]
    return render(request, "attack_surface/scope.html", {
        "scope": scope, "assets": scope.assets.prefetch_related("services"),
        "connection_form": ConnectionForm(initial={"test_ports": ",".join(map(str, suggested))}),
        "runs": Paginator(scope.runs.all(), 20).get_page(request.GET.get("runs_page")), "can_manage": can_manage(request.user),
        "changes": Paginator(Change.objects.filter(run__scope=scope).select_related("asset"), 25).get_page(request.GET.get("changes_page")),
    })


@login_required
@require_POST
def queue(request, scope_id):
    check_write(request)
    scope = get_object_or_404(scoped(request), pk=scope_id)
    try:
        _, created = enqueue(scope.pk, user=request.user)
        messages.success(request, "Discovery queued. The asset worker will process it." if created else "A check is already queued or running.")
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    return redirect("attack_surface:scope", scope_id=scope.pk)


@login_required
@require_POST
def test_connections(request, scope_id):
    check_write(request)
    scope = get_object_or_404(scoped(request), pk=scope_id)
    form = ConnectionForm(request.POST)
    if form.is_valid():
        try:
            run, created = enqueue(scope.pk, request.user, source="manual", test_ports=form.cleaned_data["test_ports"])
            messages.info(request, "Connection test queued on the asset worker." if created else "This scope already has a queued or running check; showing that job.")
            return redirect("attack_surface:run", run_id=run.pk)
        except ValidationError as exc:
            messages.error(request, " ".join(exc.messages))
    else:
        messages.error(request, " ".join(str(error) for errors in form.errors.values() for error in errors))
    return redirect("attack_surface:scope", scope_id=scope.pk)


@login_required
@require_POST
@transaction.atomic
def toggle(request, scope_id):
    check_write(request)
    scope = get_object_or_404(scoped(request).select_for_update(), pk=scope_id)
    value = request.POST.get("monitoring_enabled")
    if value not in ("0", "1"):
        raise Http404
    scope.monitoring_enabled = value == "1"
    scope.save(update_fields=["monitoring_enabled"])
    if not scope.monitoring_enabled:
        cancel_scope_runs(scope)
    messages.success(request, "Network checks enabled." if scope.monitoring_enabled else "Network checks disabled. Queued work cancelled; a running worker receives a stop request. Already sent packets cannot be recalled.")
    return redirect("attack_surface:scope", scope_id=scope.pk)


@login_required
@require_http_methods(["GET", "POST"])
@transaction.atomic
def delete_scope(request, scope_id):
    check_write(request)
    query = scoped(request).select_for_update() if request.method == "POST" else scoped(request)
    scope = get_object_or_404(query, pk=scope_id)
    form = DeleteScopeForm(request.POST if request.method == "POST" else None)
    if request.method == "POST" and form.is_valid():
        name = scope.name
        # Serialize with enqueue/save_observations. Missing run rows also cause
        # a running worker's cancellation callback to stop network collection.
        scope.monitoring_enabled = scope.enabled = False
        scope.save(update_fields=["monitoring_enabled", "enabled"])
        cancel_scope_runs(scope)
        scope.delete()
        messages.success(request, "Scope '%s' and its monitoring data were deleted. Projects, scanner reports and original findings were preserved." % name)
        return redirect("attack_surface:index")
    return render(request, "attack_surface/scope_delete.html", {
        "scope": scope, "form": form,
        "counts": {"assets": scope.assets.count(), "services": Service.objects.filter(asset__scope=scope).count(),
                   "runs": scope.runs.count(), "changes": Change.objects.filter(run__scope=scope).count(),
                   "links": FindingLink.objects.filter(asset__scope=scope).count()},
        "active_runs": scope.runs.filter(status__in=("pending", "running")).count(),
    })


@login_required
def run_detail(request, run_id):
    run = get_object_or_404(DiscoveryRun.objects.select_related("scope__project").filter(scope__in=scoped(request)), pk=run_id)
    state = request.GET.get("state", "")
    observations = [row for row in run.observations if not state or row["state"] == state]
    return render(request, "attack_surface/run.html", {
        "run": run, "observations": Paginator(observations, 100).get_page(request.GET.get("page")), "state": state})


@login_required
def asset_detail(request, asset_id):
    asset = get_object_or_404(Asset.objects.select_related("scope__project").filter(scope__in=scoped(request)), pk=asset_id)
    owner_form, link_form = OwnerForm(instance=asset), LinkForm()
    if request.method == "POST":
        check_write(request)
        if request.POST.get("action") == "owner":
            owner_form = OwnerForm(request.POST, instance=asset)
            if owner_form.is_valid():
                owner_form.save()
                return redirect("attack_surface:asset", asset_id=asset.pk)
        elif request.POST.get("action") == "link":
            if not asset.scope.project_id:
                raise PermissionDenied("Standalone monitoring has no scanner project to link findings from.")
            link_form = LinkForm(request.POST)
            if link_form.is_valid():
                kind = link_form.cleaned_data["kind"]
                model = StaticScanResultsDb if kind == "static" else WebScanResultsDb
                finding = model.objects.filter(vuln_id=link_form.cleaned_data["finding_id"],
                                               project_id=asset.scope.project_id,
                                               organization=request.user.organization).first()
                if finding is None:
                    link_form.add_error("finding_id", "Finding must belong to this asset's project and organization.")
                else:
                    field = "static_finding" if kind == "static" else "web_finding"
                    FindingLink.objects.update_or_create(asset=asset, **{field: finding},
                        defaults={"reason": link_form.cleaned_data["reason"], "created_by": request.user})
                    return redirect("attack_surface:asset", asset_id=asset.pk)
        else:
            raise PermissionDenied
    links = list(asset.finding_links.select_related("static_finding", "web_finding", "asset__scope"))
    for link in links:
        link.priority = context_priority(link)
        namespace = "staticscanners" if link.static_finding_id else "webscanners"
        link.url = reverse(namespace + ":scan_details") + "?" + urlencode({"vuln_id": link.finding.vuln_id})
    links.sort(key=lambda link: link.priority["score"], reverse=True)
    return render(request, "attack_surface/asset.html", {
        "asset": asset, "services": asset.services.all(), "links": links,
        "owner_form": owner_form, "link_form": link_form, "can_manage": can_manage(request.user),
        "changes": asset.changes.select_related("run")[:30],
    })


@login_required
@require_POST
def unlink(request, asset_id, link_id):
    check_write(request)
    asset = get_object_or_404(Asset.objects.filter(scope__in=scoped(request)), pk=asset_id)
    get_object_or_404(FindingLink, pk=link_id, asset=asset).delete()
    return redirect("attack_surface:asset", asset_id=asset.pk)
