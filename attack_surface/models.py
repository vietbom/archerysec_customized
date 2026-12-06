import uuid

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models import Q

from .validation import validate_config

CRITICALITY = [("standard", "Standard"), ("important", "Important"), ("critical", "Critical")]
EXPOSURE = [("unknown", "Unknown"), ("internal", "Internal"), ("internet", "Internet (declared)")]
CHANGES = [("asset_discovered", "Asset discovered"), ("service_opened", "New service"),
           ("service_reopened", "Service reopened"), ("service_closed", "Service closed"),
           ("http_headers_changed", "HTTP headers changed"), ("tls_observation_changed", "TLS observation changed")]


class Scope(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.ForeignKey("user_management.Organization", on_delete=models.CASCADE, related_name="asset_scopes")
    project = models.ForeignKey("projects.ProjectDb", on_delete=models.SET_NULL, null=True, blank=True, related_name="asset_scopes")
    group_name = models.CharField(max_length=150, blank=True, help_text="Optional system or team grouping, e.g. Shared infrastructure. No scanner project is created.")
    name = models.CharField(max_length=120)
    environment = models.CharField(max_length=12, choices=[("DEV", "DEV"), ("UAT", "UAT"), ("OTHER", "Other")])
    target = models.CharField(max_length=253, help_text="One VM IP, hostname or CIDR. Nmap: up to 16 addresses; selected-port mode: up to 256.")
    allowed_networks = models.TextField(blank=True, help_text="For hostnames: allowed DNS answer IPs/CIDRs, one per line.")
    discovery_mode = models.CharField(max_length=12, choices=[("nmap", "Automatic TCP discovery (Nmap)"), ("selected", "Monitor selected ports (Python)")], default="nmap")
    discovery_ports = models.CharField(max_length=400, default="1-65535", help_text="Nmap scans this TCP range again on every run; the default covers all TCP ports.")
    ports = models.CharField(max_length=400, blank=True, default="22,80,443,4000,8080,8443,27017",
                             help_text="Optional additional TCP checks in Nmap mode; required for selected-port monitoring.")
    http_ports = models.CharField(max_length=400, blank=True, default="80,4000,8080")
    https_ports = models.CharField(max_length=400, blank=True, default="443,8443")
    owner = models.CharField(max_length=150, blank=True, help_text="Person/team responsible for this scope.")
    criticality = models.CharField(max_length=12, choices=CRITICALITY, default="standard")
    exposure = models.CharField(max_length=12, choices=EXPOSURE, default="unknown")
    monitoring_enabled = models.BooleanField(default=True, help_text="Master switch: allow network checks for this scope. Turning off cancels queued work and requests cancellation of a running check.")
    enabled = models.BooleanField(default=False, help_text="Allow scheduled discovery by the worker.")
    schedule_kind = models.CharField(max_length=12, choices=[("interval", "Repeat every N minutes"), ("once", "Once at a specific date/time")], default="interval")
    schedule_timezone = models.CharField(max_length=64, default="Asia/Ho_Chi_Minh", choices=[("Asia/Ho_Chi_Minh", "Vietnam (UTC+07:00)"), ("UTC", "UTC")])
    scheduled_for = models.DateTimeField(null=True, blank=True, help_text="One-off appointment stored in UTC.")
    interval_minutes = models.PositiveIntegerField(default=60, validators=[MinValueValidator(5), MaxValueValidator(10080)])
    next_run_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="created_asset_scopes")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name", "id"]

    def __str__(self):
        return "%s / %s" % (self.environment, self.name)

    @property
    def association_label(self):
        return self.project.project_name if self.project_id else (self.group_name or "Standalone monitoring")

    def _inherit_organization(self):
        # Preserve compatibility with callers that create a scope from a project.
        if not self.organization_id and self.project_id:
            self.organization_id = self.project.organization_id

    def full_clean(self, *args, **kwargs):
        self._inherit_organization()
        return super().full_clean(*args, **kwargs)

    def save(self, *args, **kwargs):
        self._inherit_organization()
        return super().save(*args, **kwargs)

    @property
    def scheduled_local(self):
        from .timing import to_local
        return to_local(self.scheduled_for, self.schedule_timezone)

    def clean(self):
        super().clean()
        if self.project_id and self.organization_id != self.project.organization_id:
            raise ValidationError({"project": "Project must belong to the scope's organization."})
        validate_config(self)
        if self.enabled and self.schedule_kind == "once" and not self.scheduled_for:
            raise ValidationError({"enabled": "Select a date/time for the one-off schedule."})
        # A changed coverage boundary must have its own history/baseline.
        old = type(self).objects.filter(pk=self.pk).first() if self.pk else None
        if old and old.runs.exists():
            frozen = ("organization_id", "project_id", "environment", "target", "allowed_networks", "ports", "http_ports", "https_ports", "discovery_mode", "discovery_ports")
            if any(getattr(old, field) != getattr(self, field) for field in frozen):
                raise ValidationError("This scope has scan history. Create a new scope to change project, environment, target or ports.")


class DiscoveryRun(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scope = models.ForeignKey(Scope, on_delete=models.CASCADE, related_name="runs")
    status = models.CharField(max_length=12, default="pending", choices=[(s, s.title()) for s in ("pending", "running", "complete", "partial", "failed", "cancelled")])
    kind = models.CharField(max_length=12, default="discovery", choices=[("discovery", "Discovery"), ("connectivity", "Connection test")])
    cancel_requested = models.BooleanField(default=False)
    source = models.CharField(max_length=12, default="manual")
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)
    vantage = models.CharField(max_length=253, blank=True)
    configuration = models.JSONField(default=dict)
    observations = models.JSONField(default=list)
    discovery = models.JSONField(default=dict, blank=True)
    warnings = models.JSONField(default=list)
    error = models.TextField(blank=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [models.UniqueConstraint(fields=["scope"], condition=Q(status__in=["pending", "running"]), name="asm_one_active_run")]


class Asset(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scope = models.ForeignKey(Scope, on_delete=models.CASCADE, related_name="assets")
    address = models.GenericIPAddressField()
    hostname = models.CharField(max_length=253, blank=True)
    owner = models.CharField(max_length=150, blank=True, help_text="Blank inherits the scope owner.")
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    last_checked = models.DateTimeField()
    reachability = models.CharField(max_length=20, default="observed", choices=[("observed", "Reachable"), ("unknown", "Not confirmed"), ("no_open_ports", "No open configured ports")])

    class Meta:
        ordering = ["address"]
        constraints = [models.UniqueConstraint(fields=["scope", "address"], name="asm_asset_in_scope")]

    @property
    def responsible_owner(self):
        return self.owner or self.scope.owner or "Unassigned"


class Service(models.Model):
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name="services")
    port = models.PositiveIntegerField()
    state = models.CharField(max_length=12, default="open", choices=[("open", "Open"), ("closed", "Closed")])
    last_result = models.CharField(max_length=12, default="open", choices=[("open", "Open"), ("refused", "Refused"), ("unknown", "Inconclusive"), ("not_checked", "Not checked")])
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    last_checked = models.DateTimeField()
    refused_count = models.PositiveIntegerField(default=0)
    evidence = models.JSONField(default=dict)

    class Meta:
        ordering = ["port"]
        constraints = [models.UniqueConstraint(fields=["asset", "port"], name="asm_service_on_asset")]


class Change(models.Model):
    run = models.ForeignKey(DiscoveryRun, on_delete=models.CASCADE, related_name="changes")
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name="changes")
    kind = models.CharField(max_length=32, choices=CHANGES)
    port = models.PositiveIntegerField(null=True)
    detail = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]


class FindingLink(models.Model):
    """Explicit analyst association; never infer repository findings from a VM IP."""
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name="finding_links")
    static_finding = models.ForeignKey("staticscanners.StaticScanResultsDb", on_delete=models.CASCADE, null=True, blank=True)
    web_finding = models.ForeignKey("webscanners.WebScanResultsDb", on_delete=models.CASCADE, null=True, blank=True)
    reason = models.CharField(max_length=500)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.CheckConstraint(check=(Q(static_finding__isnull=False, web_finding__isnull=True) | Q(static_finding__isnull=True, web_finding__isnull=False)), name="asm_exactly_one_finding"),
            models.UniqueConstraint(fields=["asset", "static_finding"], name="asm_unique_static_link"),
            models.UniqueConstraint(fields=["asset", "web_finding"], name="asm_unique_web_link"),
        ]

    @property
    def finding(self):
        return self.static_finding or self.web_finding
