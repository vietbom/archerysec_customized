from django import forms

from projects.models import ProjectDb

from .models import Asset, Scope
from .timing import to_storage, utc_now
from .validation import ports


class ScopeForm(forms.ModelForm):
    authorized = forms.BooleanField(label="I confirm this target/range is within the authorized monitoring scope.")
    scheduled_local = forms.DateTimeField(required=False, label="One-off date and time",
        widget=forms.DateTimeInput(format="%Y-%m-%dT%H:%M", attrs={"type": "datetime-local"}),
        input_formats=["%Y-%m-%dT%H:%M"], help_text="Interpreted in the schedule timezone below. The worker queues this appointment once, when available.")

    class Meta:
        model = Scope
        fields = ["name", "project", "group_name", "environment", "target", "allowed_networks", "discovery_mode", "discovery_ports", "ports", "http_ports", "https_ports",
                  "owner", "criticality", "exposure", "monitoring_enabled", "enabled", "schedule_kind", "interval_minutes", "scheduled_local", "schedule_timezone"]
        widgets = {"allowed_networks": forms.Textarea(attrs={"rows": 3})}
        labels = {"project": "Scanner project (optional)", "group_name": "Monitoring group / system (optional)",
                  "ports": "Additional / selected TCP ports", "discovery_ports": "TCP discovery range", "discovery_mode": "Discovery method",
                  "http_ports": "HTTP observation ports", "https_ports": "HTTPS observation ports",
                  "criticality": "Business importance", "exposure": "Declared exposure",
                  "monitoring_enabled": "Allow network checks for this scope (master switch)",
                  "enabled": "Enable automatic scheduling", "interval_minutes": "Scan interval (minutes)"}

    def __init__(self, *args, organization, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance._state.adding:
            self.instance.organization = organization
        self.fields["project"].queryset = ProjectDb.objects.filter(organization=organization, is_active=True)
        self.fields["project"].empty_label = "Standalone monitoring (no scanner project)"
        self.fields["project"].help_text = "Choose a project to link existing security findings, or monitor this VM independently."
        if self.instance._state.adding:
            self.initial["ports"] = ""
            self.initial["monitoring_enabled"] = False
        elif self.instance.scheduled_for:
            self.initial["scheduled_local"] = self.instance.scheduled_local
        self.fields["discovery_ports"].required = False
        if self.instance.pk and self.instance.runs.exists():
            for name in ("project", "environment", "target", "allowed_networks", "ports", "http_ports", "https_ports", "discovery_mode", "discovery_ports"):
                self.fields[name].disabled = True

    def clean(self):
        data = super().clean()
        local = data.get("scheduled_local")
        zone = data.get("schedule_timezone")
        self.instance.scheduled_for = to_storage(local, zone) if local and zone else None
        if data.get("enabled") and data.get("schedule_kind") == "once":
            if not local:
                self.add_error("scheduled_local", "Choose the one-off date and time.")
            elif self.instance.scheduled_for and self.instance.scheduled_for <= utc_now():
                self.add_error("scheduled_local", "The appointment must be in the future.")
        return data


class ConnectionForm(forms.Form):
    test_ports = forms.CharField(max_length=40, label="TCP ports to test",
        help_text="Up to 5 ports inside the approved scope. TCP connections only; no full Nmap scan, HTTP request or inventory update.")

    def clean_test_ports(self):
        selected = ports(self.cleaned_data["test_ports"])
        if len(selected) > 5:
            raise forms.ValidationError("Choose at most 5 ports for a connection test.")
        return ",".join(map(str, selected))


class DeleteScopeForm(forms.Form):
    confirm_delete = forms.BooleanField(label="I understand that this scope's inventory and monitoring history will be permanently deleted.")


class OwnerForm(forms.ModelForm):
    class Meta:
        model = Asset
        fields = ["owner"]


class LinkForm(forms.Form):
    kind = forms.ChoiceField(choices=[("static", "Static finding (Gitleaks / Semgrep / Trivy)"), ("web", "Web finding (OWASP ZAP)")])
    finding_id = forms.UUIDField(label="Finding UUID (vuln_id)")
    reason = forms.CharField(max_length=500, widget=forms.Textarea(attrs={"rows": 2}),
                             help_text="Explain why this repository/web finding belongs to this asset.")
