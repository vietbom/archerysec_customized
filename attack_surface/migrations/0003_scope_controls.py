from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("attack_surface", "0002_nmap_discovery")]
    operations = [
        # Existing scopes keep their previous manual/scheduled behavior.
        # New UI scopes initially require explicit opt-in to network checks.
        migrations.AddField(model_name="scope", name="monitoring_enabled", field=models.BooleanField(default=True,
            help_text="Master switch: allow network checks for this scope. Turning off cancels queued work and requests cancellation of a running check.")),
        migrations.AddField(model_name="scope", name="schedule_kind", field=models.CharField(default="interval", max_length=12,
            choices=[("interval", "Repeat every N minutes"), ("once", "Once at a specific date/time")])),
        migrations.AddField(model_name="scope", name="schedule_timezone", field=models.CharField(default="Asia/Ho_Chi_Minh", max_length=64,
            choices=[("Asia/Ho_Chi_Minh", "Vietnam (UTC+07:00)"), ("UTC", "UTC")])),
        migrations.AddField(model_name="scope", name="scheduled_for", field=models.DateTimeField(null=True, blank=True,
            help_text="One-off appointment stored in UTC.")),
        migrations.AddField(model_name="discoveryrun", name="kind", field=models.CharField(default="discovery", max_length=12,
            choices=[("discovery", "Discovery"), ("connectivity", "Connection test")])),
        migrations.AddField(model_name="discoveryrun", name="cancel_requested", field=models.BooleanField(default=False)),
        migrations.AlterField(model_name="discoveryrun", name="status", field=models.CharField(default="pending", max_length=12,
            choices=[(s, s.title()) for s in ("pending", "running", "complete", "partial", "failed", "cancelled")])),
    ]
