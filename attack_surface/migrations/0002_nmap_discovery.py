from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("attack_surface", "0001_initial")]
    operations = [
        migrations.AlterField(model_name="scope", name="target", field=models.CharField(
            max_length=253, help_text="One VM IP, hostname or CIDR. Nmap: up to 16 addresses; selected-port mode: up to 256.")),
        # Preserve existing scopes' boundaries and behavior; new model instances
        # subsequently default to automatic discovery.
        migrations.AddField(model_name="scope", name="discovery_mode", field=models.CharField(
            max_length=12, default="selected", choices=[("nmap", "Automatic TCP discovery (Nmap)"), ("selected", "Monitor selected ports (Python)")])),
        migrations.AlterField(model_name="scope", name="discovery_mode", field=models.CharField(
            max_length=12, default="nmap", choices=[("nmap", "Automatic TCP discovery (Nmap)"), ("selected", "Monitor selected ports (Python)")])),
        migrations.AddField(model_name="scope", name="discovery_ports", field=models.CharField(
            default="1-65535", max_length=400, help_text="Nmap scans this TCP range again on every run; the default covers all TCP ports.")),
        migrations.AlterField(model_name="scope", name="ports", field=models.CharField(
            blank=True, default="22,80,443,4000,8080,8443,27017", max_length=400,
            help_text="Optional additional TCP checks in Nmap mode; required for selected-port monitoring.")),
        migrations.AddField(model_name="discoveryrun", name="discovery", field=models.JSONField(default=dict, blank=True)),
    ]
