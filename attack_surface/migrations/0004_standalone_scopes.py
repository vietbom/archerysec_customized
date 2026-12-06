from django.db import migrations, models
import django.db.models.deletion


def inherit_organization(apps, schema_editor):
    Scope = apps.get_model("attack_surface", "Scope")
    alias = schema_editor.connection.alias
    for scope in Scope.objects.using(alias).select_related("project").iterator():
        Scope.objects.using(alias).filter(pk=scope.pk).update(organization_id=scope.project.organization_id)


class Migration(migrations.Migration):
    dependencies = [("attack_surface", "0003_scope_controls")]
    operations = [
        migrations.AddField(model_name="scope", name="organization", field=models.ForeignKey(
            to="user_management.organization", on_delete=django.db.models.deletion.CASCADE,
            null=True, related_name="asset_scopes")),
        migrations.RunPython(inherit_organization, migrations.RunPython.noop),
        migrations.AlterField(model_name="scope", name="organization", field=models.ForeignKey(
            to="user_management.organization", on_delete=django.db.models.deletion.CASCADE,
            related_name="asset_scopes")),
        migrations.AlterField(model_name="scope", name="project", field=models.ForeignKey(
            to="projects.projectdb", on_delete=django.db.models.deletion.SET_NULL,
            null=True, blank=True, related_name="asset_scopes")),
        migrations.AddField(model_name="scope", name="group_name", field=models.CharField(
            max_length=150, blank=True,
            help_text="Optional system or team grouping, e.g. Shared infrastructure. No scanner project is created.")),
    ]
