import time

from django.core.management.base import BaseCommand, CommandError
from django.core.exceptions import ValidationError
from django.db import close_old_connections

from attack_surface.models import DiscoveryRun, Scope
from attack_surface.services import enqueue, execute, expire_stalled_runs, schedule_due


class Command(BaseCommand):
    help = "Discover approved asset scopes and process the database queue. No scanner finding is modified."

    def add_arguments(self, parser):
        parser.add_argument("--loop", action="store_true", help="Keep polling; otherwise process one batch and exit.")
        parser.add_argument("--scope", help="Queue a scope UUID before processing (for an after-deploy hook).")
        parser.add_argument("--limit", type=int, default=10)

    def handle(self, *args, **options):
        if not 1 <= options["limit"] <= 100:
            raise CommandError("--limit must be between 1 and 100.")
        if options["scope"]:
            try:
                scope = Scope.objects.get(pk=options["scope"])
            except (Scope.DoesNotExist, ValueError, ValidationError) as exc:
                raise CommandError("Unknown scope UUID.") from exc
            try:
                enqueue(scope.pk, source="deploy")
            except ValidationError as exc:
                raise CommandError(" ".join(exc.messages)) from exc
        try:
            while True:
                close_old_connections()
                expire_stalled_runs()
                schedule_due()
                ids = list(DiscoveryRun.objects.filter(status="pending").order_by("created_at").values_list("pk", flat=True)[:options["limit"]])
                for run_id in ids:
                    if execute(run_id):
                        status = DiscoveryRun.objects.filter(pk=run_id).values_list("status", flat=True).first() or "deleted"
                        self.stdout.write("%s: %s" % (run_id, status))
                if not options["loop"]:
                    break
                time.sleep(5)
        except KeyboardInterrupt:
            self.stdout.write("Asset monitor stopped.")
