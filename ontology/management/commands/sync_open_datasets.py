"""
Django management command to sync open datasets
"""
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone
from ontology.models import OpenDatasetSource
from ontology.adapters.open_datasets.manager import OpenDatasetManager


class Command(BaseCommand):
    help = 'Sync open security datasets from external sources'

    def add_arguments(self, parser):
        parser.add_argument(
            '--tenant-id',
            type=str,
            required=True,
            help='Tenant ID to sync datasets for'
        )
        parser.add_argument(
            '--source',
            type=str,
            help='Specific source to sync (nvd, cwe, owasp, attack, cisa_kev, epss, capec, nist_csf, cis_controls, gdpr, pci_dss)'
        )
        parser.add_argument(
            '--force',
            action='store_true',
            help='Force sync even if not due'
        )
        parser.add_argument(
            '--dry-run',
            action='store_true',
            help='Show what would be synced without actually syncing'
        )

    def handle(self, *args, **options):
        tenant_id = options['tenant_id']
        source_name = options.get('source')
        force = options.get('force', False)
        dry_run = options.get('dry_run', False)

        self.stdout.write(
            self.style.SUCCESS(f'Starting open dataset sync for tenant: {tenant_id}')
        )

        try:
            manager = OpenDatasetManager(tenant_id)

            if source_name:
                # Sync specific source
                try:
                    source = OpenDatasetSource.objects.get(
                        tenant_id=tenant_id,
                        source_name=source_name
                    )
                    
                    if dry_run:
                        self.stdout.write(
                            self.style.WARNING(f'DRY RUN: Would sync {source_name}')
                        )
                        return
                    
                    result = manager.sync_source(source)
                    self._display_result(source_name, result)
                    
                except OpenDatasetSource.DoesNotExist:
                    raise CommandError(f'Source not found: {source_name}')
            else:
                # Sync all sources
                if dry_run:
                    sources = OpenDatasetSource.objects.filter(
                        tenant_id=tenant_id,
                        sync_enabled=True
                    )
                    self.stdout.write(
                        self.style.WARNING(f'DRY RUN: Would sync {sources.count()} sources')
                    )
                    for source in sources:
                        self.stdout.write(f'  - {source.source_name} ({source.data_type})')
                    return
                
                results = manager.sync_all_sources(force=force)
                
                for source_name, result in results.items():
                    self._display_result(source_name, result)

        except Exception as e:
            raise CommandError(f'Error during sync: {e}')

    def _display_result(self, source_name: str, result: dict):
        """Display sync result for a source"""
        status = result.get('status', 'unknown')
        
        if status == 'completed':
            self.stdout.write(
                self.style.SUCCESS(
                    f'✓ {source_name}: {result.get("records_created", 0)} created, '
                    f'{result.get("records_updated", 0)} updated, '
                    f'{result.get("records_failed", 0)} failed'
                )
            )
        elif status == 'skipped':
            self.stdout.write(
                self.style.WARNING(f'⚠ {source_name}: {result.get("reason", "Skipped")}')
            )
        elif status == 'error':
            self.stdout.write(
                self.style.ERROR(f'✗ {source_name}: {result.get("error", "Unknown error")}')
            )
        else:
            self.stdout.write(
                self.style.WARNING(f'? {source_name}: Unknown status')
            )