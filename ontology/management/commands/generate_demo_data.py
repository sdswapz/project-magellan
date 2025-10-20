"""
Django management command to generate demo data
"""
from django.core.management.base import BaseCommand, CommandError
from ontology.models import DemoDataProfile
from ontology.adapters.open_datasets.manager import OpenDatasetManager


class Command(BaseCommand):
    help = 'Generate demo data based on predefined profiles'

    def add_arguments(self, parser):
        parser.add_argument(
            '--tenant-id',
            type=str,
            required=True,
            help='Tenant ID to generate demo data for'
        )
        parser.add_argument(
            '--profile',
            type=str,
            help='Specific profile to use (e.g., "startup", "enterprise", "compliance")'
        )
        parser.add_argument(
            '--list-profiles',
            action='store_true',
            help='List available demo data profiles'
        )

    def handle(self, *args, **options):
        tenant_id = options['tenant_id']
        profile_name = options.get('profile')
        list_profiles = options.get('list_profiles', False)

        if list_profiles:
            self._list_profiles(tenant_id)
            return

        if not profile_name:
            raise CommandError('Profile name is required. Use --list-profiles to see available profiles.')

        self.stdout.write(
            self.style.SUCCESS(f'Generating demo data for tenant: {tenant_id}, profile: {profile_name}')
        )

        try:
            manager = OpenDatasetManager(tenant_id)
            result = manager.create_demo_data(profile_name)
            
            if result['status'] == 'completed':
                self.stdout.write(
                    self.style.SUCCESS(
                        f'✓ Demo data generated successfully:\n'
                        f'  - Assets: {result.get("assets_created", 0)}\n'
                        f'  - Findings: {result.get("findings_created", 0)}\n'
                        f'  - Vulnerabilities: {result.get("vulnerabilities_created", 0)}\n'
                        f'  - Controls: {result.get("controls_created", 0)}'
                    )
                )
            else:
                self.stdout.write(
                    self.style.ERROR(f'✗ Error generating demo data: {result.get("error", "Unknown error")}')
                )

        except Exception as e:
            raise CommandError(f'Error generating demo data: {e}')

    def _list_profiles(self, tenant_id: str):
        """List available demo data profiles"""
        profiles = DemoDataProfile.objects.filter(tenant_id=tenant_id)
        
        if not profiles.exists():
            self.stdout.write(
                self.style.WARNING('No demo data profiles found for this tenant.')
            )
            return
        
        self.stdout.write(
            self.style.SUCCESS('Available demo data profiles:')
        )
        
        for profile in profiles:
            self.stdout.write(
                f'  - {profile.profile_name} ({profile.scenario_type})\n'
                f'    Description: {profile.description}\n'
                f'    Assets: {profile.asset_count}, Findings: {profile.finding_count}\n'
                f'    Vulnerabilities: {profile.vulnerability_count}, Controls: {profile.control_count}\n'
            )