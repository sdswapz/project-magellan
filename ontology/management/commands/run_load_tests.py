"""
Django management command to run load tests
"""
from django.core.management.base import BaseCommand, CommandError
from ontology.models import LoadTestScenario
from ontology.adapters.open_datasets.manager import OpenDatasetManager


class Command(BaseCommand):
    help = 'Run load tests based on predefined scenarios'

    def add_arguments(self, parser):
        parser.add_argument(
            '--tenant-id',
            type=str,
            required=True,
            help='Tenant ID to run load tests for'
        )
        parser.add_argument(
            '--scenario',
            type=str,
            help='Specific scenario to run (e.g., "small", "medium", "large")'
        )
        parser.add_argument(
            '--list-scenarios',
            action='store_true',
            help='List available load test scenarios'
        )

    def handle(self, *args, **options):
        tenant_id = options['tenant_id']
        scenario_name = options.get('scenario')
        list_scenarios = options.get('list_scenarios', False)

        if list_scenarios:
            self._list_scenarios(tenant_id)
            return

        if not scenario_name:
            raise CommandError('Scenario name is required. Use --list-scenarios to see available scenarios.')

        self.stdout.write(
            self.style.SUCCESS(f'Running load test for tenant: {tenant_id}, scenario: {scenario_name}')
        )

        try:
            manager = OpenDatasetManager(tenant_id)
            result = manager.run_load_test(scenario_name)
            
            if result['status'] == 'completed':
                self.stdout.write(
                    self.style.SUCCESS(
                        f'✓ Load test completed successfully:\n'
                        f'  - Duration: {result.get("duration_minutes", 0)} minutes\n'
                        f'  - Target Throughput: {result.get("target_throughput", 0)} ops/sec\n'
                        f'  - Actual Throughput: {result.get("actual_throughput", 0):.2f} ops/sec\n'
                        f'  - Target Response Time: {result.get("target_response_time", 0)} ms\n'
                        f'  - Actual Response Time: {result.get("actual_response_time", 0):.2f} ms\n'
                        f'  - Availability: {result.get("availability_percent", 0):.1f}%'
                    )
                )
            else:
                self.stdout.write(
                    self.style.ERROR(f'✗ Error running load test: {result.get("error", "Unknown error")}')
                )

        except Exception as e:
            raise CommandError(f'Error running load test: {e}')

    def _list_scenarios(self, tenant_id: str):
        """List available load test scenarios"""
        scenarios = LoadTestScenario.objects.filter(tenant_id=tenant_id)
        
        if not scenarios.exists():
            self.stdout.write(
                self.style.WARNING('No load test scenarios found for this tenant.')
            )
            return
        
        self.stdout.write(
            self.style.SUCCESS('Available load test scenarios:')
        )
        
        for scenario in scenarios:
            self.stdout.write(
                f'  - {scenario.scenario_name} ({scenario.scale_level})\n'
                f'    Description: {scenario.description}\n'
                f'    Assets: {scenario.asset_count}, Findings: {scenario.finding_count}\n'
                f'    Users: {scenario.user_count}, Concurrent: {scenario.concurrent_operations}\n'
                f'    Target: {scenario.target_throughput_ops_per_second} ops/sec, {scenario.target_response_time_ms} ms\n'
            )