"""
Django management command to initialize open dataset sources
"""
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone
from ontology.models import OpenDatasetSource


class Command(BaseCommand):
    help = 'Initialize open dataset sources for a tenant'

    def add_arguments(self, parser):
        parser.add_argument(
            '--tenant-id',
            type=str,
            required=True,
            help='Tenant ID to initialize datasets for'
        )
        parser.add_argument(
            '--source',
            type=str,
            help='Specific source to initialize (nvd, cwe, owasp, attack, cisa_kev, epss, capec, nist_csf, cis_controls, gdpr, pci_dss)'
        )

    def handle(self, *args, **options):
        tenant_id = options['tenant_id']
        source_name = options.get('source')

        self.stdout.write(
            self.style.SUCCESS(f'Initializing open dataset sources for tenant: {tenant_id}')
        )

        # Define available sources
        sources_config = {
            'nvd': {
                'data_type': 'vulnerabilities',
                'source_url': 'https://services.nvd.nist.gov/rest/json/cves/2.0',
                'api_endpoint': 'https://services.nvd.nist.gov/rest/json/cves/2.0',
                'sync_interval_hours': 24,
                'batch_size': 1000,
                'rate_limit_per_minute': 60,
                'retry_attempts': 3
            },
            'cwe': {
                'data_type': 'standards',
                'source_url': 'https://cwe.mitre.org/data/xml/cwec_v4.12.xml.zip',
                'api_endpoint': 'https://cwe.mitre.org/data/xml/cwec_v4.12.xml.zip',
                'sync_interval_hours': 168,  # Weekly
                'batch_size': 100,
                'rate_limit_per_minute': 30,
                'retry_attempts': 3
            },
            'owasp': {
                'data_type': 'standards',
                'source_url': 'https://owasp.org/www-project-top-ten/',
                'api_endpoint': 'https://owasp.org/www-project-top-ten/',
                'sync_interval_hours': 168,  # Weekly
                'batch_size': 50,
                'rate_limit_per_minute': 30,
                'retry_attempts': 3
            },
            'attack': {
                'data_type': 'standards',
                'source_url': 'https://attack.mitre.org/',
                'api_endpoint': 'https://attack.mitre.org/',
                'sync_interval_hours': 168,  # Weekly
                'batch_size': 100,
                'rate_limit_per_minute': 30,
                'retry_attempts': 3
            },
            'cisa_kev': {
                'data_type': 'vulnerabilities',
                'source_url': 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
                'api_endpoint': 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
                'sync_interval_hours': 24,  # Daily
                'batch_size': 1000,
                'rate_limit_per_minute': 60,
                'retry_attempts': 3
            },
            'epss': {
                'data_type': 'vulnerabilities',
                'source_url': 'https://www.first.org/epss/',
                'api_endpoint': 'https://api.first.org/data/v1/epss',
                'sync_interval_hours': 24,  # Daily
                'batch_size': 1000,
                'rate_limit_per_minute': 60,
                'retry_attempts': 3
            },
            'capec': {
                'data_type': 'standards',
                'source_url': 'https://capec.mitre.org/',
                'api_endpoint': 'https://capec.mitre.org/data/',
                'sync_interval_hours': 168,  # Weekly
                'batch_size': 100,
                'rate_limit_per_minute': 30,
                'retry_attempts': 3
            },
            'nist_csf': {
                'data_type': 'standards',
                'source_url': 'https://www.nist.gov/cyberframework',
                'api_endpoint': 'https://www.nist.gov/cyberframework',
                'sync_interval_hours': 168,  # Weekly
                'batch_size': 50,
                'rate_limit_per_minute': 30,
                'retry_attempts': 3
            },
            'cis_controls': {
                'data_type': 'standards',
                'source_url': 'https://www.cisecurity.org/controls/',
                'api_endpoint': 'https://www.cisecurity.org/controls/',
                'sync_interval_hours': 168,  # Weekly
                'batch_size': 50,
                'rate_limit_per_minute': 30,
                'retry_attempts': 3
            },
            'gdpr': {
                'data_type': 'standards',
                'source_url': 'https://gdpr-info.eu/',
                'api_endpoint': 'https://gdpr-info.eu/',
                'sync_interval_hours': 168,  # Weekly
                'batch_size': 50,
                'rate_limit_per_minute': 30,
                'retry_attempts': 3
            },
            'pci_dss': {
                'data_type': 'standards',
                'source_url': 'https://www.pcisecuritystandards.org/',
                'api_endpoint': 'https://www.pcisecuritystandards.org/',
                'sync_interval_hours': 168,  # Weekly
                'batch_size': 50,
                'rate_limit_per_minute': 30,
                'retry_attempts': 3
            }
        }

        try:
            if source_name:
                # Initialize specific source
                if source_name not in sources_config:
                    raise CommandError(f'Unknown source: {source_name}')
                
                config = sources_config[source_name]
                source, created = OpenDatasetSource.objects.get_or_create(
                    tenant_id=tenant_id,
                    source_name=source_name,
                    data_type=config['data_type'],
                    defaults={
                        'source_url': config['source_url'],
                        'api_endpoint': config['api_endpoint'],
                        'sync_enabled': True,
                        'sync_interval_hours': config['sync_interval_hours'],
                        'batch_size': config['batch_size'],
                        'rate_limit_per_minute': config['rate_limit_per_minute'],
                        'retry_attempts': config['retry_attempts'],
                        'sync_status': 'pending',
                        'neo4j_node_id': f"dataset_source_{source_name}_{tenant_id}"
                    }
                )
                
                if created:
                    self.stdout.write(
                        self.style.SUCCESS(f'✓ Created source: {source_name}')
                    )
                else:
                    self.stdout.write(
                        self.style.WARNING(f'⚠ Source already exists: {source_name}')
                    )
            else:
                # Initialize all sources
                created_count = 0
                for source_name, config in sources_config.items():
                    source, created = OpenDatasetSource.objects.get_or_create(
                        tenant_id=tenant_id,
                        source_name=source_name,
                        data_type=config['data_type'],
                        defaults={
                            'source_url': config['source_url'],
                            'api_endpoint': config['api_endpoint'],
                            'sync_enabled': True,
                            'sync_interval_hours': config['sync_interval_hours'],
                            'batch_size': config['batch_size'],
                            'rate_limit_per_minute': config['rate_limit_per_minute'],
                            'retry_attempts': config['retry_attempts'],
                            'sync_status': 'pending',
                            'neo4j_node_id': f"dataset_source_{source_name}_{tenant_id}"
                        }
                    )
                    
                    if created:
                        self.stdout.write(
                            self.style.SUCCESS(f'✓ Created source: {source_name}')
                        )
                        created_count += 1
                    else:
                        self.stdout.write(
                            self.style.WARNING(f'⚠ Source already exists: {source_name}')
                        )
                
                self.stdout.write(
                    self.style.SUCCESS(f'Initialization complete. Created {created_count} new sources.')
                )

        except Exception as e:
            raise CommandError(f'Error during initialization: {e}')
