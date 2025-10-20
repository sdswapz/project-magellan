"""
Django management command to migrate from tenant-specific to global reference data architecture

This command:
1. Extracts unique data from existing tenant-specific models
2. Creates global reference records
3. Creates tenant metadata records
4. Preserves all existing data and relationships
"""

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone
from ontology.models import (
    VulnerabilityDatabase, SecurityStandard,
    GlobalVulnerabilityDatabase, GlobalSecurityStandard,
    TenantVulnerabilityMetadata, TenantSecurityStandardMetadata,
    TenantOpenDatasetPreferences, TenantDatasetUsageAnalytics
)
import logging

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = 'Migrate from tenant-specific to global reference data architecture'

    def add_arguments(self, parser):
        parser.add_argument(
            '--dry-run',
            action='store_true',
            help='Show what would be migrated without actually migrating'
        )
        parser.add_argument(
            '--tenant-id',
            type=str,
            help='Migrate data for specific tenant only'
        )
        parser.add_argument(
            '--force',
            action='store_true',
            help='Force migration even if global data already exists'
        )

    def handle(self, *args, **options):
        dry_run = options.get('dry_run', False)
        specific_tenant = options.get('tenant_id')
        force = options.get('force', False)

        self.stdout.write(
            self.style.SUCCESS('🚀 Starting migration to global reference data architecture')
        )

        if dry_run:
            self.stdout.write(
                self.style.WARNING('🔍 DRY RUN MODE - No data will be modified')
            )

        try:
            with transaction.atomic():
                # Step 1: Migrate VulnerabilityDatabase to GlobalVulnerabilityDatabase
                self.migrate_vulnerabilities(dry_run, force)
                
                # Step 2: Migrate SecurityStandard to GlobalSecurityStandard
                self.migrate_security_standards(dry_run, force)
                
                # Step 3: Create tenant metadata records
                self.create_tenant_metadata(dry_run, specific_tenant)
                
                # Step 4: Create default tenant preferences
                self.create_tenant_preferences(dry_run, specific_tenant)
                
                # Step 5: Create usage analytics records
                self.create_usage_analytics(dry_run, specific_tenant)

            if dry_run:
                self.stdout.write(
                    self.style.SUCCESS('✅ DRY RUN COMPLETED - Migration would be successful')
                )
            else:
                self.stdout.write(
                    self.style.SUCCESS('✅ MIGRATION COMPLETED SUCCESSFULLY')
                )

        except Exception as e:
            self.stdout.write(
                self.style.ERROR(f'❌ Migration failed: {e}')
            )
            raise CommandError(f'Migration failed: {e}')

    def migrate_vulnerabilities(self, dry_run, force):
        """Migrate VulnerabilityDatabase to GlobalVulnerabilityDatabase"""
        self.stdout.write('📊 Migrating vulnerability data...')
        
        # Get all unique vulnerability records
        vulnerabilities = VulnerabilityDatabase.objects.all()
        
        if not force and GlobalVulnerabilityDatabase.objects.exists():
            self.stdout.write(
                self.style.WARNING('⚠️  Global vulnerability data already exists. Use --force to overwrite.')
            )
            return
        
        unique_vulns = {}
        for vuln in vulnerabilities:
            key = (vuln.source, vuln.external_id)
            if key not in unique_vulns:
                unique_vulns[key] = vuln
        
        self.stdout.write(f'Found {len(unique_vulns)} unique vulnerability records')
        
        if not dry_run:
            # Create global vulnerability records
            for (source, external_id), vuln in unique_vulns.items():
                global_vuln, created = GlobalVulnerabilityDatabase.objects.get_or_create(
                    source=source,
                    external_id=external_id,
                    defaults={
                        'title': vuln.title,
                        'description': vuln.description,
                        'severity': vuln.severity,
                        'cvss_score': vuln.cvss_score,
                        'cvss_vector': vuln.cvss_vector,
                        'related_cves': vuln.related_cves,
                        'related_cwes': vuln.related_cwes,
                        'attack_techniques': vuln.attack_techniques,
                        'published_date': vuln.published_date,
                        'last_modified': vuln.last_modified,
                        'references': vuln.references,
                        'neo4j_node_id': f"global_{source}_{external_id}",
                        'schema_version': vuln.schema_version,
                    }
                )
                if created:
                    self.stdout.write(f'  ✅ Created global vulnerability: {external_id}')
                else:
                    self.stdout.write(f'  ⚠️  Global vulnerability already exists: {external_id}')
        
        self.stdout.write(f'✅ Vulnerability migration completed')

    def migrate_security_standards(self, dry_run, force):
        """Migrate SecurityStandard to GlobalSecurityStandard"""
        self.stdout.write('📊 Migrating security standards data...')
        
        # Get all unique security standard records
        standards = SecurityStandard.objects.all()
        
        if not force and GlobalSecurityStandard.objects.exists():
            self.stdout.write(
                self.style.WARNING('⚠️  Global security standards already exist. Use --force to overwrite.')
            )
            return
        
        unique_standards = {}
        for std in standards:
            key = (std.framework, std.control_id)
            if key not in unique_standards:
                unique_standards[key] = std
        
        self.stdout.write(f'Found {len(unique_standards)} unique security standard records')
        
        if not dry_run:
            # Create global security standard records
            for (framework, control_id), std in unique_standards.items():
                global_std, created = GlobalSecurityStandard.objects.get_or_create(
                    framework=framework,
                    control_id=control_id,
                    defaults={
                        'title': std.title,
                        'description': std.description,
                        'category': std.category,
                        'priority': std.priority,
                        'maturity_level': std.maturity_level,
                        'related_controls': std.related_controls,
                        'mapped_vulnerabilities': std.mapped_vulnerabilities,
                        'implementation_notes': std.implementation_notes,
                        'testing_procedures': std.testing_procedures,
                        'references': std.references,
                        'neo4j_node_id': f"global_{framework}_{control_id}",
                        'schema_version': std.schema_version,
                    }
                )
                if created:
                    self.stdout.write(f'  ✅ Created global standard: {framework} {control_id}')
                else:
                    self.stdout.write(f'  ⚠️  Global standard already exists: {framework} {control_id}')
        
        self.stdout.write(f'✅ Security standards migration completed')

    def create_tenant_metadata(self, dry_run, specific_tenant):
        """Create tenant metadata records"""
        self.stdout.write('📊 Creating tenant metadata records...')
        
        # Get all tenant IDs
        tenant_ids = set()
        if specific_tenant:
            tenant_ids.add(specific_tenant)
        else:
            tenant_ids.update(VulnerabilityDatabase.objects.values_list('tenant_id', flat=True).distinct())
            tenant_ids.update(SecurityStandard.objects.values_list('tenant_id', flat=True).distinct())
        
        self.stdout.write(f'Found {len(tenant_ids)} tenants')
        
        if not dry_run:
            for tenant_id in tenant_ids:
                self.stdout.write(f'  Processing tenant: {str(tenant_id)[:8]}...')
                
                # Create vulnerability metadata
                tenant_vulns = VulnerabilityDatabase.objects.filter(tenant_id=tenant_id)
                for vuln in tenant_vulns:
                    try:
                        global_vuln = GlobalVulnerabilityDatabase.objects.get(
                            source=vuln.source,
                            external_id=vuln.external_id
                        )
                        metadata, created = TenantVulnerabilityMetadata.objects.get_or_create(
                            tenant_id=tenant_id,
                            vulnerability=global_vuln,
                            defaults={
                                'custom_priority': '',
                                'custom_tags': [],
                                'custom_notes': '',
                                'is_favorite': False,
                                'is_hidden': False,
                                'access_count': 0,
                                'compliance_mappings': {},
                            }
                        )
                        if created:
                            self.stdout.write(f'    ✅ Created vulnerability metadata: {vuln.external_id}')
                    except GlobalVulnerabilityDatabase.DoesNotExist:
                        self.stdout.write(f'    ⚠️  Global vulnerability not found: {vuln.external_id}')
                
                # Create security standard metadata
                tenant_standards = SecurityStandard.objects.filter(tenant_id=tenant_id)
                for std in tenant_standards:
                    try:
                        global_std = GlobalSecurityStandard.objects.get(
                            framework=std.framework,
                            control_id=std.control_id
                        )
                        metadata, created = TenantSecurityStandardMetadata.objects.get_or_create(
                            tenant_id=tenant_id,
                            standard=global_std,
                            defaults={
                                'custom_priority': '',
                                'custom_tags': [],
                                'custom_notes': '',
                                'implementation_status': 'not_applicable',
                                'is_favorite': False,
                                'is_hidden': False,
                                'access_count': 0,
                                'compliance_mappings': {},
                            }
                        )
                        if created:
                            self.stdout.write(f'    ✅ Created standard metadata: {std.control_id}')
                    except GlobalSecurityStandard.DoesNotExist:
                        self.stdout.write(f'    ⚠️  Global standard not found: {std.control_id}')
        
        self.stdout.write(f'✅ Tenant metadata creation completed')

    def create_tenant_preferences(self, dry_run, specific_tenant):
        """Create default tenant preferences"""
        self.stdout.write('📊 Creating tenant preferences...')
        
        # Get all tenant IDs
        tenant_ids = set()
        if specific_tenant:
            tenant_ids.add(specific_tenant)
        else:
            tenant_ids.update(VulnerabilityDatabase.objects.values_list('tenant_id', flat=True).distinct())
            tenant_ids.update(SecurityStandard.objects.values_list('tenant_id', flat=True).distinct())
        
        if not dry_run:
            for tenant_id in tenant_ids:
                preferences, created = TenantOpenDatasetPreferences.objects.get_or_create(
                    tenant_id=tenant_id,
                    defaults={
                        'enabled_sources': ['nvd', 'owasp', 'attack', 'cwe'],
                        'sync_frequency_hours': 24,
                        'auto_sync_enabled': True,
                        'severity_threshold': 'low',
                        'date_range_days': 365,
                        'default_tags': [],
                        'default_priority_mapping': {},
                    }
                )
                if created:
                    self.stdout.write(f'  ✅ Created preferences for tenant: {str(tenant_id)[:8]}...')
                else:
                    self.stdout.write(f'  ⚠️  Preferences already exist for tenant: {str(tenant_id)[:8]}...')
        
        self.stdout.write(f'✅ Tenant preferences creation completed')

    def create_usage_analytics(self, dry_run, specific_tenant):
        """Create usage analytics records"""
        self.stdout.write('📊 Creating usage analytics records...')
        
        # Get all tenant IDs
        tenant_ids = set()
        if specific_tenant:
            tenant_ids.add(specific_tenant)
        else:
            tenant_ids.update(VulnerabilityDatabase.objects.values_list('tenant_id', flat=True).distinct())
            tenant_ids.update(SecurityStandard.objects.values_list('tenant_id', flat=True).distinct())
        
        if not dry_run:
            for tenant_id in tenant_ids:
                analytics, created = TenantDatasetUsageAnalytics.objects.get_or_create(
                    tenant_id=tenant_id,
                    defaults={
                        'most_accessed_vulnerabilities': [],
                        'most_accessed_standards': [],
                        'search_patterns': [],
                        'compliance_focus_areas': [],
                        'avg_query_response_time_ms': 0,
                        'total_queries_count': 0,
                    }
                )
                if created:
                    self.stdout.write(f'  ✅ Created analytics for tenant: {str(tenant_id)[:8]}...')
                else:
                    self.stdout.write(f'  ⚠️  Analytics already exist for tenant: {str(tenant_id)[:8]}...')
        
        self.stdout.write(f'✅ Usage analytics creation completed')
