"""
Django management command to load compliance framework requirements
Loads SOC 2, ISO 27001, and other compliance frameworks into both PostgreSQL and Neo4j
"""
import json
import os
import uuid
from django.core.management.base import BaseCommand
from django.utils.text import slugify
from ontology.models import ComplianceRequirement
from ontology.graph_service import SecurityGraphService


class Command(BaseCommand):
    help = 'Loads compliance framework requirements (SOC 2, ISO 27001) into Postgres and Neo4j'

    def add_arguments(self, parser):
        parser.add_argument(
            '--framework',
            type=str,
            help='Specific framework to load (soc2, iso27001, all)',
            default='all'
        )
        parser.add_argument(
            '--tenant-id',
            type=str,
            help='Tenant UUID to associate requirements with',
            default='00000000-0000-0000-0000-000000000000'
        )

    def handle(self, *args, **options):
        framework = options['framework']
        tenant_id = options['tenant_id']
        
        self.stdout.write(self.style.SUCCESS(f'Loading compliance requirements for framework: {framework}'))
        self.stdout.write(f'Using tenant_id: {tenant_id}')
        
        # Determine which frameworks to load
        frameworks_to_load = []
        if framework == 'all':
            frameworks_to_load = ['soc2', 'iso27001']
        else:
            frameworks_to_load = [framework]
        
        total_created = 0
        total_updated = 0
        
        for fw in frameworks_to_load:
            created, updated = self.load_framework(fw, tenant_id)
            total_created += created
            total_updated += updated
        
        self.stdout.write(self.style.SUCCESS('\n' + '='*60))
        self.stdout.write(self.style.SUCCESS(f'✅ Compliance requirements loaded successfully!'))
        self.stdout.write(self.style.SUCCESS(f'   Created: {total_created}'))
        self.stdout.write(self.style.SUCCESS(f'   Updated: {total_updated}'))
        self.stdout.write(self.style.SUCCESS('='*60))
    
    def load_framework(self, framework, tenant_id):
        """Load requirements for a specific framework"""
        fixture_path = os.path.join(
            'fixtures',
            f'compliance_{framework}.json'
        )
        
        if not os.path.exists(fixture_path):
            self.stdout.write(self.style.ERROR(f'❌ Fixture not found: {fixture_path}'))
            return 0, 0
        
        self.stdout.write(f'\n📄 Loading {framework.upper()} from {fixture_path}')
        
        with open(fixture_path, 'r') as f:
            requirements = json.load(f)
        
        graph = SecurityGraphService()
        created_count = 0
        updated_count = 0
        
        for req_data in requirements:
            # Create or update in PostgreSQL
            req, created = ComplianceRequirement.objects.update_or_create(
                tenant_id=tenant_id,
                framework=req_data['framework'],
                control_ref=req_data['control_ref'],
                defaults={
                    'title': req_data['title'],
                    'description': req_data.get('description', ''),
                    'mapping_key': req_data.get('mapping_key', ''),
                    'neo4j_node_id': 'temp'  # Will be updated after Neo4j creation
                }
            )
            
            # Create/update in Neo4j
            try:
                neo4j_id = self.create_in_neo4j(
                    graph,
                    tenant_id,
                    req.id,
                    req_data
                )
                
                # Update Neo4j node ID
                req.neo4j_node_id = neo4j_id
                req.save()
                
                if created:
                    created_count += 1
                    self.stdout.write(self.style.SUCCESS(
                        f'  ✅ Created: {req_data["control_ref"]} - {req_data["title"][:50]}'
                    ))
                else:
                    updated_count += 1
                    self.stdout.write(self.style.WARNING(
                        f'  📝 Updated: {req_data["control_ref"]} - {req_data["title"][:50]}'
                    ))
            
            except Exception as e:
                self.stdout.write(self.style.ERROR(
                    f'  ❌ Failed to create {req_data["control_ref"]}: {e}'
                ))
        
        return created_count, updated_count
    
    def create_in_neo4j(self, graph, tenant_id, req_id, req_data):
        """Create compliance requirement node in Neo4j"""
        with graph.driver.session() as session:
            result = session.run(
                """
                MERGE (cr:ComplianceReq {id: $id, tenant_id: $tenant})
                SET cr += {
                    framework: $framework,
                    control_ref: $control_ref,
                    title: $title,
                    description: $description,
                    category: $category,
                    mapping_key: $mapping_key,
                    schema_version: '1.0'
                }
                RETURN elementId(cr) as node_id
                """,
                id=str(req_id),
                tenant=str(tenant_id),
                framework=req_data['framework'],
                control_ref=req_data['control_ref'],
                title=req_data['title'],
                description=req_data.get('description', ''),
                category=req_data.get('category', ''),
                mapping_key=req_data.get('mapping_key', '')
            )
            return result.single()['node_id']

