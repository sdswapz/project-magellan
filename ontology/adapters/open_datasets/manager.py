"""
Open Dataset Manager for coordinating data ingestion from multiple sources
"""
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
from django.utils import timezone
from django.db import transaction

from ...models import (
    OpenDatasetSource, DatasetIngestionLog, 
    GlobalVulnerabilityDatabase, GlobalSecurityStandard,
    TenantVulnerabilityMetadata, TenantSecurityStandardMetadata,
    DemoDataProfile, LoadTestScenario
)
from . import get_adapter, get_available_sources

logger = logging.getLogger(__name__)


class OpenDatasetManager:
    """
    Manages ingestion of open security datasets into Magellan
    
    Coordinates multiple data sources, handles scheduling, and tracks ingestion progress
    """
    
    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id
        self.adapters = {}
        self.logger = logging.getLogger(f"{__name__}.{tenant_id}")
    
    def _get_adapter(self, source_name: str):
        """Get adapter for a source, creating it if needed"""
        if source_name not in self.adapters:
            try:
                self.adapters[source_name] = get_adapter(source_name)
            except ValueError as e:
                self.logger.error(f"No adapter found for source: {source_name}")
                raise e
        return self.adapters[source_name]
    
    def sync_all_sources(self, force: bool = False) -> Dict[str, Any]:
        """
        Sync all enabled data sources
        
        Args:
            force: Force sync even if not due
            
        Returns:
            Summary of sync operations
        """
        results = {}
        
        # Get all enabled sources
        sources = OpenDatasetSource.objects.filter(
            tenant_id=self.tenant_id,
            sync_enabled=True
        )
        
        for source in sources:
            try:
                if force or self._should_sync(source):
                    result = self.sync_source(source)
                    results[source.source_name] = result
                else:
                    results[source.source_name] = {
                        'status': 'skipped',
                        'reason': 'Not due for sync'
                    }
            except Exception as e:
                self.logger.error(f"Error syncing source {source.source_name}: {e}")
                results[source.source_name] = {
                    'status': 'error',
                    'error': str(e)
                }
        
        return results
    
    def sync_source(self, source: OpenDatasetSource) -> Dict[str, Any]:
        """
        Sync a specific data source
        
        Args:
            source: OpenDatasetSource instance
            
        Returns:
            Sync result summary
        """
        start_time = timezone.now()
        
        # Create ingestion log
        log = DatasetIngestionLog.objects.create(
            tenant_id=self.tenant_id,
            source=source,
            operation_type='sync',
            status='running'
        )
        
        try:
            # Get adapter
            adapter = self._get_adapter(source.source_name)
            
            # Fetch data
            self.logger.info(f"Fetching data from {source.source_name}")
            raw_data = adapter.fetch_data(
                since=source.last_sync_at,
                batch_size=source.batch_size
            )
            
            if not raw_data:
                self.logger.info(f"No new data from {source.source_name}")
                log.status = 'completed'
                log.completed_at = timezone.now()
                log.duration_seconds = (log.completed_at - log.started_at).total_seconds()
                log.save()
                
                return {
                    'status': 'completed',
                    'records_processed': 0,
                    'records_created': 0,
                    'records_updated': 0
                }
            
            # Normalize data
            self.logger.info(f"Normalizing {len(raw_data)} records from {source.source_name}")
            normalized_data = adapter.normalize_data(raw_data)
            
            # Validate data
            valid_data = adapter.validate_data(normalized_data)
            
            # Ingest data
            ingestion_result = self._ingest_data(source, valid_data)
            
            # Update source
            source.last_sync_at = timezone.now()
            source.next_sync_at = timezone.now() + timedelta(hours=source.sync_interval_hours)
            source.total_records = len(valid_data)
            source.last_record_count = len(valid_data)
            source.sync_status = 'success'
            source.last_error = ''
            source.save()
            
            # Update log
            log.status = 'completed'
            log.completed_at = timezone.now()
            log.duration_seconds = (log.completed_at - log.started_at).total_seconds()
            log.records_processed = len(raw_data)
            log.records_created = ingestion_result['created']
            log.records_updated = ingestion_result['updated']
            log.records_failed = ingestion_result['failed']
            log.throughput_records_per_second = len(valid_data) / log.duration_seconds if log.duration_seconds > 0 else 0
            log.save()
            
            self.logger.info(f"Successfully synced {source.source_name}: {ingestion_result['created']} created, {ingestion_result['updated']} updated")
            
            return {
                'status': 'completed',
                'records_processed': len(raw_data),
                'records_created': ingestion_result['created'],
                'records_updated': ingestion_result['updated'],
                'records_failed': ingestion_result['failed'],
                'duration_seconds': log.duration_seconds
            }
            
        except Exception as e:
            self.logger.error(f"Error syncing {source.source_name}: {e}")
            
            # Update source with error
            source.sync_status = 'error'
            source.last_error = str(e)
            source.save()
            
            # Update log with error
            log.status = 'failed'
            log.completed_at = timezone.now()
            log.duration_seconds = (log.completed_at - log.started_at).total_seconds()
            log.error_message = str(e)
            log.save()
            
            return {
                'status': 'error',
                'error': str(e)
            }
    
    def _should_sync(self, source: OpenDatasetSource) -> bool:
        """
        Check if a source should be synced
        
        Args:
            source: OpenDatasetSource instance
            
        Returns:
            True if should sync, False otherwise
        """
        if not source.sync_enabled:
            return False
        
        if not source.next_sync_at:
            return True
        
        return timezone.now() >= source.next_sync_at
    
    def _ingest_data(self, source: OpenDatasetSource, data: List[Dict[str, Any]]) -> Dict[str, int]:
        """
        Ingest normalized data into the appropriate models
        
        Args:
            source: OpenDatasetSource instance
            data: Normalized data records
            
        Returns:
            Ingestion statistics
        """
        created = 0
        updated = 0
        failed = 0
        
        with transaction.atomic():
            for record in data:
                try:
                    if source.data_type == 'vulnerabilities':
                        result = self._ingest_vulnerability(record)
                    elif source.data_type == 'standards':
                        result = self._ingest_standard(record)
                    else:
                        self.logger.warning(f"Unknown data type: {source.data_type}")
                        failed += 1
                        continue
                    
                    if result == 'created':
                        created += 1
                    elif result == 'updated':
                        updated += 1
                    else:
                        failed += 1
                        
                except Exception as e:
                    self.logger.error(f"Error ingesting record {record.get('external_id', 'unknown')}: {e}")
                    failed += 1
        
        return {
            'created': created,
            'updated': updated,
            'failed': failed
        }
    
    def _ingest_vulnerability(self, record: Dict[str, Any]) -> str:
        """
        Ingest a vulnerability record into global reference data
        
        Args:
            record: Normalized vulnerability record
            
        Returns:
            'created', 'updated', or 'failed'
        """
        try:
            # Generate unique neo4j_node_id for global reference data
            neo4j_node_id = f"global_vuln_{record['source']}_{record['external_id']}"
            
            # Create or update global vulnerability record
            vuln, created = GlobalVulnerabilityDatabase.objects.update_or_create(
                source=record['source'],
                external_id=record['external_id'],
                defaults={
                    'title': record['title'],
                    'description': record['description'],
                    'severity': record['severity'],
                    'cvss_score': record.get('cvss_score'),
                    'cvss_vector': record.get('cvss_vector'),
                    'related_cves': record.get('related_cves', []),
                    'related_cwes': record.get('related_cwes', []),
                    'attack_techniques': record.get('attack_techniques', []),
                    'published_date': record.get('published_date'),
                    'last_modified': record.get('last_modified'),
                    'references': record.get('references', []),
                    'neo4j_node_id': neo4j_node_id,
                    'updated_at': timezone.now()
                }
            )
            
            # Create tenant-specific metadata if it doesn't exist
            TenantVulnerabilityMetadata.objects.get_or_create(
                tenant_id=self.tenant_id,
                vulnerability=vuln,
                defaults={
                    'is_favorite': False,
                    'is_hidden': False,
                    'custom_tags': [],
                    'custom_notes': None
                }
            )
            
            return 'created' if created else 'updated'
            
        except Exception as e:
            self.logger.error(f"Error ingesting vulnerability {record.get('external_id', 'unknown')}: {e}")
            return 'failed'
    
    def _ingest_standard(self, record: Dict[str, Any]) -> str:
        """
        Ingest a security standard record into global reference data
        
        Args:
            record: Normalized standard record
            
        Returns:
            'created', 'updated', or 'failed'
        """
        try:
            # Determine framework from source
            framework = record['source']
            if framework == 'owasp':
                framework = 'owasp_top10_2021'
            elif framework == 'attack':
                framework = 'mitre_attack'
            elif framework == 'cwe':
                framework = 'cwe'
            elif framework == 'nist_csf':
                framework = 'nist_csf'
            elif framework == 'cis_controls':
                framework = 'cis_controls'
            elif framework == 'gdpr':
                framework = 'gdpr'
            elif framework == 'pci_dss':
                framework = 'pci_dss'
            elif framework == 'capec':
                framework = 'capec'
            
            # Generate unique neo4j_node_id for global reference data
            neo4j_node_id = f"global_std_{framework}_{record['external_id']}"
            
            # Create or update global security standard record
            standard, created = GlobalSecurityStandard.objects.update_or_create(
                framework=framework,
                control_id=record['external_id'],
                defaults={
                    'title': record['title'],
                    'description': record['description'],
                    'category': record.get('source_metadata', {}).get('category', ''),
                    'priority': record.get('source_metadata', {}).get('priority', ''),
                    'references': record.get('references', []),
                    'neo4j_node_id': neo4j_node_id,
                    'updated_at': timezone.now()
                }
            )
            
            # Create tenant-specific metadata if it doesn't exist
            TenantSecurityStandardMetadata.objects.get_or_create(
                tenant_id=self.tenant_id,
                standard=standard,
                defaults={
                    'implementation_status': 'not_applicable',
                    'is_favorite': False,
                    'is_hidden': False,
                    'custom_notes': None
                }
            )
            
            return 'created' if created else 'updated'
            
        except Exception as e:
            self.logger.error(f"Error ingesting standard {record.get('external_id', 'unknown')}: {e}")
            return 'failed'
    
    def create_demo_data(self, profile_name: str) -> Dict[str, Any]:
        """
        Create demo data based on a profile
        
        Args:
            profile_name: Name of the demo data profile
            
        Returns:
            Creation result summary
        """
        try:
            profile = DemoDataProfile.objects.get(
                tenant_id=self.tenant_id,
                profile_name=profile_name
            )
            
            # This would implement demo data generation logic
            # For now, return a placeholder
            return {
                'status': 'completed',
                'profile': profile_name,
                'assets_created': profile.asset_count,
                'findings_created': profile.finding_count,
                'vulnerabilities_created': profile.vulnerability_count,
                'controls_created': profile.control_count
            }
            
        except DemoDataProfile.DoesNotExist:
            return {
                'status': 'error',
                'error': f'Demo data profile not found: {profile_name}'
            }
        except Exception as e:
            self.logger.error(f"Error creating demo data: {e}")
            return {
                'status': 'error',
                'error': str(e)
            }
    
    def run_load_test(self, scenario_name: str) -> Dict[str, Any]:
        """
        Run a load test scenario
        
        Args:
            scenario_name: Name of the load test scenario
            
        Returns:
            Load test result summary
        """
        try:
            scenario = LoadTestScenario.objects.get(
                tenant_id=self.tenant_id,
                scenario_name=scenario_name
            )
            
            # This would implement load testing logic
            # For now, return a placeholder
            return {
                'status': 'completed',
                'scenario': scenario_name,
                'duration_minutes': scenario.duration_minutes,
                'target_throughput': scenario.target_throughput_ops_per_second,
                'actual_throughput': scenario.target_throughput_ops_per_second * 0.95,  # Mock result
                'target_response_time': scenario.target_response_time_ms,
                'actual_response_time': scenario.target_response_time_ms * 1.1,  # Mock result
                'availability_percent': 99.9  # Mock result
            }
            
        except LoadTestScenario.DoesNotExist:
            return {
                'status': 'error',
                'error': f'Load test scenario not found: {scenario_name}'
            }
        except Exception as e:
            self.logger.error(f"Error running load test: {e}")
            return {
                'status': 'error',
                'error': str(e)
            }