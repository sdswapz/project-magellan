"""
Hermes Import Service
Handles finding ingestion with deduplication, fingerprinting, and observation tracking
"""
import logging
import uuid
from datetime import datetime
from typing import Dict, List, Tuple
from django.db import transaction
from ontology.models import (
    NormalizationFingerprint, FindingObservation, ArtifactRef
)
from ontology.graph_service import SecurityGraphService
from ontology.dedup_service import FindingDedupService

logger = logging.getLogger(__name__)


class HermesImportService:
    """
    Service for importing findings from Hermes/security tools
    Implements:
    - Deduplication (canonical keys per control type)
    - Fingerprinting (SHA256 hash of normalized finding)
    - Observation tracking (per-tool temporal data)
    - SAME_AS edge creation for duplicates
    """
    
    def __init__(self):
        self.graph = SecurityGraphService()
        self.dedup = FindingDedupService()
    
    def import_envelope(
        self,
        envelope: Dict,
        tenant_id: str,
        workspace_id: str = None,
        project_id: str = None,
        connector_id: str = None
    ) -> Dict:
        """
        Import complete envelope with findings
        
        Returns: {
            'findings_processed': int,
            'findings_canonical': int,
            'findings_observations': int,
            'findings_rejected': List[Dict],
            'conflicts': List[Dict]
        }
        """
        tool = envelope['tool']
        control_type = envelope['control']
        findings = envelope['findings']
        
        logger.info(
            f"Importing {len(findings)} findings from {tool} ({control_type})",
            extra={'tenant_id': tenant_id, 'tool': tool}
        )
        
        results = {
            'findings_processed': 0,
            'findings_canonical': 0,
            'findings_observations': 0,
            'findings_rejected': [],
            'conflicts': []
        }
        
        for finding in findings:
            try:
                result = self._process_finding(
                    finding,
                    control_type,
                    tenant_id,
                    tool,
                    connector_id
                )
                
                if result['is_new_canonical']:
                    results['findings_canonical'] += 1
                
                results['findings_observations'] += 1
                results['findings_processed'] += 1
                
            except Exception as e:
                logger.error(
                    f"Failed to process finding {finding.get('external_id')}: {e}",
                    exc_info=True
                )
                results['findings_rejected'].append({
                    'external_id': finding.get('external_id'),
                    'error': str(e)
                })
        
        return results
    
    @transaction.atomic
    def _process_finding(
        self,
        finding: Dict,
        control_type: str,
        tenant_id: str,
        tool: str,
        connector_id: str = None
    ) -> Dict:
        """
        Process single finding with deduplication
        
        Steps:
        1. Generate fingerprint (scope_key + hash)
        2. Check for existing canonical finding
        3. If new → create canonical finding in graph
        4. If duplicate → create SAME_AS edge
        5. Create FindingObservation
        6. Link to asset, evidence, etc.
        
        Returns: {
            'is_new_canonical': bool,
            'canonical_finding_id': uuid,
            'observation_id': uuid
        }
        """
        # Generate fingerprint
        fingerprint = self.dedup.generate_fingerprint(finding, control_type, tenant_id)
        
        # Resolve asset upfront (creates if missing)
        asset_id = self._resolve_asset_from_ref(finding['asset_ref'], tenant_id)
        
        # Check for existing fingerprint
        existing = NormalizationFingerprint.objects.filter(
            tenant_id=tenant_id,
            scope_key=fingerprint['scope_key']
        ).first()
        
        if existing:
            # Check for idempotency conflict
            if self.dedup.check_dedup_conflict(existing, finding):
                raise ValueError(
                    f"Idempotency conflict: same scope_key but different payload"
                )
            
            # Existing canonical finding - create observation and SAME_AS edge
            canonical_finding_id = existing.finding_id
            is_new_canonical = False
            
            logger.debug(f"Duplicate finding, using canonical {canonical_finding_id}")
            
            duplicate_key = finding.get('dedup_key') or finding.get('external_id') or str(uuid.uuid4())
            duplicate_finding_id = uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"{canonical_finding_id}|{control_type}|{tool}|{duplicate_key}"
            )
            
            duplicate_data = {
                'id': duplicate_finding_id,
                'title': finding['title'],
                'severity': finding['severity'],
                'status': finding.get('status', 'open'),
                'taxonomy': finding.get('taxonomy', {}),
                'file': finding.get('asset_ref', {}).get('file', ''),
                'line': finding.get('asset_ref', {}).get('line', 0),
                'endpoint': finding.get('endpoint', ''),
                'method': finding.get('method', ''),
                'component_purl': finding.get('component_purl', ''),
                'observed_at': finding.get('observed_at', datetime.utcnow().isoformat())
            }
            
            self.graph.upsert_finding_with_asset_link(
                tenant_id,
                duplicate_data,
                asset_id
            )
            
            self.graph.link_duplicate_findings(
                canonical_finding_id,
                duplicate_finding_id,
                tenant_id
            )
        
        else:
            # New canonical finding
            canonical_finding_id = uuid.uuid4()
            is_new_canonical = True
            
            # Store fingerprint
            NormalizationFingerprint.objects.create(
                tenant_id=tenant_id,
                scope_key=fingerprint['scope_key'],
                hash=fingerprint['hash'],
                finding_id=canonical_finding_id,
                normalization_method='v1'
            )
            
            # Create finding in Neo4j graph
            finding_data = {
                'id': canonical_finding_id,
                'title': finding['title'],
                'severity': finding['severity'],
                'status': finding.get('status', 'open'),
                'taxonomy': finding.get('taxonomy', {}),
                'file': finding.get('asset_ref', {}).get('file', ''),
                'line': finding.get('asset_ref', {}).get('line', 0),
                'endpoint': finding.get('endpoint', ''),
                'method': finding.get('method', ''),
                'component_purl': finding.get('component_purl', ''),
                'observed_at': finding.get('observed_at', datetime.utcnow().isoformat())
            }
            
            self.graph.upsert_finding_with_asset_link(
                tenant_id,
                finding_data,
                asset_id
            )
            
            logger.info(
                f"Created canonical finding {canonical_finding_id}",
                extra={'tenant_id': tenant_id}
            )
        
        # Create observation (always)
        observation = FindingObservation.objects.create(
            tenant_id=tenant_id,
            finding_id=canonical_finding_id,
            tool=tool,
            connector_id=connector_id or uuid.uuid4(),
            severity=finding['severity'],
            seen_at=finding.get('observed_at', datetime.utcnow()),
            raw_pointer={
                'external_id': finding.get('external_id'),
                'dedup_key': finding.get('dedup_key'),
                'hermes_finding_id': None  # TODO: link to Hermes finding if available
            }
        )
        
        # Handle evidence if present
        if finding.get('evidence'):
            self._store_evidence_reference(
                canonical_finding_id,
                finding['evidence'],
                tenant_id
            )
        
        return {
            'is_new_canonical': is_new_canonical,
            'canonical_finding_id': canonical_finding_id,
            'observation_id': observation.id
        }
    
    def _resolve_asset_from_ref(self, asset_ref: Dict, tenant_id: str) -> uuid.UUID:
        """
        Resolve asset ID from asset reference
        Create asset if it doesn't exist
        
        Asset ref examples:
        - {'type': 'repository', 'repo': 'git@...', 'file': '...'}
        - {'type': 'host', 'host': '10.0.1.5'}
        - {'type': 'service', 'name': 'auth-service'}
        """
        from ontology.models import OntologyAsset
        from django.utils.text import slugify
        
        asset_type = asset_ref.get('type', 'service')
        
        # Try to find existing asset
        if asset_type == 'repository':
            repo_url = asset_ref.get('repo', '')
            asset = OntologyAsset.objects.filter(
                tenant_id=tenant_id,
                repo_url=repo_url
            ).first()
            
            if not asset:
                # Create repository asset
                asset_name = repo_url.split('/')[-1].replace('.git', '')
                asset = OntologyAsset.objects.create(
                    tenant_id=tenant_id,
                    name=asset_name,
                    slug=slugify(asset_name),
                    asset_type='repository',
                    phase='build',
                    repo_url=repo_url,
                    neo4j_node_id='temp',  # Will be set after graph creation
                    criticality=3
                )
                
                # Create in graph
                neo4j_id = self.graph.upsert_asset(tenant_id, {
                    'id': asset.id,
                    'name': asset.name,
                    'type': 'repository',
                    'phase': 'build',
                    'criticality': 3,
                    'repo_url': repo_url,
                    'env': '',
                    'tags': [],
                    'owner_user_id': None
                })
                
                asset.neo4j_node_id = neo4j_id
                asset.save()
        
        elif asset_type == 'service':
            service_name = asset_ref.get('name', 'unknown-service')
            asset = OntologyAsset.objects.filter(
                tenant_id=tenant_id,
                name=service_name,
                asset_type='service'
            ).first()
            
            if not asset:
                asset = OntologyAsset.objects.create(
                    tenant_id=tenant_id,
                    name=service_name,
                    slug=slugify(service_name),
                    asset_type='service',
                    phase='operate',
                    neo4j_node_id='temp',
                    criticality=3
                )
                
                neo4j_id = self.graph.upsert_asset(tenant_id, {
                    'id': asset.id,
                    'name': asset.name,
                    'type': 'service',
                    'phase': 'operate',
                    'criticality': 3,
                    'repo_url': '',
                    'env': '',
                    'tags': [],
                    'owner_user_id': None
                })
                
                asset.neo4j_node_id = neo4j_id
                asset.save()
        
        else:
            # Generic asset creation
            asset_name = asset_ref.get('identifier', 'unknown-asset')
            asset = OntologyAsset.objects.filter(
                tenant_id=tenant_id,
                name=asset_name
            ).first()
            
            if not asset:
                asset = OntologyAsset.objects.create(
                    tenant_id=tenant_id,
                    name=asset_name,
                    slug=slugify(asset_name),
                    asset_type='infrastructure',
                    phase='operate',
                    neo4j_node_id='temp',
                    criticality=3
                )
                
                neo4j_id = self.graph.upsert_asset(tenant_id, {
                    'id': asset.id,
                    'name': asset.name,
                    'type': 'infrastructure',
                    'phase': 'operate',
                    'criticality': 3,
                    'repo_url': '',
                    'env': '',
                    'tags': [],
                    'owner_user_id': None
                })
                
                asset.neo4j_node_id = neo4j_id
                asset.save()
        
        return asset.id
    
    def _store_evidence_reference(
        self,
        finding_id: uuid.UUID,
        evidence: Dict,
        tenant_id: str
    ):
        """
        Store evidence reference (URI + hash only)
        Actual content should be in S3/GCS
        """
        artifact = ArtifactRef.objects.create(
            tenant_id=tenant_id,
            uri=evidence.get('uri', ''),
            sha256=evidence.get('sha256', ''),
            content_type=evidence.get('content_type', 'application/json'),
            size=evidence.get('size'),
            redaction_level='partial',  # Default to partial redaction
            neo4j_node_id='temp'
        )
        
        neo4j_id = self.graph.upsert_artifact_ref(
            tenant_id,
            {
                'id': artifact.id,
                'uri': artifact.uri,
                'sha256': artifact.sha256,
                'content_type': artifact.content_type,
                'size': artifact.size,
                'redaction_level': artifact.redaction_level
            }
        )
        artifact.neo4j_node_id = neo4j_id
        artifact.save(update_fields=['neo4j_node_id'])
        
        # Link to finding in graph
        self.graph.link_finding_to_artifact(
            finding_id,
            artifact.id,
            tenant_id
        )
        
        logger.debug(
            f"Linked evidence {artifact.id} to finding {finding_id}",
            extra={'tenant_id': tenant_id}
        )
