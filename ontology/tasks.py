"""
Celery tasks for asynchronous processing
"""
import logging
from typing import Optional
from uuid import uuid4

from celery import shared_task
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

logger = logging.getLogger(__name__)

from ontology.embedding_pipeline import EmbeddingBackfillPipeline, EmbeddingPipelineError


@shared_task(
    bind=True,
    autoretry_for=(Exception,),
    retry_backoff=True,
    retry_backoff_max=600,
    retry_jitter=True,
    max_retries=5
)
def ingest_normalized_payload(
    self,
    envelope,
    tenant_id,
    workspace_id=None,
    project_id=None,
    request_id=None
):
    """
    Async task for importing large finding batches
    - Exponential backoff: 2^n seconds
    - Max 5 retries
    - Jitter to avoid thundering herd
    - Poison queue on schema errors (don't retry)
    """
    from ontology.import_service import HermesImportService
    
    logger.info(
        f"Processing import {request_id} with {len(envelope['findings'])} findings",
        extra={'tenant_id': tenant_id, 'request_id': request_id}
    )
    
    try:
        import_service = HermesImportService()
        result = import_service.import_envelope(
            envelope,
            tenant_id,
            workspace_id,
            project_id
        )
        
        logger.info(
            f"Import {request_id} completed: {result['findings_canonical']} canonical, "
            f"{result['findings_observations']} observations",
            extra={'tenant_id': tenant_id, 'request_id': request_id}
        )
        
        return {
            'request_id': request_id,
            'status': 'completed',
            'result': result
        }
    
    except ValueError as e:
        # Schema/validation errors - don't retry (poison queue)
        logger.error(
            f"Import {request_id} failed with validation error: {e}",
            extra={'tenant_id': tenant_id, 'request_id': request_id}
        )
        raise self.retry(exc=e, countdown=0, max_retries=0)
    
    except Exception as e:
        logger.error(
            f"Import {request_id} failed: {e}, retrying...",
            extra={'tenant_id': tenant_id, 'request_id': request_id},
            exc_info=True
        )
        raise


@shared_task(
    bind=True,
    autoretry_for=(Exception,),
    retry_backoff=True,
    max_retries=3
)
def recompute_control_effectiveness(self, control_id=None, tenant_id=None, scope='single'):
    """
    Recompute control effectiveness
    - scope='single': single control by ID
    - scope='tenant': all controls for tenant
    - scope='project': all controls in project
    """
    from ontology.models import SecurityControl
    from ontology.graph_service import SecurityGraphService
    
    graph = SecurityGraphService()
    
    if scope == 'single' and control_id:
        logger.info(f"Recomputing effectiveness for control {control_id}")
        
        control = SecurityControl.objects.get(id=control_id)
        effectiveness = graph.compute_control_effectiveness(control.id, control.tenant_id)
        
        control.effectiveness_score = effectiveness
        control.save()
        
        logger.info(f"Control {control_id} effectiveness: {effectiveness:.3f}")
        return {'control_id': str(control_id), 'effectiveness': effectiveness}
    
    elif scope == 'tenant' and tenant_id:
        logger.info(f"Recomputing effectiveness for all controls in tenant {tenant_id}")
        
        controls = SecurityControl.objects.filter(tenant_id=tenant_id)
        results = []
        
        for control in controls:
            effectiveness = graph.compute_control_effectiveness(control.id, control.tenant_id)
            control.effectiveness_score = effectiveness
            control.save()
            results.append({
                'control_id': str(control.id),
                'effectiveness': effectiveness
            })
        
        logger.info(f"Recomputed {len(results)} controls for tenant {tenant_id}")
        return {'tenant_id': str(tenant_id), 'controls_updated': len(results)}
    
    else:
        raise ValueError(f"Invalid scope '{scope}' or missing parameters")


@shared_task(
    bind=True,
    autoretry_for=(Exception,),
    retry_backoff=True,
    max_retries=3
)
def recompute_risk(self, asset_id=None, tenant_id=None, scope='asset'):
    """
    Recompute risk scores
    - scope='asset': single asset by ID
    - scope='tenant': all assets for tenant
    - scope='project': all assets in project
    
    SLA guard: shard computation if >500 findings per asset
    """
    from ontology.models import OntologyAsset, ThreatModel, RiskNode
    from ontology.risk_engine import RiskEngine
    from ontology.graph_service import SecurityGraphService
    
    logger.info(f"Recomputing risk for scope={scope}, asset_id={asset_id}, tenant_id={tenant_id}")
    
    graph = SecurityGraphService()
    risk_engine = RiskEngine()
    
    if scope == 'asset' and asset_id:
        # Single asset risk recomputation
        asset = OntologyAsset.objects.get(id=asset_id)
        threats = ThreatModel.objects.filter(asset=asset)
        
        results = []
        for threat in threats:
            # Fetch data from graph
            asset_dict, threat_dict, controls, findings_open, findings_fixed = \
                risk_engine.fetch_risk_data_from_graph(str(asset.id), str(threat.id), str(asset.tenant_id))
            
            if not asset_dict or not threat_dict:
                continue
            
            # Calculate risk with explainability
            risk_data = risk_engine.calculate_risk_with_explainability(
                threat_dict,
                controls,
                findings_open,
                findings_fixed,
                asset_dict
            )
            
            # Update or create risk node
            risk_node, created = RiskNode.objects.update_or_create(
                tenant_id=asset.tenant_id,
                asset=asset,
                threat=threat,
                defaults={
                    'inherent_risk': risk_data['inherent'],
                    'residual_risk': risk_data['residual'],
                    'risk_delta': risk_data['delta'],
                    'status': risk_data['status'],
                    'calc_version': risk_data['calc_version'],
                    'explainability': risk_data['explainability']
                }
            )
            
            neo4j_node_id = graph.create_risk_node(
                asset.tenant_id,
                {
                    'id': risk_node.id,
                    'asset_id': asset.id,
                    'threat_id': threat.id,
                    'inherent': risk_data['inherent'],
                    'residual': risk_data['residual'],
                    'delta': risk_data['delta'],
                    'status': risk_data['status'],
                    'calc_version': risk_data['calc_version'],
                    'explainability': risk_data['explainability']
                }
            )
            
            if risk_node.neo4j_node_id != neo4j_node_id:
                risk_node.neo4j_node_id = neo4j_node_id
                risk_node.save(update_fields=['neo4j_node_id'])
            
            results.append({
                'risk_id': str(risk_node.id),
                'asset_id': str(asset.id),
                'threat_id': str(threat.id),
                'residual_risk': risk_data['residual']
            })
        
        logger.info(f"Recomputed {len(results)} risks for asset {asset_id}")
        return {'asset_id': str(asset_id), 'risks_updated': len(results)}
    
    elif scope == 'tenant' and tenant_id:
        # Tenant-wide risk recomputation
        assets = OntologyAsset.objects.filter(tenant_id=tenant_id)
        total_risks = 0
        
        for asset in assets:
            # Recursively call for each asset
            result = recompute_risk.apply_async(
                args=[],
                kwargs={'asset_id': str(asset.id), 'scope': 'asset'}
            )
            total_risks += 1
        
        logger.info(f"Queued {total_risks} asset risk recomputations for tenant {tenant_id}")
        return {'tenant_id': str(tenant_id), 'assets_queued': total_risks}
    
    else:
        raise ValueError(f"Invalid scope '{scope}' or missing parameters")


@shared_task(
    bind=True,
    autoretry_for=(Exception,),
    retry_backoff=True,
    max_retries=3
)
def backfill_phase_links(self, tenant_id):
    """
    Backfill missing IN_PHASE relationships
    Run after schema migrations or data imports
    """
    from ontology.graph_service import SecurityGraphService
    
    logger.info(f"Backfilling phase links for tenant {tenant_id}")
    
    graph = SecurityGraphService()
    backfilled_count = graph.backfill_phase_links(tenant_id)
    
    logger.info(f"Backfilled {backfilled_count} phase links for tenant {tenant_id}")
    
    return {'tenant_id': str(tenant_id), 'backfilled': backfilled_count}


@shared_task
def cleanup_expired_artifacts():
    """
    Cleanup expired artifacts (365 days retention)
    Scheduled to run daily at 2 AM
    """
    from datetime import timedelta
    from django.utils import timezone
    from ontology.models import ArtifactRef
    
    cutoff = timezone.now() - timedelta(days=365)
    
    expired = ArtifactRef.objects.filter(created_at__lt=cutoff)
    count = expired.count()
    expired.delete()
    
    logger.info(f'Deleted {count} expired artifacts')
    return {'deleted': count}


@shared_task
def rollup_old_observations():
    """
    Roll up observations older than 180 days to counts
    Scheduled to run weekly
    """
    from datetime import timedelta
    from django.utils import timezone
    from ontology.models import FindingObservation
    
    cutoff = timezone.now() - timedelta(days=180)
    
    old_obs = FindingObservation.objects.filter(seen_at__lt=cutoff)
    count = old_obs.count()
    
    # TODO: Aggregate to counts before deleting
    # For now, just delete
    old_obs.delete()
    
    logger.info(f'Rolled up {count} old observations')
    return {'rolled_up': count}


@shared_task(bind=True, autoretry_for=(Exception,), retry_backoff=True, max_retries=3)
def backfill_embeddings(self, tenant_id=None, force_limit=None):
    """Adaptive embedding backfill with dynamic throttling."""
    from ontology.embedding_versions import get_latest_version
    from ontology.graph_service import SecurityGraphService

    if cache.get('magellan:semantic_pipeline:disabled'):
        logger.warning('Semantic pipeline disabled, skipping backfill run')
        return {'status': 'skipped', 'reason': 'pipeline_disabled'}

    graph = SecurityGraphService()
    backlog = graph.count_embedding_backlog(tenant_id)
    limit = _determine_backfill_limit(backlog, force_limit)

    if backlog == 0 or limit == 0:
        logger.info('No embedding backlog to process')
        return {'status': 'noop', 'backlog': backlog}

    if cache.get('magellan:semantic_pipeline:throttle'):
        limit = min(limit, 100)

    findings = graph.get_findings_missing_embeddings(tenant_id, limit)
    if not findings:
        return {'status': 'noop', 'backlog': backlog}

    model_version = get_latest_version()
    pipeline = EmbeddingBackfillPipeline(
        graph_service=graph,
        target_version=model_version,
    )

    job_id = uuid4()

    try:
        summary = pipeline.process(findings)
    except EmbeddingPipelineError as exc:
        logger.error(
            'Failed to initialise embedding pipeline: %s',
            exc,
            extra={'tenant_id': str(tenant_id) if tenant_id else None},
        )
        raise

    success_count = len(findings) - len(summary['errors'])
    backlog_remaining = max(0, backlog - success_count)

    status = 'completed'
    if summary['errors']:
        status = 'partial_failure'
    elif success_count == 0:
        status = 'noop'

    logger.info(
        'Completed embedding backfill job %s (status=%s, batch=%s, backlog_remaining=%s)',
        job_id,
        status,
        len(findings),
        backlog_remaining,
    )

    return {
        'status': status,
        'job_id': str(job_id),
        'model_version': model_version,
        'completed_at': summary['completed_at'],
        'tenant_id': str(tenant_id) if tenant_id else None,
        'batch_size': len(findings),
        'processed': summary['processed'],
        'metadata_only': summary['metadata_only'],
        'skipped': summary['skipped'],
        'errors': summary['errors'],
        'backlog_remaining': backlog_remaining,
    }


def _determine_backfill_limit(backlog: int, force_limit: Optional[int]) -> int:
    if force_limit is not None:
        return max(0, force_limit)
    if backlog <= 0:
        return 0
    if backlog > 50_000:
        return 100
    if backlog > 10_000:
        return 500
    return 1_000


# ===========================
# ML-ASSIST TASKS
# ===========================

@shared_task(
    bind=True,
    autoretry_for=(Exception,),
    retry_backoff=True,
    max_retries=3
)
def measure_recommendation_outcome(self, feedback_id: str):
    """
    Measure recommendation outcome 30 days after acceptance
    
    Triggered 30 days after user accepts a recommendation.
    Calculates delta risk to validate recommendation effectiveness.
    
    Args:
        feedback_id: RecommendationFeedback UUID
    
    Process:
        1. Load feedback record
        2. Get control deployment event
        3. Calculate risk before (7d before deployment)
        4. Calculate risk after (30d after deployment = now)
        5. Store outcome_risk_delta
        6. Update feedback record
    
    Used for:
        - Validate recommendation quality
        - Tune scoring weights
        - Track control effectiveness
    """
    from ontology.models import RecommendationFeedback, ControlEvent
    from ontology.risk_calculator import RiskCalculator
    from datetime import timedelta
    from uuid import UUID
    
    logger.info(
        f"Measuring recommendation outcome for feedback {feedback_id}",
        extra={'feedback_id': feedback_id, 'task_id': self.request.id}
    )
    
    try:
        # Get feedback record
        feedback = RecommendationFeedback.objects.get(id=UUID(feedback_id))
        
        # Only measure accepted recommendations
        if feedback.action != 'accepted':
            logger.info(f"Feedback {feedback_id} not accepted, skipping outcome measurement")
            return {'status': 'skipped', 'reason': 'not_accepted'}
        
        # Find control deployment event
        event = ControlEvent.objects.filter(
            tenant_id=feedback.tenant_id,
            asset_id=feedback.asset_id,
            control_id=feedback.control_id,
            event_type='deployed',
            deployed_at__gte=feedback.created_at - timedelta(days=1),  # Allow 1 day window
            deployed_at__lte=feedback.created_at + timedelta(days=7)   # Max 7 days after feedback
        ).order_by('deployed_at').first()
        
        if not event:
            logger.warning(f"No deployment event found for feedback {feedback_id}")
            return {'status': 'no_deployment_event'}
        
        # Calculate risk before and after
        calculator = RiskCalculator(feedback.tenant_id)
        
        before_dt = event.deployed_at - timedelta(days=7)
        after_dt = event.deployed_at + timedelta(days=30)  # Should be ~now
        
        delta_risk = calculator.calculate_delta_risk(
            asset_id=feedback.asset_id,
            before_dt=before_dt,
            after_dt=after_dt
        )
        
        # Update feedback record
        feedback.outcome_risk_delta = delta_risk
        feedback.outcome_measured_at = timezone.now()
        feedback.save()
        
        logger.info(
            f"Outcome measured for feedback {feedback_id}: delta_risk={delta_risk:.2f}",
            extra={
                'feedback_id': feedback_id,
                'asset_id': str(feedback.asset_id),
                'control_id': str(feedback.control_id),
                'delta_risk': delta_risk,
                'deployment_date': event.deployed_at.isoformat()
            }
        )
        
        return {
            'status': 'measured',
            'feedback_id': feedback_id,
            'delta_risk': delta_risk
        }
    
    except Exception as e:
        logger.error(f"Failed to measure outcome for feedback {feedback_id}: {e}")
        raise
