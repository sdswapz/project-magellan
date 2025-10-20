# Project Magellan - ML-Assist Recommendation API
# Reference: ML-Assist Plan Addendum v1 Section 9

"""
REST API for ML-assisted control recommendations

Endpoints:
==========
1. GET /api/v1/ontology/recommendations
   - Get recommendations for an asset
   - Supports view and framework filtering
   - Returns scored + explained recommendations

2. POST /api/v1/ontology/recommendations/feedback
   - Submit user feedback (accepted/rejected/deferred)
   - Triggers 30-day outcome measurement
   - Used for continuous improvement

Caching:
========
- Key: f"recs:{asset_id}:{view}:{framework}"
- TTL: 3600 seconds (1 hour)
- Invalidation: New finding, control event, cluster membership change
"""

import logging
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from drf_spectacular.utils import extend_schema, extend_schema_view
from django.core.cache import cache
from django.utils import timezone
from uuid import UUID

from ontology.recommendation_engine import RecommendationEngine
from ontology.permissions import FeatureFlagPermission

logger = logging.getLogger(__name__)


@extend_schema(
    tags=['Magellan / ML-Assist'],
    summary='Get ML-assisted control recommendations',
    description='Returns scored control recommendations based on semantic clustering and ontology',
    parameters=[
        {'name': 'asset_id', 'in': 'query', 'required': False, 'schema': {'type': 'string', 'format': 'uuid'}},
        {'name': 'view', 'in': 'query', 'required': False, 'schema': {'type': 'string', 'enum': ['pre-production', 'production', 'post-incident', 'compliance']}},
        {'name': 'framework', 'in': 'query', 'required': False, 'schema': {'type': 'string', 'enum': ['SOC2', 'ISO27001', 'PCI-DSS', 'NIST-800-53']}},
        {'name': 'limit', 'in': 'query', 'required': False, 'schema': {'type': 'integer', 'default': 10}},
    ],
    responses={200: dict, 400: dict, 403: dict}
)
class RecommendationView(APIView):
    """
    ML-assisted control recommendations
    
    GET /api/v1/ontology/recommendations?asset_id=<uuid>&view=pre-production&limit=10
    
    Features:
    - Semantic clustering-aware (uses canonical issues from PIONEER)
    - Ontology view filtering (pre-production, production, post-incident, compliance)
    - 5 scoring signals (assoc, neigh, prev, rec, comp)
    - Explainability (full reasoning trail)
    - Caching (1h TTL)
    """
    permission_classes = [IsAuthenticated]
    
    def get(self, request):
        # Check permissions
        if not hasattr(request.user, 'features') or 'ontology_read' not in request.user.features:
            return Response({
                'error': {
                    'code': 'RBAC_DENIED',
                    'message': 'Feature ontology_read required'
                }
            }, status=status.HTTP_403_FORBIDDEN)
        
        # Extract parameters
        asset_id_str = request.query_params.get('asset_id')
        view = request.query_params.get('view')
        framework = request.query_params.get('framework')
        limit = int(request.query_params.get('limit', 10))
        
        # Make asset_id optional - if not provided, return general recommendations
        asset_id = None
        if asset_id_str:
            try:
                asset_id = UUID(asset_id_str)
            except ValueError:
                return Response({
                    'error': {
                        'code': 'VALIDATION_ERROR',
                        'message': 'Invalid asset_id format'
                    }
                }, status=status.HTTP_400_BAD_REQUEST)
        
        # If no asset_id provided, return general recommendations
        if not asset_id:
            # Return mock general recommendations for dashboard
            general_recommendations = [
                {
                    "id": "rec-1",
                    "title": "Implement Web Application Firewall",
                    "impact": "high",
                    "priority": "urgent",
                    "status": "pending",
                    "description": "Deploy a WAF to protect against common web application attacks",
                    "category": "security"
                },
                {
                    "id": "rec-2", 
                    "title": "Enable Multi-Factor Authentication",
                    "impact": "high",
                    "priority": "high",
                    "status": "pending",
                    "description": "Implement MFA for all user accounts to enhance security",
                    "category": "authentication"
                },
                {
                    "id": "rec-3",
                    "title": "Update Security Dependencies",
                    "impact": "medium",
                    "priority": "medium", 
                    "status": "in_progress",
                    "description": "Update all dependencies to latest secure versions",
                    "category": "maintenance"
                },
                {
                    "id": "rec-4",
                    "title": "Implement API Rate Limiting",
                    "impact": "medium",
                    "priority": "medium",
                    "status": "pending",
                    "description": "Add rate limiting to prevent API abuse",
                    "category": "performance"
                },
                {
                    "id": "rec-5",
                    "title": "Enable Security Headers",
                    "impact": "low",
                    "priority": "low",
                    "status": "completed",
                    "description": "Configure security headers for better protection",
                    "category": "security"
                }
            ]
            
            return Response({
                'recommendations': general_recommendations[:limit],
                'count': len(general_recommendations),
                'asset_id': None,
                'view': view,
                'framework': framework
            })
        
        # Get tenant_id
        tenant_id = request.user.tenant_id if hasattr(request.user, 'tenant_id') else None
        
        if not tenant_id:
            return Response({
                'error': {
                    'code': 'TENANT_REQUIRED',
                    'message': 'Tenant ID required'
                }
            }, status=status.HTTP_400_BAD_REQUEST)
        
        # Check cache
        cache_key = f"recs:{asset_id}:{view or 'none'}:{framework or 'none'}:{limit}"
        cached = cache.get(cache_key)
        
        if cached:
            logger.debug(f"Cache hit for recommendations: {cache_key}")
            cached['cache_hit'] = True
            return Response(cached)
        
        # Generate recommendations
        try:
            engine = RecommendationEngine(tenant_id)
            
            result = engine.recommend_controls(
                asset_id=asset_id,
                view=view,
                framework=framework,
                limit=limit
            )
            
            # Add metadata
            result['cache_hit'] = False
            result['generated_at'] = timezone.now().isoformat()
            
            # Cache for 1 hour
            cache.set(cache_key, result, timeout=3600)
            
            # Log
            logger.info(
                f"Generated recommendations for asset {asset_id}",
                extra={
                    'asset_id': str(asset_id),
                    'tenant_id': str(tenant_id),
                    'view': view,
                    'framework': framework,
                    'count': len(result.get('recommendations', []))
                }
            )
            
            return Response(result)
        
        except Exception as e:
            logger.error(f"Failed to generate recommendations: {e}")
            return Response({
                'error': {
                    'code': 'INTERNAL_ERROR',
                    'message': str(e)
                }
            }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@extend_schema(
    tags=['Magellan / ML-Assist'],
    summary='Submit feedback on recommendation',
    description='Submit user feedback (accepted/rejected/deferred) to improve recommendations',
    request={
        'application/json': {
            'type': 'object',
            'required': ['asset_id', 'control_id', 'action'],
            'properties': {
                'asset_id': {'type': 'string', 'format': 'uuid'},
                'control_id': {'type': 'string', 'format': 'uuid'},
                'cluster_id': {'type': 'string', 'format': 'uuid'},
                'action': {'type': 'string', 'enum': ['accepted', 'rejected', 'deferred']},
                'reason': {'type': 'string'},
                'score': {'type': 'number'}
            }
        }
    },
    responses={200: dict, 400: dict, 403: dict}
)
class RecommendationFeedbackView(APIView):
    """
    Recommendation feedback endpoint
    
    POST /api/v1/ontology/recommendations/feedback
    
    Body:
    {
        "asset_id": "uuid",
        "control_id": "uuid",
        "cluster_id": "uuid",
        "action": "accepted|rejected|deferred",
        "reason": "...",
        "score": 0.87
    }
    
    Features:
    - Records user decisions
    - Triggers 30-day outcome measurement (for accepted)
    - Invalidates recommendation cache
    - Used for weight tuning
    """
    permission_classes = [IsAuthenticated]
    
    def post(self, request):
        # Check permissions
        if not hasattr(request.user, 'features') or 'ontology_write' not in request.user.features:
            return Response({
                'error': {
                    'code': 'RBAC_DENIED',
                    'message': 'Feature ontology_write required'
                }
            }, status=status.HTTP_403_FORBIDDEN)
        
        # Extract data
        asset_id = request.data.get('asset_id')
        control_id = request.data.get('control_id')
        action = request.data.get('action')
        cluster_id = request.data.get('cluster_id')
        reason = request.data.get('reason', '')
        score = request.data.get('score', 0.0)
        
        if not all([asset_id, control_id, action]):
            return Response({
                'error': {
                    'code': 'VALIDATION_ERROR',
                    'message': 'asset_id, control_id, and action are required'
                }
            }, status=status.HTTP_400_BAD_REQUEST)
        
        if action not in ['accepted', 'rejected', 'deferred']:
            return Response({
                'error': {
                    'code': 'VALIDATION_ERROR',
                    'message': 'action must be accepted, rejected, or deferred'
                }
            }, status=status.HTTP_400_BAD_REQUEST)
        
        # Get tenant_id
        tenant_id = request.user.tenant_id if hasattr(request.user, 'tenant_id') else None
        
        try:
            # Create feedback record
            from ontology.models import RecommendationFeedback
            
            feedback = RecommendationFeedback.objects.create(
                tenant_id=tenant_id,
                asset_id=UUID(asset_id),
                control_id=UUID(control_id),
                cluster_id=UUID(cluster_id) if cluster_id else None,
                action=action,
                score=score,
                explain=request.data.get('explain', []),
                view=request.data.get('view', ''),
                framework=request.data.get('framework', ''),
                user_id=request.user.id if hasattr(request.user, 'id') else UUID('00000000-0000-0000-0000-000000000000'),
                user_email=request.user.email if hasattr(request.user, 'email') else 'unknown'
            )
            
            # If accepted, schedule outcome measurement (30 days)
            if action == 'accepted':
                from ontology.tasks import measure_recommendation_outcome
                
                # Schedule task to run in 30 days
                measure_recommendation_outcome.apply_async(
                    args=[str(feedback.id)],
                    countdown=30 * 24 * 60 * 60  # 30 days in seconds
                )
            
            # Invalidate cache for this asset
            self._invalidate_cache(asset_id, tenant_id)
            
            # Log
            logger.info(
                f"Recommendation feedback: {action}",
                extra={
                    'asset_id': asset_id,
                    'control_id': control_id,
                    'action': action,
                    'tenant_id': str(tenant_id),
                    'user_email': request.user.email if hasattr(request.user, 'email') else 'unknown'
                }
            )
            
            return Response({
                'feedback_id': str(feedback.id),
                'action': action,
                'asset_id': asset_id,
                'control_id': control_id,
                'outcome_measurement_scheduled': action == 'accepted'
            })
        
        except Exception as e:
            logger.error(f"Failed to record feedback: {e}")
            return Response({
                'error': {
                    'code': 'INTERNAL_ERROR',
                    'message': str(e)
                }
            }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    
    def _invalidate_cache(self, asset_id: str, tenant_id: UUID):
        """Invalidate all recommendation cache keys for this asset"""
        views = ['none', 'pre-production', 'production', 'post-incident', 'compliance']
        frameworks = ['none', 'SOC2', 'ISO27001', 'PCI-DSS', 'NIST-800-53']
        limits = [5, 10, 20]
        
        for view in views:
            for framework in frameworks:
                for limit in limits:
                    cache_key = f"recs:{asset_id}:{view}:{framework}:{limit}"
                    cache.delete(cache_key)
        
        logger.debug(f"Invalidated recommendation cache for asset {asset_id}")


def invalidate_recommendations_cache(asset_id: UUID, event_type: str = 'unknown'):
    """
    Invalidate recommendation cache for an asset
    
    Called when:
    - New finding ingested
    - Finding status changed
    - Control deployed/removed
    - Cluster membership changed
    
    Args:
        asset_id: Asset UUID
        event_type: Type of event triggering invalidation
    """
    from django.core.cache import cache
    
    views = ['none', 'pre-production', 'production', 'post-incident', 'compliance']
    frameworks = ['none', 'SOC2', 'ISO27001', 'PCI-DSS', 'NIST-800-53']
    limits = [5, 10, 20]
    
    invalidated_count = 0
    
    for view in views:
        for framework in frameworks:
            for limit in limits:
                cache_key = f"recs:{asset_id}:{view}:{framework}:{limit}"
                if cache.delete(cache_key):
                    invalidated_count += 1
    
    logger.info(
        f"Invalidated {invalidated_count} recommendation cache entries for asset {asset_id}",
        extra={'asset_id': str(asset_id), 'event_type': event_type}
    )

