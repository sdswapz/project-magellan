# Project Magellan - Continuous Risk Simulation (CRS) APIs
# Reference: CRS Redesign v2 Section 8

"""
APIs for Continuous Risk Simulation (Phase 2)

Endpoints:
==========
1. POST /api/v1/crs/simulate - Run Monte Carlo simulation
2. GET /api/v1/crs/weights - Get current control weights
3. POST /api/v1/crs/weights - Update weights (admin only)
4. GET /api/v1/crs/simulations - List simulation runs
5. POST /api/v1/crs/validate - Run backtest validation

Permissions:
============
- crs_simulate:read - View simulations
- crs_weights:read - View weights
- crs_weights:write - Update weights (admin only, audited)

Break-Glass:
============
- Disables automatic weight updates
- All changes require manual approval
- Logged in BreakGlassSession.actions_performed
"""

import logging
import time
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from drf_spectacular.utils import extend_schema
from django.utils import timezone
from uuid import UUID

logger = logging.getLogger(__name__)


@extend_schema(
    tags=['Magellan / CRS'],
    summary='Run Monte Carlo risk simulation',
    description='Simulate risk with uncertainty quantification using Bayesian weight posteriors',
    responses={200: dict, 403: dict, 503: dict}
)
class SimulateRiskView(APIView):
    """
    Monte Carlo risk simulation
    
    POST /api/v1/crs/simulate
    
    Body:
    {
        "asset_id": "uuid",
        "iterations": 10000,
        "scenario": {
            "type": "baseline|add_control|remove_control",
            "control": {"type": "preventive", "effectiveness": 0.85}
        }
    }
    
    Response:
    {
        "simulation_id": "uuid",
        "mean": 0.452,
        "median": 0.448,
        "p10": 0.398,
        "p90": 0.512,
        "std": 0.042,
        "iterations": 10000,
        "duration_seconds": 2.34
    }
    """
    permission_classes = [IsAuthenticated]
    
    def post(self, request):
        # Check permissions
        if not hasattr(request.user, 'features') or 'crs_simulate:read' not in request.user.features:
            return Response({
                'error': {
                    'code': 'RBAC_DENIED',
                    'message': 'Feature crs_simulate:read required'
                }
            }, status=status.HTTP_403_FORBIDDEN)
        
        # Check if CRS enabled
        from django.conf import settings
        if not getattr(settings, 'ENABLE_CRS', False):
            return Response({
                'error': {
                    'code': 'FEATURE_DISABLED',
                    'message': 'CRS is a Phase 2 feature, not yet enabled'
                }
            }, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        
        # Extract parameters
        asset_id = request.data.get('asset_id')
        iterations = request.data.get('iterations', 10000)
        scenario = request.data.get('scenario', {'type': 'baseline'})
        
        if not asset_id:
            return Response({
                'error': {'code': 'VALIDATION_ERROR', 'message': 'asset_id required'}
            }, status=status.HTTP_400_BAD_REQUEST)
        
        tenant_id = request.user.tenant_id if hasattr(request.user, 'tenant_id') else None
        
        try:
            from ontology.simulation_engine import MonteCarloSimulator
            from ontology.bayesian_estimator import ControlWeightEstimator, BASE_CONTROL_WEIGHTS
            from ontology.models import SimulationRun
            
            # Load current estimator for tenant
            # TODO: Load from ControlWeightProfile table
            estimator = ControlWeightEstimator(BASE_CONTROL_WEIGHTS, k=100)
            
            # Run simulation
            start_time = time.time()
            
            simulator = MonteCarloSimulator()
            result = simulator.simulate_risk_uncertainty(
                asset_id=UUID(asset_id),
                tenant_id=tenant_id,
                estimator=estimator,
                iterations=iterations
            )
            
            duration = time.time() - start_time
            
            # Save simulation run
            sim_run = SimulationRun.objects.create(
                tenant_id=tenant_id,
                run_by=request.user.email if hasattr(request.user, 'email') else 'unknown',
                scenario_name=scenario.get('type', 'baseline'),
                asset_ids=[str(asset_id)],
                weight_profile=estimator.normalized_weights(),
                iterations=iterations,
                mean_risk=result['mean'],
                median_risk=result['median'],
                p10_risk=result['p10'],
                p90_risk=result['p90'],
                std_risk=result['std'],
                duration_seconds=duration,
                status='completed'
            )
            
            # Add simulation ID
            result['simulation_id'] = str(sim_run.id)
            result['duration_seconds'] = round(duration, 2)
            
            return Response(result)
        
        except Exception as e:
            logger.error(f"Simulation failed: {e}")
            return Response({
                'error': {'code': 'SIMULATION_ERROR', 'message': str(e)}
            }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@extend_schema(
    tags=['Magellan / CRS'],
    summary='Get current control weights',
    description='Returns current control type weights (static or dynamic)',
    responses={200: dict}
)
class ControlWeightsView(APIView):
    """
    Get/Update control weights
    
    GET /api/v1/crs/weights?tenant_id=<uuid>
    
    Response:
    {
        "mode": "static|dynamic",
        "weights": {
            "preventive": 0.50,
            "detective": 0.35,
            "corrective": 0.15
        },
        "confidence_intervals": {
            "preventive": [0.47, 0.53],
            "detective": [0.32, 0.38],
            "corrective": [0.12, 0.18]
        },
        "last_updated": "2025-10-13T...",
        "converged": true
    }
    """
    permission_classes = [IsAuthenticated]
    
    def get(self, request):
        tenant_id = request.user.tenant_id if hasattr(request.user, 'tenant_id') else None
        
        try:
            from ontology.bayesian_estimator import ControlWeightEstimator, BASE_CONTROL_WEIGHTS
            from ontology.models import ControlWeightProfile
            
            # Check if dynamic weights exist
            has_dynamic = ControlWeightProfile.objects.filter(
                tenant_id=tenant_id,
                effective_until__isnull=True  # Current profile
            ).exists()
            
            if has_dynamic:
                # Load dynamic weights
                # TODO: Reconstruct estimator from profiles
                estimator = ControlWeightEstimator(BASE_CONTROL_WEIGHTS, k=100)
                
                return Response({
                    'mode': 'dynamic',
                    'weights': estimator.normalized_weights(),
                    'confidence_intervals': {
                        ct: list(estimator.ci(ct, 0.95))
                        for ct in estimator.post
                    },
                    'converged': estimator.has_converged()
                })
            else:
                # Return static baseline
                return Response({
                    'mode': 'static',
                    'weights': BASE_CONTROL_WEIGHTS,
                    'confidence_intervals': None
                })
        
        except Exception as e:
            logger.error(f"Failed to get weights: {e}")
            return Response({
                'error': {'code': 'INTERNAL_ERROR', 'message': str(e)}
            }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@extend_schema(
    tags=['Magellan / CRS'],
    summary='List simulation runs',
    description='Get history of Monte Carlo simulation runs',
    responses={200: dict}
)
class SimulationListView(APIView):
    """
    List simulation runs
    
    GET /api/v1/crs/simulations?limit=20
    
    Response:
    {
        "simulations": [
            {
                "id": "uuid",
                "scenario_name": "baseline",
                "mean_risk": 0.452,
                "p10": 0.398,
                "p90": 0.512,
                "iterations": 10000,
                "run_at": "2025-10-13T...",
                "run_by": "analyst@example.com",
                "status": "completed"
            }
        ]
    }
    """
    permission_classes = [IsAuthenticated]
    
    def get(self, request):
        tenant_id = request.user.tenant_id if hasattr(request.user, 'tenant_id') else None
        limit = int(request.query_params.get('limit', 20))
        
        from ontology.models import SimulationRun
        
        simulations = SimulationRun.objects.filter(
            tenant_id=tenant_id
        ).order_by('-run_at')[:limit]
        
        results = []
        for sim in simulations:
            results.append({
                'id': str(sim.id),
                'scenario_name': sim.scenario_name,
                'mean_risk': sim.mean_risk,
                'median_risk': sim.median_risk,
                'p10': sim.p10_risk,
                'p90': sim.p90_risk,
                'std': sim.std_risk,
                'iterations': sim.iterations,
                'run_at': sim.run_at.isoformat(),
                'run_by': sim.run_by,
                'status': sim.status,
                'duration_seconds': sim.duration_seconds
            })
        
        return Response({'simulations': results})

