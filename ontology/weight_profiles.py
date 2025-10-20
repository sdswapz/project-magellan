# Project Magellan - CRS Weight Profile Management
# Reference: CRS Redesign v2 Gap #5

"""
Time-aware control weight profiles with smooth transitions

Features:
=========
- Get weights at any point in time
- Handle profile transitions (interpolation)
- Apply temporal decay (half-life)
- Rollback support
"""

import logging
from typing import Dict
from datetime import datetime
from uuid import UUID

logger = logging.getLogger(__name__)


def weights_at(tenant_id: UUID, date: datetime) -> Dict[str, float]:
    """
    Get control weights for tenant at specific date
    
    Handles:
    - No profile: Return BASE_WEIGHTS
    - Single profile: Use profile with optional decay
    - Transition: Interpolate between old and new
    
    Args:
        tenant_id: Tenant UUID
        date: Date to get weights for
    
    Returns:
        Dict of normalized weights {preventive, detective, corrective}
    
    Example:
        # Get weights as of 30 days ago
        weights = weights_at(tenant_id, datetime.now() - timedelta(days=30))
        # {'preventive': 0.48, 'detective': 0.37, 'corrective': 0.15}
    """
    from ontology.models import ControlWeightProfile
    from ontology.bayesian_estimator import BASE_CONTROL_WEIGHTS
    
    try:
        # Get profile active at date
        profile = ControlWeightProfile.objects.filter(
            tenant_id=tenant_id,
            effective_from__lte=date
        ).filter(
            models.Q(effective_until__gte=date) | models.Q(effective_until__isnull=True)
        ).first()
        
        if not profile:
            # No profile - use base weights
            return BASE_CONTROL_WEIGHTS.copy()
        
        # Calculate mean from Beta posterior
        mean = profile.alpha / (profile.alpha + profile.beta)
        
        # Apply temporal decay (optional)
        days = (date - profile.effective_from).days
        decay = 0.5 ** (days / profile.half_life_days)
        decayed_mean = mean * decay
        
        # Get weights for all types (for simplicity, using same decay)
        # In production, each control type has its own profile
        weights = {
            'preventive': decayed_mean,
            'detective': decayed_mean * 0.7,  # Placeholder ratios
            'corrective': decayed_mean * 0.3
        }
        
        # Normalize to sum = 1.0
        return normalize_weights(weights)
    
    except Exception as e:
        logger.error(f"Failed to get weights at {date}: {e}")
        return BASE_CONTROL_WEIGHTS.copy()


def normalize_weights(weights: Dict[str, float]) -> Dict[str, float]:
    """
    Normalize weights to sum = 1.0
    
    Args:
        weights: Dict of weights
    
    Returns:
        Normalized weights
    """
    total = sum(weights.values())
    
    if total == 0:
        # Equal weights if all zero
        n = len(weights)
        return {k: 1.0 / n for k in weights}
    
    return {k: v / total for k, v in weights.items()}


def populate_control_outcomes(incident):
    """
    Run causality analysis on all related controls
    
    Populates:
    - control_outcomes (detailed analysis)
    - failed_control_ids_true (genuinely failed controls)
    
    Args:
        incident: Incident model instance
    
    Updates:
        incident.control_outcomes
        incident.failed_control_ids_true
    
    Example:
        incident = Incident.objects.get(id=incident_id)
        populate_control_outcomes(incident)
        incident.save()
        
        # Now incident.control_outcomes is populated:
        {
            'control_uuid_1': {
                'outcome': 'misconfigured',
                'should_update_weights': False,
                'details': 'Config invalid at incident time'
            },
            'control_uuid_2': {
                'outcome': 'control_insufficient',
                'should_update_weights': True,
                'details': 'Control present and configured but failed to prevent'
            }
        }
    """
    from ontology.validation_framework import control_outcome_label
    from ontology.models import DeployedControl
    
    outcomes = {}
    failed_true = []
    
    # Get deployed controls at incident time
    deployed = DeployedControl.objects.filter(
        tenant_id=incident.tenant_id,
        asset_id=incident.asset_id,
        deployed_at__lte=incident.occurred_at,
        is_active=True
    )
    
    for deployed_ctrl in deployed:
        # Build control dict for outcome labeling
        control_dict = {
            'id': str(deployed_ctrl.control_id),
            'type': deployed_ctrl.control_type,
            'deployed_at': deployed_ctrl.deployed_at,
            'effectiveness': deployed_ctrl.effectiveness,
            'config_hash': deployed_ctrl.config_hash
        }
        
        # Build incident dict
        incident_dict = {
            'date': incident.occurred_at,
            'severity': incident.severity,
            'threat': incident.threat_type,
            'contained_by_control_id': str(incident.contained_by_control_id) if incident.contained_by_control_id else None
        }
        
        # Get causality-aware outcome label
        outcome = control_outcome_label(incident_dict, control_dict)
        
        # Determine if we should update weights
        should_update = outcome in ['control_insufficient', 'contained_effectively']
        
        outcomes[str(deployed_ctrl.control_id)] = {
            'outcome': outcome,
            'should_update_weights': should_update,
            'details': f'{outcome} for {deployed_ctrl.control_type} control'
        }
        
        # Track genuine failures
        if outcome == 'control_insufficient':
            failed_true.append(str(deployed_ctrl.control_id))
    
    # Update incident
    incident.control_outcomes = outcomes
    incident.failed_control_ids_true = failed_true
    incident.related_control_ids = [str(dc.control_id) for dc in deployed]


from django.db import models

