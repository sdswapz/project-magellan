# Project Magellan - CRS Permission Model
# Reference: CRS Redesign v2 Gap #7

"""
Permission model for Continuous Risk Simulation (CRS)

Permissions:
============
- crs_simulate:read - View simulations and run Monte Carlo
- crs_weights:read - View current control weights
- crs_weights:write - Update weights (admin only, audited)

Break-Glass Requirements:
=========================
- Production tenants require break-glass for manual weight modification
- All weight changes audited in WeightAuditLog
- Break-glass session logged in actions_performed
"""

import logging
from rest_framework.permissions import BasePermission
from rest_framework.exceptions import PermissionDenied

logger = logging.getLogger(__name__)


class CanViewWeights(BasePermission):
    """
    Permission to view dynamic control weights
    
    Required features:
    - findings_list (READ) OR
    - cloud_posture_dashboards (READ)
    
    Rationale:
    - Weights affect risk scores shown in dashboards
    - Users who can view findings should understand how risk is calculated
    """
    
    def has_permission(self, request, view):
        if not hasattr(request.user, 'features'):
            return False
        
        # Check if user has any qualifying feature
        qualifying_features = [
            'findings_list',
            'cloud_posture_dashboards',
            'ontology_read'
        ]
        
        return any(feature in request.user.features for feature in qualifying_features)


class CanModifyWeights(BasePermission):
    """
    Permission to manually adjust control weights
    
    Requirements:
    ==============
    1. Feature: role_permission_management (WRITE)
    2. Production tenants: Active break-glass session
    3. Audit: All changes logged in WeightAuditLog
    
    Use Cases:
    ==========
    - Emergency revert to base weights
    - Override learned weights based on expert knowledge
    - Disable dynamic learning temporarily
    
    Safeguards:
    ===========
    - Production tenants: Two-custodian break-glass required
    - Dev/staging tenants: Single admin approval
    - All changes: Immutable audit trail
    - Auto-updates: Disabled during break-glass session
    """
    
    def has_permission(self, request, view):
        # Check basic RBAC (admin role)
        if not hasattr(request.user, 'features'):
            return False
        
        if 'role_permission_management' not in request.user.features:
            raise PermissionDenied(
                "Feature 'role_permission_management' (WRITE) required for weight modification"
            )
        
        # Check if production tenant
        tenant = getattr(request, 'tenant', None)
        
        if tenant and getattr(tenant, 'is_production', False):
            # Production requires break-glass
            if not hasattr(request, 'break_glass_session'):
                raise PermissionDenied(
                    "Manual weight modification in production requires active break-glass session"
                )
            
            bg_session = request.break_glass_session
            
            if not bg_session.is_active:
                raise PermissionDenied("Break-glass session has expired")
            
            # Log action in break-glass session
            from django.utils import timezone
            
            bg_session.actions_performed.append({
                'action': 'weight_modification_attempted',
                'timestamp': timezone.now().isoformat(),
                'user': request.user.email if hasattr(request.user, 'email') else 'unknown',
                'endpoint': request.path
            })
            bg_session.save()
        
        return True


class CanRunSimulation(BasePermission):
    """
    Permission to run Monte Carlo simulations
    
    Required features:
    - crs_simulate:read OR
    - ontology_read
    
    Rate Limits:
    ============
    - Max 10 simulations per hour per user
    - Max 100,000 iterations per simulation
    - Max 50 assets per simulation
    """
    
    def has_permission(self, request, view):
        if not hasattr(request.user, 'features'):
            return False
        
        qualifying_features = [
            'crs_simulate:read',
            'ontology_read'
        ]
        
        return any(feature in request.user.features for feature in qualifying_features)

