# Project Magellan - ML-Assist Risk Calculator
# Reference: ML-Assist Implementation Plan, Addendum v1 Section 1

"""
Deterministic residual risk and delta risk calculations

Formula:
========
residual_risk = asset_multiplier * Σ(severity_weight × count)

Where:
- severity_weights: critical=10, high=5, medium=2, low=1
- asset_multiplier: criticality 1=0.5, 2=0.75, 3=1.0, 4=1.5, 5=2.0

Delta Risk:
===========
delta_risk = residual_risk(after) - residual_risk(before)

Negative delta = risk reduced
Positive delta = risk increased

Use Cases:
==========
- Measure control effectiveness (deploy control → measure delta after 30d)
- Neighbor gain calculation (compare similar assets before/after control deployment)
- Recommendation validation (accepted recommendation → measure realized delta)
"""

import logging
from typing import Dict, Optional
from datetime import datetime, timedelta
from uuid import UUID

logger = logging.getLogger(__name__)


# Severity weights (configurable per tenant)
SEVERITY_WEIGHTS = {
    'critical': 10,
    'high': 5,
    'medium': 2,
    'low': 1,
    'info': 0  # Info findings don't contribute to risk
}

# Asset criticality multipliers
ASSET_MULTIPLIER = {
    1: 0.5,   # Info-only
    2: 0.75,  # Low criticality
    3: 1.0,   # Medium criticality (baseline)
    4: 1.5,   # High criticality
    5: 2.0    # Critical asset (2x multiplier)
}

# Base control type weights (for cold-start and fallback)
BASE_CONTROL_WEIGHTS = {
    'preventive': 0.50,   # Prevent issues from occurring
    'detective': 0.35,    # Detect issues when they occur
    'corrective': 0.15    # Correct issues after detection
}

# Maximum risk score for normalization
# Derivation:
# - Max criticality: 5 (multiplier 2.0)
# - Max severity: critical (weight 10)
# - Max findings: assume 5 critical findings
# - No controls deployed (coverage = 0)
# - Recent incidents: 5+ (multiplier 1.5)
# risk_raw = 2.0 × (10 × 5) × (1 - 0) × 1.5 = 150
MAX_RISK_SCORE = 150.0


class RiskCalculator:
    """
    Deterministic risk calculation with configurable weights
    
    Features:
    - Point-in-time residual risk
    - Delta risk over time period
    - Tenant-specific weight overrides
    - Audit trail of calculations
    """
    
    def __init__(self, tenant_id: UUID):
        self.tenant_id = tenant_id
        
        # Load tenant-specific weights (if overridden)
        self.severity_weights = self._load_severity_weights()
        self.asset_multipliers = self._load_asset_multipliers()
    
    def calculate_residual_risk(
        self,
        asset_id: UUID,
        as_of: Optional[datetime] = None,
        weights: Optional[Dict[str, float]] = None
    ) -> float:
        """
        CANONICAL residual risk formula (authoritative)
        
        Formula:
        ========
        risk = base_risk × (1 - control_coverage) × incident_multiplier
        
        Where:
        - base_risk = criticality_multiplier × Σ(severity_weight × count)
        - control_coverage = Σ(weight[type] × effectiveness) / count
        - incident_multiplier = 1.0 + min(recent_incidents / 10, 0.5)
        
        Normalized to [0, 1]
        
        Args:
            asset_id: Asset UUID
            as_of: Point in time (defaults to now)
            weights: Control type weights (default: BASE_CONTROL_WEIGHTS)
                {'preventive': 0.50, 'detective': 0.35, 'corrective': 0.15}
        
        Returns:
            Residual risk score (0.0-1.0)
        
        Example:
            calculator = RiskCalculator(tenant_id)
            risk = calculator.calculate_residual_risk(asset_id)
            # Returns: 0.45 (e.g., criticality=3, 2 critical, 3 high, 5 medium,
            #               2 controls with 0.7 effectiveness)
        """
        from ontology.models import OntologyAsset
        
        # Get asset
        try:
            asset = OntologyAsset.objects.get(id=asset_id, tenant_id=self.tenant_id)
        except OntologyAsset.DoesNotExist:
            logger.warning(f"Asset {asset_id} not found for tenant {self.tenant_id}")
            return 0.0
        
        # Use provided weights or defaults
        control_weights = weights or BASE_CONTROL_WEIGHTS
        
        # 1. Calculate base risk
        counts = self._count_open_findings_by_severity(asset_id, as_of)
        criticality_mult = self.asset_multipliers.get(asset.criticality, 1.0)
        
        base_risk_raw = criticality_mult * sum(
            self.severity_weights.get(severity, 0) * count
            for severity, count in counts.items()
        )
        
        # 2. Calculate control coverage
        deployed_controls = self._get_deployed_controls(asset_id, as_of)
        
        if deployed_controls:
            control_coverage = sum(
                control_weights.get(ctrl['type'], 0.0) * ctrl['effectiveness']
                for ctrl in deployed_controls
            ) / len(deployed_controls)
        else:
            control_coverage = 0.0  # No controls = no coverage
        
        # 3. Calculate incident multiplier
        recent_incidents = self._count_recent_incidents(asset_id, days=90)
        incident_multiplier = 1.0 + min(recent_incidents / 10.0, 0.5)
        
        # 4. Calculate final risk
        risk_raw = base_risk_raw * (1 - control_coverage) * incident_multiplier
        
        # 5. Normalize to [0, 1]
        risk_normalized = min(risk_raw / MAX_RISK_SCORE, 1.0)
        
        logger.debug(
            f"Residual risk for asset {asset_id}: {risk_normalized:.3f}",
            extra={
                'asset_id': str(asset_id),
                'base_risk': base_risk_raw,
                'control_coverage': control_coverage,
                'incident_multiplier': incident_multiplier,
                'risk_raw': risk_raw,
                'risk_normalized': risk_normalized,
                'as_of': as_of.isoformat() if as_of else 'now'
            }
        )
        
        return round(risk_normalized, 3)
    
    def calculate_delta_risk(
        self,
        asset_id: UUID,
        before_dt: datetime,
        after_dt: datetime
    ) -> float:
        """
        Calculate change in risk between two points in time
        
        Args:
            asset_id: Asset UUID
            before_dt: Start datetime
            after_dt: End datetime
        
        Returns:
            Delta risk (negative = risk reduced, positive = risk increased)
        
        Example:
            # Measure control effectiveness
            deployed_at = datetime(2025, 1, 1)
            before = deployed_at - timedelta(days=7)
            after = deployed_at + timedelta(days=30)
            
            delta = calculator.calculate_delta_risk(asset_id, before, after)
            # Returns: -15.0 (risk reduced by 15 points)
        """
        risk_before = self.calculate_residual_risk(asset_id, before_dt)
        risk_after = self.calculate_residual_risk(asset_id, after_dt)
        
        delta = risk_after - risk_before
        
        logger.info(
            f"Delta risk for asset {asset_id}: {delta:.2f}",
            extra={
                'asset_id': str(asset_id),
                'before': before_dt.isoformat(),
                'after': after_dt.isoformat(),
                'risk_before': risk_before,
                'risk_after': risk_after,
                'delta': delta
            }
        )
        
        return round(delta, 2)
    
    def _count_open_findings_by_severity(
        self,
        asset_id: UUID,
        as_of: Optional[datetime] = None
    ) -> Dict[str, int]:
        """
        Count open findings by severity at a point in time
        
        Uses FindingLifecycle events if as_of is historical,
        otherwise queries current state
        
        Returns:
            Dict {severity: count}
        """
        from django.db.models import Count, Q
        
        if as_of is None:
            # Current state - query graph service
            from ontology.graph_service import SecurityGraphService
            
            graph = SecurityGraphService()
            findings = graph.get_findings_for_asset(
                asset_id=asset_id,
                tenant_id=self.tenant_id,
                status='open'
            )
            
            counts = {}
            for finding in findings:
                severity = finding.get('severity', 'low').lower()
                counts[severity] = counts.get(severity, 0) + 1
            
            return counts
        
        else:
            # Historical state - query FindingLifecycle events
            from ontology.models import FindingLifecycle
            
            # Get findings that were open at as_of
            # Logic: Last status change before as_of must be 'open'
            # TODO: Implement proper temporal query
            # For now, return empty (will be implemented with FindingLifecycle table)
            
            logger.warning(f"Historical risk calculation not yet implemented, returning empty")
            return {}
    
    def _load_severity_weights(self) -> Dict[str, int]:
        """
        Load tenant-specific severity weights
        
        Allows tenants to override default weights
        (e.g., some tenants weight 'medium' higher)
        """
        from django.core.cache import cache
        
        cache_key = f'severity_weights:{self.tenant_id}'
        cached = cache.get(cache_key)
        
        if cached:
            return cached
        
        # TODO: Query tenant config for overrides
        # For now, return defaults
        return SEVERITY_WEIGHTS.copy()
    
    def _load_asset_multipliers(self) -> Dict[int, float]:
        """Load tenant-specific asset multipliers"""
        # TODO: Query tenant config for overrides
        return ASSET_MULTIPLIER.copy()
    
    def _get_deployed_controls(
        self,
        asset_id: UUID,
        as_of: Optional[datetime] = None
    ) -> list:
        """
        Get deployed controls for an asset at a point in time
        
        Returns:
            List of dicts with {type, effectiveness}
        """
        from ontology.graph_service import SecurityGraphService
        
        graph = SecurityGraphService()
        
        try:
            # Query graph for controls protecting this asset
            controls = graph.get_controls_for_asset(asset_id, self.tenant_id)
            
            # Extract type and effectiveness
            deployed = []
            for ctrl in controls:
                deployed.append({
                    'type': ctrl.get('type', 'preventive'),
                    'effectiveness': ctrl.get('effectiveness_score', 0.5)  # Default: 50%
                })
            
            return deployed
        
        except Exception as e:
            logger.debug(f"Failed to get deployed controls: {e}")
            return []
    
    def _count_recent_incidents(self, asset_id: UUID, days: int = 90) -> int:
        """
        Count incidents related to this asset in last N days
        
        Returns:
            Incident count
        """
        # TODO: Query incident table when Phoenix/Helios integration complete
        # For now, return 0 (no incidents)
        return 0


def calculate_residual_risk(asset_id: UUID, tenant_id: UUID, as_of: Optional[datetime] = None) -> float:
    """
    Convenience function for residual risk calculation
    
    Example:
        risk = calculate_residual_risk(asset_id, tenant_id)
    """
    calculator = RiskCalculator(tenant_id)
    return calculator.calculate_residual_risk(asset_id, as_of)


def calculate_delta_risk(
    asset_id: UUID,
    tenant_id: UUID,
    before_dt: datetime,
    after_dt: datetime
) -> float:
    """
    Convenience function for delta risk calculation
    
    Example:
        delta = calculate_delta_risk(asset_id, tenant_id, before, after)
    """
    calculator = RiskCalculator(tenant_id)
    return calculator.calculate_delta_risk(asset_id, before_dt, after_dt)

