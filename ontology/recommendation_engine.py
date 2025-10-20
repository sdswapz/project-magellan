# Project Magellan - ML-Assist Recommendation Engine
# Reference: ML-Assist Plan Section 3, Addendum v1

"""
ML-assisted control recommendations using semantic clustering + ontology

Scoring Formula:
================
score = 0.35*assoc + 0.30*neigh + 0.20*prev + 0.10*rec + 0.05*comp

Where:
- assoc: Association confidence (taxonomy → control)
- neigh: Neighbor gain (similar assets' risk reduction)
- prev: Prevalence (how common control is for asset type)
- rec: Recency (recent deployments indicate effectiveness)
- comp: Compliance lift (how many failing requirements satisfied)

Features:
=========
- Cluster-aware (uses canonical issues from PIONEER)
- Ontology view filters (pre-production, production, post-incident, compliance)
- Cold-start defaults (CIS/ASVS/OWASP baselines)
- Explainability (full reasoning trail)
- Tenant-specific weight tuning
"""

import logging
from typing import List, Dict, Any, Optional, Tuple
from uuid import UUID
from datetime import datetime, timedelta
from statistics import median
from django.utils import timezone

logger = logging.getLogger(__name__)


class RecommendationEngine:
    """
    ML-assisted control recommendation engine
    
    Process:
    ========
    1. Cold-start check → use defaults if insufficient data
    2. Get canonical issues for asset (from PIONEER clusters)
    3. Get candidate controls (from taxonomy mappings)
    4. Filter by view + framework
    5. Score each candidate (5 signals)
    6. Dedupe + sort
    7. Add confidence + explainability
    8. Return top-k
    """
    
    # Scoring weights (tunable via feedback)
    WEIGHTS = {
        'assoc': 0.35,  # Taxonomy association
        'neigh': 0.30,  # Neighbor gain
        'prev': 0.20,   # Prevalence
        'rec': 0.10,    # Recency
        'comp': 0.05    # Compliance lift
    }
    
    def __init__(self, tenant_id: UUID):
        self.tenant_id = tenant_id
        
        # Load tenant-specific weight overrides
        self.weights = self._load_weights()
    
    def recommend_controls(
        self,
        asset_id: UUID,
        view: Optional[str] = None,
        framework: Optional[str] = None,
        limit: int = 10
    ) -> Dict[str, Any]:
        """
        Generate control recommendations for an asset
        
        Args:
            asset_id: Asset UUID
            view: Ontology view (pre-production, production, post-incident, compliance)
            framework: Compliance framework (SOC2, ISO27001, PCI-DSS)
            limit: Max recommendations (default: 10)
        
        Returns:
            Dict with recommendations array and metadata
        
        Example:
            engine = RecommendationEngine(tenant_id)
            result = engine.recommend_controls(
                asset_id=asset_id,
                view='pre-production',
                framework=None,
                limit=10
            )
            
            # Returns:
            {
                'asset_id': 'uuid',
                'view': 'pre-production',
                'framework': null,
                'recommendations': [
                    {
                        'control_id': 'uuid',
                        'control_name': 'SAST',
                        'control_slug': 'SAST',
                        'score': 0.87,
                        'confidence': 0.92,
                        'explain': [
                            'assoc: 0.35 (CWE-89 → SAST direct match)',
                            'neigh: 0.28 (similar repos reduced risk by 40%)',
                            'prev: 0.18 (deployed on 73% of similar repos)',
                            'rec: 0.06 (5 recent deployments)'
                        ]
                    }
                ],
                'metadata': {
                    'total_candidates': 45,
                    'filtered_by_view': 12,
                    'cold_start': false,
                    'canonical_issues': 3
                }
            }
        """
        from ontology.models import OntologyAsset
        from ontology.cold_start_defaults import is_cold_start, get_default_controls
        
        # Get asset
        try:
            asset = OntologyAsset.objects.get(id=asset_id, tenant_id=self.tenant_id)
        except OntologyAsset.DoesNotExist:
            logger.error(f"Asset {asset_id} not found")
            return {'error': 'Asset not found'}
        
        # Check cold-start
        cold_start = is_cold_start(asset_id, self.tenant_id)
        
        if cold_start:
            logger.info(f"Cold-start for asset {asset_id}, using defaults")
            return self._cold_start_recommendations(asset, view, framework, limit)
        
        # Get canonical issues for asset
        issues = self._get_canonical_issues(asset_id)
        
        if not issues:
            logger.info(f"No canonical issues for asset {asset_id}, using defaults")
            return self._cold_start_recommendations(asset, view, framework, limit)
        
        # Get candidate controls
        candidates = self._get_candidate_controls(issues)
        
        total_candidates = len(candidates)
        
        # Filter by view + framework
        if view:
            candidates = self._filter_by_view(candidates, asset, view)
        
        if framework:
            candidates = self._filter_by_framework(candidates, framework)
        
        filtered_count = len(candidates)
        
        # Score each candidate
        scored = []
        for control in candidates:
            score, signals = self._calculate_score(control, asset, issues, framework)
            scored.append((control, score, signals))
        
        # Dedupe + sort
        scored = self._dedupe_by_control(scored)
        scored.sort(key=lambda x: x[1], reverse=True)
        
        # Build recommendations with explainability
        recommendations = []
        for control, score, signals in scored[:limit]:
            recommendations.append({
                'control_id': str(control.id),
                'control_name': control.name,
                'control_slug': getattr(control, 'slug', control.name.lower().replace(' ', '_')),
                'score': round(score, 3),
                'confidence': self._calculate_confidence(signals),
                'explain': self._build_explanation(signals, control, asset)
            })
        
        return {
            'asset_id': str(asset_id),
            'view': view,
            'framework': framework,
            'recommendations': recommendations,
            'metadata': {
                'total_candidates': total_candidates,
                'filtered_by_view': total_candidates - filtered_count if view else 0,
                'cold_start': False,
                'canonical_issues': len(issues)
            }
        }
    
    def _cold_start_recommendations(
        self,
        asset,
        view: Optional[str],
        framework: Optional[str],
        limit: int
    ) -> Dict[str, Any]:
        """Return cold-start defaults"""
        from ontology.cold_start_defaults import get_default_controls
        from ontology.models import SecurityControl
        
        # Get default control slugs
        control_slugs = get_default_controls(
            asset_type=asset.type,
            view=view,
            framework=framework
        )
        
        # Look up actual controls
        controls = SecurityControl.objects.filter(
            tenant_id=self.tenant_id,
            name__in=control_slugs
        )[:limit]
        
        recommendations = []
        for control in controls:
            recommendations.append({
                'control_id': str(control.id),
                'control_name': control.name,
                'control_slug': control.name.lower().replace(' ', '_'),
                'score': 0.80,  # Default score for cold-start
                'confidence': 0.70,  # Lower confidence (industry baseline)
                'explain': [
                    f'cold_start: 0.80 (CIS/ASVS baseline for {asset.type})'
                ]
            })
        
        return {
            'asset_id': str(asset.id),
            'view': view,
            'framework': framework,
            'recommendations': recommendations,
            'metadata': {
                'total_candidates': len(control_slugs),
                'filtered_by_view': 0,
                'cold_start': True,
                'canonical_issues': 0
            }
        }
    
    def _get_canonical_issues(self, asset_id: UUID) -> List[Any]:
        """Get canonical issues for asset"""
        from ontology.models import CanonicalIssue
        from ontology.graph_service import SecurityGraphService
        
        # Query graph for findings on asset
        graph = SecurityGraphService()
        findings = graph.get_findings_for_asset(asset_id, self.tenant_id, status='open')
        
        # Extract cluster IDs
        cluster_ids = [f.get('similarity_cluster_id') for f in findings if f.get('similarity_cluster_id')]
        
        if not cluster_ids:
            return []
        
        # Get canonical issues
        issues = CanonicalIssue.objects.filter(
            tenant_id=self.tenant_id,
            cluster_id__in=cluster_ids
        )
        
        return list(issues)
    
    def _get_candidate_controls(self, issues: List[Any]) -> List[Any]:
        """Get candidate controls from canonical issues"""
        from ontology.taxonomy_mappings import get_controls_for_taxonomy
        from ontology.models import SecurityControl
        
        control_slugs = set()
        
        for issue in issues:
            # Get controls for taxonomy
            slugs = get_controls_for_taxonomy(issue.primary_taxonomy)
            control_slugs.update(slugs)
        
        # Look up actual controls
        controls = SecurityControl.objects.filter(
            tenant_id=self.tenant_id
        )
        
        # Filter to candidates (name/type matches slug)
        candidates = []
        for control in controls:
            control_slug = control.name.lower().replace(' ', '_')
            control_type = control.type.lower()
            
            if control_slug in control_slugs or control_type in control_slugs:
                candidates.append(control)
        
        return candidates
    
    def _filter_by_view(self, controls: List[Any], asset, view: str) -> List[Any]:
        """Filter controls by ontology view"""
        from ontology.view_filters import filter_by_view
        return filter_by_view(controls, asset, view)
    
    def _filter_by_framework(self, controls: List[Any], framework: str) -> List[Any]:
        """Filter controls by compliance framework"""
        # TODO: Query ComplianceRequirement → Control mappings
        # For now, return all controls
        return controls
    
    def _calculate_score(
        self,
        control,
        asset,
        issues: List[Any],
        framework: Optional[str]
    ) -> Tuple[float, Dict[str, float]]:
        """
        Calculate recommendation score with 5 signals
        
        Returns:
            (total_score, signals_dict)
        """
        signals = {}
        
        # 1. Association (taxonomy match)
        signals['assoc'] = self._assoc_signal(control, issues)
        
        # 2. Neighbor gain (similar assets' risk reduction)
        signals['neigh'] = self._neighbor_gain_signal(control, asset, issues)
        
        # 3. Prevalence (how common)
        signals['prev'] = self._prevalence_signal(control, asset)
        
        # 4. Recency (recent deployments)
        signals['rec'] = self._recency_signal(control)
        
        # 5. Compliance lift (if framework specified)
        signals['comp'] = self._compliance_lift_signal(control, framework) if framework else 0.0
        
        # Weighted sum
        total_score = sum(self.weights[key] * signals[key] for key in self.weights)
        
        return total_score, signals
    
    def _assoc_signal(self, control, issues: List[Any]) -> float:
        """Association confidence (taxonomy → control)"""
        from ontology.taxonomy_mappings import assoc_confidence
        
        confidences = []
        
        for issue in issues:
            conf = assoc_confidence(
                issue.primary_taxonomy,
                control.name.lower().replace(' ', '_')
            )
            confidences.append(conf)
        
        # Return max confidence across all issues
        return max(confidences) if confidences else 0.3
    
    def _neighbor_gain_signal(self, control, asset, issues: List[Any]) -> float:
        """
        Neighbor gain (risk reduction from similar assets)
        
        Reference: ML-Assist Plan Addendum v1 Section 3
        """
        from ontology.models import ControlEvent, OntologyAsset
        from ontology.risk_calculator import RiskCalculator
        
        # Find similar assets (same type, same phase, ±1 criticality)
        similar_assets = OntologyAsset.objects.filter(
            tenant_id=self.tenant_id,
            type=asset.type,
            phase=asset.phase,
            criticality__gte=asset.criticality - 1,
            criticality__lte=asset.criticality + 1
        ).exclude(id=asset.id)[:20]  # Limit to 20 neighbors
        
        if not similar_assets:
            return 0.0
        
        # For each neighbor, find control deployment events
        gains = []
        calculator = RiskCalculator(self.tenant_id)
        
        for neighbor in similar_assets:
            # Find first deployment of this control
            event = ControlEvent.objects.filter(
                tenant_id=self.tenant_id,
                asset_id=neighbor.id,
                control_id=control.id,
                event_type='deployed'
            ).order_by('deployed_at').first()
            
            if not event:
                continue
            
            # Calculate risk before (7 days before) and after (30 days after)
            before_dt = event.deployed_at - timedelta(days=7)
            after_dt = event.deployed_at + timedelta(days=30)
            
            try:
                risk_before = calculator.calculate_residual_risk(neighbor.id, before_dt)
                risk_after = calculator.calculate_residual_risk(neighbor.id, after_dt)
                
                if risk_before > 0:
                    gain = (risk_before - risk_after) / risk_before  # Percentage reduction
                    gains.append(gain)
            
            except Exception as e:
                logger.debug(f"Failed to calculate gain for neighbor {neighbor.id}: {e}")
                continue
        
        # Return median gain (robust to outliers)
        if gains:
            return median(gains)
        else:
            return 0.0  # No data → 0.0 (not punitive)
    
    def _prevalence_signal(self, control, asset) -> float:
        """Prevalence (how common control is for similar assets)"""
        from ontology.models import ControlEvent, OntologyAsset
        
        # Count similar assets
        similar_count = OntologyAsset.objects.filter(
            tenant_id=self.tenant_id,
            type=asset.type,
            phase=asset.phase
        ).count()
        
        if similar_count == 0:
            return 0.0
        
        # Count deployments on similar assets
        deployment_count = ControlEvent.objects.filter(
            tenant_id=self.tenant_id,
            control_id=control.id,
            event_type='deployed',
            asset__type=asset.type,
            asset__phase=asset.phase
        ).values('asset_id').distinct().count()
        
        # Prevalence = deployments / similar_assets
        prevalence = deployment_count / similar_count
        
        return min(prevalence, 1.0)  # Cap at 1.0
    
    def _recency_signal(self, control) -> float:
        """Recency (recent deployments indicate effectiveness)"""
        from ontology.models import ControlEvent
        
        # Count deployments in last 90 days
        recent_threshold = timezone.now() - timedelta(days=90)
        
        recent_count = ControlEvent.objects.filter(
            tenant_id=self.tenant_id,
            control_id=control.id,
            event_type='deployed',
            deployed_at__gte=recent_threshold
        ).count()
        
        # Normalize (cap at 10 deployments = 1.0)
        return min(recent_count / 10, 1.0)
    
    def _compliance_lift_signal(self, control, framework: str) -> float:
        """
        Compliance lift (how many failing requirements satisfied)
        
        Reference: ML-Assist Plan Addendum v1 Section 4
        """
        from ontology.models import ComplianceRequirement
        
        # Get failing requirements for framework
        failing = ComplianceRequirement.objects.filter(
            tenant_id=self.tenant_id,
            framework=framework
        )
        
        if not failing:
            return 0.0
        
        # Check which requirements this control satisfies
        # TODO: Query (:ComplianceReq)-[:SATISFIED_BY]->(control) from graph
        # For now, use simplified logic
        
        # Count satisfied requirements (placeholder)
        satisfied_count = 0  # TODO: Implement graph query
        
        return satisfied_count / failing.count() if failing.count() > 0 else 0.0
    
    def _dedupe_by_control(
        self,
        scored: List[Tuple[Any, float, Dict]]
    ) -> List[Tuple[Any, float, Dict]]:
        """
        Deduplicate recommendations (keep highest score per control)
        
        Args:
            scored: List of (control, score, signals) tuples
        
        Returns:
            Deduplicated list
        """
        seen = {}
        
        for control, score, signals in scored:
            if control.id not in seen or score > seen[control.id][1]:
                seen[control.id] = (control, score, signals)
        
        return list(seen.values())
    
    def _calculate_confidence(self, signals: Dict[str, float]) -> float:
        """
        Calculate overall confidence based on signal strength
        
        Formula:
        confidence = (neighbor_signal + prevalence_signal + assoc_signal) / 3
        
        High confidence requires:
        - Strong neighbor gain (>0.20)
        - High prevalence (>0.50)
        - Direct taxonomy match (1.0)
        
        Returns:
            Confidence score (0.0-1.0)
        """
        neighbor = signals.get('neigh', 0.0)
        prevalence = signals.get('prev', 0.0)
        assoc = signals.get('assoc', 0.0)
        
        confidence = (neighbor + prevalence + assoc) / 3
        
        return round(confidence, 2)
    
    def _build_explanation(
        self,
        signals: Dict[str, float],
        control,
        asset
    ) -> List[str]:
        """
        Build human-readable explanation trail
        
        Returns:
            List of explanation strings
        """
        explain = []
        
        # Association
        if signals['assoc'] >= 0.9:
            explain.append(f"assoc: {signals['assoc']:.2f} (direct taxonomy match)")
        elif signals['assoc'] >= 0.7:
            explain.append(f"assoc: {signals['assoc']:.2f} (control type match)")
        else:
            explain.append(f"assoc: {signals['assoc']:.2f} (weak match)")
        
        # Neighbor gain
        if signals['neigh'] > 0:
            explain.append(
                f"neigh: {signals['neigh']:.2f} "
                f"(similar assets reduced risk by {signals['neigh']*100:.0f}%)"
            )
        else:
            explain.append("neigh: 0.00 (no neighbor data)")
        
        # Prevalence
        if signals['prev'] > 0:
            explain.append(
                f"prev: {signals['prev']:.2f} "
                f"(deployed on {signals['prev']*100:.0f}% of similar {asset.type}s)"
            )
        else:
            explain.append("prev: 0.00 (not commonly deployed)")
        
        # Recency
        if signals['rec'] > 0:
            explain.append(
                f"rec: {signals['rec']:.2f} "
                f"({int(signals['rec']*10)} recent deployments)"
            )
        
        # Compliance
        if signals.get('comp', 0) > 0:
            explain.append(
                f"comp: {signals['comp']:.2f} "
                f"(satisfies {signals['comp']*100:.0f}% of failing requirements)"
            )
        
        return explain
    
    def _load_weights(self) -> Dict[str, float]:
        """Load tenant-specific weight overrides"""
        from django.core.cache import cache
        
        cache_key = f'reco_weights:{self.tenant_id}'
        cached = cache.get(cache_key)
        
        if cached:
            return cached
        
        # Default weights
        return self.WEIGHTS.copy()


def recommend_controls(
    asset_id: UUID,
    tenant_id: UUID,
    view: Optional[str] = None,
    framework: Optional[str] = None,
    limit: int = 10
) -> Dict[str, Any]:
    """
    Convenience function for control recommendations
    
    Example:
        recommendations = recommend_controls(
            asset_id=asset_id,
            tenant_id=tenant_id,
            view='pre-production',
            limit=10
        )
    """
    engine = RecommendationEngine(tenant_id)
    return engine.recommend_controls(asset_id, view, framework, limit)

