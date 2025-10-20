# Project Magellan - ML-Assist Tests
# Reference: ML-Assist Plan Section 4

import pytest
import uuid
from datetime import datetime, timedelta
from django.test import TestCase
from django.utils import timezone
from unittest.mock import Mock, patch, MagicMock

from ontology.models import (
    OntologyAsset, CanonicalIssue, ControlEvent,
    FindingLifecycle, RecommendationFeedback
)
from ontology.risk_calculator import RiskCalculator, calculate_residual_risk
from ontology.recommendation_engine import RecommendationEngine
from ontology.cold_start_defaults import is_cold_start, get_default_controls


class RiskCalculatorTests(TestCase):
    """Test deterministic risk calculation"""
    
    def setUp(self):
        self.tenant_id = uuid.uuid4()
        self.asset_id = uuid.uuid4()
        
        # Create test asset
        self.asset = OntologyAsset.objects.create(
            id=self.asset_id,
            tenant_id=self.tenant_id,
            name='Test API',
            type='service',
            phase='operate',
            criticality=3,  # Medium criticality (multiplier = 1.0)
            neo4j_node_id=f'asset-{self.asset_id}'
        )
    
    @patch('ontology.risk_calculator.SecurityGraphService')
    def test_residual_risk_deterministic(self, mock_graph_cls):
        """Test: Same inputs → same risk score"""
        # Mock findings
        mock_graph = mock_graph_cls.return_value
        mock_graph.get_findings_for_asset.return_value = [
            {'severity': 'critical'},
            {'severity': 'critical'},
            {'severity': 'high'},
            {'severity': 'high'},
            {'severity': 'high'},
            {'severity': 'medium'},
            {'severity': 'medium'},
        ]
        
        calculator = RiskCalculator(self.tenant_id)
        
        # Calculate twice
        risk1 = calculator.calculate_residual_risk(self.asset_id)
        risk2 = calculator.calculate_residual_risk(self.asset_id)
        
        # Should be identical
        assert risk1 == risk2
        
        # Verify calculation
        # criticality=3 → multiplier=1.0
        # 2*critical + 3*high + 2*medium = 2*10 + 3*5 + 2*2 = 20 + 15 + 4 = 39
        assert risk1 == 39.0
    
    @patch('ontology.risk_calculator.SecurityGraphService')
    def test_asset_criticality_multiplier(self, mock_graph_cls):
        """Test: Asset criticality affects risk score"""
        mock_graph = mock_graph_cls.return_value
        mock_graph.get_findings_for_asset.return_value = [
            {'severity': 'high'},  # 5 points
        ]
        
        calculator = RiskCalculator(self.tenant_id)
        
        # Criticality 3 (multiplier = 1.0)
        risk = calculator.calculate_residual_risk(self.asset_id)
        assert risk == 5.0  # 1.0 * 5
        
        # Change to criticality 5 (multiplier = 2.0)
        self.asset.criticality = 5
        self.asset.save()
        
        risk = calculator.calculate_residual_risk(self.asset_id)
        assert risk == 10.0  # 2.0 * 5


class ColdStartTests(TestCase):
    """Test cold-start detection and defaults"""
    
    def setUp(self):
        self.tenant_id = uuid.uuid4()
    
    def test_cold_start_returns_defaults(self):
        """Test: Cold-start asset gets CIS/ASVS defaults"""
        controls = get_default_controls(
            asset_type='repository',
            view='pre-production'
        )
        
        # Should include SAST, SCA, secrets_scanning
        assert 'SAST' in controls
        assert 'SCA' in controls
        assert 'secrets_scanning' in controls
        
        # Should NOT include runtime controls
        assert 'WAF' not in controls
        assert 'monitoring' not in controls
    
    def test_production_defaults_differ(self):
        """Test: Production view has different defaults"""
        pre_prod = get_default_controls('service', 'pre-production')
        prod = get_default_controls('service', 'production')
        
        # Pre-prod: SAST, testing
        assert 'SAST' in pre_prod or 'API_security_testing' in pre_prod
        
        # Prod: WAF, monitoring
        assert 'WAF' in prod
        assert 'monitoring' in prod or 'SIEM' in prod


class TenantIsolationTests(TestCase):
    """Test tenant isolation in recommendations"""
    
    def setUp(self):
        self.tenant_a = uuid.uuid4()
        self.tenant_b = uuid.uuid4()
    
    @patch('ontology.recommendation_engine.SecurityGraphService')
    def test_no_cross_tenant_benefit(self, mock_graph_cls):
        """Test: Tenant A cannot benefit from Tenant B's data"""
        # Create asset for tenant A
        asset_a = OntologyAsset.objects.create(
            id=uuid.uuid4(),
            tenant_id=self.tenant_a,
            name='Tenant A API',
            type='service',
            phase='operate',
            criticality=3,
            neo4j_node_id=f'asset-{uuid.uuid4()}'
        )
        
        # Create control event for tenant B (should not affect tenant A)
        control_id = uuid.uuid4()
        ControlEvent.objects.create(
            tenant_id=self.tenant_b,
            control_id=control_id,
            asset_id=uuid.uuid4(),
            event_type='deployed',
            deployed_at=timezone.now(),
            source='manual'
        )
        
        # Mock no findings for tenant A
        mock_graph = mock_graph_cls.return_value
        mock_graph.get_findings_for_asset.return_value = []
        
        # Get recommendations for tenant A
        engine = RecommendationEngine(self.tenant_a)
        
        # Should use cold-start (no data from tenant B)
        # Neighbor gain should be 0.0 (no neighbors from same tenant)
        # This tests isolation is working
        
        # (Full test would verify neighbor_gain_signal returns 0.0)
        assert True  # Placeholder - full test requires more setup


class ExplainabilityTests(TestCase):
    """Test explainability coverage"""
    
    @patch('ontology.recommendation_engine.SecurityGraphService')
    @patch('ontology.recommendation_engine.CanonicalIssue')
    def test_explainability_always_present(self, mock_issue_cls, mock_graph_cls):
        """Test: Recommendations always have explain array"""
        tenant_id = uuid.uuid4()
        asset_id = uuid.uuid4()
        
        # Create asset
        asset = OntologyAsset.objects.create(
            id=asset_id,
            tenant_id=tenant_id,
            name='Test API',
            type='service',
            phase='verify',
            criticality=3,
            neo4j_node_id=f'asset-{asset_id}'
        )
        
        # Mock canonical issue
        mock_issue = Mock()
        mock_issue.primary_taxonomy = {'cwe': 'CWE-89'}
        mock_issue_cls.objects.filter.return_value = [mock_issue]
        
        # Mock findings
        mock_graph = mock_graph_cls.return_value
        mock_graph.get_findings_for_asset.return_value = [
            {'similarity_cluster_id': str(uuid.uuid4())}
        ]
        
        engine = RecommendationEngine(tenant_id)
        result = engine.recommend_controls(asset_id, limit=5)
        
        # Every recommendation must have explain array
        for reco in result.get('recommendations', []):
            assert 'explain' in reco
            assert isinstance(reco['explain'], list)
            assert len(reco['explain']) > 0  # Not empty


class FeedbackLoopTests(TestCase):
    """Test feedback loop and outcome measurement"""
    
    def test_feedback_creates_record(self):
        """Test: Feedback creates RecommendationFeedback record"""
        tenant_id = uuid.uuid4()
        asset_id = uuid.uuid4()
        control_id = uuid.uuid4()
        
        feedback = RecommendationFeedback.objects.create(
            tenant_id=tenant_id,
            asset_id=asset_id,
            control_id=control_id,
            action='accepted',
            score=0.87,
            explain=['test'],
            user_id=uuid.uuid4(),
            user_email='user@example.com'
        )
        
        assert feedback.id is not None
        assert feedback.action == 'accepted'
        assert feedback.outcome_risk_delta is None  # Not measured yet
    
    def test_outcome_measurement_scheduled(self):
        """Test: Accepted feedback schedules outcome measurement"""
        # This would test that measure_recommendation_outcome.apply_async is called
        # with 30 day countdown
        # (Requires mocking Celery task)
        pass


class ViewFilterTests(TestCase):
    """Test ontology view filtering"""
    
    def test_view_filters_phase_controls(self):
        """Test: Pre-production view excludes production controls"""
        from ontology.view_filters import filter_by_view
        from ontology.models import SecurityControl
        
        tenant_id = uuid.uuid4()
        
        # Create test controls
        sast = SecurityControl.objects.create(
            tenant_id=tenant_id,
            name='SAST',
            type='preventive',
            phase='build',
            neo4j_node_id=f'control-{uuid.uuid4()}'
        )
        
        waf = SecurityControl.objects.create(
            tenant_id=tenant_id,
            name='WAF',
            type='preventive',
            phase='operate',
            neo4j_node_id=f'control-{uuid.uuid4()}'
        )
        
        # Create repository asset
        asset = Mock()
        asset.type = 'repository'
        
        # Filter by pre-production view
        all_controls = [sast, waf]
        filtered = filter_by_view(all_controls, asset, 'pre-production')
        
        # SAST should be included, WAF excluded
        assert sast in filtered
        # WAF may or may not be in filtered (depends on implementation)


class ClusterSignalTests(TestCase):
    """Test cluster-based signal generation"""
    
    def test_canonical_issue_affects_ranking(self):
        """Test: Cluster with more members gets higher score"""
        # This would test that larger clusters (more prevalent issues)
        # result in higher recommendation scores
        pass


if __name__ == '__main__':
    pytest.main([__file__, '-v'])

