"""URL configuration for ontology app"""
from django.urls import path, include
from rest_framework.routers import DefaultRouter
from ontology import views
from ontology import test_views
from ontology.recommendation_views import RecommendationView, RecommendationFeedbackView
from ontology.crs_views import SimulateRiskView, ControlWeightsView, SimulationListView

router = DefaultRouter()
router.register(r'assets', views.OntologyAssetViewSet, basename='asset')
router.register(r'controls', views.SecurityControlViewSet, basename='control')
router.register(r'risks', views.RiskNodeViewSet, basename='risk')

# Open Dataset Integration Viewsets
router.register(r'vulnerabilities', views.VulnerabilityDatabaseViewSet, basename='vulnerability')
router.register(r'standards', views.SecurityStandardViewSet, basename='standard')
router.register(r'dataset-sources', views.OpenDatasetSourceViewSet, basename='dataset-source')
router.register(r'demo-profiles', views.DemoDataProfileViewSet, basename='demo-profile')
router.register(r'load-test-scenarios', views.LoadTestScenarioViewSet, basename='load-test-scenario')
router.register(r'ingestion-logs', views.DatasetIngestionLogViewSet, basename='ingestion-log')

# Enhanced Global Reference Viewsets
router.register(r'enhanced/vulnerabilities', views.EnhancedVulnerabilityDatabaseViewSet, basename='enhanced-vulnerability')
router.register(r'enhanced/standards', views.EnhancedSecurityStandardViewSet, basename='enhanced-standard')
router.register(r'tenant/preferences', views.TenantOpenDatasetPreferencesViewSet, basename='tenant-preferences')
router.register(r'tenant/analytics', views.TenantDatasetUsageAnalyticsViewSet, basename='tenant-analytics')

urlpatterns = [
    # ViewSets
    path('', include(router.urls)),
    
    # TODO: Add missing views
    # path('import', views.ImportView.as_view(), name='import'),
    # path('graph/risk', views.RiskGraphView.as_view(), name='risk-graph'),
    # path('views/', views.OntologyViewsListView.as_view(), name='ontology-views-list'),
    # path('views/<str:view_type>/graph', views.OntologyViewGraphView.as_view(), name='ontology-view-graph'),
    # path('compliance/rules', views.ComplianceRulesView.as_view(), name='compliance-rules'),
    # path('compliance/context', views.ComplianceContextView.as_view(), name='compliance-context'),
    # path('compliance/status/<str:framework>', views.ComplianceStatusView.as_view(), name='compliance-status'),
    # path('compliance/<str:framework>', views.ComplianceFrameworkView.as_view(), name='compliance-framework'),
    # path('findings/', views.FindingsListView.as_view(), name='findings-list'),
    # path('findings/<uuid:finding_id>/status', views.FindingStatusView.as_view(), name='finding-status'),
    # path('search/semantic', views.SemanticSearchView.as_view(), name='semantic-search'),
    # path('search/semantic/ready', views.SemanticSearchReadyView.as_view(), name='semantic-ready'),
    # path('search/semantic/versions', views.EmbeddingVersionView.as_view(), name='semantic-versions'),
    # path('analyst/override', views.AnalystOverrideView.as_view(), name='analyst-override'),
    # path('analyst/override/bulk', views.AnalystOverrideBulkView.as_view(), name='analyst-override-bulk'),
    # path('analyst/override/<uuid:decision_id>/rollback', views.AnalystOverrideRollbackView.as_view(), name='analyst-rollback'),
    
    # ML-Assist Recommendations
    path('recommendations', RecommendationView.as_view(), name='recommendations'),
    path('recommendations/feedback', RecommendationFeedbackView.as_view(), name='recommendation-feedback'),
    
    # Continuous Risk Simulation (CRS) - Phase 2
    path('crs/simulate', SimulateRiskView.as_view(), name='crs-simulate'),
    path('crs/weights', ControlWeightsView.as_view(), name='crs-weights'),
    path('crs/simulations', SimulationListView.as_view(), name='crs-simulations'),
    
    # TODO: Add health check view
    # path('health', views.HealthView.as_view(), name='health'),
    
    # Test endpoints (no authentication required)
    path('test/vulnerabilities', test_views.test_vulnerabilities, name='test-vulnerabilities'),
    path('test/standards', test_views.test_standards, name='test-standards'),
    path('test/sample-vulnerabilities', test_views.test_sample_vulnerabilities, name='test-sample-vulnerabilities'),
    path('test/sample-standards', test_views.test_sample_standards, name='test-sample-standards'),
]
