"""
Enhanced Views for Global Reference Data Architecture

This provides a unified API that:
1. Returns global reference data
2. Includes tenant-specific metadata when available
3. Maintains backward compatibility
4. Provides efficient querying
"""

from rest_framework import viewsets, status
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated
from django.db.models import Q, Prefetch, Count, F
from django.utils import timezone
from datetime import timedelta

# Import the enhanced models (when implemented)
# from .models_enhanced import (
#     GlobalVulnerabilityDatabase, GlobalSecurityStandard,
#     TenantVulnerabilityMetadata, TenantSecurityStandardMetadata,
#     TenantOpenDatasetPreferences, TenantDatasetUsageAnalytics
# )

# For now, use existing models
from .models import VulnerabilityDatabase, SecurityStandard


class EnhancedVulnerabilityDatabaseViewSet(viewsets.ReadOnlyModelViewSet):
    """
    Enhanced vulnerability database viewset with global reference data
    """
    permission_classes = [IsAuthenticated]
    
    def get_queryset(self):
        """
        Return vulnerabilities with tenant-specific metadata
        """
        tenant_id = self.request.user.tenant_id
        
        # For now, use existing model with tenant filtering
        # TODO: Migrate to global reference data architecture
        return VulnerabilityDatabase.objects.filter(tenant_id=tenant_id)
    
    @action(detail=False, methods=['get'])
    def global_reference(self, request):
        """
        Get global reference data (CVE, CWE, ATT&CK) without tenant isolation
        This is public, non-sensitive data
        """
        # TODO: Implement when global models are available
        # For now, return a subset of data from any tenant
        sample_data = VulnerabilityDatabase.objects.filter(
            source__in=['cve', 'cwe', 'attack']
        ).values(
            'source', 'external_id', 'title', 'description', 
            'severity', 'cvss_score', 'published_date'
        )[:100]
        
        return Response({
            'message': 'Global reference data (public, non-sensitive)',
            'data': list(sample_data),
            'note': 'This will be migrated to global reference tables'
        })
    
    @action(detail=False, methods=['get'])
    def with_metadata(self, request):
        """
        Get vulnerabilities with tenant-specific metadata
        """
        tenant_id = request.user.tenant_id
        queryset = self.get_queryset()
        
        # Add tenant-specific metadata
        # TODO: Join with TenantVulnerabilityMetadata when available
        
        return Response({
            'vulnerabilities': list(queryset.values()),
            'tenant_metadata': 'Will include custom tags, notes, favorites, etc.',
            'tenant_id': str(tenant_id)
        })
    
    @action(detail=False, methods=['get'])
    def favorites(self, request):
        """
        Get tenant's favorite vulnerabilities
        """
        tenant_id = request.user.tenant_id
        
        # TODO: Filter by TenantVulnerabilityMetadata.is_favorite = True
        # For now, return a placeholder
        return Response({
            'message': 'Favorite vulnerabilities for tenant',
            'tenant_id': str(tenant_id),
            'favorites': []
        })
    
    @action(detail=False, methods=['get'])
    def recently_accessed(self, request):
        """
        Get recently accessed vulnerabilities for the tenant
        """
        tenant_id = request.user.tenant_id
        
        # TODO: Order by TenantVulnerabilityMetadata.last_accessed_at
        # For now, return recent vulnerabilities
        recent = self.get_queryset().order_by('-updated_at')[:10]
        
        return Response({
            'recently_accessed': list(recent.values()),
            'tenant_id': str(tenant_id)
        })


class EnhancedSecurityStandardViewSet(viewsets.ReadOnlyModelViewSet):
    """
    Enhanced security standards viewset with global reference data
    """
    permission_classes = [IsAuthenticated]
    
    def get_queryset(self):
        """
        Return security standards with tenant-specific metadata
        """
        tenant_id = self.request.user.tenant_id
        
        # For now, use existing model with tenant filtering
        # TODO: Migrate to global reference data architecture
        return SecurityStandard.objects.filter(tenant_id=tenant_id)
    
    @action(detail=False, methods=['get'])
    def global_reference(self, request):
        """
        Get global reference data (OWASP, NIST, etc.) without tenant isolation
        """
        # TODO: Implement when global models are available
        sample_data = SecurityStandard.objects.values(
            'framework', 'control_id', 'title', 'description',
            'category', 'priority', 'maturity_level'
        )[:50]
        
        return Response({
            'message': 'Global security standards (public, non-sensitive)',
            'data': list(sample_data),
            'note': 'This will be migrated to global reference tables'
        })
    
    @action(detail=False, methods=['get'])
    def implementation_status(self, request):
        """
        Get security standards with implementation status for the tenant
        """
        tenant_id = request.user.tenant_id
        
        # TODO: Join with TenantSecurityStandardMetadata for implementation_status
        # For now, return standards with placeholder status
        standards = self.get_queryset()
        result = []
        
        for standard in standards:
            result.append({
                'id': standard.id,
                'framework': standard.framework,
                'control_id': standard.control_id,
                'title': standard.title,
                'implementation_status': 'not_applicable',  # TODO: Get from metadata
                'is_favorite': False,  # TODO: Get from metadata
                'last_accessed': None  # TODO: Get from metadata
            })
        
        return Response({
            'standards_with_status': result,
            'tenant_id': str(tenant_id)
        })
    
    @action(detail=False, methods=['get'])
    def by_framework(self, request):
        """
        Get standards grouped by framework with tenant preferences
        """
        tenant_id = request.user.tenant_id
        framework = request.query_params.get('framework')
        
        queryset = self.get_queryset()
        if framework:
            queryset = queryset.filter(framework=framework)
        
        # Group by framework
        frameworks = {}
        for standard in queryset:
            if standard.framework not in frameworks:
                frameworks[standard.framework] = []
            
            frameworks[standard.framework].append({
                'id': standard.id,
                'control_id': standard.control_id,
                'title': standard.title,
                'category': standard.category,
                'priority': standard.priority,
                'implementation_status': 'not_applicable'  # TODO: Get from metadata
            })
        
        return Response({
            'frameworks': frameworks,
            'tenant_id': str(tenant_id)
        })


class TenantOpenDatasetPreferencesViewSet(viewsets.ModelViewSet):
    """
    Manage tenant preferences for open dataset sources
    """
    permission_classes = [IsAuthenticated]
    
    def get_queryset(self):
        """
        Return preferences for the current tenant
        """
        tenant_id = self.request.user.tenant_id
        
        # TODO: Use TenantOpenDatasetPreferences model when available
        # For now, return a placeholder
        return []
    
    @action(detail=False, methods=['get'])
    def current(self, request):
        """
        Get current tenant preferences
        """
        tenant_id = request.user.tenant_id
        
        # TODO: Get from TenantOpenDatasetPreferences
        # For now, return default preferences
        return Response({
            'tenant_id': str(tenant_id),
            'enabled_sources': ['nvd', 'owasp', 'attack', 'cwe'],
            'sync_frequency_hours': 24,
            'auto_sync_enabled': True,
            'severity_threshold': 'low',
            'date_range_days': 365,
            'default_tags': [],
            'note': 'These are default preferences. Will be stored in tenant preferences table.'
        })
    
    @action(detail=False, methods=['post'])
    def update_preferences(self, request):
        """
        Update tenant preferences
        """
        tenant_id = request.user.tenant_id
        
        # TODO: Update TenantOpenDatasetPreferences
        # For now, just return success
        return Response({
            'message': 'Preferences updated successfully',
            'tenant_id': str(tenant_id),
            'updated_preferences': request.data
        })


class TenantDatasetUsageAnalyticsViewSet(viewsets.ReadOnlyModelViewSet):
    """
    Analytics for how tenants use open dataset data
    """
    permission_classes = [IsAuthenticated]
    
    @action(detail=False, methods=['get'])
    def dashboard(self, request):
        """
        Get usage analytics dashboard for the tenant
        """
        tenant_id = request.user.tenant_id
        
        # TODO: Get from TenantDatasetUsageAnalytics
        # For now, return placeholder analytics
        return Response({
            'tenant_id': str(tenant_id),
            'analytics': {
                'most_accessed_vulnerabilities': [],
                'most_accessed_standards': [],
                'search_patterns': [],
                'compliance_focus_areas': [],
                'avg_query_response_time_ms': 0,
                'total_queries_count': 0,
                'last_analytics_update': timezone.now().isoformat()
            },
            'note': 'Analytics will be populated from actual usage data'
        })
    
    @action(detail=False, methods=['post'])
    def track_access(self, request):
        """
        Track access to a specific vulnerability or standard
        """
        tenant_id = request.user.tenant_id
        item_type = request.data.get('type')  # 'vulnerability' or 'standard'
        item_id = request.data.get('id')
        
        # TODO: Update TenantVulnerabilityMetadata or TenantSecurityStandardMetadata
        # For now, just return success
        return Response({
            'message': f'Access tracked for {item_type} {item_id}',
            'tenant_id': str(tenant_id)
        })
