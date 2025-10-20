"""
API views for ontology management
"""
from rest_framework import viewsets, status
from rest_framework.decorators import action, api_view, permission_classes
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated, AllowAny
from django.utils import timezone
from datetime import datetime, timedelta

from .models import (
    OntologyAsset, ThreatModel, SecurityControl, RiskNode,
    VulnerabilityDatabase, SecurityStandard, OpenDatasetSource,
    DemoDataProfile, LoadTestScenario, DatasetIngestionLog,
    # New global reference models
    GlobalVulnerabilityDatabase, GlobalSecurityStandard,
    TenantVulnerabilityMetadata, TenantSecurityStandardMetadata,
    TenantOpenDatasetPreferences, TenantDatasetUsageAnalytics
)
from .adapters.open_datasets.manager import OpenDatasetManager
from .serializers import (
    OntologyAssetSerializer, ThreatModelSerializer, SecurityControlSerializer,
    RiskNodeSerializer, VulnerabilityDatabaseSerializer, SecurityStandardSerializer,
    OpenDatasetSourceSerializer, DemoDataProfileSerializer, LoadTestScenarioSerializer,
    DatasetIngestionLogSerializer, GlobalVulnerabilityDatabaseSerializer,
    GlobalSecurityStandardSerializer, TenantVulnerabilityMetadataSerializer,
    TenantSecurityStandardMetadataSerializer
)


class OntologyAssetViewSet(viewsets.ModelViewSet):
    """ViewSet for ontology assets"""
    queryset = OntologyAsset.objects.all()
    serializer_class = OntologyAssetSerializer
    permission_classes = [IsAuthenticated]
    
    def get_queryset(self):
        # Filter by tenant_id from JWT token
        tenant_id = self.request.user.tenant_id
        return self.queryset.filter(tenant_id=tenant_id)


class ThreatModelViewSet(viewsets.ModelViewSet):
    """ViewSet for threat models"""
    queryset = ThreatModel.objects.all()
    serializer_class = ThreatModelSerializer
    permission_classes = [IsAuthenticated]
    
    def get_queryset(self):
        tenant_id = self.request.user.tenant_id
        return self.queryset.filter(tenant_id=tenant_id)


class SecurityControlViewSet(viewsets.ModelViewSet):
    """ViewSet for security controls"""
    queryset = SecurityControl.objects.all()
    serializer_class = SecurityControlSerializer
    permission_classes = [IsAuthenticated]
    
    def get_queryset(self):
        tenant_id = self.request.user.tenant_id
        return self.queryset.filter(tenant_id=tenant_id)


class RiskNodeViewSet(viewsets.ModelViewSet):
    """ViewSet for risk nodes"""
    queryset = RiskNode.objects.all()
    serializer_class = RiskNodeSerializer
    permission_classes = [IsAuthenticated]
    
    def get_queryset(self):
        tenant_id = self.request.user.tenant_id
        return self.queryset.filter(tenant_id=tenant_id)


class VulnerabilityDatabaseViewSet(viewsets.ModelViewSet):
    """ViewSet for vulnerability database"""
    queryset = VulnerabilityDatabase.objects.all()
    serializer_class = VulnerabilityDatabaseSerializer
    permission_classes = [IsAuthenticated]
    
    def get_queryset(self):
        tenant_id = self.request.user.tenant_id
        return self.queryset.filter(tenant_id=tenant_id)
    
    @action(detail=False, methods=['get'])
    def by_severity(self, request):
        """Get vulnerabilities grouped by severity"""
        tenant_id = request.user.tenant_id
        queryset = self.get_queryset()
        
        severity_stats = {}
        for severity in ['critical', 'high', 'medium', 'low', 'info']:
            count = queryset.filter(severity=severity).count()
            severity_stats[severity] = count
        
        return Response(severity_stats)
    
    @action(detail=False, methods=['get'])
    def by_source(self, request):
        """Get vulnerabilities grouped by source"""
        tenant_id = request.user.tenant_id
        queryset = self.get_queryset()
        
        source_stats = {}
        for source in ['cve', 'cwe', 'attack']:
            count = queryset.filter(source=source).count()
            source_stats[source] = count
        
        return Response(source_stats)


class SecurityStandardViewSet(viewsets.ModelViewSet):
    """ViewSet for security standards"""
    queryset = SecurityStandard.objects.all()
    serializer_class = SecurityStandardSerializer
    permission_classes = [IsAuthenticated]
    
    def get_queryset(self):
        tenant_id = self.request.user.tenant_id
        return self.queryset.filter(tenant_id=tenant_id)
    
    @action(detail=False, methods=['get'])
    def by_framework(self, request):
        """Get standards grouped by framework"""
        tenant_id = request.user.tenant_id
        queryset = self.get_queryset()
        
        framework_stats = {}
        for framework in ['owasp_top10_2021', 'nist_csf', 'iso27001']:
            count = queryset.filter(framework=framework).count()
            framework_stats[framework] = count
        
        return Response(framework_stats)


class OpenDatasetSourceViewSet(viewsets.ModelViewSet):
    """ViewSet for open dataset sources"""
    queryset = OpenDatasetSource.objects.all()
    serializer_class = OpenDatasetSourceSerializer
    permission_classes = [IsAuthenticated]
    
    def get_queryset(self):
        tenant_id = self.request.user.tenant_id
        return self.queryset.filter(tenant_id=tenant_id)
    
    @action(detail=True, methods=['post'])
    def sync(self, request, pk=None):
        """Trigger sync for a specific source"""
        source = self.get_object()
        manager = OpenDatasetManager(request.user.tenant_id)
        
        try:
            log = manager.sync_source(source)
            return Response({
                'status': 'success',
                'log_id': str(log.id),
                'message': f'Sync initiated for {source.source_name}'
            })
        except Exception as e:
            return Response({
                'status': 'error',
                        'message': str(e)
            }, status=status.HTTP_400_BAD_REQUEST)
    
    @action(detail=False, methods=['post'])
    def sync_all(self, request):
        """Trigger sync for all enabled sources"""
        manager = OpenDatasetManager(request.user.tenant_id)
        
        try:
            logs = manager.sync_all_sources()
            return Response({
                'status': 'success',
                'logs_count': len(logs),
                'message': f'Sync initiated for {len(logs)} sources'
            })
        except Exception as e:
            return Response({
                'status': 'error',
                'message': str(e)
            }, status=status.HTTP_400_BAD_REQUEST)
        
    @action(detail=False, methods=['get'])
    def stats(self, request):
        """Get ingestion statistics"""
        manager = OpenDatasetManager(request.user.tenant_id)
        stats = manager.get_ingestion_stats()
        return Response(stats)


class DemoDataProfileViewSet(viewsets.ModelViewSet):
    """ViewSet for demo data profiles"""
    queryset = DemoDataProfile.objects.all()
    serializer_class = DemoDataProfileSerializer
    permission_classes = [IsAuthenticated]
    
    def get_queryset(self):
        tenant_id = self.request.user.tenant_id
        return self.queryset.filter(tenant_id=tenant_id)
    
    @action(detail=True, methods=['post'])
    def generate(self, request, pk=None):
        """Generate demo data for a specific profile"""
        profile = self.get_object()
        manager = OpenDatasetManager(request.user.tenant_id)
        
        try:
            stats = manager.generate_demo_data(profile)
            return Response({
                'status': 'success',
                'stats': stats,
                'message': f'Demo data generation completed for {profile.profile_name}'
            })
        except Exception as e:
            return Response({
                'status': 'error',
                        'message': str(e)
            }, status=status.HTTP_400_BAD_REQUEST)


class LoadTestScenarioViewSet(viewsets.ModelViewSet):
    """ViewSet for load test scenarios"""
    queryset = LoadTestScenario.objects.all()
    serializer_class = LoadTestScenarioSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        tenant_id = self.request.user.tenant_id
        return self.queryset.filter(tenant_id=tenant_id)
    
    @action(detail=True, methods=['post'])
    def run(self, request, pk=None):
        """Run a specific load test scenario"""
        scenario = self.get_object()
        manager = OpenDatasetManager(request.user.tenant_id)
        
        try:
            results = manager.run_load_test(scenario)
            return Response({
                'status': 'success',
                'results': results,
                'message': f'Load test completed for {scenario.scenario_name}'
            })
        except Exception as e:
            return Response({
                'status': 'error',
                        'message': str(e)
            }, status=status.HTTP_400_BAD_REQUEST)


class DatasetIngestionLogViewSet(viewsets.ReadOnlyModelViewSet):
    """ViewSet for dataset ingestion logs"""
    queryset = DatasetIngestionLog.objects.all()
    serializer_class = DatasetIngestionLogSerializer
    permission_classes = [IsAuthenticated]
    
    def get_queryset(self):
        tenant_id = self.request.user.tenant_id
        return self.queryset.filter(tenant_id=tenant_id)
    
    @action(detail=False, methods=['get'])
    def recent(self, request):
        """Get recent ingestion logs"""
        tenant_id = request.user.tenant_id
        queryset = self.get_queryset().order_by('-started_at')[:10]
        serializer = self.get_serializer(queryset, many=True)
        return Response(serializer.data)
    
    @action(detail=False, methods=['get'])
    def stats(self, request):
        """Get ingestion log statistics"""
        tenant_id = request.user.tenant_id
        queryset = self.get_queryset()
        
        stats = {
            'total_logs': queryset.count(),
            'successful_logs': queryset.filter(status='completed').count(),
            'failed_logs': queryset.filter(status='failed').count(),
            'total_records_processed': sum(log.records_processed for log in queryset),
            'total_records_created': sum(log.records_created for log in queryset),
            'average_duration': queryset.filter(
                duration_seconds__isnull=False
            ).aggregate(
                avg_duration=models.Avg('duration_seconds')
            )['avg_duration'] or 0
        }
        
        return Response(stats)



# ===========================
# ENHANCED GLOBAL REFERENCE VIEWS
# ===========================

class EnhancedVulnerabilityDatabaseViewSet(viewsets.ReadOnlyModelViewSet):
    """
    Enhanced vulnerability database viewset with global reference data
    """
    serializer_class = GlobalVulnerabilityDatabaseSerializer
    permission_classes = [IsAuthenticated]
    
    def get_queryset(self):
        """
        Return vulnerabilities with tenant-specific metadata
        """
        # Use global reference data (public, non-sensitive)
        return GlobalVulnerabilityDatabase.objects.all()
    
    @action(detail=False, methods=['get'])
    def global_reference(self, request):
        """
        Get global reference data (CVE, CWE, ATT&CK) without tenant isolation
        This is public, non-sensitive data
        """
        # Get global reference data
        global_vulns = GlobalVulnerabilityDatabase.objects.all()[:100]
        
        return Response({
            'message': 'Global reference data (public, non-sensitive)',
            'data': [
                {
                    'id': str(vuln.id),
                    'source': vuln.source,
                    'external_id': vuln.external_id,
                    'title': vuln.title,
                    'description': vuln.description[:200] + '...' if len(vuln.description) > 200 else vuln.description,
                    'severity': vuln.severity,
                    'cvss_score': vuln.cvss_score,
                    'published_date': vuln.published_date.isoformat() if vuln.published_date else None
                }
                for vuln in global_vulns
            ],
            'total_count': GlobalVulnerabilityDatabase.objects.count(),
            'note': 'This is global reference data shared across all tenants'
        })
    
    @action(detail=False, methods=['get'])
    def with_metadata(self, request):
        """
        Get vulnerabilities with tenant-specific metadata
        """
        tenant_id = request.user.tenant_id
        
        # Get global vulnerabilities with tenant metadata
        global_vulns = GlobalVulnerabilityDatabase.objects.all()[:50]
        tenant_metadata = TenantVulnerabilityMetadata.objects.filter(
            tenant_id=tenant_id
        ).select_related('vulnerability')
        
        # Create a lookup for tenant metadata
        metadata_lookup = {meta.vulnerability_id: meta for meta in tenant_metadata}
        
        result = []
        for vuln in global_vulns:
            metadata = metadata_lookup.get(vuln.id)
            result.append({
                'vulnerability': {
                    'id': str(vuln.id),
                    'source': vuln.source,
                    'external_id': vuln.external_id,
                    'title': vuln.title,
                    'severity': vuln.severity,
                    'cvss_score': vuln.cvss_score
                },
                'tenant_metadata': {
                    'is_favorite': metadata.is_favorite if metadata else False,
                    'is_hidden': metadata.is_hidden if metadata else False,
                    'custom_tags': metadata.custom_tags if metadata else [],
                    'custom_notes': metadata.custom_notes if metadata else '',
                    'access_count': metadata.access_count if metadata else 0
                } if metadata else None
            })
            
            return Response({
            'vulnerabilities_with_metadata': result,
            'tenant_id': str(tenant_id)
        })
    
    @action(detail=False, methods=['get'])
    def favorites(self, request):
        """
        Get tenant's favorite vulnerabilities
        """
        tenant_id = request.user.tenant_id
        
        # Get favorite vulnerabilities for the tenant
        favorite_metadata = TenantVulnerabilityMetadata.objects.filter(
            tenant_id=tenant_id,
            is_favorite=True
        ).select_related('vulnerability')
        
        favorites = []
        for metadata in favorite_metadata:
            vuln = metadata.vulnerability
            favorites.append({
                'id': str(vuln.id),
                'external_id': vuln.external_id,
                'title': vuln.title,
                'severity': vuln.severity,
                'custom_tags': metadata.custom_tags,
                'custom_notes': metadata.custom_notes
                })

            return Response({
            'favorite_vulnerabilities': favorites,
            'tenant_id': str(tenant_id),
            'count': len(favorites)
        })


class EnhancedSecurityStandardViewSet(viewsets.ReadOnlyModelViewSet):
    """
    Enhanced security standards viewset with global reference data
    """
    serializer_class = GlobalSecurityStandardSerializer
    permission_classes = [IsAuthenticated]
    
    def get_queryset(self):
        """
        Return security standards with tenant-specific metadata
        """
        # Use global reference data (public, non-sensitive)
        return GlobalSecurityStandard.objects.all()
    
    @action(detail=False, methods=['get'])
    def global_reference(self, request):
        """
        Get global reference data (OWASP, NIST, etc.) without tenant isolation
        """
        # Get global reference data
        global_standards = GlobalSecurityStandard.objects.all()
        
        return Response({
            'message': 'Global security standards (public, non-sensitive)',
            'data': [
                {
                    'id': str(std.id),
                    'framework': std.framework,
                    'control_id': std.control_id,
                    'title': std.title,
                    'description': std.description[:200] + '...' if len(std.description) > 200 else std.description,
                    'category': std.category,
                    'priority': std.priority,
                    'maturity_level': std.maturity_level
                }
                for std in global_standards
            ],
            'total_count': global_standards.count(),
            'note': 'This is global reference data shared across all tenants'
        })
    
    @action(detail=False, methods=['get'])
    def implementation_status(self, request):
        """
        Get security standards with implementation status for the tenant
        """
        tenant_id = request.user.tenant_id
        
        # Get global standards with tenant metadata
        global_standards = GlobalSecurityStandard.objects.all()
        tenant_metadata = TenantSecurityStandardMetadata.objects.filter(
            tenant_id=tenant_id
        ).select_related('standard')
        
        # Create a lookup for tenant metadata
        metadata_lookup = {meta.standard_id: meta for meta in tenant_metadata}
        
        result = []
        for std in global_standards:
            metadata = metadata_lookup.get(std.id)
            result.append({
                'id': str(std.id),
                'framework': std.framework,
                'control_id': std.control_id,
                'title': std.title,
                'category': std.category,
                'priority': std.priority,
                'implementation_status': metadata.implementation_status if metadata else 'not_applicable',
                'is_favorite': metadata.is_favorite if metadata else False,
                'custom_notes': metadata.custom_notes if metadata else ''
                })

        return Response({
            'standards_with_status': result,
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
        return TenantOpenDatasetPreferences.objects.filter(tenant_id=tenant_id)
    
    @action(detail=False, methods=['get'])
    def current(self, request):
        """
        Get current tenant preferences
        """
        tenant_id = request.user.tenant_id
        
        try:
            preferences = TenantOpenDatasetPreferences.objects.get(tenant_id=tenant_id)
            return Response({
                'tenant_id': str(tenant_id),
                'enabled_sources': preferences.enabled_sources,
                'sync_frequency_hours': preferences.sync_frequency_hours,
                'auto_sync_enabled': preferences.auto_sync_enabled,
                'severity_threshold': preferences.severity_threshold,
                'date_range_days': preferences.date_range_days,
                'default_tags': preferences.default_tags,
                'default_priority_mapping': preferences.default_priority_mapping
            })
        except TenantOpenDatasetPreferences.DoesNotExist:
            return Response({
                'message': 'No preferences found for tenant',
                'tenant_id': str(tenant_id)
            }, status=status.HTTP_404_NOT_FOUND)
    
    @action(detail=False, methods=['post'])
    def update_preferences(self, request):
        """
        Update tenant preferences
        """
        tenant_id = request.user.tenant_id
        
        preferences, created = TenantOpenDatasetPreferences.objects.get_or_create(
                tenant_id=tenant_id,
            defaults={
                'enabled_sources': request.data.get('enabled_sources', ['nvd', 'owasp', 'attack', 'cwe']),
                'sync_frequency_hours': request.data.get('sync_frequency_hours', 24),
                'auto_sync_enabled': request.data.get('auto_sync_enabled', True),
                'severity_threshold': request.data.get('severity_threshold', 'low'),
                'date_range_days': request.data.get('date_range_days', 365),
                'default_tags': request.data.get('default_tags', []),
                'default_priority_mapping': request.data.get('default_priority_mapping', {})
            }
        )
        
        if not created:
            # Update existing preferences
            for field in ['enabled_sources', 'sync_frequency_hours', 'auto_sync_enabled', 
                         'severity_threshold', 'date_range_days', 'default_tags', 'default_priority_mapping']:
                if field in request.data:
                    setattr(preferences, field, request.data[field])
            preferences.save()
            
            return Response({
            'message': 'Preferences updated successfully',
            'tenant_id': str(tenant_id),
            'preferences': {
                'enabled_sources': preferences.enabled_sources,
                'sync_frequency_hours': preferences.sync_frequency_hours,
                'auto_sync_enabled': preferences.auto_sync_enabled,
                'severity_threshold': preferences.severity_threshold,
                'date_range_days': preferences.date_range_days,
                'default_tags': preferences.default_tags,
                'default_priority_mapping': preferences.default_priority_mapping
            }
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
        
        try:
            analytics = TenantDatasetUsageAnalytics.objects.get(tenant_id=tenant_id)
            return Response({
                'tenant_id': str(tenant_id),
                'analytics': {
                    'most_accessed_vulnerabilities': analytics.most_accessed_vulnerabilities,
                    'most_accessed_standards': analytics.most_accessed_standards,
                    'search_patterns': analytics.search_patterns,
                    'compliance_focus_areas': analytics.compliance_focus_areas,
                    'avg_query_response_time_ms': analytics.avg_query_response_time_ms,
                    'total_queries_count': analytics.total_queries_count,
                    'last_analytics_update': analytics.last_analytics_update.isoformat()
                }
            })
        except TenantDatasetUsageAnalytics.DoesNotExist:
            return Response({
                'message': 'No analytics found for tenant',
                'tenant_id': str(tenant_id)
            }, status=status.HTTP_404_NOT_FOUND)
    
    @action(detail=False, methods=['post'])
    def track_access(self, request):
        """
        Track access to a specific vulnerability or standard
        """
        tenant_id = request.user.tenant_id
        item_type = request.data.get('type')  # 'vulnerability' or 'standard'
        item_id = request.data.get('id')
        
        if item_type == 'vulnerability':
            try:
                metadata = TenantVulnerabilityMetadata.objects.get(
                    tenant_id=tenant_id,
                    vulnerability_id=item_id
                )
                metadata.access_count += 1
                metadata.last_accessed_at = timezone.now()
                metadata.save()

                return Response({
                    'message': f'Access tracked for vulnerability {item_id}',
                    'tenant_id': str(tenant_id),
                    'access_count': metadata.access_count
                })
            except TenantVulnerabilityMetadata.DoesNotExist:
                return Response({
                    'message': 'Vulnerability metadata not found',
                    'tenant_id': str(tenant_id)
                }, status=status.HTTP_404_NOT_FOUND)
        
        elif item_type == 'standard':
            try:
                metadata = TenantSecurityStandardMetadata.objects.get(
                tenant_id=tenant_id,
                    standard_id=item_id
            )
                metadata.access_count += 1
                metadata.last_accessed_at = timezone.now()
                metadata.save()

                return Response({
                    'message': f'Access tracked for standard {item_id}',
                    'tenant_id': str(tenant_id),
                    'access_count': metadata.access_count
                })
            except TenantSecurityStandardMetadata.DoesNotExist:
                return Response({
                    'message': 'Standard metadata not found',
                    'tenant_id': str(tenant_id)
            }, status=status.HTTP_404_NOT_FOUND)

        else:
            return Response({
                'message': 'Invalid item type. Must be "vulnerability" or "standard"'
            }, status=status.HTTP_400_BAD_REQUEST)


