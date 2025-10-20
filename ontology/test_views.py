"""
Test views for debugging open datasets integration
"""
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response
from rest_framework.permissions import AllowAny
from rest_framework import status
from .models import GlobalVulnerabilityDatabase, GlobalSecurityStandard


@api_view(['GET'])
@permission_classes([AllowAny])
def test_vulnerabilities(request):
    """Test endpoint to check if vulnerability data is available"""
    try:
        vuln_count = GlobalVulnerabilityDatabase.objects.count()
        sources = GlobalVulnerabilityDatabase.objects.values('source').distinct()
        source_counts = {}
        for source in sources:
            source_counts[source['source']] = GlobalVulnerabilityDatabase.objects.filter(source=source['source']).count()
        
        return Response({
            'status': 'success',
            'total_vulnerabilities': vuln_count,
            'sources': source_counts,
            'message': 'Vulnerability data is available'
        })
    except Exception as e:
        return Response({
            'status': 'error',
            'message': str(e)
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(['GET'])
@permission_classes([AllowAny])
def test_standards(request):
    """Test endpoint to check if security standards data is available"""
    try:
        std_count = GlobalSecurityStandard.objects.count()
        frameworks = GlobalSecurityStandard.objects.values('framework').distinct()
        framework_counts = {}
        for framework in frameworks:
            framework_counts[framework['framework']] = GlobalSecurityStandard.objects.filter(framework=framework['framework']).count()
        
        return Response({
            'status': 'success',
            'total_standards': std_count,
            'frameworks': framework_counts,
            'message': 'Security standards data is available'
        })
    except Exception as e:
        return Response({
            'status': 'error',
            'message': str(e)
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(['GET'])
@permission_classes([AllowAny])
def test_sample_vulnerabilities(request):
    """Test endpoint to get a few sample vulnerabilities"""
    try:
        sample_vulns = GlobalVulnerabilityDatabase.objects.all()[:5]
        vuln_data = []
        for vuln in sample_vulns:
            vuln_data.append({
                'id': str(vuln.id),
                'source': vuln.source,
                'external_id': vuln.external_id,
                'title': vuln.title,
                'severity': vuln.severity,
                'cvss_score': vuln.cvss_score,
                'published_date': vuln.published_date.isoformat() if vuln.published_date else None
            })
        
        return Response({
            'status': 'success',
            'sample_vulnerabilities': vuln_data,
            'message': 'Sample vulnerability data retrieved'
        })
    except Exception as e:
        return Response({
            'status': 'error',
            'message': str(e)
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(['GET'])
@permission_classes([AllowAny])
def test_sample_standards(request):
    """Test endpoint to get a few sample security standards"""
    try:
        sample_standards = GlobalSecurityStandard.objects.all()[:5]
        std_data = []
        for std in sample_standards:
            std_data.append({
                'id': str(std.id),
                'framework': std.framework,
                'control_id': std.control_id,
                'title': std.title,
                'category': std.category,
                'priority': std.priority
            })
        
        return Response({
            'status': 'success',
            'sample_standards': std_data,
            'message': 'Sample security standards data retrieved'
        })
    except Exception as e:
        return Response({
            'status': 'error',
            'message': str(e)
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
