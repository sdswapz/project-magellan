# Project Magellan - ML-Assist Cold-Start Defaults
# Reference: ML-Assist Plan Addendum v1 Section 6

"""
Cold-start defaults for assets with no historical data

Strategy:
=========
When asset has <5 findings or <3 control deployments, use industry baselines:
- CIS Benchmarks
- OWASP ASVS (Application Security Verification Standard)
- Cloud security baselines (AWS/GCP/Azure)

Defaults by Asset Type × SDLC Phase:
=====================================
repository + pre-production:
  - SAST, SCA, secrets_scanning, branch_protection, code_review

api/service + pre-production:
  - API_security_testing, dependency_scanning, DAST

api/service + production:
  - WAF, rate_limiting, authentication, monitoring, logging

infrastructure/cloud + production:
  - config_hardening, least_privilege, network_segmentation, encryption

container + production:
  - image_scanning, runtime_protection, pod_security_policies
"""

from typing import List, Dict, Any


# Default controls by (asset_type, view/phase)
DEFAULT_CONTROLS = {
    # Repository assets
    ('repository', 'pre-production'): [
        'SAST',
        'SCA',
        'secrets_scanning',
        'branch_protection',
        'code_review',
        'dependency_scanning',
        'linter'
    ],
    
    ('repository', 'production'): [
        'code_signing',
        'artifact_verification',
        'supply_chain_security'
    ],
    
    # Service/API assets
    ('service', 'pre-production'): [
        'API_security_testing',
        'dependency_scanning',
        'DAST',
        'SAST',
        'secrets_scanning'
    ],
    
    ('service', 'production'): [
        'WAF',
        'rate_limiting',
        'authentication',
        'authorization',
        'monitoring',
        'SIEM',
        'DDoS_protection',
        'TLS_1_3'
    ],
    
    # Infrastructure/Cloud
    ('infrastructure', 'production'): [
        'config_hardening',
        'least_privilege',
        'network_segmentation',
        'encryption_at_rest',
        'encryption_in_transit',
        'patch_management',
        'IaC_scanning'
    ],
    
    # Container
    ('container', 'pre-production'): [
        'image_scanning',
        'Dockerfile_linting',
        'base_image_validation'
    ],
    
    ('container', 'production'): [
        'runtime_protection',
        'pod_security_policies',
        'network_policies',
        'resource_limits',
        'admission_control'
    ],
    
    # Database
    ('database', 'production'): [
        'encryption_at_rest',
        'backup_encryption',
        'access_audit_logging',
        'connection_encryption',
        'parameterized_queries'
    ],
    
    # Host/Server
    ('host', 'production'): [
        'HIDS',
        'patch_management',
        'config_hardening',
        'firewall',
        'antivirus',
        'EDR'
    ],
}

# Compliance framework-specific defaults
COMPLIANCE_DEFAULTS = {
    'SOC2': [
        'access_logging',
        'MFA',
        'encryption_at_rest',
        'backup_policy',
        'incident_response',
        'change_management'
    ],
    
    'ISO27001': [
        'risk_assessment',
        'asset_inventory',
        'access_control',
        'cryptography_policy',
        'incident_management',
        'business_continuity'
    ],
    
    'PCI-DSS': [
        'firewall',
        'encryption_at_rest',
        'encryption_in_transit',
        'access_logging',
        'MFA',
        'penetration_testing',
        'vulnerability_scanning'
    ],
    
    'NIST-800-53': [
        'access_control',
        'audit_logging',
        'configuration_management',
        'incident_response',
        'system_monitoring',
        'risk_assessment'
    ],
}


def get_default_controls(
    asset_type: str,
    view: str = None,
    framework: str = None
) -> List[str]:
    """
    Get default control recommendations for cold-start
    
    Args:
        asset_type: Asset type (repository, service, infrastructure, etc.)
        view: Ontology view (pre-production, production, post-incident, compliance)
        framework: Compliance framework (SOC2, ISO27001, PCI-DSS)
    
    Returns:
        List of control slugs
    
    Example:
        # Repository in pre-production
        controls = get_default_controls('repository', 'pre-production')
        # Returns: ['SAST', 'SCA', 'secrets_scanning', 'branch_protection', 'code_review']
        
        # Service in production with PCI-DSS
        controls = get_default_controls('service', 'production', framework='PCI-DSS')
        # Returns: WAF, rate_limiting, ... + firewall, encryption, MFA, ...
    """
    controls = set()
    
    # Get base controls for asset type + view
    if view:
        key = (asset_type, view)
        if key in DEFAULT_CONTROLS:
            controls.update(DEFAULT_CONTROLS[key])
        else:
            # Fallback to production defaults if view not found
            fallback_key = (asset_type, 'production')
            if fallback_key in DEFAULT_CONTROLS:
                controls.update(DEFAULT_CONTROLS[fallback_key])
    
    # Add compliance-specific controls
    if framework and framework in COMPLIANCE_DEFAULTS:
        controls.update(COMPLIANCE_DEFAULTS[framework])
    
    return list(controls)


def is_cold_start(asset_id, tenant_id) -> bool:
    """
    Check if asset is in cold-start state (insufficient data)
    
    Criteria:
    - <5 findings total
    - <3 control deployment events
    - <30 days since asset creation
    
    Args:
        asset_id: Asset UUID
        tenant_id: Tenant UUID
    
    Returns:
        True if cold-start, False otherwise
    """
    from ontology.models import ControlEvent
    from ontology.graph_service import SecurityGraphService
    from datetime import datetime, timedelta
    from django.utils import timezone
    
    # Get asset
    try:
        from ontology.models import OntologyAsset
        asset = OntologyAsset.objects.get(id=asset_id, tenant_id=tenant_id)
        
        # Check asset age
        asset_age = timezone.now() - asset.created_at
        if asset_age < timedelta(days=30):
            return True
        
        # Count findings
        graph = SecurityGraphService()
        findings = graph.get_findings_for_asset(asset_id, tenant_id)
        if len(findings) < 5:
            return True
        
        # Count control events
        control_events = ControlEvent.objects.filter(
            asset_id=asset_id,
            tenant_id=tenant_id
        ).count()
        
        if control_events < 3:
            return True
        
        return False
    
    except Exception:
        # If error, assume cold-start (safe default)
        return True

