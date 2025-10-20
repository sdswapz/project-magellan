# Project Magellan - ML-Assist View Filters
# Reference: ML-Assist Plan Section 2

"""
Ontology view filtering for context-appropriate recommendations

View Definitions:
=================
1. Pre-Production (Plan + Build + Verify)
   - Focus: Shift-left controls
   - Asset types: repository, service (dev/staging)
   - Controls: SAST, SCA, secrets, linting, testing

2. Production (Operate)
   - Focus: Runtime protection
   - Asset types: service, infrastructure, container
   - Controls: WAF, monitoring, rate limiting, auth

3. Post-Incident (Improve)
   - Focus: Remediation and hardening
   - Asset types: All affected assets
   - Controls: Root cause prevention, detection improvements

4. Compliance (Cross-SDLC)
   - Focus: Framework requirements
   - Controls: Filter to those mapped to failing requirements

Strategy:
=========
- Phase filtering: Pre-prod → plan/build/verify, Prod → operate
- Asset type filtering: Repository → SAST/SCA, Service → WAF/monitoring
- Feasibility filtering: No runtime controls for repositories
"""

from typing import List, Any, Optional

# View → Phases mapping
VIEW_PHASES = {
    "pre-production": ["plan", "build", "verify"],
    "production": ["operate"],
    "post-incident": ["improve"],
    "compliance": None,  # Cross-SDLC (all phases)
}

# View → (Asset Type → Allowed Controls) mapping
VIEW_CONTROL_MAP = {
    "pre-production": {
        "repository": [
            "SAST",
            "SCA",
            "secrets_scanning",
            "linter",
            "code_review",
            "dependency_scanning",
            "branch_protection",
            "commit_signing"
        ],
        "service": [
            "API_security_testing",
            "DAST",
            "dependency_scanning",
            "SAST",
            "secrets_scanning",
            "unit_testing",
            "integration_testing"
        ],
        "container": [
            "image_scanning",
            "Dockerfile_linting",
            "base_image_validation",
            "vulnerability_scanning"
        ],
        "infrastructure": [
            "IaC_scanning",
            "config_validation",
            "policy_as_code",
            "drift_detection"
        ]
    },
    
    "production": {
        "service": [
            "WAF",
            "rate_limiting",
            "authentication",
            "authorization",
            "monitoring",
            "SIEM",
            "DDoS_protection",
            "API_gateway",
            "circuit_breaker",
            "health_checks"
        ],
        "infrastructure": [
            "config_hardening",
            "least_privilege",
            "network_segmentation",
            "encryption_at_rest",
            "encryption_in_transit",
            "patch_management",
            "vulnerability_scanning"
        ],
        "container": [
            "runtime_protection",
            "pod_security_policies",
            "network_policies",
            "resource_limits",
            "admission_control",
            "RBAC"
        ],
        "host": [
            "HIDS",
            "patch_management",
            "firewall",
            "antivirus",
            "EDR",
            "config_hardening"
        ],
        "database": [
            "encryption_at_rest",
            "access_audit_logging",
            "connection_encryption",
            "parameterized_queries",
            "backup_encryption"
        ]
    },
    
    "post-incident": {
        # All asset types - focus on detective/corrective controls
        "*": [
            "monitoring_enhancement",
            "detection_rules",
            "incident_response",
            "forensics_logging",
            "alerting",
            "SIEM",
            "threat_hunting"
        ]
    }
}


def filter_by_view(
    controls: List[Any],
    asset,
    view: str
) -> List[Any]:
    """
    Filter controls by ontology view
    
    Args:
        controls: List of SecurityControl objects
        asset: OntologyAsset object
        view: View name (pre-production, production, post-incident, compliance)
    
    Returns:
        Filtered list of controls
    
    Example:
        # Repository in pre-production view
        filtered = filter_by_view(all_controls, asset, 'pre-production')
        # Returns only SAST, SCA, secrets_scanning, etc.
        # Excludes WAF, monitoring (production controls)
    """
    if not view or view == 'compliance':
        # No filtering for compliance view (show all applicable)
        return controls
    
    if view not in VIEW_CONTROL_MAP:
        logger.warning(f"Unknown view: {view}, returning all controls")
        return controls
    
    view_map = VIEW_CONTROL_MAP[view]
    
    # Get allowed controls for this asset type
    allowed_slugs = view_map.get(asset.type, view_map.get('*', []))
    
    if not allowed_slugs:
        # No specific filtering for this asset type
        return controls
    
    # Filter controls
    filtered = []
    for control in controls:
        control_slug = control.name.lower().replace(' ', '_')
        control_type = control.type.lower()
        
        # Check slug or type match
        if control_slug in allowed_slugs or control_type in allowed_slugs:
            filtered.append(control)
    
    return filtered


def is_feasible_for_asset(control, asset) -> bool:
    """
    Check if control is feasible for asset type
    
    Prevents nonsensical recommendations:
    - No WAF for repository
    - No SAST for database
    - No runtime protection for code
    
    Args:
        control: SecurityControl object
        asset: OntologyAsset object
    
    Returns:
        True if feasible, False otherwise
    """
    control_slug = control.name.lower().replace(' ', '_')
    asset_type = asset.type
    
    # Runtime controls not applicable to repositories
    runtime_controls = ['WAF', 'monitoring', 'rate_limiting', 'HIDS', 'EDR']
    if asset_type == 'repository' and any(rt in control_slug.upper() for rt in runtime_controls):
        return False
    
    # Code analysis controls not applicable to infrastructure
    code_controls = ['SAST', 'SCA', 'linter', 'code_review']
    if asset_type in ['infrastructure', 'host', 'network'] and any(cc in control_slug for cc in code_controls):
        return False
    
    # Container-specific controls
    container_controls = ['pod_security', 'admission_control', 'runtime_protection']
    if asset_type != 'container' and any(cc in control_slug for cc in container_controls):
        return False
    
    return True


import logging
logger = logging.getLogger(__name__)

