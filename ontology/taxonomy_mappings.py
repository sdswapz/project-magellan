# Project Magellan - ML-Assist Taxonomy Mappings
# Reference: ML-Assist Plan Addendum v1 Section 5

"""
Taxonomy → Control Mappings for Association Confidence

Maps CWE/CVE/OWASP categories to relevant security controls.
Used for ML-assisted recommendations.

Confidence Levels:
==================
- 1.0: Direct match (CWE-89 → parameterized_queries)
- 0.7: Category match (CWE-89 → SAST control type)
- 0.3: Weak match (generic fallback)

Sources:
========
- OWASP Top 10 → Controls mapping
- CWE/SANS Top 25 → Controls mapping
- MITRE ATT&CK → Controls mapping
- Custom tenant mappings (overrides)
"""

from typing import List, Dict, Any

# CWE → Controls mapping (curated from OWASP, CWE, industry best practices)
CWE_TO_CONTROLS = {
    # Injection vulnerabilities
    'CWE-89': ['parameterized_queries', 'ORM_enforcement', 'SAST', 'WAF', 'input_validation'],
    'CWE-79': ['output_encoding', 'CSP', 'SAST', 'WAF', 'template_escaping'],
    'CWE-78': ['command_sanitization', 'SAST', 'process_isolation', 'least_privilege'],
    'CWE-90': ['LDAP_sanitization', 'parameterized_LDAP', 'SAST'],
    
    # Authentication & Session
    'CWE-798': ['secrets_management', 'secrets_scanning', 'vault_integration', 'rotation_policy'],
    'CWE-259': ['password_policy', 'SSO', 'MFA', 'password_hashing'],
    'CWE-287': ['MFA', 'certificate_pinning', 'SAML', 'OAuth2'],
    'CWE-306': ['authentication_required', 'API_gateway', 'zero_trust'],
    'CWE-352': ['CSRF_tokens', 'SameSite_cookies', 'origin_validation'],
    
    # Access Control
    'CWE-862': ['authorization_checks', 'RBAC', 'attribute_based_access', 'policy_enforcement'],
    'CWE-863': ['authorization_enforcement', 'path_based_authz', 'API_gateway'],
    'CWE-639': ['authorization_bypass_prevention', 'secure_defaults', 'fail_closed'],
    
    # Cryptography
    'CWE-327': ['strong_crypto', 'TLS_1_3', 'algorithm_policy', 'crypto_review'],
    'CWE-326': ['key_strength_policy', 'HSM', 'key_rotation'],
    'CWE-759': ['salt_hashing', 'bcrypt', 'password_hashing'],
    
    # Data Exposure
    'CWE-200': ['DLP', 'data_classification', 'access_logging', 'redaction'],
    'CWE-209': ['error_sanitization', 'logging_policy', 'stack_trace_suppression'],
    'CWE-611': ['XXE_prevention', 'XML_parser_hardening', 'input_validation'],
    
    # Deserialization
    'CWE-502': ['safe_deserialization', 'input_validation', 'type_checking', 'allowlist'],
    
    # Path Traversal
    'CWE-22': ['path_validation', 'chroot_jail', 'allowlist_paths', 'SAST'],
    
    # SSRF
    'CWE-918': ['URL_validation', 'network_segmentation', 'egress_filtering', 'DAST'],
    
    # Race Conditions
    'CWE-362': ['mutex_locks', 'atomic_operations', 'TOCTOU_prevention'],
    
    # Buffer Overflow
    'CWE-120': ['bounds_checking', 'safe_functions', 'SAST', 'ASLR'],
    'CWE-787': ['memory_safety', 'SAST', 'AddressSanitizer', 'stack_canaries'],
    
    # XXE
    'CWE-611': ['XXE_prevention', 'XML_parser_hardening', 'DTD_disabling'],
    
    # Open Redirect
    'CWE-601': ['redirect_validation', 'allowlist_domains', 'SAST'],
    
    # Container/Cloud
    'CWE-250': ['least_privilege', 'AppArmor', 'SELinux', 'seccomp'],
    'CWE-269': ['privilege_minimization', 'pod_security_policies', 'RBAC'],
}

# CVE → Controls mapping (for known vulns)
CVE_PATTERNS = {
    'log4j': ['WAF', 'egress_filtering', 'SCA', 'patch_management'],
    'spring4shell': ['WAF', 'patch_management', 'SCA', 'network_segmentation'],
    'heartbleed': ['patch_management', 'TLS_1_3', 'certificate_rotation'],
}

# OWASP Top 10 → Controls
OWASP_TO_CONTROLS = {
    'A01:2021-Broken_Access_Control': ['RBAC', 'authorization_checks', 'API_gateway', 'DAST'],
    'A02:2021-Cryptographic_Failures': ['TLS_1_3', 'strong_crypto', 'key_rotation', 'HSM'],
    'A03:2021-Injection': ['parameterized_queries', 'input_validation', 'SAST', 'WAF'],
    'A04:2021-Insecure_Design': ['threat_modeling', 'secure_SDLC', 'design_review'],
    'A05:2021-Security_Misconfiguration': ['IaC_scanning', 'config_hardening', 'security_baselines'],
    'A06:2021-Vulnerable_Components': ['SCA', 'patch_management', 'dependency_scanning'],
    'A07:2021-Authentication_Failures': ['MFA', 'password_policy', 'SSO', 'rate_limiting'],
    'A08:2021-Software_Integrity': ['code_signing', 'artifact_verification', 'supply_chain_security'],
    'A09:2021-Logging_Failures': ['SIEM', 'centralized_logging', 'audit_trails'],
    'A10:2021-SSRF': ['URL_validation', 'network_segmentation', 'egress_filtering'],
}


def assoc_confidence(taxonomy: Dict[str, Any], control_slug: str) -> float:
    """
    Calculate association confidence between taxonomy and control
    
    Args:
        taxonomy: Dict with cwe/cve/owasp keys
        control_slug: Control slug (e.g., 'parameterized_queries')
    
    Returns:
        Confidence score (0.0-1.0)
        - 1.0: Direct match (control in CWE mapping)
        - 0.7: Type match (control type in mapping)
        - 0.3: Weak match (fallback)
    
    Example:
        taxonomy = {'cwe': 'CWE-89'}
        control_slug = 'parameterized_queries'
        
        confidence = assoc_confidence(taxonomy, control_slug)
        # Returns: 1.0 (direct match)
        
        control_slug = 'SAST'
        confidence = assoc_confidence(taxonomy, control_slug)
        # Returns: 1.0 (in CWE-89 mapping)
        
        control_slug = 'code_review'
        confidence = assoc_confidence(taxonomy, control_slug)
        # Returns: 0.7 (SAST type, indirect match)
    """
    # Extract taxonomy keys
    cwe = taxonomy.get('cwe')
    cve = taxonomy.get('cve')
    owasp = taxonomy.get('owasp')
    
    # Check CWE mapping
    if cwe and cwe in CWE_TO_CONTROLS:
        controls = CWE_TO_CONTROLS[cwe]
        
        # Direct match
        if control_slug in controls:
            return 1.0
        
        # Type match (e.g., SAST, SCA, DAST)
        control_types = {c.split('_')[0].upper() for c in controls if '_' in c}
        control_type = control_slug.split('_')[0].upper()
        
        if control_type in control_types:
            return 0.7
    
    # Check CVE pattern matching
    if cve:
        for pattern, controls in CVE_PATTERNS.items():
            if pattern.lower() in cve.lower():
                if control_slug in controls:
                    return 1.0
                
                control_type = control_slug.split('_')[0].upper()
                control_types = {c.split('_')[0].upper() for c in controls if '_' in c}
                if control_type in control_types:
                    return 0.7
    
    # Check OWASP mapping
    if owasp and owasp in OWASP_TO_CONTROLS:
        controls = OWASP_TO_CONTROLS[owasp]
        
        if control_slug in controls:
            return 1.0
        
        control_type = control_slug.split('_')[0].upper()
        control_types = {c.split('_')[0].upper() for c in controls if '_' in c}
        if control_type in control_types:
            return 0.7
    
    # Weak match (fallback)
    return 0.3


def get_controls_for_taxonomy(taxonomy: Dict[str, Any]) -> List[str]:
    """
    Get candidate control slugs for a taxonomy
    
    Args:
        taxonomy: Dict with cwe/cve/owasp keys
    
    Returns:
        List of control slugs
    
    Example:
        taxonomy = {'cwe': 'CWE-89'}
        controls = get_controls_for_taxonomy(taxonomy)
        # Returns: ['parameterized_queries', 'ORM_enforcement', 'SAST', 'WAF', 'input_validation']
    """
    controls = set()
    
    # From CWE
    cwe = taxonomy.get('cwe')
    if cwe and cwe in CWE_TO_CONTROLS:
        controls.update(CWE_TO_CONTROLS[cwe])
    
    # From CVE patterns
    cve = taxonomy.get('cve')
    if cve:
        for pattern, pattern_controls in CVE_PATTERNS.items():
            if pattern.lower() in cve.lower():
                controls.update(pattern_controls)
    
    # From OWASP
    owasp = taxonomy.get('owasp')
    if owasp and owasp in OWASP_TO_CONTROLS:
        controls.update(OWASP_TO_CONTROLS[owasp])
    
    return list(controls)

