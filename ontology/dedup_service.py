"""
Finding Deduplication Service
Generates canonical dedup keys based on control type
"""
import hashlib
import json
import logging
from typing import Dict

logger = logging.getLogger(__name__)


class FindingDedupService:
    """
    Multi-tool finding deduplication with per-control-type canonical keys
    
    Canonical keys by control type:
    - SAST: tenant|repo|file|line|cwe|rule_id
    - DAST/API: tenant|host|endpoint|method|cwe/owasp
    - SCA/SBOM: tenant|component_purl|version|cve
    - IaC/Cloud: tenant|resource_urn|policy_id
    """
    
    @staticmethod
    def generate_dedup_key(finding: Dict, control_type: str, tenant_id: str) -> str:
        """
        Generate canonical dedup key based on control type
        
        Args:
            finding: Finding data dict
            control_type: 'sast', 'dast', 'sca', 'iac', 'cloud', etc.
            tenant_id: Tenant UUID for isolation
        
        Returns: Canonical dedup key string
        """
        control_type = control_type.lower()
        
        if control_type == 'sast':
            # SAST: tenant|repo|file|line|cwe|rule_id
            repo = finding.get('asset_ref', {}).get('repo', '')
            file_path = finding.get('asset_ref', {}).get('file', '')
            line = finding.get('asset_ref', {}).get('line', 0)
            cwe = finding.get('taxonomy', {}).get('cwe', '')
            rule_id = finding.get('rule_id', '')
            
            return f"tenant://{tenant_id}|repo://{repo}|{file_path}|{line}|{cwe}|{rule_id}"
        
        elif control_type in ['dast', 'api_security']:
            # DAST/API: tenant|host|endpoint|method|cwe/owasp
            host = finding.get('asset_ref', {}).get('host', '')
            endpoint = finding.get('endpoint', '')
            method = finding.get('method', '')
            taxonomy = finding.get('taxonomy', {})
            cwe_or_owasp = taxonomy.get('cwe') or taxonomy.get('owasp', '')
            
            return f"tenant://{tenant_id}|host://{host}|{endpoint}|{method}|{cwe_or_owasp}"
        
        elif control_type in ['sca', 'container']:
            # SCA/SBOM: tenant|component_purl|version|cve
            component_purl = finding.get('component_purl', '')
            version = finding.get('version', '')
            cve = finding.get('taxonomy', {}).get('cve', '')
            
            return f"tenant://{tenant_id}|purl://{component_purl}|{version}|{cve}"
        
        elif control_type in ['iac', 'cloud']:
            # IaC/Cloud: tenant|resource_urn|policy_id
            resource_urn = finding.get('resource_urn', '')
            policy_id = finding.get('policy_id', '')
            
            return f"tenant://{tenant_id}|urn://{resource_urn}|{policy_id}"
        
        else:
            # Generic fallback: tenant|asset|taxonomy
            asset_identifier = finding.get('asset_ref', {}).get('identifier', '')
            taxonomy = finding.get('taxonomy', {})
            cwe = taxonomy.get('cwe') or taxonomy.get('cve') or taxonomy.get('owasp', '')
            
            return f"tenant://{tenant_id}|asset://{asset_identifier}|{cwe}"
    
    @staticmethod
    def generate_normalization_hash(finding: Dict) -> str:
        """
        Generate SHA256 hash of normalized finding for deduplication
        
        Args:
            finding: Finding data dict
        
        Returns: SHA256 hex string
        """
        # Normalize finding to canonical form
        canonical = {
            'title': finding.get('title', '').strip().lower(),
            'severity': finding.get('severity', '').lower(),
            'taxonomy': finding.get('taxonomy', {}),
            'asset_ref': finding.get('asset_ref', {})
        }
        
        # Create deterministic JSON string
        canonical_json = json.dumps(canonical, sort_keys=True, separators=(',', ':'))
        
        # Generate SHA256 hash
        hash_value = hashlib.sha256(canonical_json.encode('utf-8')).hexdigest()
        
        return hash_value
    
    @staticmethod
    def generate_fingerprint(finding: Dict, control_type: str, tenant_id: str) -> Dict[str, str]:
        """
        Generate complete fingerprint for finding
        
        Returns: {
            'scope_key': canonical dedup key,
            'hash': SHA256 hash of normalized finding
        }
        """
        scope_key = FindingDedupService.generate_dedup_key(finding, control_type, tenant_id)
        hash_value = FindingDedupService.generate_normalization_hash(finding)
        
        return {
            'scope_key': scope_key,
            'hash': hash_value
        }
    
    @staticmethod
    def check_dedup_conflict(
        existing_fingerprint: 'NormalizationFingerprint',
        new_finding: Dict
    ) -> bool:
        """
        Check if new finding conflicts with existing fingerprint
        
        Conflict occurs if:
        - Same dedup_key (scope_key)
        - Different hash (incompatible payload)
        
        Returns: True if conflict, False if compatible
        """
        new_hash = FindingDedupService.generate_normalization_hash(new_finding)
        
        # Same hash = exact duplicate (compatible)
        # Different hash = conflict (incompatible payload with same scope_key)
        return new_hash != existing_fingerprint.hash

