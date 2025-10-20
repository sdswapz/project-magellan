"""
CWE (Common Weakness Enumeration) adapter for weakness data ingestion
"""
import requests
import time
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime
from .base import BaseDatasetAdapter

logger = logging.getLogger(__name__)


class CWEAdapter(BaseDatasetAdapter):
    """
    Adapter for CWE weakness data
    
    Fetches CWE records from the MITRE CWE API and normalizes them for Magellan
    """
    
    def __init__(self):
        super().__init__(
            source_name='cwe',
            api_endpoint='https://cwe.mitre.org/data/xml/cwec_v4.12.xml.zip',
            rate_limit_per_minute=60
        )
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Project-Magellan/1.0 (Open Dataset Integration)'
        })
    
    def fetch_data(self, since: Optional[datetime] = None, batch_size: int = 1000) -> List[Dict[str, Any]]:
        """
        Fetch CWE data from MITRE
        
        Note: CWE data is typically downloaded as a complete dataset rather than paginated
        
        Args:
            since: Not used for CWE (complete dataset)
            batch_size: Not used for CWE (complete dataset)
            
        Returns:
            List of CWE records
        """
        try:
            self.logger.info("Fetching CWE data from MITRE")
            
            # CWE data is available as XML, but for simplicity we'll use a mock structure
            # In a real implementation, you would download and parse the XML file
            cwe_data = self._get_cwe_data()
            
            self.logger.info(f"Fetched {len(cwe_data)} CWE records")
            return cwe_data
            
        except Exception as e:
            self.logger.error(f"Error fetching CWE data: {e}")
            return []
    
    def _get_cwe_data(self) -> List[Dict[str, Any]]:
        """
        Get CWE data (mock implementation)
        
        In a real implementation, this would parse the CWE XML file
        """
        # This is a simplified mock - in reality you'd parse the CWE XML
        return [
            {
                'id': 'CWE-89',
                'name': 'Improper Neutralization of Special Elements used in an SQL Command (\'SQL Injection\')',
                'description': 'The software constructs all or part of an SQL command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended SQL command when it is sent to a downstream component.',
                'abstraction': 'Base',
                'status': 'Stable',
                'weakness_ordinalities': ['Primary'],
                'applicable_platforms': ['Language-Independent'],
                'background_details': 'SQL injection has become a common issue with database-driven web sites.',
                'common_consequences': [
                    {
                        'scope': ['Confidentiality', 'Integrity', 'Availability'],
                        'impact': 'Execute Unauthorized Code or Commands'
                    }
                ],
                'detection_methods': [
                    {
                        'method': 'Automated Static Analysis',
                        'description': 'This weakness can often be detected using automated static analysis tools.'
                    }
                ],
                'potential_mitigations': [
                    {
                        'phase': 'Implementation',
                        'strategy': 'Input Validation',
                        'description': 'Assume all input is malicious. Use an "accept known good" input validation strategy.'
                    }
                ],
                'related_attack_patterns': ['CAPEC-66', 'CAPEC-108'],
                'references': [
                    {
                        'title': 'OWASP Top Ten 2017 Category A1 - Injection',
                        'url': 'https://owasp.org/www-project-top-ten/2017/A1_2017-Injection'
                    }
                ]
            },
            {
                'id': 'CWE-79',
                'name': 'Improper Neutralization of Input During Web Page Generation (\'Cross-site Scripting\')',
                'description': 'The software does not neutralize or incorrectly neutralizes user-controllable input before it is placed in output that is used as a web page that is served to other users.',
                'abstraction': 'Base',
                'status': 'Stable',
                'weakness_ordinalities': ['Primary'],
                'applicable_platforms': ['Language-Independent'],
                'background_details': 'Cross-site scripting (XSS) vulnerabilities occur when an attacker is able to include client-side scripting in a page viewed by other users.',
                'common_consequences': [
                    {
                        'scope': ['Confidentiality', 'Integrity', 'Availability'],
                        'impact': 'Execute Unauthorized Code or Commands'
                    }
                ],
                'detection_methods': [
                    {
                        'method': 'Automated Static Analysis',
                        'description': 'This weakness can often be detected using automated static analysis tools.'
                    }
                ],
                'potential_mitigations': [
                    {
                        'phase': 'Implementation',
                        'strategy': 'Input Validation',
                        'description': 'Assume all input is malicious. Use an "accept known good" input validation strategy.'
                    }
                ],
                'related_attack_patterns': ['CAPEC-63', 'CAPEC-64'],
                'references': [
                    {
                        'title': 'OWASP Top Ten 2017 Category A7 - Cross-Site Scripting (XSS)',
                        'url': 'https://owasp.org/www-project-top-ten/2017/A7_2017-Cross-Site_Scripting_(XSS)'
                    }
                ]
            }
        ]
    
    def normalize_data(self, raw_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Normalize CWE data to Magellan format
        
        Args:
            raw_data: Raw CWE records
            
        Returns:
            Normalized records
        """
        normalized = []
        
        for cwe in raw_data:
            try:
                # Extract basic CWE information
                cwe_id = cwe.get('id', '')
                name = cwe.get('name', '')
                description = cwe.get('description', '')
                
                # Extract references
                references = []
                for ref in cwe.get('references', []):
                    references.append({
                        'title': ref.get('title', ''),
                        'url': ref.get('url', ''),
                        'type': 'reference'
                    })
                
                # Extract related attack patterns
                attack_patterns = cwe.get('related_attack_patterns', [])
                
                # Extract mitigation strategies
                mitigations = []
                for mitigation in cwe.get('potential_mitigations', []):
                    mitigations.append({
                        'phase': mitigation.get('phase', ''),
                        'strategy': mitigation.get('strategy', ''),
                        'description': mitigation.get('description', '')
                    })
                
                # Extract common consequences
                consequences = []
                for consequence in cwe.get('common_consequences', []):
                    consequences.append({
                        'scope': consequence.get('scope', []),
                        'impact': consequence.get('impact', '')
                    })
                
                normalized_record = {
                    'source': 'cwe',
                    'external_id': cwe_id,
                    'title': name,
                    'description': description,
                    'severity': 'medium',  # CWE doesn't have inherent severity
                    'cvss_score': None,
                    'cvss_vector': None,
                    'related_cves': [],  # CWE doesn't directly relate to CVEs
                    'related_cwes': [],  # Could be populated with related CWE IDs
                    'attack_techniques': attack_patterns,
                    'published_date': None,  # CWE doesn't have publication dates
                    'last_modified': None,
                    'references': references,
                    'source_metadata': {
                        'cwe_id': cwe_id,
                        'abstraction': cwe.get('abstraction', ''),
                        'status': cwe.get('status', ''),
                        'weakness_ordinalities': cwe.get('weakness_ordinalities', []),
                        'applicable_platforms': cwe.get('applicable_platforms', []),
                        'background_details': cwe.get('background_details', ''),
                        'mitigations': mitigations,
                        'consequences': consequences,
                        'detection_methods': cwe.get('detection_methods', [])
                    }
                }
                
                normalized.append(normalized_record)
                
            except Exception as e:
                self.logger.error(f"Error normalizing CWE {cwe.get('id', 'unknown')}: {e}")
                continue
        
        return normalized
    
    def get_source_version(self) -> str:
        """
        Get the current version of CWE data
        
        Returns:
            CWE version string
        """
        return "4.12"  # Current CWE version