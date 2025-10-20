"""
OWASP adapter for security standards and frameworks data ingestion
"""
import requests
import time
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime
from .base import BaseDatasetAdapter

logger = logging.getLogger(__name__)


class OWASPAdapter(BaseDatasetAdapter):
    """
    Adapter for OWASP security standards and frameworks
    
    Fetches OWASP Top 10, ASVS, and other security standards
    """
    
    def __init__(self):
        super().__init__(
            source_name='owasp',
            api_endpoint='https://owasp.org',
            rate_limit_per_minute=60
        )
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Project-Magellan/1.0 (Open Dataset Integration)'
        })
    
    def fetch_data(self, since: Optional[datetime] = None, batch_size: int = 1000) -> List[Dict[str, Any]]:
        """
        Fetch OWASP security standards data
        
        Args:
            since: Not used for OWASP (static standards)
            batch_size: Not used for OWASP (static standards)
            
        Returns:
            List of OWASP security standard records
        """
        try:
            self.logger.info("Fetching OWASP security standards data")
            
            # OWASP data is typically static, so we'll use predefined data
            owasp_data = self._get_owasp_data()
            
            self.logger.info(f"Fetched {len(owasp_data)} OWASP records")
            return owasp_data
            
        except Exception as e:
            self.logger.error(f"Error fetching OWASP data: {e}")
            return []
    
    def _get_owasp_data(self) -> List[Dict[str, Any]]:
        """
        Get OWASP security standards data - Complete OWASP Top 10 2021
        """
        return [
            {
                'id': 'A01',
                'name': 'Broken Access Control',
                'description': 'Access control enforces policy such that users cannot act outside of their intended permissions. Failures typically lead to unauthorized information disclosure, modification, or destruction of all data or performing a business function outside the user\'s limits.',
                'framework': 'owasp_top10_2021',
                'category': 'Access Control',
                'priority': 'High',
                'maturity_level': 'Basic',
                'related_controls': ['A02', 'A03', 'A04'],
                'mapped_vulnerabilities': ['CWE-285', 'CWE-639', 'CWE-862'],
                'implementation_notes': 'Implement proper access control mechanisms, use principle of least privilege, and test them thoroughly.',
                'testing_procedures': 'Test for broken access control by attempting to access resources without proper authorization.',
                'references': [
                    {
                        'title': 'OWASP Top 10 2021 - A01:2021',
                        'url': 'https://owasp.org/Top10/A01_2021-Broken_Access_Control/'
                    }
                ]
            },
            {
                'id': 'A02',
                'name': 'Cryptographic Failures',
                'description': 'Previously known as "Sensitive Data Exposure", this category focuses on failures related to cryptography which often lead to exposure of sensitive data.',
                'framework': 'owasp_top10_2021',
                'category': 'Cryptographic Failures',
                'priority': 'High',
                'maturity_level': 'Basic',
                'related_controls': ['A01', 'A03', 'A05'],
                'mapped_vulnerabilities': ['CWE-327', 'CWE-319', 'CWE-326'],
                'implementation_notes': 'Use strong cryptographic algorithms, proper key management, and encrypt sensitive data at rest and in transit.',
                'testing_procedures': 'Test for weak cryptographic implementations, data exposure, and improper key management.',
                'references': [
                    {
                        'title': 'OWASP Top 10 2021 - A02:2021',
                        'url': 'https://owasp.org/Top10/A02_2021-Cryptographic_Failures/'
                    }
                ]
            },
            {
                'id': 'A03',
                'name': 'Injection',
                'description': 'Injection flaws, such as SQL, NoSQL, OS, and LDAP injection, occur when untrusted data is sent to an interpreter as part of a command or query.',
                'framework': 'owasp_top10_2021',
                'category': 'Injection',
                'priority': 'High',
                'maturity_level': 'Basic',
                'related_controls': ['A01', 'A02', 'A04'],
                'mapped_vulnerabilities': ['CWE-89', 'CWE-78', 'CWE-79'],
                'implementation_notes': 'Use parameterized queries, input validation, and output encoding to prevent injection attacks.',
                'testing_procedures': 'Test for SQL injection, NoSQL injection, OS command injection, and LDAP injection vulnerabilities.',
                'references': [
                    {
                        'title': 'OWASP Top 10 2021 - A03:2021',
                        'url': 'https://owasp.org/Top10/A03_2021-Injection/'
                    }
                ]
            },
            {
                'id': 'A04',
                'name': 'Insecure Design',
                'description': 'Insecure Design is a broad category representing different weaknesses, expressed as "missing or ineffective control design."',
                'framework': 'owasp_top10_2021',
                'category': 'Design Flaws',
                'priority': 'High',
                'maturity_level': 'Advanced',
                'related_controls': ['A01', 'A03', 'A05'],
                'mapped_vulnerabilities': ['CWE-209', 'CWE-256', 'CWE-345'],
                'implementation_notes': 'Implement secure design principles, threat modeling, and security by design practices.',
                'testing_procedures': 'Review design documents, threat models, and architecture for security flaws.',
                'references': [
                    {
                        'title': 'OWASP Top 10 2021 - A04:2021',
                        'url': 'https://owasp.org/Top10/A04_2021-Insecure_Design/'
                    }
                ]
            },
            {
                'id': 'A05',
                'name': 'Security Misconfiguration',
                'description': 'Security misconfiguration is the most commonly seen issue. This is commonly a result of insecure default configurations, incomplete or ad hoc configurations, open cloud storage, misconfigured HTTP headers, and verbose error messages containing sensitive information.',
                'framework': 'owasp_top10_2021',
                'category': 'Configuration',
                'priority': 'Medium',
                'maturity_level': 'Basic',
                'related_controls': ['A02', 'A04', 'A06'],
                'mapped_vulnerabilities': ['CWE-16', 'CWE-2', 'CWE-11'],
                'implementation_notes': 'Implement secure configuration management, disable unnecessary features, and use security headers.',
                'testing_procedures': 'Review configuration files, check for default passwords, and verify security headers.',
                'references': [
                    {
                        'title': 'OWASP Top 10 2021 - A05:2021',
                        'url': 'https://owasp.org/Top10/A05_2021-Security_Misconfiguration/'
                    }
                ]
            },
            {
                'id': 'A06',
                'name': 'Vulnerable and Outdated Components',
                'description': 'Using components with known vulnerabilities, unsupported, or out-of-date software. This includes OS, web/application server, database management systems, applications, APIs and all components, runtime environments, and libraries.',
                'framework': 'owasp_top10_2021',
                'category': 'Dependencies',
                'priority': 'Medium',
                'maturity_level': 'Basic',
                'related_controls': ['A05', 'A07', 'A08'],
                'mapped_vulnerabilities': ['CWE-1104', 'CWE-1035', 'CWE-1021'],
                'implementation_notes': 'Implement software composition analysis, vulnerability scanning, and patch management processes.',
                'testing_procedures': 'Scan for known vulnerabilities in dependencies and outdated components.',
                'references': [
                    {
                        'title': 'OWASP Top 10 2021 - A06:2021',
                        'url': 'https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/'
                    }
                ]
            },
            {
                'id': 'A07',
                'name': 'Identification and Authentication Failures',
                'description': 'Confirmation of the user\'s identity, authentication, and session management is critical to protect against authentication-related attacks.',
                'framework': 'owasp_top10_2021',
                'category': 'Authentication',
                'priority': 'High',
                'maturity_level': 'Basic',
                'related_controls': ['A01', 'A06', 'A08'],
                'mapped_vulnerabilities': ['CWE-287', 'CWE-384', 'CWE-798'],
                'implementation_notes': 'Implement strong authentication, session management, and multi-factor authentication.',
                'testing_procedures': 'Test for weak authentication, session fixation, and credential stuffing attacks.',
                'references': [
                    {
                        'title': 'OWASP Top 10 2021 - A07:2021',
                        'url': 'https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/'
                    }
                ]
            },
            {
                'id': 'A08',
                'name': 'Software and Data Integrity Failures',
                'description': 'Software and data integrity failures relate to code and infrastructure that does not protect against integrity violations.',
                'framework': 'owasp_top10_2021',
                'category': 'Integrity',
                'priority': 'Medium',
                'maturity_level': 'Advanced',
                'related_controls': ['A06', 'A07', 'A09'],
                'mapped_vulnerabilities': ['CWE-345', 'CWE-494', 'CWE-502'],
                'implementation_notes': 'Implement code signing, integrity checks, and secure update mechanisms.',
                'testing_procedures': 'Test for code integrity violations and insecure update mechanisms.',
                'references': [
                    {
                        'title': 'OWASP Top 10 2021 - A08:2021',
                        'url': 'https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/'
                    }
                ]
            },
            {
                'id': 'A09',
                'name': 'Security Logging and Monitoring Failures',
                'description': 'This category is to help detect, escalate, and respond to active breaches. Without logging and monitoring, breaches cannot be detected.',
                'framework': 'owasp_top10_2021',
                'category': 'Logging',
                'priority': 'Medium',
                'maturity_level': 'Advanced',
                'related_controls': ['A08', 'A10'],
                'mapped_vulnerabilities': ['CWE-778', 'CWE-1173', 'CWE-223'],
                'implementation_notes': 'Implement comprehensive logging, monitoring, and incident response procedures.',
                'testing_procedures': 'Test logging mechanisms and verify that security events are properly captured.',
                'references': [
                    {
                        'title': 'OWASP Top 10 2021 - A09:2021',
                        'url': 'https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/'
                    }
                ]
            },
            {
                'id': 'A10',
                'name': 'Server-Side Request Forgery (SSRF)',
                'description': 'SSRF flaws occur whenever a web application is fetching a remote resource without validating the user-supplied URL.',
                'framework': 'owasp_top10_2021',
                'category': 'Request Forgery',
                'priority': 'Medium',
                'maturity_level': 'Basic',
                'related_controls': ['A09'],
                'mapped_vulnerabilities': ['CWE-918', 'CWE-20'],
                'implementation_notes': 'Implement URL validation, network segmentation, and deny-by-default policies.',
                'testing_procedures': 'Test for SSRF vulnerabilities by attempting to access internal resources.',
                'references': [
                    {
                        'title': 'OWASP Top 10 2021 - A10:2021',
                        'url': 'https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery/'
                    }
                ]
            }
        ]
    
    def normalize_data(self, raw_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Normalize OWASP data to Magellan format
        
        Args:
            raw_data: Raw OWASP records
            
        Returns:
            Normalized records
        """
        normalized = []
        
        for owasp in raw_data:
            try:
                # Extract basic OWASP information
                control_id = owasp.get('id', '')
                title = owasp.get('name', '')
                description = owasp.get('description', '')
                
                # Extract references
                references = []
                for ref in owasp.get('references', []):
                    references.append({
                        'title': ref.get('title', ''),
                        'url': ref.get('url', ''),
                        'type': 'reference'
                    })
                
                normalized_record = {
                    'source': 'owasp',
                    'external_id': control_id,
                    'title': title,
                    'description': description,
                    'severity': 'medium',  # OWASP controls don't have inherent severity
                    'cvss_score': None,
                    'cvss_vector': None,
                    'related_cves': [],
                    'related_cwes': owasp.get('mapped_vulnerabilities', []),
                    'attack_techniques': [],
                    'published_date': None,
                    'last_modified': None,
                    'references': references,
                    'source_metadata': {
                        'owasp_id': control_id,
                        'framework': owasp.get('framework', ''),
                        'category': owasp.get('category', ''),
                        'priority': owasp.get('priority', ''),
                        'maturity_level': owasp.get('maturity_level', ''),
                        'related_controls': owasp.get('related_controls', []),
                        'implementation_notes': owasp.get('implementation_notes', ''),
                        'testing_procedures': owasp.get('testing_procedures', '')
                    }
                }
                
                normalized.append(normalized_record)
                
            except Exception as e:
                self.logger.error(f"Error normalizing OWASP {owasp.get('id', 'unknown')}: {e}")
                continue
        
        return normalized
    
    def get_source_version(self) -> str:
        """
        Get the current version of OWASP data
        
        Returns:
            OWASP version string
        """
        return "2021"  # Current OWASP Top 10 version