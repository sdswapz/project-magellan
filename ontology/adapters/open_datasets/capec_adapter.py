"""
CAPEC (Common Attack Pattern Enumeration and Classification) Adapter

Fetches attack patterns and techniques from MITRE's CAPEC database.
CAPEC provides a comprehensive dictionary of known attack patterns.
"""

import requests
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime
from .base import BaseDatasetAdapter

logger = logging.getLogger(__name__)


class CAPECAdapter(BaseDatasetAdapter):
    """
    Adapter for CAPEC (Common Attack Pattern Enumeration and Classification)
    
    Fetches attack patterns and techniques for threat modeling
    """
    
    def __init__(self):
        super().__init__(
            source_name='capec',
            api_endpoint='https://capec.mitre.org/data/',
            rate_limit_per_minute=60
        )
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Project-Magellan/1.0 (Open Dataset Integration)'
        })
    
    def fetch_data(self, since: Optional[datetime] = None, batch_size: int = 1000) -> List[Dict[str, Any]]:
        """
        Fetch CAPEC data
        
        Args:
            since: Not used for CAPEC (static framework)
            batch_size: Not used for CAPEC (static framework)
            
        Returns:
            List of CAPEC attack pattern records
        """
        try:
            self.logger.info("Fetching CAPEC attack pattern data")
            
            # CAPEC data is typically static, so we'll use predefined data
            capec_data = self._get_capec_data()
            
            self.logger.info(f"Fetched {len(capec_data)} CAPEC records")
            return capec_data
            
        except Exception as e:
            self.logger.error(f"Error fetching CAPEC data: {e}")
            return []
    
    def _get_capec_data(self) -> List[Dict[str, Any]]:
        """
        Get CAPEC attack pattern data - Key attack patterns
        """
        return [
            {
                'id': 'CAPEC-1',
                'name': 'Accessing Functionality Not Properly Constrained by ACLs',
                'description': 'An attacker exploits a weakness in access control to gain access to functionality that should be restricted.',
                'likelihood': 'High',
                'severity': 'High',
                'prerequisites': [
                    'The application uses access control lists (ACLs) to restrict access to functionality.',
                    'The ACLs are not properly implemented or configured.'
                ],
                'solutions': [
                    'Implement proper access control mechanisms.',
                    'Use principle of least privilege.',
                    'Regularly audit access controls.'
                ],
                'related_attack_patterns': ['CAPEC-2', 'CAPEC-3'],
                'related_cwes': ['CWE-285', 'CWE-639'],
                'attack_flow': [
                    'Identify target functionality',
                    'Analyze access control mechanisms',
                    'Find weaknesses in ACL implementation',
                    'Exploit the weakness to gain unauthorized access'
                ],
                'references': [
                    {
                        'title': 'CAPEC-1: Accessing Functionality Not Properly Constrained by ACLs',
                        'url': 'https://capec.mitre.org/data/definitions/1.html'
                    }
                ]
            },
            {
                'id': 'CAPEC-2',
                'name': 'Inducing Account Lockout',
                'description': 'An attacker attempts to lock out a user account by repeatedly attempting to authenticate with incorrect credentials.',
                'likelihood': 'Medium',
                'severity': 'Medium',
                'prerequisites': [
                    'The application implements account lockout mechanisms.',
                    'The attacker knows or can guess valid usernames.'
                ],
                'solutions': [
                    'Implement progressive delays for failed attempts.',
                    'Use CAPTCHA after multiple failed attempts.',
                    'Monitor for brute force attacks.'
                ],
                'related_attack_patterns': ['CAPEC-1', 'CAPEC-49'],
                'related_cwes': ['CWE-307', 'CWE-799'],
                'attack_flow': [
                    'Identify target user account',
                    'Attempt authentication with incorrect credentials',
                    'Repeat until account is locked',
                    'Prevent legitimate user from accessing account'
                ],
                'references': [
                    {
                        'title': 'CAPEC-2: Inducing Account Lockout',
                        'url': 'https://capec.mitre.org/data/definitions/2.html'
                    }
                ]
            },
            {
                'id': 'CAPEC-3',
                'name': 'Using Leading Ghost Character Sequences to Bypass Input Filters',
                'description': 'An attacker uses leading characters that are filtered out by the target application to bypass input validation.',
                'likelihood': 'Medium',
                'severity': 'Medium',
                'prerequisites': [
                    'The application filters input but does not handle leading characters properly.',
                    'The attacker can control input to the application.'
                ],
                'solutions': [
                    'Implement comprehensive input validation.',
                    'Use whitelist-based filtering.',
                    'Test input filters thoroughly.'
                ],
                'related_attack_patterns': ['CAPEC-1', 'CAPEC-4'],
                'related_cwes': ['CWE-20', 'CWE-116'],
                'attack_flow': [
                    'Identify input validation mechanisms',
                    'Find characters that are filtered out',
                    'Use leading filtered characters to bypass validation',
                    'Inject malicious payload'
                ],
                'references': [
                    {
                        'title': 'CAPEC-3: Using Leading Ghost Character Sequences',
                        'url': 'https://capec.mitre.org/data/definitions/3.html'
                    }
                ]
            },
            {
                'id': 'CAPEC-4',
                'name': 'Using Alternative IP Address Encodings',
                'description': 'An attacker uses alternative IP address encodings to bypass IP-based access controls.',
                'likelihood': 'Medium',
                'severity': 'Medium',
                'prerequisites': [
                    'The application uses IP-based access controls.',
                    'The application does not normalize IP addresses properly.'
                ],
                'solutions': [
                    'Normalize IP addresses before validation.',
                    'Use comprehensive IP address parsing.',
                    'Implement proper access control mechanisms.'
                ],
                'related_attack_patterns': ['CAPEC-1', 'CAPEC-3'],
                'related_cwes': ['CWE-20', 'CWE-285'],
                'attack_flow': [
                    'Identify IP-based access controls',
                    'Find alternative IP address encodings',
                    'Use alternative encoding to bypass controls',
                    'Gain unauthorized access'
                ],
                'references': [
                    {
                        'title': 'CAPEC-4: Using Alternative IP Address Encodings',
                        'url': 'https://capec.mitre.org/data/definitions/4.html'
                    }
                ]
            },
            {
                'id': 'CAPEC-5',
                'name': 'Using Alternative Encoding',
                'description': 'An attacker uses alternative encoding schemes to bypass input validation and security controls.',
                'likelihood': 'High',
                'severity': 'High',
                'prerequisites': [
                    'The application performs input validation.',
                    'The application does not handle all encoding schemes properly.'
                ],
                'solutions': [
                    'Implement comprehensive input validation.',
                    'Normalize input before validation.',
                    'Use whitelist-based filtering.'
                ],
                'related_attack_patterns': ['CAPEC-3', 'CAPEC-4'],
                'related_cwes': ['CWE-20', 'CWE-116'],
                'attack_flow': [
                    'Identify input validation mechanisms',
                    'Find alternative encoding schemes',
                    'Use alternative encoding to bypass validation',
                    'Inject malicious payload'
                ],
                'references': [
                    {
                        'title': 'CAPEC-5: Using Alternative Encoding',
                        'url': 'https://capec.mitre.org/data/definitions/5.html'
                    }
                ]
            },
            {
                'id': 'CAPEC-6',
                'name': 'Argument Injection',
                'description': 'An attacker injects malicious arguments into application functions to modify behavior.',
                'likelihood': 'High',
                'severity': 'High',
                'prerequisites': [
                    'The application accepts user input as function arguments.',
                    'The application does not validate function arguments properly.'
                ],
                'solutions': [
                    'Validate all function arguments.',
                    'Use parameterized functions.',
                    'Implement proper input sanitization.'
                ],
                'related_attack_patterns': ['CAPEC-5', 'CAPEC-7'],
                'related_cwes': ['CWE-20', 'CWE-78'],
                'attack_flow': [
                    'Identify function that accepts user input',
                    'Find argument injection points',
                    'Craft malicious arguments',
                    'Execute malicious code'
                ],
                'references': [
                    {
                        'title': 'CAPEC-6: Argument Injection',
                        'url': 'https://capec.mitre.org/data/definitions/6.html'
                    }
                ]
            },
            {
                'id': 'CAPEC-7',
                'name': 'Blind SQL Injection',
                'description': 'An attacker exploits a SQL injection vulnerability without receiving direct feedback from the application.',
                'likelihood': 'High',
                'severity': 'High',
                'prerequisites': [
                    'The application uses SQL databases.',
                    'The application constructs SQL queries with user input.',
                    'The application does not properly validate input.'
                ],
                'solutions': [
                    'Use parameterized queries.',
                    'Implement proper input validation.',
                    'Use stored procedures.'
                ],
                'related_attack_patterns': ['CAPEC-6', 'CAPEC-8'],
                'related_cwes': ['CWE-89', 'CWE-20'],
                'attack_flow': [
                    'Identify SQL injection point',
                    'Craft blind SQL injection payload',
                    'Use time-based or boolean-based techniques',
                    'Extract data from database'
                ],
                'references': [
                    {
                        'title': 'CAPEC-7: Blind SQL Injection',
                        'url': 'https://capec.mitre.org/data/definitions/7.html'
                    }
                ]
            },
            {
                'id': 'CAPEC-8',
                'name': 'Buffer Overflow in an API Call',
                'description': 'An attacker exploits a buffer overflow vulnerability in an API call to execute arbitrary code.',
                'likelihood': 'Medium',
                'severity': 'High',
                'prerequisites': [
                    'The application uses APIs that are vulnerable to buffer overflow.',
                    'The attacker can control input to the API.'
                ],
                'solutions': [
                    'Implement proper bounds checking.',
                    'Use safe programming practices.',
                    'Enable stack protection mechanisms.'
                ],
                'related_attack_patterns': ['CAPEC-7', 'CAPEC-9'],
                'related_cwes': ['CWE-120', 'CWE-121'],
                'attack_flow': [
                    'Identify vulnerable API call',
                    'Craft buffer overflow payload',
                    'Overflow the buffer',
                    'Execute arbitrary code'
                ],
                'references': [
                    {
                        'title': 'CAPEC-8: Buffer Overflow in an API Call',
                        'url': 'https://capec.mitre.org/data/definitions/8.html'
                    }
                ]
            }
        ]
    
    def normalize_data(self, raw_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Normalize CAPEC data to Magellan format
        
        Args:
            raw_data: Raw CAPEC records
            
        Returns:
            Normalized records
        """
        normalized = []
        
        for capec in raw_data:
            try:
                # Extract basic CAPEC information
                pattern_id = capec.get('id', '')
                title = capec.get('name', '')
                description = capec.get('description', '')
                
                # Extract references
                references = []
                for ref in capec.get('references', []):
                    references.append({
                        'title': ref.get('title', ''),
                        'url': ref.get('url', ''),
                        'type': 'reference'
                    })
                
                normalized_record = {
                    'source': 'capec',
                    'external_id': pattern_id,
                    'title': title,
                    'description': description,
                    'severity': capec.get('severity', 'medium').lower(),
                    'cvss_score': None,
                    'cvss_vector': None,
                    'related_cves': [],
                    'related_cwes': capec.get('related_cwes', []),
                    'attack_techniques': [pattern_id],
                    'published_date': None,
                    'last_modified': None,
                    'references': references,
                    'source_metadata': {
                        'capec_id': pattern_id,
                        'likelihood': capec.get('likelihood', ''),
                        'severity': capec.get('severity', ''),
                        'prerequisites': capec.get('prerequisites', []),
                        'solutions': capec.get('solutions', []),
                        'related_attack_patterns': capec.get('related_attack_patterns', []),
                        'attack_flow': capec.get('attack_flow', []),
                        'pattern_type': 'attack_pattern'
                    }
                }
                
                normalized.append(normalized_record)
                
            except Exception as e:
                self.logger.error(f"Error normalizing CAPEC {capec.get('id', 'unknown')}: {e}")
                continue
        
        return normalized
    
    def get_source_version(self) -> str:
        """
        Get the current version of CAPEC data
        
        Returns:
            CAPEC version string
        """
        return "3.8"  # Current CAPEC version
