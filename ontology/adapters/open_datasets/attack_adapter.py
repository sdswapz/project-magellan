"""
MITRE ATT&CK adapter for attack technique data ingestion
"""
import requests
import time
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime
from .base import BaseDatasetAdapter

logger = logging.getLogger(__name__)


class ATTACKAdapter(BaseDatasetAdapter):
    """
    Adapter for MITRE ATT&CK framework data
    
    Fetches ATT&CK techniques, tactics, and procedures
    """
    
    def __init__(self):
        super().__init__(
            source_name='attack',
            api_endpoint='https://attack.mitre.org/api',
            rate_limit_per_minute=60
        )
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Project-Magellan/1.0 (Open Dataset Integration)'
        })
    
    def fetch_data(self, since: Optional[datetime] = None, batch_size: int = 1000) -> List[Dict[str, Any]]:
        """
        Fetch MITRE ATT&CK data
        
        Args:
            since: Not used for ATT&CK (static framework)
            batch_size: Not used for ATT&CK (static framework)
            
        Returns:
            List of ATT&CK technique records
        """
        try:
            self.logger.info("Fetching MITRE ATT&CK data")
            
            # ATT&CK data is typically static, so we'll use predefined data
            attack_data = self._get_attack_data()
            
            self.logger.info(f"Fetched {len(attack_data)} ATT&CK records")
            return attack_data
            
        except Exception as e:
            self.logger.error(f"Error fetching ATT&CK data: {e}")
            return []
    
    def _get_attack_data(self) -> List[Dict[str, Any]]:
        """
        Get MITRE ATT&CK technique data - Key techniques from multiple tactics
        """
        return [
            {
                'id': 'T1055',
                'name': 'Process Injection',
                'description': 'Adversaries may inject code into processes in order to evade process-based defenses as well as possibly elevate privileges.',
                'tactic': 'Defense Evasion',
                'technique_type': 'Technique',
                'platform': ['Windows', 'Linux', 'macOS'],
                'permissions_required': ['User', 'Administrator'],
                'effective_permissions': ['User', 'Administrator', 'System'],
                'data_sources': ['Process monitoring', 'API monitoring'],
                'defense_bypassed': ['Process whitelisting', 'Anti-virus'],
                'sub_techniques': ['T1055.001', 'T1055.002'],
                'mitigations': [
                    {
                        'id': 'M1040',
                        'name': 'Behavior Prevention on Endpoint',
                        'description': 'Use capabilities to prevent suspicious behavior patterns from occurring on endpoint systems.'
                    }
                ],
                'detection': [
                    {
                        'data_source': 'Process monitoring',
                        'description': 'Monitor for unusual process execution patterns that may indicate process injection.'
                    }
                ],
                'references': [
                    {
                        'title': 'MITRE ATT&CK - T1055',
                        'url': 'https://attack.mitre.org/techniques/T1055/'
                    }
                ]
            },
            {
                'id': 'T1071',
                'name': 'Application Layer Protocol',
                'description': 'Adversaries may communicate using application layer protocols to avoid detection/network filtering by blending in with existing traffic.',
                'tactic': 'Command and Control',
                'technique_type': 'Technique',
                'platform': ['Windows', 'Linux', 'macOS'],
                'permissions_required': ['User'],
                'effective_permissions': ['User'],
                'data_sources': ['Network traffic', 'Process monitoring'],
                'defense_bypassed': ['Network intrusion detection', 'Network filtering'],
                'sub_techniques': ['T1071.001', 'T1071.002', 'T1071.003'],
                'mitigations': [
                    {
                        'id': 'M1037',
                        'name': 'Filter Network Traffic',
                        'description': 'Use network appliances to filter ingress or egress traffic and perform protocol-based filtering.'
                    }
                ],
                'detection': [
                    {
                        'data_source': 'Network traffic',
                        'description': 'Monitor for unusual network traffic patterns that may indicate command and control communication.'
                    }
                ],
                'references': [
                    {
                        'title': 'MITRE ATT&CK - T1071',
                        'url': 'https://attack.mitre.org/techniques/T1071/'
                    }
                ]
            },
            {
                'id': 'T1059',
                'name': 'Command and Scripting Interpreter',
                'description': 'Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries.',
                'tactic': 'Execution',
                'technique_type': 'Technique',
                'platform': ['Windows', 'Linux', 'macOS'],
                'permissions_required': ['User'],
                'effective_permissions': ['User', 'Administrator'],
                'data_sources': ['Process monitoring', 'Command line monitoring'],
                'defense_bypassed': ['Application whitelisting', 'Script blocking'],
                'sub_techniques': ['T1059.001', 'T1059.002', 'T1059.003'],
                'mitigations': [
                    {
                        'id': 'M1038',
                        'name': 'Execution Prevention',
                        'description': 'Block execution of code on a system through application control, and/or script blocking.'
                    }
                ],
                'detection': [
                    {
                        'data_source': 'Command line monitoring',
                        'description': 'Monitor command-line arguments for suspicious activity.'
                    }
                ],
                'references': [
                    {
                        'title': 'MITRE ATT&CK - T1059',
                        'url': 'https://attack.mitre.org/techniques/T1059/'
                    }
                ]
            },
            {
                'id': 'T1083',
                'name': 'File and Directory Discovery',
                'description': 'Adversaries may enumerate files and directories or may search in specific locations of a host or network share for certain information within a file system.',
                'tactic': 'Discovery',
                'technique_type': 'Technique',
                'platform': ['Windows', 'Linux', 'macOS'],
                'permissions_required': ['User'],
                'effective_permissions': ['User'],
                'data_sources': ['File monitoring', 'Process monitoring'],
                'defense_bypassed': ['File system monitoring'],
                'sub_techniques': [],
                'mitigations': [
                    {
                        'id': 'M1047',
                        'name': 'Audit',
                        'description': 'Perform audits or scans of systems, permissions, insecure software, insecure configurations, etc. to identify potential weaknesses.'
                    }
                ],
                'detection': [
                    {
                        'data_source': 'File monitoring',
                        'description': 'Monitor for unusual file and directory access patterns.'
                    }
                ],
                'references': [
                    {
                        'title': 'MITRE ATT&CK - T1083',
                        'url': 'https://attack.mitre.org/techniques/T1083/'
                    }
                ]
            },
            {
                'id': 'T1070',
                'name': 'Indicator Removal on Host',
                'description': 'Adversaries may delete or modify artifacts generated within systems to remove evidence of their presence or hinder defenses.',
                'tactic': 'Defense Evasion',
                'technique_type': 'Technique',
                'platform': ['Windows', 'Linux', 'macOS'],
                'permissions_required': ['User', 'Administrator'],
                'effective_permissions': ['User', 'Administrator'],
                'data_sources': ['File monitoring', 'Process monitoring'],
                'defense_bypassed': ['Logging', 'Forensic analysis'],
                'sub_techniques': ['T1070.001', 'T1070.002', 'T1070.003'],
                'mitigations': [
                    {
                        'id': 'M1026',
                        'name': 'Privileged Account Management',
                        'description': 'Manage the creation, modification, use, and permissions associated with privileged accounts.'
                    }
                ],
                'detection': [
                    {
                        'data_source': 'File monitoring',
                        'description': 'Monitor for deletion of log files and other forensic artifacts.'
                    }
                ],
                'references': [
                    {
                        'title': 'MITRE ATT&CK - T1070',
                        'url': 'https://attack.mitre.org/techniques/T1070/'
                    }
                ]
            },
            {
                'id': 'T1021',
                'name': 'Remote Services',
                'description': 'Adversaries may use remote services to initially access and/or persist within a network.',
                'tactic': 'Lateral Movement',
                'technique_type': 'Technique',
                'platform': ['Windows', 'Linux', 'macOS'],
                'permissions_required': ['User', 'Administrator'],
                'effective_permissions': ['User', 'Administrator'],
                'data_sources': ['Network traffic', 'Authentication logs'],
                'defense_bypassed': ['Network segmentation', 'Access controls'],
                'sub_techniques': ['T1021.001', 'T1021.002', 'T1021.003'],
                'mitigations': [
                    {
                        'id': 'M1032',
                        'name': 'Multi-factor Authentication',
                        'description': 'Use multi-factor authentication for user and privileged accounts.'
                    }
                ],
                'detection': [
                    {
                        'data_source': 'Authentication logs',
                        'description': 'Monitor for unusual remote service authentication patterns.'
                    }
                ],
                'references': [
                    {
                        'title': 'MITRE ATT&CK - T1021',
                        'url': 'https://attack.mitre.org/techniques/T1021/'
                    }
                ]
            },
            {
                'id': 'T1003',
                'name': 'OS Credential Dumping',
                'description': 'Adversaries may attempt to dump credentials to obtain account login and credential material, normally in the form of a hash or a clear text password.',
                'tactic': 'Credential Access',
                'technique_type': 'Technique',
                'platform': ['Windows', 'Linux', 'macOS'],
                'permissions_required': ['Administrator', 'System'],
                'effective_permissions': ['Administrator', 'System'],
                'data_sources': ['Process monitoring', 'API monitoring'],
                'defense_bypassed': ['Credential protection', 'Process isolation'],
                'sub_techniques': ['T1003.001', 'T1003.002', 'T1003.003'],
                'mitigations': [
                    {
                        'id': 'M1026',
                        'name': 'Privileged Account Management',
                        'description': 'Manage the creation, modification, use, and permissions associated with privileged accounts.'
                    }
                ],
                'detection': [
                    {
                        'data_source': 'Process monitoring',
                        'description': 'Monitor for processes that can be used to dump credentials.'
                    }
                ],
                'references': [
                    {
                        'title': 'MITRE ATT&CK - T1003',
                        'url': 'https://attack.mitre.org/techniques/T1003/'
                    }
                ]
            },
            {
                'id': 'T1049',
                'name': 'System Network Connections Discovery',
                'description': 'Adversaries may attempt to get a listing of network connections to or from the compromised system they are currently accessing or from remote systems.',
                'tactic': 'Discovery',
                'technique_type': 'Technique',
                'platform': ['Windows', 'Linux', 'macOS'],
                'permissions_required': ['User'],
                'effective_permissions': ['User'],
                'data_sources': ['Process monitoring', 'Network monitoring'],
                'defense_bypassed': ['Network monitoring'],
                'sub_techniques': [],
                'mitigations': [
                    {
                        'id': 'M1030',
                        'name': 'Network Segmentation',
                        'description': 'Architect sections of the network to isolate critical systems, functions, or resources.'
                    }
                ],
                'detection': [
                    {
                        'data_source': 'Process monitoring',
                        'description': 'Monitor for processes that can be used to discover network connections.'
                    }
                ],
                'references': [
                    {
                        'title': 'MITRE ATT&CK - T1049',
                        'url': 'https://attack.mitre.org/techniques/T1049/'
                    }
                ]
            }
        ]
    
    def normalize_data(self, raw_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Normalize ATT&CK data to Magellan format
        
        Args:
            raw_data: Raw ATT&CK records
            
        Returns:
            Normalized records
        """
        normalized = []
        
        for attack in raw_data:
            try:
                # Extract basic ATT&CK information
                technique_id = attack.get('id', '')
                title = attack.get('name', '')
                description = attack.get('description', '')
                
                # Extract references
                references = []
                for ref in attack.get('references', []):
                    references.append({
                        'title': ref.get('title', ''),
                        'url': ref.get('url', ''),
                        'type': 'reference'
                    })
                
                # Extract mitigations
                mitigations = []
                for mitigation in attack.get('mitigations', []):
                    mitigations.append({
                        'id': mitigation.get('id', ''),
                        'name': mitigation.get('name', ''),
                        'description': mitigation.get('description', '')
                    })
                
                # Extract detection methods
                detection_methods = []
                for detection in attack.get('detection', []):
                    detection_methods.append({
                        'data_source': detection.get('data_source', ''),
                        'description': detection.get('description', '')
                    })
                
                normalized_record = {
                    'source': 'attack',
                    'external_id': technique_id,
                    'title': title,
                    'description': description,
                    'severity': 'high',  # ATT&CK techniques are generally high severity
                    'cvss_score': None,
                    'cvss_vector': None,
                    'related_cves': [],
                    'related_cwes': [],
                    'attack_techniques': [technique_id],
                    'published_date': None,
                    'last_modified': None,
                    'references': references,
                    'source_metadata': {
                        'attack_id': technique_id,
                        'tactic': attack.get('tactic', ''),
                        'technique_type': attack.get('technique_type', ''),
                        'platform': attack.get('platform', []),
                        'permissions_required': attack.get('permissions_required', []),
                        'effective_permissions': attack.get('effective_permissions', []),
                        'data_sources': attack.get('data_sources', []),
                        'defense_bypassed': attack.get('defense_bypassed', []),
                        'sub_techniques': attack.get('sub_techniques', []),
                        'mitigations': mitigations,
                        'detection': detection_methods
                    }
                }
                
                normalized.append(normalized_record)
                
            except Exception as e:
                self.logger.error(f"Error normalizing ATT&CK {attack.get('id', 'unknown')}: {e}")
                continue
        
        return normalized
    
    def get_source_version(self) -> str:
        """
        Get the current version of ATT&CK data
        
        Returns:
            ATT&CK version string
        """
        return "13.0"  # Current ATT&CK version