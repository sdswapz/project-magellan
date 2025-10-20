"""
CIS Controls Adapter

Fetches critical security controls from the Center for Internet Security (CIS).
The CIS Controls provide a prioritized set of actions to protect against cyber attacks.
"""

import requests
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime
from .base import BaseDatasetAdapter

logger = logging.getLogger(__name__)


class CISControlsAdapter(BaseDatasetAdapter):
    """
    Adapter for CIS Controls
    
    Fetches critical security controls for defense against cyber attacks
    """
    
    def __init__(self):
        super().__init__(
            source_name='cis_controls',
            api_endpoint='https://www.cisecurity.org/controls/',
            rate_limit_per_minute=60
        )
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Project-Magellan/1.0 (Open Dataset Integration)'
        })
    
    def fetch_data(self, since: Optional[datetime] = None, batch_size: int = 1000) -> List[Dict[str, Any]]:
        """
        Fetch CIS Controls data
        
        Args:
            since: Not used for CIS Controls (static framework)
            batch_size: Not used for CIS Controls (static framework)
            
        Returns:
            List of CIS Controls records
        """
        try:
            self.logger.info("Fetching CIS Controls data")
            
            # CIS Controls data is typically static, so we'll use predefined data
            cis_controls_data = self._get_cis_controls_data()
            
            self.logger.info(f"Fetched {len(cis_controls_data)} CIS Controls records")
            return cis_controls_data
            
        except Exception as e:
            self.logger.error(f"Error fetching CIS Controls data: {e}")
            return []
    
    def _get_cis_controls_data(self) -> List[Dict[str, Any]]:
        """
        Get CIS Controls data - Critical security controls
        """
        return [
            {
                'id': 'CIS-1',
                'name': 'Inventory and Control of Enterprise Assets',
                'description': 'Actively manage (inventory, track, and correct) all enterprise assets (end-user devices, including portable and mobile, network devices, non-computing/Internet of Things (IoT) devices, and servers) connected to the infrastructure physically, virtually, remotely, and those within cloud environments, to accurately know the totality of assets that need to be monitored and protected within the enterprise.',
                'control_number': 1,
                'safeguard_type': 'Basic',
                'implementation_groups': ['IG1', 'IG2', 'IG3'],
                'sub_controls': [
                    {
                        'id': 'CIS-1.1',
                        'name': 'Establish and Maintain Detailed Asset Inventory',
                        'description': 'Establish and maintain a detailed asset inventory of all technology assets with the potential to store or process information.'
                    },
                    {
                        'id': 'CIS-1.2',
                        'name': 'Establish and Maintain Detailed Asset Inventory',
                        'description': 'Establish and maintain a detailed asset inventory of all technology assets with the potential to store or process information.'
                    }
                ],
                'related_controls': ['CIS-2', 'CIS-3'],
                'references': [
                    {
                        'title': 'CIS Control 1: Inventory and Control of Enterprise Assets',
                        'url': 'https://www.cisecurity.org/controls/inventory-and-control-of-enterprise-assets'
                    }
                ]
            },
            {
                'id': 'CIS-2',
                'name': 'Inventory and Control of Software Assets',
                'description': 'Actively manage (inventory, track, and correct) all software on the network so that only authorized software is installed and can execute, and that unauthorized and unmanaged software is found and prevented from installation or execution.',
                'control_number': 2,
                'safeguard_type': 'Basic',
                'implementation_groups': ['IG1', 'IG2', 'IG3'],
                'sub_controls': [
                    {
                        'id': 'CIS-2.1',
                        'name': 'Establish and Maintain Detailed Software Inventory',
                        'description': 'Establish and maintain a detailed inventory of all licensed software installed on enterprise assets.'
                    },
                    {
                        'id': 'CIS-2.2',
                        'name': 'Ensure Software is Supported by Vendor',
                        'description': 'Ensure that all software is supported by a vendor who releases security patches to fix vulnerabilities.'
                    }
                ],
                'related_controls': ['CIS-1', 'CIS-3'],
                'references': [
                    {
                        'title': 'CIS Control 2: Inventory and Control of Software Assets',
                        'url': 'https://www.cisecurity.org/controls/inventory-and-control-of-software-assets'
                    }
                ]
            },
            {
                'id': 'CIS-3',
                'name': 'Data Protection',
                'description': 'Develop processes and technical controls to identify, classify, securely handle, retain, and dispose of data.',
                'control_number': 3,
                'safeguard_type': 'Basic',
                'implementation_groups': ['IG1', 'IG2', 'IG3'],
                'sub_controls': [
                    {
                        'id': 'CIS-3.1',
                        'name': 'Establish and Maintain a Data Management Process',
                        'description': 'Establish and maintain a data management process that includes data classification, handling, and disposal.'
                    },
                    {
                        'id': 'CIS-3.2',
                        'name': 'Establish and Maintain a Data Recovery Process',
                        'description': 'Establish and maintain a data recovery process that includes data backup and restoration procedures.'
                    }
                ],
                'related_controls': ['CIS-1', 'CIS-2'],
                'references': [
                    {
                        'title': 'CIS Control 3: Data Protection',
                        'url': 'https://www.cisecurity.org/controls/data-protection'
                    }
                ]
            },
            {
                'id': 'CIS-4',
                'name': 'Secure Configuration of Enterprise Assets and Software',
                'description': 'Establish and maintain the secure configuration of enterprise assets (end-user devices, network devices, non-computing/IoT devices, and servers) and software.',
                'control_number': 4,
                'safeguard_type': 'Basic',
                'implementation_groups': ['IG1', 'IG2', 'IG3'],
                'sub_controls': [
                    {
                        'id': 'CIS-4.1',
                        'name': 'Establish and Maintain a Secure Configuration Process',
                        'description': 'Establish and maintain a secure configuration process for enterprise assets and software.'
                    },
                    {
                        'id': 'CIS-4.2',
                        'name': 'Establish and Maintain a Secure Configuration Process',
                        'description': 'Establish and maintain a secure configuration process for enterprise assets and software.'
                    }
                ],
                'related_controls': ['CIS-1', 'CIS-2'],
                'references': [
                    {
                        'title': 'CIS Control 4: Secure Configuration of Enterprise Assets and Software',
                        'url': 'https://www.cisecurity.org/controls/secure-configuration-of-enterprise-assets-and-software'
                    }
                ]
            },
            {
                'id': 'CIS-5',
                'name': 'Account Management',
                'description': 'Use processes and tools to assign and manage authorization to credentials and user accounts, including administrator accounts, as well as service accounts, to enterprise assets and software.',
                'control_number': 5,
                'safeguard_type': 'Basic',
                'implementation_groups': ['IG1', 'IG2', 'IG3'],
                'sub_controls': [
                    {
                        'id': 'CIS-5.1',
                        'name': 'Establish and Maintain an Inventory of Accounts',
                        'description': 'Establish and maintain an inventory of accounts that includes user accounts, service accounts, and administrator accounts.'
                    },
                    {
                        'id': 'CIS-5.2',
                        'name': 'Use Unique Passwords',
                        'description': 'Use unique passwords for all enterprise assets and software.'
                    }
                ],
                'related_controls': ['CIS-4', 'CIS-6'],
                'references': [
                    {
                        'title': 'CIS Control 5: Account Management',
                        'url': 'https://www.cisecurity.org/controls/account-management'
                    }
                ]
            },
            {
                'id': 'CIS-6',
                'name': 'Access Control Management',
                'description': 'Use processes and tools to create, assign, manage, and revoke access credentials and privileges for user, administrator, and service accounts for enterprise assets and software.',
                'control_number': 6,
                'safeguard_type': 'Basic',
                'implementation_groups': ['IG1', 'IG2', 'IG3'],
                'sub_controls': [
                    {
                        'id': 'CIS-6.1',
                        'name': 'Establish and Maintain an Access Control Process',
                        'description': 'Establish and maintain an access control process that includes user access management and privilege management.'
                    },
                    {
                        'id': 'CIS-6.2',
                        'name': 'Establish and Maintain an Access Control Process',
                        'description': 'Establish and maintain an access control process that includes user access management and privilege management.'
                    }
                ],
                'related_controls': ['CIS-5', 'CIS-7'],
                'references': [
                    {
                        'title': 'CIS Control 6: Access Control Management',
                        'url': 'https://www.cisecurity.org/controls/access-control-management'
                    }
                ]
            },
            {
                'id': 'CIS-7',
                'name': 'Continuous Vulnerability Management',
                'description': 'Develop a plan to continuously assess and track vulnerabilities on all enterprise assets within the enterprise\'s infrastructure, in order to remediate, and minimize, the window of opportunity for attackers.',
                'control_number': 7,
                'safeguard_type': 'Basic',
                'implementation_groups': ['IG1', 'IG2', 'IG3'],
                'sub_controls': [
                    {
                        'id': 'CIS-7.1',
                        'name': 'Establish and Maintain a Vulnerability Management Process',
                        'description': 'Establish and maintain a vulnerability management process that includes vulnerability scanning and remediation.'
                    },
                    {
                        'id': 'CIS-7.2',
                        'name': 'Establish and Maintain a Vulnerability Management Process',
                        'description': 'Establish and maintain a vulnerability management process that includes vulnerability scanning and remediation.'
                    }
                ],
                'related_controls': ['CIS-6', 'CIS-8'],
                'references': [
                    {
                        'title': 'CIS Control 7: Continuous Vulnerability Management',
                        'url': 'https://www.cisecurity.org/controls/continuous-vulnerability-management'
                    }
                ]
            },
            {
                'id': 'CIS-8',
                'name': 'Audit Log Management',
                'description': 'Collect, alert, review, and retain audit logs of events that could help detect, understand, or recover from an attack.',
                'control_number': 8,
                'safeguard_type': 'Basic',
                'implementation_groups': ['IG1', 'IG2', 'IG3'],
                'sub_controls': [
                    {
                        'id': 'CIS-8.1',
                        'name': 'Establish and Maintain an Audit Log Management Process',
                        'description': 'Establish and maintain an audit log management process that includes log collection, analysis, and retention.'
                    },
                    {
                        'id': 'CIS-8.2',
                        'name': 'Establish and Maintain an Audit Log Management Process',
                        'description': 'Establish and maintain an audit log management process that includes log collection, analysis, and retention.'
                    }
                ],
                'related_controls': ['CIS-7', 'CIS-9'],
                'references': [
                    {
                        'title': 'CIS Control 8: Audit Log Management',
                        'url': 'https://www.cisecurity.org/controls/audit-log-management'
                    }
                ]
            }
        ]
    
    def normalize_data(self, raw_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Normalize CIS Controls data to Magellan format
        
        Args:
            raw_data: Raw CIS Controls records
            
        Returns:
            Normalized records
        """
        normalized = []
        
        for cis_control in raw_data:
            try:
                # Extract basic CIS Controls information
                control_id = cis_control.get('id', '')
                title = cis_control.get('name', '')
                description = cis_control.get('description', '')
                
                # Extract references
                references = []
                for ref in cis_control.get('references', []):
                    references.append({
                        'title': ref.get('title', ''),
                        'url': ref.get('url', ''),
                        'type': 'reference'
                    })
                
                normalized_record = {
                    'source': 'cis_controls',
                    'external_id': control_id,
                    'title': title,
                    'description': description,
                    'severity': 'high',  # CIS Controls are high priority
                    'cvss_score': None,
                    'cvss_vector': None,
                    'related_cves': [],
                    'related_cwes': [],
                    'attack_techniques': [],
                    'published_date': None,
                    'last_modified': None,
                    'references': references,
                    'source_metadata': {
                        'cis_control_id': control_id,
                        'control_number': cis_control.get('control_number', 0),
                        'safeguard_type': cis_control.get('safeguard_type', ''),
                        'implementation_groups': cis_control.get('implementation_groups', []),
                        'sub_controls': cis_control.get('sub_controls', []),
                        'related_controls': cis_control.get('related_controls', []),
                        'framework_version': '8'
                    }
                }
                
                normalized.append(normalized_record)
                
            except Exception as e:
                self.logger.error(f"Error normalizing CIS Control {cis_control.get('id', 'unknown')}: {e}")
                continue
        
        return normalized
    
    def get_source_version(self) -> str:
        """
        Get the current version of CIS Controls data
        
        Returns:
            CIS Controls version string
        """
        return "8"  # Current CIS Controls version
