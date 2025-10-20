"""
NIST Cybersecurity Framework (CSF) Adapter

Fetches cybersecurity framework data from NIST CSF.
The framework provides a comprehensive approach to cybersecurity risk management.
"""

import requests
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime
from .base import BaseDatasetAdapter

logger = logging.getLogger(__name__)


class NISTCSFAdapter(BaseDatasetAdapter):
    """
    Adapter for NIST Cybersecurity Framework (CSF)
    
    Fetches cybersecurity framework functions, categories, and subcategories
    """
    
    def __init__(self):
        super().__init__(
            source_name='nist_csf',
            api_endpoint='https://www.nist.gov/cyberframework',
            rate_limit_per_minute=60
        )
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Project-Magellan/1.0 (Open Dataset Integration)'
        })
    
    def fetch_data(self, since: Optional[datetime] = None, batch_size: int = 1000) -> List[Dict[str, Any]]:
        """
        Fetch NIST CSF data
        
        Args:
            since: Not used for NIST CSF (static framework)
            batch_size: Not used for NIST CSF (static framework)
            
        Returns:
            List of NIST CSF records
        """
        try:
            self.logger.info("Fetching NIST Cybersecurity Framework data")
            
            # NIST CSF data is typically static, so we'll use predefined data
            nist_csf_data = self._get_nist_csf_data()
            
            self.logger.info(f"Fetched {len(nist_csf_data)} NIST CSF records")
            return nist_csf_data
            
        except Exception as e:
            self.logger.error(f"Error fetching NIST CSF data: {e}")
            return []
    
    def _get_nist_csf_data(self) -> List[Dict[str, Any]]:
        """
        Get NIST Cybersecurity Framework data - Core functions and categories
        """
        return [
            {
                'id': 'ID.AM',
                'name': 'Asset Management',
                'description': 'The data, personnel, devices, systems, and facilities that enable the organization to achieve business purposes are identified and managed consistent with their relative importance to business objectives and the organization\'s risk strategy.',
                'function': 'Identify',
                'category': 'Asset Management',
                'subcategory': 'ID.AM-1',
                'title': 'Physical devices and systems within the organization are inventoried',
                'implementation_tiers': ['Partial', 'Risk Informed', 'Repeatable', 'Adaptive'],
                'informative_references': [
                    'COBIT 5 BAI09.01, BAI09.02',
                    'ISA 62443-2-1:2009 4.2.3.4',
                    'ISO/IEC 27001:2013 A.8.1.1, A.8.1.2',
                    'NIST SP 800-53 Rev. 4 CM-8, PM-5'
                ],
                'references': [
                    {
                        'title': 'NIST Cybersecurity Framework - ID.AM-1',
                        'url': 'https://www.nist.gov/cyberframework/framework'
                    }
                ]
            },
            {
                'id': 'ID.AM-2',
                'name': 'Software platforms and applications within the organization are inventoried',
                'description': 'The organization maintains an inventory of software platforms and applications to understand the software landscape and manage security risks.',
                'function': 'Identify',
                'category': 'Asset Management',
                'subcategory': 'ID.AM-2',
                'title': 'Software platforms and applications within the organization are inventoried',
                'implementation_tiers': ['Partial', 'Risk Informed', 'Repeatable', 'Adaptive'],
                'informative_references': [
                    'COBIT 5 BAI09.01, BAI09.02',
                    'ISA 62443-2-1:2009 4.2.3.4',
                    'ISO/IEC 27001:2013 A.8.1.1, A.8.1.2',
                    'NIST SP 800-53 Rev. 4 CM-8, PM-5'
                ],
                'references': [
                    {
                        'title': 'NIST Cybersecurity Framework - ID.AM-2',
                        'url': 'https://www.nist.gov/cyberframework/framework'
                    }
                ]
            },
            {
                'id': 'PR.AC-1',
                'name': 'Identities and credentials are issued, managed, verified, revoked, and audited for authorized devices, users and processes',
                'description': 'The organization manages identities and credentials for authorized devices, users, and processes to ensure proper access control.',
                'function': 'Protect',
                'category': 'Access Control',
                'subcategory': 'PR.AC-1',
                'title': 'Identities and credentials are issued, managed, verified, revoked, and audited for authorized devices, users and processes',
                'implementation_tiers': ['Partial', 'Risk Informed', 'Repeatable', 'Adaptive'],
                'informative_references': [
                    'COBIT 5 DSS05.02, DSS06.03',
                    'ISA 62443-2-1:2009 4.3.2.3.2, 4.3.2.3.3',
                    'ISO/IEC 27001:2013 A.9.1.1, A.9.1.2, A.9.2.1, A.9.2.2, A.9.2.4, A.9.3.1, A.9.4.2, A.9.4.3',
                    'NIST SP 800-53 Rev. 4 AC-1, AC-2, IA-1, IA-2, IA-3, IA-4, IA-5, IA-6, IA-7, IA-8, IA-9, IA-10, IA-11'
                ],
                'references': [
                    {
                        'title': 'NIST Cybersecurity Framework - PR.AC-1',
                        'url': 'https://www.nist.gov/cyberframework/framework'
                    }
                ]
            },
            {
                'id': 'PR.AC-2',
                'name': 'Physical access to assets is managed and protected',
                'description': 'The organization manages and protects physical access to assets to prevent unauthorized access.',
                'function': 'Protect',
                'category': 'Access Control',
                'subcategory': 'PR.AC-2',
                'title': 'Physical access to assets is managed and protected',
                'implementation_tiers': ['Partial', 'Risk Informed', 'Repeatable', 'Adaptive'],
                'informative_references': [
                    'COBIT 5 DSS01.04, DSS05.05',
                    'ISA 62443-2-1:2009 4.3.2.3.2, 4.3.2.3.3',
                    'ISO/IEC 27001:2013 A.9.1.1, A.9.1.2, A.9.2.1, A.9.2.2, A.9.2.4, A.9.3.1, A.9.4.2, A.9.4.3',
                    'NIST SP 800-53 Rev. 4 AC-1, AC-2, IA-1, IA-2, IA-3, IA-4, IA-5, IA-6, IA-7, IA-8, IA-9, IA-10, IA-11'
                ],
                'references': [
                    {
                        'title': 'NIST Cybersecurity Framework - PR.AC-2',
                        'url': 'https://www.nist.gov/cyberframework/framework'
                    }
                ]
            },
            {
                'id': 'DE.AE-1',
                'name': 'A baseline of network operations and expected data flows for users and systems is established and managed',
                'description': 'The organization establishes and manages a baseline of network operations and expected data flows to detect anomalies.',
                'function': 'Detect',
                'category': 'Anomalies and Events',
                'subcategory': 'DE.AE-1',
                'title': 'A baseline of network operations and expected data flows for users and systems is established and managed',
                'implementation_tiers': ['Partial', 'Risk Informed', 'Repeatable', 'Adaptive'],
                'informative_references': [
                    'COBIT 5 DSS03.01',
                    'ISA 62443-2-1:2009 4.4.3.3',
                    'ISO/IEC 27001:2013 A.12.1.1',
                    'NIST SP 800-53 Rev. 4 AC-4, CA-3, CA-9, CM-2, SC-7'
                ],
                'references': [
                    {
                        'title': 'NIST Cybersecurity Framework - DE.AE-1',
                        'url': 'https://www.nist.gov/cyberframework/framework'
                    }
                ]
            },
            {
                'id': 'RS.RP-1',
                'name': 'Response plan is executed during or after a cybersecurity incident',
                'description': 'The organization executes its response plan during or after a cybersecurity incident to contain and mitigate the impact.',
                'function': 'Respond',
                'category': 'Response Planning',
                'subcategory': 'RS.RP-1',
                'title': 'Response plan is executed during or after a cybersecurity incident',
                'implementation_tiers': ['Partial', 'Risk Informed', 'Repeatable', 'Adaptive'],
                'informative_references': [
                    'COBIT 5 DSS02.05',
                    'ISA 62443-2-1:2009 4.4.3.1',
                    'ISO/IEC 27001:2013 A.16.1.5',
                    'NIST SP 800-53 Rev. 4 CP-2, CP-10, IR-4, IR-8'
                ],
                'references': [
                    {
                        'title': 'NIST Cybersecurity Framework - RS.RP-1',
                        'url': 'https://www.nist.gov/cyberframework/framework'
                    }
                ]
            },
            {
                'id': 'RC.RP-1',
                'name': 'Recovery plan is executed during or after a cybersecurity incident',
                'description': 'The organization executes its recovery plan during or after a cybersecurity incident to restore operations.',
                'function': 'Recover',
                'category': 'Recovery Planning',
                'subcategory': 'RC.RP-1',
                'title': 'Recovery plan is executed during or after a cybersecurity incident',
                'implementation_tiers': ['Partial', 'Risk Informed', 'Repeatable', 'Adaptive'],
                'informative_references': [
                    'COBIT 5 DSS02.05',
                    'ISA 62443-2-1:2009 4.4.3.1',
                    'ISO/IEC 27001:2013 A.16.1.5',
                    'NIST SP 800-53 Rev. 4 CP-2, CP-10, IR-4, IR-8'
                ],
                'references': [
                    {
                        'title': 'NIST Cybersecurity Framework - RC.RP-1',
                        'url': 'https://www.nist.gov/cyberframework/framework'
                    }
                ]
            }
        ]
    
    def normalize_data(self, raw_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Normalize NIST CSF data to Magellan format
        
        Args:
            raw_data: Raw NIST CSF records
            
        Returns:
            Normalized records
        """
        normalized = []
        
        for nist_csf in raw_data:
            try:
                # Extract basic NIST CSF information
                control_id = nist_csf.get('id', '')
                title = nist_csf.get('title', nist_csf.get('name', ''))
                description = nist_csf.get('description', '')
                
                # Extract references
                references = []
                for ref in nist_csf.get('references', []):
                    references.append({
                        'title': ref.get('title', ''),
                        'url': ref.get('url', ''),
                        'type': 'reference'
                    })
                
                normalized_record = {
                    'source': 'nist_csf',
                    'external_id': control_id,
                    'title': title,
                    'description': description,
                    'severity': 'medium',  # NIST CSF controls don't have inherent severity
                    'cvss_score': None,
                    'cvss_vector': None,
                    'related_cves': [],
                    'related_cwes': [],
                    'attack_techniques': [],
                    'published_date': None,
                    'last_modified': None,
                    'references': references,
                    'source_metadata': {
                        'nist_csf_id': control_id,
                        'function': nist_csf.get('function', ''),
                        'category': nist_csf.get('category', ''),
                        'subcategory': nist_csf.get('subcategory', ''),
                        'implementation_tiers': nist_csf.get('implementation_tiers', []),
                        'informative_references': nist_csf.get('informative_references', []),
                        'framework_version': '1.1'
                    }
                }
                
                normalized.append(normalized_record)
                
            except Exception as e:
                self.logger.error(f"Error normalizing NIST CSF {nist_csf.get('id', 'unknown')}: {e}")
                continue
        
        return normalized
    
    def get_source_version(self) -> str:
        """
        Get the current version of NIST CSF data
        
        Returns:
            NIST CSF version string
        """
        return "1.1"  # Current NIST CSF version
