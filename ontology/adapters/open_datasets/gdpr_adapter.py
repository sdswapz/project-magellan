"""
GDPR (General Data Protection Regulation) Adapter

Fetches GDPR requirements and compliance data.
GDPR is the EU's data protection and privacy regulation.
"""

import requests
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime
from .base import BaseDatasetAdapter

logger = logging.getLogger(__name__)


class GDPRAdapter(BaseDatasetAdapter):
    """
    Adapter for GDPR (General Data Protection Regulation)
    
    Fetches GDPR requirements and compliance data
    """
    
    def __init__(self):
        super().__init__(
            source_name='gdpr',
            api_endpoint='https://gdpr-info.eu/',
            rate_limit_per_minute=60
        )
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Project-Magellan/1.0 (Open Dataset Integration)'
        })
    
    def fetch_data(self, since: Optional[datetime] = None, batch_size: int = 1000) -> List[Dict[str, Any]]:
        """
        Fetch GDPR data
        
        Args:
            since: Not used for GDPR (static regulation)
            batch_size: Not used for GDPR (static regulation)
            
        Returns:
            List of GDPR records
        """
        try:
            self.logger.info("Fetching GDPR requirements data")
            
            # GDPR data is typically static, so we'll use predefined data
            gdpr_data = self._get_gdpr_data()
            
            self.logger.info(f"Fetched {len(gdpr_data)} GDPR records")
            return gdpr_data
            
        except Exception as e:
            self.logger.error(f"Error fetching GDPR data: {e}")
            return []
    
    def _get_gdpr_data(self) -> List[Dict[str, Any]]:
        """
        Get GDPR requirements data - Key articles and requirements
        """
        return [
            {
                'id': 'GDPR-Art-5',
                'name': 'Principles relating to processing of personal data',
                'description': 'Personal data shall be processed lawfully, fairly and in a transparent manner in relation to the data subject.',
                'article': 'Article 5',
                'category': 'Data Processing Principles',
                'requirements': [
                    'Lawfulness, fairness and transparency',
                    'Purpose limitation',
                    'Data minimisation',
                    'Accuracy',
                    'Storage limitation',
                    'Integrity and confidentiality (security)',
                    'Accountability'
                ],
                'compliance_measures': [
                    'Implement data protection by design and by default',
                    'Conduct data protection impact assessments',
                    'Maintain records of processing activities',
                    'Appoint a data protection officer where required'
                ],
                'penalties': 'Up to €20 million or 4% of annual global turnover, whichever is higher',
                'references': [
                    {
                        'title': 'GDPR Article 5: Principles relating to processing of personal data',
                        'url': 'https://gdpr-info.eu/art-5-gdpr/'
                    }
                ]
            },
            {
                'id': 'GDPR-Art-6',
                'name': 'Lawfulness of processing',
                'description': 'Processing shall be lawful only if and to the extent that at least one of the legal bases applies.',
                'article': 'Article 6',
                'category': 'Legal Basis',
                'requirements': [
                    'Consent of the data subject',
                    'Contract performance',
                    'Legal obligation',
                    'Vital interests protection',
                    'Public task performance',
                    'Legitimate interests'
                ],
                'compliance_measures': [
                    'Document the legal basis for each processing activity',
                    'Obtain explicit consent where required',
                    'Implement consent management systems',
                    'Regularly review and update legal bases'
                ],
                'penalties': 'Up to €20 million or 4% of annual global turnover, whichever is higher',
                'references': [
                    {
                        'title': 'GDPR Article 6: Lawfulness of processing',
                        'url': 'https://gdpr-info.eu/art-6-gdpr/'
                    }
                ]
            },
            {
                'id': 'GDPR-Art-7',
                'name': 'Conditions for consent',
                'description': 'Where processing is based on consent, the controller shall be able to demonstrate that the data subject has consented to processing of his or her personal data.',
                'article': 'Article 7',
                'category': 'Consent Management',
                'requirements': [
                    'Consent must be freely given',
                    'Consent must be specific and informed',
                    'Consent must be unambiguous',
                    'Consent must be given by a clear affirmative action',
                    'Consent must be as easy to withdraw as to give'
                ],
                'compliance_measures': [
                    'Implement granular consent mechanisms',
                    'Provide clear and plain language consent requests',
                    'Enable easy consent withdrawal',
                    'Maintain consent records',
                    'Implement consent management platforms'
                ],
                'penalties': 'Up to €20 million or 4% of annual global turnover, whichever is higher',
                'references': [
                    {
                        'title': 'GDPR Article 7: Conditions for consent',
                        'url': 'https://gdpr-info.eu/art-7-gdpr/'
                    }
                ]
            },
            {
                'id': 'GDPR-Art-25',
                'name': 'Data protection by design and by default',
                'description': 'The controller shall implement appropriate technical and organisational measures to ensure data protection by design and by default.',
                'article': 'Article 25',
                'category': 'Data Protection by Design',
                'requirements': [
                    'Implement data protection principles in system design',
                    'Minimise personal data processing',
                    'Implement privacy-enhancing technologies',
                    'Ensure data protection by default',
                    'Conduct data protection impact assessments'
                ],
                'compliance_measures': [
                    'Implement privacy by design principles',
                    'Use data minimisation techniques',
                    'Implement pseudonymisation and anonymisation',
                    'Conduct regular privacy impact assessments',
                    'Implement privacy-enhancing technologies'
                ],
                'penalties': 'Up to €20 million or 4% of annual global turnover, whichever is higher',
                'references': [
                    {
                        'title': 'GDPR Article 25: Data protection by design and by default',
                        'url': 'https://gdpr-info.eu/art-25-gdpr/'
                    }
                ]
            },
            {
                'id': 'GDPR-Art-32',
                'name': 'Security of processing',
                'description': 'The controller and the processor shall implement appropriate technical and organisational measures to ensure a level of security appropriate to the risk.',
                'article': 'Article 32',
                'category': 'Data Security',
                'requirements': [
                    'Pseudonymisation and encryption of personal data',
                    'Ensure ongoing confidentiality, integrity, availability and resilience',
                    'Restore availability and access to personal data in a timely manner',
                    'Regular testing, assessing and evaluating security measures'
                ],
                'compliance_measures': [
                    'Implement encryption for data at rest and in transit',
                    'Implement access controls and authentication',
                    'Conduct regular security assessments',
                    'Implement incident response procedures',
                    'Maintain security documentation'
                ],
                'penalties': 'Up to €20 million or 4% of annual global turnover, whichever is higher',
                'references': [
                    {
                        'title': 'GDPR Article 32: Security of processing',
                        'url': 'https://gdpr-info.eu/art-32-gdpr/'
                    }
                ]
            },
            {
                'id': 'GDPR-Art-33',
                'name': 'Notification of a personal data breach to the supervisory authority',
                'description': 'In the case of a personal data breach, the controller shall without undue delay and, where feasible, not later than 72 hours after having become aware of it, notify the personal data breach to the supervisory authority.',
                'article': 'Article 33',
                'category': 'Breach Notification',
                'requirements': [
                    'Notify supervisory authority within 72 hours',
                    'Provide detailed information about the breach',
                    'Document all breaches',
                    'Assess risk to individuals',
                    'Implement breach response procedures'
                ],
                'compliance_measures': [
                    'Implement breach detection and monitoring',
                    'Develop breach response procedures',
                    'Train staff on breach notification requirements',
                    'Maintain breach notification templates',
                    'Conduct breach response exercises'
                ],
                'penalties': 'Up to €20 million or 4% of annual global turnover, whichever is higher',
                'references': [
                    {
                        'title': 'GDPR Article 33: Notification of a personal data breach',
                        'url': 'https://gdpr-info.eu/art-33-gdpr/'
                    }
                ]
            },
            {
                'id': 'GDPR-Art-35',
                'name': 'Data protection impact assessment',
                'description': 'Where a type of processing is likely to result in a high risk to the rights and freedoms of natural persons, the controller shall carry out a data protection impact assessment.',
                'article': 'Article 35',
                'category': 'Data Protection Impact Assessment',
                'requirements': [
                    'Assess necessity and proportionality of processing',
                    'Assess risks to individuals',
                    'Identify measures to address risks',
                    'Consult with data protection officer',
                    'Consult with supervisory authority where required'
                ],
                'compliance_measures': [
                    'Develop DPIA procedures and templates',
                    'Train staff on DPIA requirements',
                    'Implement risk assessment methodologies',
                    'Maintain DPIA records',
                    'Regularly review and update DPIAs'
                ],
                'penalties': 'Up to €20 million or 4% of annual global turnover, whichever is higher',
                'references': [
                    {
                        'title': 'GDPR Article 35: Data protection impact assessment',
                        'url': 'https://gdpr-info.eu/art-35-gdpr/'
                    }
                ]
            },
            {
                'id': 'GDPR-Art-37',
                'name': 'Designation of the data protection officer',
                'description': 'The controller and the processor shall designate a data protection officer in certain circumstances.',
                'article': 'Article 37',
                'category': 'Data Protection Officer',
                'requirements': [
                    'Designate DPO where required by law',
                    'Ensure DPO independence',
                    'Provide necessary resources to DPO',
                    'Ensure DPO expertise and professional qualities',
                    'Protect DPO from dismissal or penalty'
                ],
                'compliance_measures': [
                    'Assess whether DPO designation is required',
                    'Appoint qualified DPO where required',
                    'Ensure DPO independence and resources',
                    'Implement DPO reporting procedures',
                    'Protect DPO from conflicts of interest'
                ],
                'penalties': 'Up to €20 million or 4% of annual global turnover, whichever is higher',
                'references': [
                    {
                        'title': 'GDPR Article 37: Designation of the data protection officer',
                        'url': 'https://gdpr-info.eu/art-37-gdpr/'
                    }
                ]
            }
        ]
    
    def normalize_data(self, raw_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Normalize GDPR data to Magellan format
        
        Args:
            raw_data: Raw GDPR records
            
        Returns:
            Normalized records
        """
        normalized = []
        
        for gdpr in raw_data:
            try:
                # Extract basic GDPR information
                requirement_id = gdpr.get('id', '')
                title = gdpr.get('name', '')
                description = gdpr.get('description', '')
                
                # Extract references
                references = []
                for ref in gdpr.get('references', []):
                    references.append({
                        'title': ref.get('title', ''),
                        'url': ref.get('url', ''),
                        'type': 'reference'
                    })
                
                normalized_record = {
                    'source': 'gdpr',
                    'external_id': requirement_id,
                    'title': title,
                    'description': description,
                    'severity': 'high',  # GDPR violations can result in significant penalties
                    'cvss_score': None,
                    'cvss_vector': None,
                    'related_cves': [],
                    'related_cwes': [],
                    'attack_techniques': [],
                    'published_date': None,
                    'last_modified': None,
                    'references': references,
                    'source_metadata': {
                        'gdpr_id': requirement_id,
                        'article': gdpr.get('article', ''),
                        'category': gdpr.get('category', ''),
                        'requirements': gdpr.get('requirements', []),
                        'compliance_measures': gdpr.get('compliance_measures', []),
                        'penalties': gdpr.get('penalties', ''),
                        'regulation_version': 'GDPR'
                    }
                }
                
                normalized.append(normalized_record)
                
            except Exception as e:
                self.logger.error(f"Error normalizing GDPR {gdpr.get('id', 'unknown')}: {e}")
                continue
        
        return normalized
    
    def get_source_version(self) -> str:
        """
        Get the current version of GDPR data
        
        Returns:
            GDPR version string
        """
        return "GDPR"  # GDPR is the current version
