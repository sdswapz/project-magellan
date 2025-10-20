"""
PCI DSS (Payment Card Industry Data Security Standard) Adapter

Fetches PCI DSS requirements and compliance data.
PCI DSS is a set of security standards designed to ensure that all companies that accept, process, store or transmit credit card information maintain a secure environment.
"""

import requests
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime
from .base import BaseDatasetAdapter

logger = logging.getLogger(__name__)


class PCIDSSAdapter(BaseDatasetAdapter):
    """
    Adapter for PCI DSS (Payment Card Industry Data Security Standard)
    
    Fetches PCI DSS requirements and compliance data
    """
    
    def __init__(self):
        super().__init__(
            source_name='pci_dss',
            api_endpoint='https://www.pcisecuritystandards.org/',
            rate_limit_per_minute=60
        )
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Project-Magellan/1.0 (Open Dataset Integration)'
        })
    
    def fetch_data(self, since: Optional[datetime] = None, batch_size: int = 1000) -> List[Dict[str, Any]]:
        """
        Fetch PCI DSS data
        
        Args:
            since: Not used for PCI DSS (static standard)
            batch_size: Not used for PCI DSS (static standard)
            
        Returns:
            List of PCI DSS records
        """
        try:
            self.logger.info("Fetching PCI DSS requirements data")
            
            # PCI DSS data is typically static, so we'll use predefined data
            pci_dss_data = self._get_pci_dss_data()
            
            self.logger.info(f"Fetched {len(pci_dss_data)} PCI DSS records")
            return pci_dss_data
            
        except Exception as e:
            self.logger.error(f"Error fetching PCI DSS data: {e}")
            return []
    
    def _get_pci_dss_data(self) -> List[Dict[str, Any]]:
        """
        Get PCI DSS requirements data - Key requirements and controls
        """
        return [
            {
                'id': 'PCI-1',
                'name': 'Install and maintain a firewall configuration to protect cardholder data',
                'description': 'Firewalls are computer devices that control computer traffic allowed into and out of a company\'s network, as well as traffic into more sensitive areas within a company\'s internal network.',
                'requirement_number': 1,
                'category': 'Network Security',
                'requirements': [
                    'Establish and implement firewall and router configuration standards',
                    'Build firewall and router configurations that restrict connections between untrusted networks and any system in the cardholder data environment',
                    'Prohibit direct public access between the Internet and any system component in the cardholder data environment',
                    'Install personal firewall software on any mobile and/or employee-owned computers with direct connectivity to the Internet'
                ],
                'testing_procedures': [
                    'Examine firewall and router configuration standards and other documentation',
                    'Examine network diagrams to ensure that they are current and document all connections to the cardholder data environment',
                    'Examine firewall and router configuration files',
                    'Examine firewall and router rulesets'
                ],
                'references': [
                    {
                        'title': 'PCI DSS Requirement 1: Install and maintain a firewall configuration',
                        'url': 'https://www.pcisecuritystandards.org/document_library/'
                    }
                ]
            },
            {
                'id': 'PCI-2',
                'name': 'Do not use vendor-supplied defaults for system passwords and other security parameters',
                'description': 'Malicious individuals (external and internal to a company) often use vendor default passwords and other vendor default settings to compromise systems.',
                'requirement_number': 2,
                'category': 'System Security',
                'requirements': [
                    'Always change vendor-supplied defaults and remove or disable unnecessary default accounts before installing a system on the network',
                    'Develop configuration standards for all system components',
                    'Implement only one primary function per server to prevent functions that require different security levels from co-existing on the same server',
                    'Enable only necessary services, protocols, daemons, etc., as required for the function of the system'
                ],
                'testing_procedures': [
                    'Examine system configuration standards to verify that vendor-supplied defaults are changed',
                    'Examine a sample of system components and interview responsible personnel to verify that unnecessary default accounts are removed or disabled',
                    'Examine system configuration standards and interview responsible personnel to verify that unnecessary services, protocols, daemons, etc., are disabled'
                ],
                'references': [
                    {
                        'title': 'PCI DSS Requirement 2: Do not use vendor-supplied defaults',
                        'url': 'https://www.pcisecuritystandards.org/document_library/'
                    }
                ]
            },
            {
                'id': 'PCI-3',
                'name': 'Protect stored cardholder data',
                'description': 'Protection methods such as encryption, truncation, masking, and hashing are critical components of cardholder data protection.',
                'requirement_number': 3,
                'category': 'Data Protection',
                'requirements': [
                    'Keep cardholder data storage to a minimum by implementing data retention and disposal policies, procedures and processes',
                    'Do not store sensitive authentication data after authorization (even if encrypted)',
                    'Mask PAN when displayed (the first six and last four digits are the maximum number of digits to be displayed)',
                    'Render PAN unreadable anywhere it is stored (including on portable digital media, backup media, and in logs)'
                ],
                'testing_procedures': [
                    'Examine data retention and disposal policies, procedures and processes',
                    'Examine a sample of system components and databases to verify that the only cardholder data stored is that which is needed for business, legal, and/or regulatory purposes',
                    'Examine a sample of system components and databases to verify that sensitive authentication data is not stored after authorization'
                ],
                'references': [
                    {
                        'title': 'PCI DSS Requirement 3: Protect stored cardholder data',
                        'url': 'https://www.pcisecuritystandards.org/document_library/'
                    }
                ]
            },
            {
                'id': 'PCI-4',
                'name': 'Encrypt transmission of cardholder data across open, public networks',
                'description': 'Sensitive information must be encrypted during transmission over networks that are easy and common for a hacker to intercept, modify, and divert data while in transit.',
                'requirement_number': 4,
                'category': 'Data Transmission',
                'requirements': [
                    'Use strong cryptography and security protocols to safeguard sensitive cardholder data during transmission over open, public networks',
                    'Never send unencrypted PANs by end-user messaging technologies',
                    'Ensure that wireless networks transmitting cardholder data or connected to the cardholder data environment use industry best practices'
                ],
                'testing_procedures': [
                    'Examine system configurations and network diagrams to verify that strong cryptography is used during transmission over open, public networks',
                    'Examine system configurations and interview personnel to verify that unencrypted PANs are not sent via end-user messaging technologies',
                    'Examine system configurations and network diagrams to verify that wireless networks transmitting cardholder data or connected to the cardholder data environment use industry best practices'
                ],
                'references': [
                    {
                        'title': 'PCI DSS Requirement 4: Encrypt transmission of cardholder data',
                        'url': 'https://www.pcisecuritystandards.org/document_library/'
                    }
                ]
            },
            {
                'id': 'PCI-5',
                'name': 'Use and regularly update anti-virus software or programs',
                'description': 'Many vulnerabilities and malicious viruses enter the network via employees, e-mails, the Internet, and other sources.',
                'requirement_number': 5,
                'category': 'Malware Protection',
                'requirements': [
                    'Deploy anti-virus software on all systems commonly affected by malicious software (particularly personal computers and servers)',
                    'Ensure that all anti-virus programs are capable of detecting, removing, and protecting against all known types of malicious software',
                    'Ensure that anti-virus programs are running and cannot be disabled or altered by users, unless specifically authorized by management on a case-by-case basis for a limited time period',
                    'Ensure that anti-virus programs are kept current, perform regular scans, and generate audit logs'
                ],
                'testing_procedures': [
                    'Examine anti-virus software and configurations to verify that anti-virus software is deployed on all systems commonly affected by malicious software',
                    'Examine anti-virus software and configurations to verify that anti-virus programs are capable of detecting, removing, and protecting against all known types of malicious software',
                    'Examine anti-virus software and configurations to verify that anti-virus programs are running and cannot be disabled or altered by users'
                ],
                'references': [
                    {
                        'title': 'PCI DSS Requirement 5: Use and regularly update anti-virus software',
                        'url': 'https://www.pcisecuritystandards.org/document_library/'
                    }
                ]
            },
            {
                'id': 'PCI-6',
                'name': 'Develop and maintain secure systems and applications',
                'description': 'Security vulnerabilities in systems and applications may allow criminals to access sensitive data.',
                'requirement_number': 6,
                'category': 'Secure Development',
                'requirements': [
                    'Establish a process to identify security vulnerabilities, using reputable outside sources for security vulnerability information, and assign a risk ranking (for example, as "high," "medium," or "low") to newly discovered security vulnerabilities',
                    'Ensure that all system components and software are protected from known vulnerabilities by installing applicable vendor-supplied security patches',
                    'Develop internal and external software applications (including web-based administrative access to applications) securely',
                    'Follow secure coding guidelines for development of internal and external software applications'
                ],
                'testing_procedures': [
                    'Examine policies and procedures to verify that a process is established to identify security vulnerabilities',
                    'Examine policies and procedures to verify that all system components and software are protected from known vulnerabilities',
                    'Examine policies and procedures to verify that internal and external software applications are developed securely',
                    'Examine policies and procedures to verify that secure coding guidelines are followed'
                ],
                'references': [
                    {
                        'title': 'PCI DSS Requirement 6: Develop and maintain secure systems and applications',
                        'url': 'https://www.pcisecuritystandards.org/document_library/'
                    }
                ]
            },
            {
                'id': 'PCI-7',
                'name': 'Restrict access to cardholder data by business need to know',
                'description': 'To ensure critical data can only be accessed by authorized personnel, systems and processes must be in place to limit access based on need to know and according to job responsibilities.',
                'requirement_number': 7,
                'category': 'Access Control',
                'requirements': [
                    'Limit access to system components and cardholder data to only those individuals whose job requires such access',
                    'Establish an access control system for systems components with multiple users that restricts access based on a user\'s need to know, and is set to "deny all" unless specifically allowed',
                    'Ensure that security policies and operational procedures for restricting access to cardholder data are documented, in use, and known to all affected parties'
                ],
                'testing_procedures': [
                    'Examine system configurations and interview personnel to verify that access to system components and cardholder data is limited to only those individuals whose job requires such access',
                    'Examine system configurations and interview personnel to verify that an access control system is in place that restricts access based on a user\'s need to know',
                    'Examine security policies and operational procedures to verify that they are documented, in use, and known to all affected parties'
                ],
                'references': [
                    {
                        'title': 'PCI DSS Requirement 7: Restrict access to cardholder data',
                        'url': 'https://www.pcisecuritystandards.org/document_library/'
                    }
                ]
            },
            {
                'id': 'PCI-8',
                'name': 'Identify and authenticate access to system components',
                'description': 'Assigning a unique identification (ID) to each person with access ensures that each individual is uniquely accountable for their actions.',
                'requirement_number': 8,
                'category': 'Identity and Access Management',
                'requirements': [
                    'Assign all users a unique ID before allowing them to access system components or cardholder data',
                    'In addition to assigning a unique ID, employ at least one of the following methods to authenticate all users: password or passphrase, or two-factor authentication',
                    'Use strong cryptography to render all authentication credentials unreadable during transmission and storage on all system components',
                    'Verify user identity before modifying any authentication credential'
                ],
                'testing_procedures': [
                    'Examine system configurations and interview personnel to verify that all users are assigned a unique ID before allowing them to access system components or cardholder data',
                    'Examine system configurations and interview personnel to verify that at least one of the following methods is employed to authenticate all users: password or passphrase, or two-factor authentication',
                    'Examine system configurations and interview personnel to verify that strong cryptography is used to render all authentication credentials unreadable during transmission and storage'
                ],
                'references': [
                    {
                        'title': 'PCI DSS Requirement 8: Identify and authenticate access',
                        'url': 'https://www.pcisecuritystandards.org/document_library/'
                    }
                ]
            }
        ]
    
    def normalize_data(self, raw_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Normalize PCI DSS data to Magellan format
        
        Args:
            raw_data: Raw PCI DSS records
            
        Returns:
            Normalized records
        """
        normalized = []
        
        for pci_dss in raw_data:
            try:
                # Extract basic PCI DSS information
                requirement_id = pci_dss.get('id', '')
                title = pci_dss.get('name', '')
                description = pci_dss.get('description', '')
                
                # Extract references
                references = []
                for ref in pci_dss.get('references', []):
                    references.append({
                        'title': ref.get('title', ''),
                        'url': ref.get('url', ''),
                        'type': 'reference'
                    })
                
                normalized_record = {
                    'source': 'pci_dss',
                    'external_id': requirement_id,
                    'title': title,
                    'description': description,
                    'severity': 'high',  # PCI DSS violations can result in significant penalties
                    'cvss_score': None,
                    'cvss_vector': None,
                    'related_cves': [],
                    'related_cwes': [],
                    'attack_techniques': [],
                    'published_date': None,
                    'last_modified': None,
                    'references': references,
                    'source_metadata': {
                        'pci_dss_id': requirement_id,
                        'requirement_number': pci_dss.get('requirement_number', 0),
                        'category': pci_dss.get('category', ''),
                        'requirements': pci_dss.get('requirements', []),
                        'testing_procedures': pci_dss.get('testing_procedures', []),
                        'standard_version': '4.0'
                    }
                }
                
                normalized.append(normalized_record)
                
            except Exception as e:
                self.logger.error(f"Error normalizing PCI DSS {pci_dss.get('id', 'unknown')}: {e}")
                continue
        
        return normalized
    
    def get_source_version(self) -> str:
        """
        Get the current version of PCI DSS data
        
        Returns:
            PCI DSS version string
        """
        return "4.0"  # Current PCI DSS version
