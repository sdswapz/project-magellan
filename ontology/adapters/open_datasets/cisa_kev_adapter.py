"""
CISA Known Exploited Vulnerabilities (KEV) Adapter

Fetches actively exploited vulnerabilities from CISA's KEV catalog.
These are vulnerabilities that are actively being exploited in the wild
and require immediate attention.
"""

import requests
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime
from .base import BaseDatasetAdapter

logger = logging.getLogger(__name__)


class CISAKEVAdapter(BaseDatasetAdapter):
    """
    Adapter for CISA Known Exploited Vulnerabilities (KEV) catalog
    
    Fetches actively exploited vulnerabilities that require immediate attention
    """
    
    def __init__(self):
        super().__init__(
            source_name='cisa_kev',
            api_endpoint='https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
            rate_limit_per_minute=60
        )
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Project-Magellan/1.0 (Open Dataset Integration)'
        })
    
    def fetch_data(self, since: Optional[datetime] = None, batch_size: int = 1000) -> List[Dict[str, Any]]:
        """
        Fetch CISA KEV data
        
        Args:
            since: Not used for KEV (always fetch all)
            batch_size: Not used for KEV (always fetch all)
            
        Returns:
            List of CISA KEV records
        """
        try:
            self.logger.info("Fetching CISA Known Exploited Vulnerabilities data")
            
            response = self.session.get(self.api_endpoint, timeout=30)
            response.raise_for_status()
            
            data = response.json()
            vulnerabilities = data.get('vulnerabilities', [])
            
            self.logger.info(f"Fetched {len(vulnerabilities)} CISA KEV records")
            return vulnerabilities
            
        except Exception as e:
            self.logger.error(f"Error fetching CISA KEV data: {e}")
            return []
    
    def normalize_data(self, raw_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Normalize CISA KEV data to Magellan format
        
        Args:
            raw_data: Raw CISA KEV records
            
        Returns:
            Normalized records
        """
        normalized = []
        
        for kev in raw_data:
            try:
                # Extract basic KEV information
                cve_id = kev.get('cveID', '')
                vendor = kev.get('vendorProject', '')
                product = kev.get('product', '')
                vulnerability_name = kev.get('vulnerabilityName', '')
                date_added = kev.get('dateAdded', '')
                required_action = kev.get('requiredAction', '')
                due_date = kev.get('dueDate', '')
                notes = kev.get('notes', '')
                
                # Parse dates
                published_date = None
                if date_added:
                    try:
                        published_date = datetime.strptime(date_added, '%Y-%m-%d')
                    except ValueError:
                        pass
                
                # Create title from vendor, product, and vulnerability name
                title = f"{vendor} {product}: {vulnerability_name}".strip()
                
                # Create description
                description = f"Known Exploited Vulnerability in {vendor} {product}. "
                if notes:
                    description += f"Notes: {notes}. "
                description += f"Required Action: {required_action}"
                
                normalized_record = {
                    'source': 'cisa_kev',
                    'external_id': cve_id,
                    'title': title,
                    'description': description,
                    'severity': 'critical',  # All KEV vulnerabilities are critical
                    'cvss_score': None,  # KEV doesn't provide CVSS scores
                    'cvss_vector': None,
                    'related_cves': [cve_id] if cve_id else [],
                    'related_cwes': [],
                    'attack_techniques': [],
                    'published_date': published_date,
                    'last_modified': None,
                    'references': [
                        {
                            'title': 'CISA Known Exploited Vulnerabilities Catalog',
                            'url': 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
                            'type': 'reference'
                        }
                    ],
                    'source_metadata': {
                        'cisa_kev_id': cve_id,
                        'vendor_project': vendor,
                        'product': product,
                        'vulnerability_name': vulnerability_name,
                        'date_added': date_added,
                        'required_action': required_action,
                        'due_date': due_date,
                        'notes': notes,
                        'exploitation_status': 'active',
                        'priority': 'immediate'
                    }
                }
                
                normalized.append(normalized_record)
                
            except Exception as e:
                self.logger.error(f"Error normalizing CISA KEV {kev.get('cveID', 'unknown')}: {e}")
                continue
        
        return normalized
    
    def get_source_version(self) -> str:
        """
        Get the current version of CISA KEV data
        
        Returns:
            CISA KEV version string
        """
        return "2024.1"  # Current CISA KEV version
