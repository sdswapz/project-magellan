"""
NVD (National Vulnerability Database) adapter for CVE data ingestion
"""
import requests
import time
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
from .base import BaseDatasetAdapter

logger = logging.getLogger(__name__)


class NVDAdapter(BaseDatasetAdapter):
    """
    Adapter for NVD CVE data
    
    Fetches CVE records from the NVD API and normalizes them for Magellan
    """
    
    def __init__(self):
        super().__init__(
            source_name='nvd',
            api_endpoint='https://services.nvd.nist.gov/rest/json/cves/2.0',
            rate_limit_per_minute=50  # NVD rate limit
        )
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Project-Magellan/1.0 (Open Dataset Integration)'
        })
    
    def fetch_data(self, since: Optional[datetime] = None, batch_size: int = 2000) -> List[Dict[str, Any]]:
        """
        Fetch CVE data from NVD API
        
        Args:
            since: Only fetch CVEs published since this date
            batch_size: Number of CVEs per request (max 2000)
            
        Returns:
            List of CVE records
        """
        all_cves = []
        start_index = 0
        
        # NVD API parameters
        params = {
            'resultsPerPage': min(batch_size, 2000),
            'startIndex': start_index
        }
        
        # Add date filter if specified
        if since:
            # NVD uses ISO 8601 format
            params['pubStartDate'] = since.strftime('%Y-%m-%dT%H:%M:%S.000')
            params['pubEndDate'] = datetime.now().strftime('%Y-%m-%dT%H:%M:%S.000')
        
        while True:
            try:
                self.logger.info(f"Fetching NVD CVEs starting at index {start_index}")
                
                response = self.session.get(self.api_endpoint, params=params)
                response.raise_for_status()
                
                data = response.json()
                vulnerabilities = data.get('vulnerabilities', [])
                
                if not vulnerabilities:
                    break
                
                # Extract CVE data
                cves = [vuln.get('cve', {}) for vuln in vulnerabilities]
                all_cves.extend(cves)
                
                self.logger.info(f"Fetched {len(cves)} CVEs (total: {len(all_cves)})")
                
                # Check if we have more data
                total_results = data.get('totalResults', 0)
                if start_index + len(cves) >= total_results:
                    break
                
                # Update for next request
                start_index += len(cves)
                params['startIndex'] = start_index
                
                # Rate limiting
                time.sleep(1.2)  # 50 requests per minute = 1.2 seconds between requests
                
            except requests.exceptions.RequestException as e:
                self.logger.error(f"Error fetching NVD data: {e}")
                break
            except Exception as e:
                self.logger.error(f"Unexpected error: {e}")
                break
        
        self.logger.info(f"Total CVEs fetched: {len(all_cves)}")
        return all_cves
    
    def normalize_data(self, raw_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Normalize NVD CVE data to Magellan format
        
        Args:
            raw_data: Raw CVE records from NVD
            
        Returns:
            Normalized records
        """
        normalized = []
        
        for cve in raw_data:
            try:
                # Extract basic CVE information
                cve_id = cve.get('id', '')
                descriptions = cve.get('descriptions', [])
                description = ''
                
                # Get English description
                for desc in descriptions:
                    if desc.get('lang') == 'en':
                        description = desc.get('value', '')
                        break
                
                if not description:
                    description = descriptions[0].get('value', '') if descriptions else ''
                
                # Extract CVSS scores
                metrics = cve.get('metrics', {})
                cvss_score = None
                cvss_vector = None
                severity = 'unknown'
                
                # Try CVSS v3.1 first, then v3.0, then v2
                for version in ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']:
                    if version in metrics:
                        cvss_data = metrics[version][0].get('cvssData', {})
                        cvss_score = cvss_data.get('baseScore')
                        cvss_vector = cvss_data.get('vectorString')
                        
                        # Map severity
                        base_severity = cvss_data.get('baseSeverity', '').lower()
                        if base_severity in ['critical', 'high', 'medium', 'low']:
                            severity = base_severity
                        break
                
                # Extract references
                references = []
                for ref in cve.get('references', []):
                    references.append({
                        'url': ref.get('url', ''),
                        'source': ref.get('source', ''),
                        'tags': ref.get('tags', [])
                    })
                
                # Extract CWE IDs
                cwe_ids = []
                for weakness in cve.get('weaknesses', []):
                    for desc in weakness.get('description', []):
                        if desc.get('lang') == 'en':
                            cwe_id = desc.get('value', '')
                            if cwe_id.startswith('CWE-'):
                                cwe_ids.append(cwe_id)
                
                # Extract configurations (affected products)
                configurations = cve.get('configurations', [])
                affected_products = []
                for config in configurations:
                    for node in config.get('nodes', []):
                        for cpe_match in node.get('cpeMatch', []):
                            if cpe_match.get('vulnerable', False):
                                cpe_name = cpe_match.get('criteria', '')
                                if cpe_name:
                                    affected_products.append(cpe_name)
                
                # Parse dates
                published_date = None
                last_modified = None
                
                if cve.get('published'):
                    try:
                        published_date = datetime.fromisoformat(cve['published'].replace('Z', '+00:00'))
                    except ValueError:
                        pass
                
                if cve.get('lastModified'):
                    try:
                        last_modified = datetime.fromisoformat(cve['lastModified'].replace('Z', '+00:00'))
                    except ValueError:
                        pass
                
                normalized_record = {
                    'source': 'cve',
                    'external_id': cve_id,
                    'title': f"CVE-{cve_id.split('-')[1] if '-' in cve_id else cve_id}",
                    'description': description,
                    'severity': severity,
                    'cvss_score': cvss_score,
                    'cvss_vector': cvss_vector,
                    'related_cves': [],  # NVD doesn't provide related CVEs directly
                    'related_cwes': cwe_ids,
                    'attack_techniques': [],  # NVD doesn't provide ATT&CK techniques
                    'published_date': published_date,
                    'last_modified': last_modified,
                    'references': references,
                    'affected_products': affected_products,
                    'source_metadata': {
                        'nvd_id': cve_id,
                        'source_identifier': cve.get('sourceIdentifier', ''),
                        'vuln_status': cve.get('vulnStatus', ''),
                        'evaluator_comment': cve.get('evaluatorComment', ''),
                        'evaluator_solution': cve.get('evaluatorSolution', ''),
                        'evaluator_impact': cve.get('evaluatorImpact', '')
                    }
                }
                
                normalized.append(normalized_record)
                
            except Exception as e:
                self.logger.error(f"Error normalizing CVE {cve.get('id', 'unknown')}: {e}")
                continue
        
        return normalized
    
    def get_source_version(self) -> str:
        """
        Get the current version of NVD data
        
        Returns:
            Current timestamp as version string
        """
        try:
            # NVD doesn't provide a version endpoint, so we use current time
            return datetime.now().isoformat()
        except Exception as e:
            self.logger.error(f"Error getting NVD version: {e}")
            return datetime.now().isoformat()