"""
EPSS (Exploit Prediction Scoring System) Adapter

Fetches exploit prediction scores from FIRST's EPSS service.
EPSS provides ML-based exploit likelihood scores (0-1 scale) for CVEs.
"""

import requests
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime
from .base import BaseDatasetAdapter

logger = logging.getLogger(__name__)


class EPSSAdapter(BaseDatasetAdapter):
    """
    Adapter for EPSS (Exploit Prediction Scoring System)
    
    Fetches ML-based exploit likelihood scores for CVEs
    """
    
    def __init__(self):
        super().__init__(
            source_name='epss',
            api_endpoint='https://api.first.org/data/v1/epss',
            rate_limit_per_minute=60
        )
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Project-Magellan/1.0 (Open Dataset Integration)'
        })
    
    def fetch_data(self, since: Optional[datetime] = None, batch_size: int = 1000) -> List[Dict[str, Any]]:
        """
        Fetch EPSS data
        
        Args:
            since: Date to fetch data since (optional)
            batch_size: Number of records to fetch per request
            
        Returns:
            List of EPSS records
        """
        try:
            self.logger.info("Fetching EPSS exploit prediction scores")
            
            # Build query parameters
            params = {
                'limit': batch_size,
                'format': 'json'
            }
            
            # Note: EPSS API doesn't support date filtering, it returns latest data
            
            response = self.session.get(self.api_endpoint, params=params, timeout=30)
            response.raise_for_status()
            
            data = response.json()
            epss_data = data.get('data', [])
            
            self.logger.info(f"Fetched {len(epss_data)} EPSS records")
            return epss_data
            
        except Exception as e:
            self.logger.error(f"Error fetching EPSS data: {e}")
            return []
    
    def normalize_data(self, raw_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Normalize EPSS data to Magellan format
        
        Args:
            raw_data: Raw EPSS records
            
        Returns:
            Normalized records
        """
        normalized = []
        
        for epss in raw_data:
            try:
                # Extract basic EPSS information
                cve_id = epss.get('cve', '')
                epss_score_raw = epss.get('epss', '0.0')
                percentile_raw = epss.get('percentile', '0.0')
                date = epss.get('date', '')
                
                # Convert string values to float
                try:
                    epss_score = float(epss_score_raw) if epss_score_raw else 0.0
                except (ValueError, TypeError):
                    epss_score = 0.0
                
                try:
                    percentile = float(percentile_raw) if percentile_raw else 0.0
                except (ValueError, TypeError):
                    percentile = 0.0
                
                # Parse date
                published_date = None
                if date:
                    try:
                        published_date = datetime.strptime(date, '%Y-%m-%d')
                    except ValueError:
                        pass
                
                # Determine severity based on EPSS score
                if epss_score >= 0.7:
                    severity = 'critical'
                elif epss_score >= 0.4:
                    severity = 'high'
                elif epss_score >= 0.1:
                    severity = 'medium'
                else:
                    severity = 'low'
                
                # Create title and description
                title = f"EPSS Score for {cve_id}"
                description = f"Exploit Prediction Scoring System (EPSS) score for {cve_id}. "
                description += f"EPSS Score: {epss_score:.4f} ({epss_score*100:.2f}% likelihood of exploitation). "
                description += f"Percentile: {percentile:.2f} (higher percentile indicates higher exploit likelihood)."
                
                normalized_record = {
                    'source': 'epss',
                    'external_id': cve_id,
                    'title': title,
                    'description': description,
                    'severity': severity,
                    'cvss_score': epss_score,  # Use EPSS score as the primary score
                    'cvss_vector': None,
                    'related_cves': [cve_id] if cve_id else [],
                    'related_cwes': [],
                    'attack_techniques': [],
                    'published_date': published_date,
                    'last_modified': None,
                    'references': [
                        {
                            'title': 'EPSS - Exploit Prediction Scoring System',
                            'url': 'https://www.first.org/epss/',
                            'type': 'reference'
                        }
                    ],
                    'source_metadata': {
                        'epss_cve': cve_id,
                        'epss_score': epss_score,
                        'percentile': percentile,
                        'date': date,
                        'exploit_likelihood': epss_score,
                        'risk_level': severity,
                        'prediction_model': 'epss_v3',
                        'confidence': 'high' if epss_score > 0.5 else 'medium' if epss_score > 0.1 else 'low'
                    }
                }
                
                normalized.append(normalized_record)
                
            except Exception as e:
                self.logger.error(f"Error normalizing EPSS {epss.get('cve', 'unknown')}: {e}")
                continue
        
        return normalized
    
    def get_source_version(self) -> str:
        """
        Get the current version of EPSS data
        
        Returns:
            EPSS version string
        """
        return "3.0"  # Current EPSS version
