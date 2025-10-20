"""
Base adapter for open dataset ingestion
"""
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


class BaseDatasetAdapter(ABC):
    """
    Base adapter for ingesting open security datasets
    
    Subclasses implement source-specific logic for:
    - Data fetching from external APIs
    - Data normalization to Magellan format
    - Rate limiting and error handling
    """
    
    def __init__(self, source_name: str, api_endpoint: str, rate_limit_per_minute: int = 60):
        self.source_name = source_name
        self.api_endpoint = api_endpoint
        self.rate_limit_per_minute = rate_limit_per_minute
        self.logger = logging.getLogger(f"{__name__}.{source_name}")
    
    @abstractmethod
    def fetch_data(self, since: Optional[datetime] = None, batch_size: int = 1000) -> List[Dict[str, Any]]:
        """
        Fetch data from the external source
        
        Args:
            since: Only fetch records modified since this timestamp
            batch_size: Number of records to fetch per request
            
        Returns:
            List of raw records from the source
        """
        pass
    
    @abstractmethod
    def normalize_data(self, raw_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Normalize raw data to Magellan format
        
        Args:
            raw_data: Raw records from the source
            
        Returns:
            List of normalized records ready for Magellan ingestion
        """
        pass
    
    @abstractmethod
    def get_source_version(self) -> str:
        """
        Get the current version/timestamp of the source data
        
        Returns:
            Version string or timestamp
        """
        pass
    
    def validate_data(self, normalized_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Validate normalized data before ingestion
        
        Args:
            normalized_data: Normalized records
            
        Returns:
            Valid records only
        """
        valid_records = []
        for record in normalized_data:
            if self._is_valid_record(record):
                valid_records.append(record)
            else:
                self.logger.warning(f"Invalid record skipped: {record.get('external_id', 'unknown')}")
        
        return valid_records
    
    def _is_valid_record(self, record: Dict[str, Any]) -> bool:
        """
        Check if a record is valid for ingestion
        
        Args:
            record: Normalized record
            
        Returns:
            True if valid, False otherwise
        """
        required_fields = ['external_id', 'title', 'description']
        return all(field in record and record[field] for field in required_fields)
    
    def get_ingestion_stats(self, records: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Get statistics about the ingestion batch
        
        Args:
            records: Records being ingested
            
        Returns:
            Statistics dictionary
        """
        if not records:
            return {
                'total_records': 0,
                'by_severity': {},
                'by_source': {},
                'date_range': None
            }
        
        by_severity = {}
        by_source = {}
        dates = []
        
        for record in records:
            # Count by severity
            severity = record.get('severity', 'unknown')
            by_severity[severity] = by_severity.get(severity, 0) + 1
            
            # Count by source
            source = record.get('source', self.source_name)
            by_source[source] = by_source.get(source, 0) + 1
            
            # Collect dates
            if 'published_date' in record and record['published_date']:
                dates.append(record['published_date'])
        
        return {
            'total_records': len(records),
            'by_severity': by_severity,
            'by_source': by_source,
            'date_range': {
                'earliest': min(dates) if dates else None,
                'latest': max(dates) if dates else None
            }
        }