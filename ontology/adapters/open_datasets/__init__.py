"""
Open Dataset Adapters for Project Magellan
"""

from .base import BaseDatasetAdapter
from .nvd_adapter import NVDAdapter
from .cwe_adapter import CWEAdapter
from .owasp_adapter import OWASPAdapter
from .attack_adapter import ATTACKAdapter
from .cisa_kev_adapter import CISAKEVAdapter
from .epss_adapter import EPSSAdapter
from .capec_adapter import CAPECAdapter
from .nist_csf_adapter import NISTCSFAdapter
from .cis_controls_adapter import CISControlsAdapter
from .gdpr_adapter import GDPRAdapter
from .pci_dss_adapter import PCIDSSAdapter

# Registry of available adapters
AVAILABLE_ADAPTERS = {
    'nvd': NVDAdapter,
    'cwe': CWEAdapter,
    'owasp': OWASPAdapter,
    'attack': ATTACKAdapter,
    'cisa_kev': CISAKEVAdapter,
    'epss': EPSSAdapter,
    'capec': CAPECAdapter,
    'nist_csf': NISTCSFAdapter,
    'cis_controls': CISControlsAdapter,
    'gdpr': GDPRAdapter,
    'pci_dss': PCIDSSAdapter,
}

def get_adapter(source_name: str) -> BaseDatasetAdapter:
    """
    Get an adapter instance for the specified source
    
    Args:
        source_name: Name of the data source
        
    Returns:
        Adapter instance
        
    Raises:
        ValueError: If source_name is not supported
    """
    if source_name not in AVAILABLE_ADAPTERS:
        raise ValueError(f"Unsupported data source: {source_name}")
    
    adapter_class = AVAILABLE_ADAPTERS[source_name]
    return adapter_class()

def get_available_sources() -> list:
    """
    Get list of available data sources
    
    Returns:
        List of available source names
    """
    return list(AVAILABLE_ADAPTERS.keys())