"""
Enhanced Open Dataset Models with Global Reference Data Architecture

This approach separates:
1. Global reference data (CVE, OWASP, ATT&CK) - shared across tenants
2. Tenant-specific metadata and customizations
3. Tenant-specific usage tracking and preferences
"""

from django.db import models
from django.contrib.postgres.indexes import GinIndex
from django.contrib.postgres.fields import JSONField
from django.utils import timezone
from uuid import uuid4
import uuid

# ===========================
# GLOBAL REFERENCE DATA MODELS
# ===========================

class GlobalVulnerabilityDatabase(models.Model):
    """
    Global CVE/CWE/ATT&CK reference data - shared across all tenants
    This is public, non-sensitive data that doesn't need tenant isolation
    """
    id = models.UUIDField(primary_key=True, default=uuid4, editable=False)
    
    # Core attributes
    source = models.CharField(max_length=64, db_index=True)  # 'cve', 'cwe', 'attack'
    external_id = models.CharField(max_length=128, unique=True, db_index=True)  # CVE-2023-1234, CWE-89, T1055
    title = models.CharField(max_length=512)
    description = models.TextField()
    
    # Classification
    severity = models.CharField(max_length=32, blank=True)
    cvss_score = models.FloatField(null=True, blank=True)
    cvss_vector = models.CharField(max_length=128, blank=True)
    
    # Relationships
    related_cves = JSONField(default=list)
    related_cwes = JSONField(default=list)
    attack_techniques = JSONField(default=list)
    
    # Metadata
    published_date = models.DateTimeField(null=True, blank=True)
    last_modified = models.DateTimeField(null=True, blank=True)
    references = JSONField(default=list)
    
    # Graph metadata
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default='1.0')
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        db_table = 'ontology_global_vulnerability_database'
        ordering = ('-published_date',)
        indexes = [
            models.Index(fields=['source', 'external_id']),
            models.Index(fields=['severity', '-cvss_score']),
            models.Index(fields=['published_date']),
            GinIndex(fields=['related_cves']),
            GinIndex(fields=['related_cwes']),
        ]
    
    def __str__(self):
        return f"{self.external_id}: {self.title}"


class GlobalSecurityStandard(models.Model):
    """
    Global security standards (OWASP, NIST, etc.) - shared across all tenants
    """
    id = models.UUIDField(primary_key=True, default=uuid4, editable=False)
    
    # Core attributes
    framework = models.CharField(max_length=64, db_index=True)  # 'owasp_top10_2021', 'nist_csf'
    control_id = models.CharField(max_length=128, db_index=True)  # A01, PR.AC-1
    title = models.CharField(max_length=512)
    description = models.TextField()
    
    # Classification
    category = models.CharField(max_length=128, blank=True)
    priority = models.CharField(max_length=32, blank=True)
    maturity_level = models.CharField(max_length=32, blank=True)
    
    # Relationships
    related_controls = JSONField(default=list)
    mapped_vulnerabilities = JSONField(default=list)
    
    # Implementation guidance
    implementation_notes = models.TextField(blank=True)
    testing_procedures = models.TextField(blank=True)
    references = JSONField(default=list)
    
    # Graph metadata
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default='1.0')
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        db_table = 'ontology_global_security_standard'
        unique_together = (('framework', 'control_id'),)
        ordering = ('framework', 'control_id')
        indexes = [
            models.Index(fields=['framework', 'control_id']),
            models.Index(fields=['category', 'priority']),
            GinIndex(fields=['mapped_vulnerabilities']),
        ]
    
    def __str__(self):
        return f"{self.framework.upper()} {self.control_id}: {self.title}"


# ===========================
# TENANT-SPECIFIC METADATA MODELS
# ===========================

class TenantVulnerabilityMetadata(models.Model):
    """
    Tenant-specific metadata and customizations for vulnerabilities
    """
    id = models.UUIDField(primary_key=True, default=uuid4, editable=False)
    tenant_id = models.UUIDField(db_index=True)
    vulnerability = models.ForeignKey(GlobalVulnerabilityDatabase, on_delete=models.CASCADE, related_name='tenant_metadata')
    
    # Tenant-specific customizations
    custom_priority = models.CharField(max_length=32, blank=True)  # Override global priority
    custom_tags = JSONField(default=list)  # Tenant-specific tags
    custom_notes = models.TextField(blank=True)  # Tenant-specific notes
    
    # Usage tracking
    is_favorite = models.BooleanField(default=False)
    is_hidden = models.BooleanField(default=False)
    last_accessed_at = models.DateTimeField(null=True, blank=True)
    access_count = models.IntegerField(default=0)
    
    # Compliance mapping
    compliance_mappings = JSONField(default=dict)  # Map to tenant's compliance frameworks
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        db_table = 'ontology_tenant_vulnerability_metadata'
        unique_together = (('tenant_id', 'vulnerability'),)
        indexes = [
            models.Index(fields=['tenant_id', 'is_favorite']),
            models.Index(fields=['tenant_id', 'is_hidden']),
            models.Index(fields=['tenant_id', '-last_accessed_at']),
        ]
    
    def __str__(self):
        return f"{self.tenant_id[:8]}... - {self.vulnerability.external_id}"


class TenantSecurityStandardMetadata(models.Model):
    """
    Tenant-specific metadata and customizations for security standards
    """
    id = models.UUIDField(primary_key=True, default=uuid4, editable=False)
    tenant_id = models.UUIDField(db_index=True)
    standard = models.ForeignKey(GlobalSecurityStandard, on_delete=models.CASCADE, related_name='tenant_metadata')
    
    # Tenant-specific customizations
    custom_priority = models.CharField(max_length=32, blank=True)
    custom_tags = JSONField(default=list)
    custom_notes = models.TextField(blank=True)
    
    # Implementation status
    implementation_status = models.CharField(
        max_length=32,
        choices=[
            ('not_applicable', 'Not Applicable'),
            ('planned', 'Planned'),
            ('in_progress', 'In Progress'),
            ('implemented', 'Implemented'),
            ('verified', 'Verified')
        ],
        default='not_applicable'
    )
    
    # Usage tracking
    is_favorite = models.BooleanField(default=False)
    is_hidden = models.BooleanField(default=False)
    last_accessed_at = models.DateTimeField(null=True, blank=True)
    access_count = models.IntegerField(default=0)
    
    # Compliance mapping
    compliance_mappings = JSONField(default=dict)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        db_table = 'ontology_tenant_security_standard_metadata'
        unique_together = (('tenant_id', 'standard'),)
        indexes = [
            models.Index(fields=['tenant_id', 'implementation_status']),
            models.Index(fields=['tenant_id', 'is_favorite']),
            models.Index(fields=['tenant_id', 'is_hidden']),
        ]
    
    def __str__(self):
        return f"{self.tenant_id[:8]}... - {self.standard.control_id}"


# ===========================
# TENANT PREFERENCES MODELS
# ===========================

class TenantOpenDatasetPreferences(models.Model):
    """
    Tenant preferences for open dataset sources and sync settings
    """
    id = models.UUIDField(primary_key=True, default=uuid4, editable=False)
    tenant_id = models.UUIDField(unique=True, db_index=True)
    
    # Source preferences
    enabled_sources = JSONField(default=list)  # ['nvd', 'owasp', 'attack', 'cwe']
    sync_frequency_hours = models.IntegerField(default=24)
    auto_sync_enabled = models.BooleanField(default=True)
    
    # Filtering preferences
    severity_threshold = models.CharField(max_length=32, default='low')  # Only sync above this severity
    date_range_days = models.IntegerField(default=365)  # Only sync recent data
    
    # Customization preferences
    default_tags = JSONField(default=list)
    default_priority_mapping = JSONField(default=dict)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        db_table = 'ontology_tenant_open_dataset_preferences'
    
    def __str__(self):
        return f"Preferences for tenant {self.tenant_id[:8]}..."


# ===========================
# USAGE ANALYTICS MODELS
# ===========================

class TenantDatasetUsageAnalytics(models.Model):
    """
    Track how tenants use open dataset data for analytics and optimization
    """
    id = models.UUIDField(primary_key=True, default=uuid4, editable=False)
    tenant_id = models.UUIDField(db_index=True)
    
    # Usage metrics
    most_accessed_vulnerabilities = JSONField(default=list)  # Top 10 CVE IDs
    most_accessed_standards = JSONField(default=list)  # Top 10 standard IDs
    search_patterns = JSONField(default=list)  # Common search terms
    compliance_focus_areas = JSONField(default=list)  # Most referenced frameworks
    
    # Performance metrics
    avg_query_response_time_ms = models.FloatField(default=0)
    total_queries_count = models.IntegerField(default=0)
    last_analytics_update = models.DateTimeField(auto_now=True)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        db_table = 'ontology_tenant_dataset_usage_analytics'
        unique_together = (('tenant_id',),)
    
    def __str__(self):
        return f"Analytics for tenant {self.tenant_id[:8]}..."
