"""
Project Magellan - Security Ontology Models
All models include tenant_id for multi-tenancy and schema_version for evolution
"""
from django.db import models
import uuid

# Global schema version - increment when graph schema changes
SCHEMA_VERSION = "1.0"


class UUIDModel(models.Model):
    """Base model with UUID primary key"""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    class Meta:
        abstract = True


class SDLCPhase(models.TextChoices):
    """SDLC lifecycle phases"""
    PLAN = "plan", "Plan & Design"
    BUILD = "build", "Build & Develop"
    VERIFY = "verify", "Verify & Test"
    OPERATE = "operate", "Operate & Monitor"
    IMPROVE = "improve", "Improve & Remediate"


class AssetType(models.TextChoices):
    """Asset types in security ontology"""
    SERVICE = "service", "Microservice/API"
    REPOSITORY = "repository", "Code Repository"
    INFRASTRUCTURE = "infrastructure", "Cloud Infrastructure"
    DATABASE = "database", "Database"
    PIPELINE = "pipeline", "CI/CD Pipeline"
    CONTAINER = "container", "Container Image"
    HOST = "host", "Server/Host"
    NETWORK = "network", "Network Segment"


class ThreatCategory(models.TextChoices):
    """STRIDE threat categories"""
    SPOOFING = "spoofing", "Spoofing"
    TAMPERING = "tampering", "Tampering"
    REPUDIATION = "repudiation", "Repudiation"
    INFO_DISCLOSURE = "info_disclosure", "Information Disclosure"
    DOS = "dos", "Denial of Service"
    ELEVATION = "elevation", "Elevation of Privilege"


class ControlType(models.TextChoices):
    """Security control types"""
    PREVENTIVE = "preventive", "Preventive"
    DETECTIVE = "detective", "Detective"
    CORRECTIVE = "corrective", "Corrective"
    DETERRENT = "deterrent", "Deterrent"


class OntologyAsset(UUIDModel):
    """
    Asset metadata - Postgres storage with Neo4j graph reference
    Graph node includes: tenant_id, schema_version, name, type, phase, criticality
    """
    # Multi-tenancy (REQUIRED)
    tenant_id = models.UUIDField(db_index=True)
    workspace_id = models.UUIDField(null=True, blank=True, db_index=True)
    project_id = models.UUIDField(null=True, blank=True)
    
    # Core attributes (REQUIRED in graph)
    name = models.CharField(max_length=255)
    slug = models.SlugField(max_length=255)
    asset_type = models.CharField(max_length=64, choices=AssetType.choices)
    phase = models.CharField(max_length=32, choices=SDLCPhase.choices)
    criticality = models.IntegerField(default=3)  # 1-5 scale
    
    # Optional attributes
    repo_url = models.URLField(blank=True)
    env = models.CharField(max_length=64, blank=True)  # dev, staging, prod
    tags = models.JSONField(default=list)
    owner_user_id = models.UUIDField(null=True)
    description = models.TextField(blank=True)
    
    # Graph metadata
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    
    # Timestamps
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        unique_together = (('tenant_id', 'slug'),)
        ordering = ('-created_at',)
    
    def __str__(self):
        return f"{self.name} ({self.get_phase_display()})"


class ThreatModel(UUIDModel):
    """
    Threat models linked to assets (STRIDE)
    Graph node includes: tenant_id, schema_version, category, title, likelihood, impact, risk_score
    """
    # Multi-tenancy
    tenant_id = models.UUIDField(db_index=True)
    asset = models.ForeignKey(OntologyAsset, on_delete=models.CASCADE, related_name='threats')
    
    # STRIDE category (REQUIRED)
    threat_category = models.CharField(max_length=64, choices=ThreatCategory.choices)
    title = models.CharField(max_length=512)
    
    # Risk scoring (REQUIRED)
    likelihood = models.IntegerField()  # 1-5
    impact = models.IntegerField()  # 1-5
    risk_score = models.IntegerField()  # likelihood × impact
    
    # Optional
    description = models.TextField(blank=True)
    status = models.CharField(max_length=32, default='open')
    mitigated_by_controls = models.JSONField(default=list)
    
    # Graph metadata
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        ordering = ('-risk_score',)
    
    def __str__(self):
        return f"{self.title} ({self.get_threat_category_display()})"


class SecurityControl(UUIDModel):
    """
    Security controls (preventive/detective/corrective/deterrent)
    Graph node includes: tenant_id, schema_version, name, type, phase
    """
    # Multi-tenancy
    tenant_id = models.UUIDField(db_index=True)
    
    # Core attributes (REQUIRED)
    name = models.CharField(max_length=255)
    slug = models.SlugField(max_length=255)
    control_type = models.CharField(max_length=32, choices=ControlType.choices)
    phase = models.CharField(max_length=32, choices=SDLCPhase.choices)
    
    # Optional
    description = models.TextField(blank=True)
    implementation_status = models.CharField(
        max_length=32,
        choices=[
            ('not_implemented', 'Not Implemented'),
            ('partial', 'Partially Implemented'),
            ('implemented', 'Fully Implemented')
        ],
        default='not_implemented'
    )
    effectiveness_score = models.FloatField(default=0.0)  # 0-1, calculated from findings
    
    # Links to Hermes integration types for validation
    validated_by_integration_types = models.JSONField(default=list)  # ['sast', 'dast']
    
    # Graph metadata
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        unique_together = (('tenant_id', 'slug'),)
        ordering = ('name',)
    
    def __str__(self):
        return f"{self.name} ({self.get_control_type_display()})"


class RiskNode(UUIDModel):
    """
    Calculated risk nodes - combines threat + finding + control data
    Graph node includes: tenant_id, schema_version, inherent, residual, delta, status
    """
    # Multi-tenancy
    tenant_id = models.UUIDField(db_index=True)
    
    # Relationships
    asset = models.ForeignKey(OntologyAsset, on_delete=models.CASCADE, related_name='risks')
    threat = models.ForeignKey(ThreatModel, on_delete=models.CASCADE, related_name='risks')
    
    # Risk scores
    inherent_risk = models.FloatField()  # R0: Before controls
    residual_risk = models.FloatField()  # R: After controls
    risk_delta = models.FloatField()  # Δ: Reduction from controls
    
    # Status
    status = models.CharField(
        max_length=32,
        choices=[
            ('open', 'Open'),
            ('accepted', 'Accepted'),
            ('mitigated', 'Mitigated'),
            ('transferred', 'Transferred')
        ],
        default='open'
    )
    
    # Explainability & versioning
    calc_version = models.CharField(max_length=16, default='1.0')
    explainability = models.JSONField(default=dict)  # Stores inputs, weights, components, contributors
    
    # Graph metadata
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        ordering = ('-residual_risk',)
    
    def __str__(self):
        return f"Risk: {self.asset.name} - {self.threat.title} (Residual: {self.residual_risk:.2f})"


class ArtifactRef(UUIDModel):
    """
    External artifact references (evidence, reports, screenshots)
    Stores URI + hash only - actual content in S3/GCS with encryption
    Graph node includes: tenant_id, schema_version, uri, sha256, content_type
    """
    # Multi-tenancy
    tenant_id = models.UUIDField(db_index=True)
    
    # Core attributes (REQUIRED)
    uri = models.CharField(max_length=1024)  # s3://bucket/path or https://...
    sha256 = models.CharField(max_length=64, db_index=True)
    content_type = models.CharField(max_length=128)
    
    # Optional
    size = models.BigIntegerField(null=True)
    redaction_level = models.CharField(
        max_length=32,
        choices=[
            ('none', 'None'),
            ('partial', 'Partial'),
            ('full', 'Full')
        ],
        default='none'
    )
    
    # Graph metadata
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        unique_together = (('tenant_id', 'sha256'),)
        ordering = ('-created_at',)
    
    def __str__(self):
        return f"Artifact: {self.sha256[:8]}... ({self.content_type})"


class FindingObservation(UUIDModel):
    """
    Per-tool, per-run sightings of findings
    Enables temporal analysis: when did tool X first see this?
    Tracks severity changes over time
    Links to raw tool output
    """
    # Multi-tenancy
    tenant_id = models.UUIDField(db_index=True)
    finding_id = models.UUIDField(db_index=True)  # Links to Finding in Neo4j
    
    # Observation details
    tool = models.CharField(max_length=128)  # "sonarqube", "snyk", "codeql"
    connector_id = models.UUIDField()  # Hermes connector that produced this
    severity = models.CharField(max_length=32)
    seen_at = models.DateTimeField()
    
    # Raw pointer to tool's original data
    raw_pointer = models.JSONField()  # {scan_id, issue_key, url, hermes_finding_id}
    
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        ordering = ('-seen_at',)
        indexes = [
            models.Index(fields=['finding_id', '-seen_at']),
            models.Index(fields=['tenant_id', 'tool', '-seen_at']),
            models.Index(fields=['connector_id', '-seen_at']),
        ]
    
    def __str__(self):
        return f"{self.tool} observed {self.finding_id} at {self.seen_at}"


class NormalizationFingerprint(UUIDModel):
    """
    Deduplication fingerprints for findings
    - scope_key: tenant+repo+file+line+rule_id (depends on control type)
    - hash: SHA256 of normalized finding
    - finding_id: Canonical finding in Neo4j graph
    """
    # Multi-tenancy
    tenant_id = models.UUIDField(db_index=True)
    
    # Deduplication keys
    scope_key = models.CharField(max_length=512, db_index=True)
    hash = models.CharField(max_length=64, db_index=True)
    finding_id = models.UUIDField(unique=True)  # Canonical finding in graph
    
    # Metadata
    normalization_method = models.CharField(max_length=32, default='v1')
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        unique_together = (('tenant_id', 'scope_key', 'hash'),)
        indexes = [
            models.Index(fields=['hash']),
            models.Index(fields=['scope_key']),
            models.Index(fields=['tenant_id', 'hash']),
        ]
    
    def __str__(self):
        return f"Fingerprint: {self.hash[:8]}... ({self.normalization_method})"


class ComplianceRequirement(UUIDModel):
    """
    Compliance framework requirements (SOC 2, ISO 27001, etc.)
    Graph node includes: tenant_id, schema_version, framework, control_ref, title
    """
    # Multi-tenancy
    tenant_id = models.UUIDField(db_index=True)
    
    # Core attributes
    framework = models.CharField(max_length=64)  # "soc2", "iso27001", "pci-dss"
    control_ref = models.CharField(max_length=64)  # "CC6.1", "A.9.2.1"
    title = models.CharField(max_length=512)
    
    # Optional
    description = models.TextField(blank=True)
    mapping_key = models.CharField(max_length=128, blank=True)  # For automated mapping
    
    # Graph metadata
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        unique_together = (('tenant_id', 'framework', 'control_ref'),)
        ordering = ('framework', 'control_ref')
    
    def __str__(self):
        return f"{self.framework.upper()} {self.control_ref}: {self.title}"


# ===========================
# ML-ASSIST & TELEMETRY MODELS
# ===========================

class CanonicalIssue(UUIDModel):
    """
    Canonical issue derived from PIONEER semantic clustering
    
    Each FindingCluster in PIONEER becomes a CanonicalIssue in Magellan.
    Used for ML-assisted control recommendations.
    
    Reference: ML-Assist Plan Section 1
    """
    tenant_id = models.UUIDField(db_index=True)
    cluster_id = models.UUIDField(db_index=True)  # From PIONEER FindingCluster
    
    # Taxonomy (majority vote from cluster members)
    primary_taxonomy = models.JSONField(
        help_text='Primary CWE/CVE from cluster (e.g., {"cwe": "CWE-89"})'
    )
    
    # Cluster metadata
    members_count = models.IntegerField(default=0, help_text='Number of findings in cluster')
    last_seen_at = models.DateTimeField(help_text='Most recent finding in cluster')
    
    # Optional
    severity_distribution = models.JSONField(
        default=dict,
        help_text='Severity breakdown: {critical: 2, high: 5, medium: 3}'
    )
    tool_distribution = models.JSONField(
        default=dict,
        help_text='Tool breakdown: {semgrep: 3, codeql: 5}'
    )
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        unique_together = [['tenant_id', 'cluster_id']]
        indexes = [
            models.Index(fields=['tenant_id', 'last_seen_at']),
            models.Index(fields=['cluster_id']),
        ]
    
    def __str__(self):
        taxonomy_str = self.primary_taxonomy.get('cwe') or self.primary_taxonomy.get('cve') or 'unknown'
        return f"CanonicalIssue {taxonomy_str} ({self.members_count} findings)"


class ControlEvent(UUIDModel):
    """
    Control deployment/removal events for effectiveness tracking
    
    Tracks when controls are deployed, updated, or removed.
    Used for neighbor gain calculation and delta risk measurement.
    
    Reference: ML-Assist Plan Addendum v1 Section 2
    """
    tenant_id = models.UUIDField(db_index=True)
    control_id = models.UUIDField(db_index=True)
    asset_id = models.UUIDField(db_index=True)
    
    event_type = models.CharField(
        max_length=32,
        choices=[
            ('deployed', 'Control Deployed'),
            ('removed', 'Control Removed'),
            ('updated', 'Control Updated')
        ]
    )
    
    deployed_at = models.DateTimeField(help_text='When control was deployed')
    source = models.CharField(
        max_length=64,
        choices=[
            ('manual', 'Manual Deployment'),
            ('workflow', 'Automated Workflow'),
            ('recommendation', 'From ML Recommendation')
        ],
        default='manual'
    )
    
    metadata = models.JSONField(default=dict, help_text='Additional context')
    
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        indexes = [
            models.Index(fields=['tenant_id', 'control_id', 'deployed_at']),
            models.Index(fields=['asset_id', 'deployed_at']),
        ]
        ordering = ['-deployed_at']
    
    def __str__(self):
        return f"{self.event_type} {self.control_id} on {self.asset_id}"


class FindingLifecycle(UUIDModel):
    """
    Finding status changes over time
    
    Tracks finding lifecycle for temporal risk calculations.
    Enables point-in-time residual risk queries.
    
    Reference: ML-Assist Plan Addendum v1 Section 2
    """
    finding_id = models.UUIDField(db_index=True)
    tenant_id = models.UUIDField(db_index=True)
    cluster_id = models.UUIDField(null=True, blank=True)  # Link to canonical issue
    
    status = models.CharField(
        max_length=32,
        choices=[
            ('open', 'Open'),
            ('fixed', 'Fixed'),
            ('false_positive', 'False Positive'),
            ('accepted_risk', 'Accepted Risk'),
            ('reopened', 'Reopened')
        ]
    )
    
    severity = models.CharField(max_length=16)
    changed_at = models.DateTimeField(db_index=True)
    reason = models.TextField(blank=True, help_text='Why status changed')
    
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        indexes = [
            models.Index(fields=['finding_id', 'changed_at']),
            models.Index(fields=['tenant_id', 'status', 'changed_at']),
        ]
        ordering = ['-changed_at']
    
    def __str__(self):
        return f"Finding {self.finding_id}: {self.status} at {self.changed_at}"


class BreakGlassSession(UUIDModel):
    """
    Break-glass emergency access session
    
    Two-custodian approval for emergency access to restricted operations.
    All actions logged immutably for audit.
    
    Reference: Magellan Security Specification
    """
    tenant_id = models.UUIDField(db_index=True)
    
    # Requestor
    requestor_id = models.UUIDField()
    requestor_email = models.EmailField()
    
    # Approver (two-custodian)
    approver1_id = models.UUIDField()
    approver1_email = models.EmailField()
    approver2_id = models.UUIDField(null=True, blank=True)
    approver2_email = models.EmailField(blank=True)
    
    # Session details
    reason = models.TextField(help_text='Justification for break-glass access')
    ip_address = models.GenericIPAddressField()
    expires_at = models.DateTimeField(help_text='Session expiry (max 4 hours)')
    
    # Status
    status = models.CharField(
        max_length=32,
        choices=[
            ('pending_approval', 'Pending Approval'),
            ('approved', 'Approved'),
            ('active', 'Active'),
            ('expired', 'Expired'),
            ('revoked', 'Revoked')
        ],
        default='pending_approval'
    )
    
    # Audit
    approved_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.UUIDField(null=True, blank=True)
    actions_performed = models.JSONField(default=list, help_text='Immutable log of actions')
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        indexes = [
            models.Index(fields=['tenant_id', 'status', 'expires_at']),
            models.Index(fields=['requestor_id', 'created_at']),
        ]
        ordering = ['-created_at']
    
    def __str__(self):
        return f"BreakGlass {self.status} by {self.requestor_email}"


class RecommendationFeedback(UUIDModel):
    """
    User feedback on ML-assisted recommendations
    
    Tracks accept/reject decisions and measures outcome.
    Used for continuous improvement and weight tuning.
    
    Reference: ML-Assist Plan Addendum v1 Section 2
    """
    tenant_id = models.UUIDField(db_index=True)
    asset_id = models.UUIDField(db_index=True)
    control_id = models.UUIDField(db_index=True)
    cluster_id = models.UUIDField(null=True, blank=True)
    
    # Feedback
    action = models.CharField(
        max_length=16,
        choices=[
            ('accepted', 'Accepted'),
            ('rejected', 'Rejected'),
            ('deferred', 'Deferred')
        ]
    )
    
    # Original recommendation
    score = models.FloatField(help_text='Recommendation score (0-1)')
    explain = models.JSONField(help_text='Explanation trail')
    view = models.CharField(max_length=32, blank=True)  # pre-production, production, etc.
    framework = models.CharField(max_length=32, blank=True)  # SOC2, ISO27001, etc.
    
    # Outcome measurement (filled 30 days after acceptance)
    outcome_risk_delta = models.FloatField(
        null=True,
        blank=True,
        help_text='Measured risk reduction 30 days post-deployment'
    )
    outcome_measured_at = models.DateTimeField(null=True, blank=True)
    
    # Actor
    user_id = models.UUIDField(help_text='User who provided feedback')
    user_email = models.EmailField()
    
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        indexes = [
            models.Index(fields=['tenant_id', 'action', 'created_at']),
            models.Index(fields=['control_id', 'action']),
        ]
        ordering = ['-created_at']
    
    def __str__(self):
        return f"{self.action} recommendation for {self.control_id}"


# ===========================
# OPEN DATASET INTEGRATION MODELS
# ===========================

class VulnerabilityDatabase(UUIDModel):
    """
    External vulnerability databases (CVE, CWE, etc.)
    Graph node includes: tenant_id, schema_version, source, external_id, title, severity
    """
    # Multi-tenancy
    tenant_id = models.UUIDField(db_index=True)
    
    # Core attributes
    source = models.CharField(max_length=64)  # 'cve', 'cwe', 'attack', 'owasp'
    external_id = models.CharField(max_length=128, db_index=True)  # CVE-2023-1234, CWE-89, T1055
    title = models.CharField(max_length=512)
    description = models.TextField()
    
    # Classification
    severity = models.CharField(max_length=32, blank=True)  # critical, high, medium, low
    cvss_score = models.FloatField(null=True, blank=True)
    cvss_vector = models.CharField(max_length=128, blank=True)
    
    # Relationships
    related_cves = models.JSONField(default=list)  # List of related CVE IDs
    related_cwes = models.JSONField(default=list)  # List of related CWE IDs
    attack_techniques = models.JSONField(default=list)  # List of ATT&CK technique IDs
    
    # Metadata
    published_date = models.DateTimeField(null=True, blank=True)
    last_modified = models.DateTimeField(null=True, blank=True)
    references = models.JSONField(default=list)  # List of reference URLs
    
    # Graph metadata
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        unique_together = (('tenant_id', 'source', 'external_id'),)
        ordering = ('-published_date',)
        indexes = [
            models.Index(fields=['source', 'external_id']),
            models.Index(fields=['severity', '-cvss_score']),
            models.Index(fields=['published_date']),
        ]
    
    def __str__(self):
        return f"{self.external_id}: {self.title}"


class SecurityStandard(UUIDModel):
    """
    Security standards and frameworks (OWASP, NIST, etc.)
    Graph node includes: tenant_id, schema_version, framework, control_id, title
    """
    # Multi-tenancy
    tenant_id = models.UUIDField(db_index=True)
    
    # Core attributes
    framework = models.CharField(max_length=64)  # 'owasp_top10', 'nist_csf', 'iso27001'
    control_id = models.CharField(max_length=128, db_index=True)  # A01, PR.AC-1, A.9.2.1
    title = models.CharField(max_length=512)
    description = models.TextField()
    
    # Classification
    category = models.CharField(max_length=128, blank=True)
    priority = models.CharField(max_length=32, blank=True)  # high, medium, low
    maturity_level = models.CharField(max_length=32, blank=True)  # basic, intermediate, advanced
    
    # Relationships
    related_controls = models.JSONField(default=list)  # List of related control IDs
    mapped_vulnerabilities = models.JSONField(default=list)  # List of CVE/CWE IDs
    
    # Implementation guidance
    implementation_notes = models.TextField(blank=True)
    testing_procedures = models.TextField(blank=True)
    references = models.JSONField(default=list)
    
    # Graph metadata
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        unique_together = (('tenant_id', 'framework', 'control_id'),)
        ordering = ('framework', 'control_id')
        indexes = [
            models.Index(fields=['framework', 'control_id']),
            models.Index(fields=['category', 'priority']),
        ]
    
    def __str__(self):
        return f"{self.framework.upper()} {self.control_id}: {self.title}"


class OpenDatasetSource(UUIDModel):
    """
    Open dataset sources for demo data ingestion
    Graph node includes: tenant_id, schema_version, source_name, data_type, last_sync
    """
    # Multi-tenancy
    tenant_id = models.UUIDField(db_index=True)
    
    # Source identification
    source_name = models.CharField(max_length=128)  # 'nvd', 'cwe', 'attack', 'owasp'
    data_type = models.CharField(max_length=64)  # 'vulnerabilities', 'standards', 'techniques'
    source_url = models.URLField()
    api_endpoint = models.URLField(blank=True)
    
    # Sync configuration
    sync_enabled = models.BooleanField(default=True)
    sync_interval_hours = models.IntegerField(default=24)
    last_sync_at = models.DateTimeField(null=True, blank=True)
    next_sync_at = models.DateTimeField(null=True, blank=True)
    
    # Data statistics
    total_records = models.IntegerField(default=0)
    last_record_count = models.IntegerField(default=0)
    sync_status = models.CharField(max_length=32, default='pending')  # pending, syncing, completed, failed
    last_error = models.TextField(blank=True)
    
    # Configuration
    batch_size = models.IntegerField(default=1000)
    rate_limit_per_minute = models.IntegerField(default=60)
    retry_attempts = models.IntegerField(default=3)
    
    # Graph metadata
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        unique_together = (('tenant_id', 'source_name', 'data_type'),)
        ordering = ('source_name', 'data_type')
        indexes = [
            models.Index(fields=['sync_enabled', 'next_sync_at']),
            models.Index(fields=['sync_status', '-last_sync_at']),
        ]
    
    def __str__(self):
        return f"{self.source_name} ({self.data_type})"


class DatasetIngestionLog(UUIDModel):
    """
    Log of dataset ingestion operations
    Tracks sync operations, errors, and performance metrics
    """
    # Multi-tenancy
    tenant_id = models.UUIDField(db_index=True)
    source = models.ForeignKey(OpenDatasetSource, on_delete=models.CASCADE, related_name='ingestion_logs')
    
    # Operation details
    operation_type = models.CharField(max_length=32)  # 'full_sync', 'incremental', 'backfill'
    started_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    
    # Results
    status = models.CharField(max_length=32, default='running')  # running, completed, failed, cancelled
    records_processed = models.IntegerField(default=0)
    records_created = models.IntegerField(default=0)
    records_updated = models.IntegerField(default=0)
    records_failed = models.IntegerField(default=0)
    
    # Performance metrics
    duration_seconds = models.IntegerField(null=True, blank=True)
    throughput_records_per_second = models.FloatField(null=True, blank=True)
    memory_peak_mb = models.FloatField(null=True, blank=True)
    
    # Error tracking
    error_message = models.TextField(blank=True)
    error_details = models.JSONField(default=dict)
    retry_count = models.IntegerField(default=0)
    
    # Metadata
    batch_id = models.CharField(max_length=255, blank=True)
    source_version = models.CharField(max_length=64, blank=True)
    
    class Meta:
        ordering = ('-started_at',)
        indexes = [
            models.Index(fields=['source', '-started_at']),
            models.Index(fields=['status', '-started_at']),
            models.Index(fields=['operation_type', '-started_at']),
        ]
    
    def __str__(self):
        return f"{self.source.source_name} {self.operation_type} - {self.status}"


class DemoDataProfile(UUIDModel):
    """
    Demo data profiles for different scenarios
    Graph node includes: tenant_id, schema_version, profile_name, scenario_type
    """
    # Multi-tenancy
    tenant_id = models.UUIDField(db_index=True)
    
    # Profile identification
    profile_name = models.CharField(max_length=128)
    scenario_type = models.CharField(max_length=64)  # 'startup', 'enterprise', 'fintech', 'healthcare'
    description = models.TextField()
    
    # Data configuration
    asset_count = models.IntegerField(default=50)
    finding_count = models.IntegerField(default=200)
    vulnerability_count = models.IntegerField(default=100)
    control_count = models.IntegerField(default=75)
    
    # Severity distribution
    severity_distribution = models.JSONField(default=dict)  # {'critical': 10, 'high': 30, 'medium': 40, 'low': 20}
    
    # Industry-specific data
    industry_focus = models.CharField(max_length=64, blank=True)  # 'fintech', 'healthcare', 'ecommerce'
    compliance_frameworks = models.JSONField(default=list)  # ['pci-dss', 'hipaa', 'sox']
    
    # Data sources to include
    included_sources = models.JSONField(default=list)  # ['nvd', 'cwe', 'owasp', 'attack']
    
    # Generation settings
    realistic_timestamps = models.BooleanField(default=True)
    include_false_positives = models.BooleanField(default=True)
    include_remediated_findings = models.BooleanField(default=True)
    
    # Graph metadata
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        unique_together = (('tenant_id', 'profile_name'),)
        ordering = ('profile_name',)
        indexes = [
            models.Index(fields=['scenario_type', 'industry_focus']),
        ]
    
    def __str__(self):
        return f"{self.profile_name} ({self.scenario_type})"


class LoadTestScenario(UUIDModel):
    """
    Load testing scenarios for performance validation
    Graph node includes: tenant_id, schema_version, scenario_name, scale_level
    """
    # Multi-tenancy
    tenant_id = models.UUIDField(db_index=True)
    
    # Scenario identification
    scenario_name = models.CharField(max_length=128)
    scale_level = models.CharField(max_length=32)  # 'small', 'medium', 'large', 'enterprise'
    description = models.TextField()
    
    # Scale parameters
    asset_count = models.IntegerField()
    finding_count = models.IntegerField()
    user_count = models.IntegerField()
    concurrent_operations = models.IntegerField()
    
    # Performance targets
    target_response_time_ms = models.IntegerField()
    target_throughput_ops_per_second = models.IntegerField()
    target_availability_percent = models.FloatField()
    
    # Test configuration
    duration_minutes = models.IntegerField(default=60)
    ramp_up_minutes = models.IntegerField(default=10)
    ramp_down_minutes = models.IntegerField(default=10)
    
    # Data characteristics
    data_complexity = models.CharField(max_length=32)  # 'simple', 'moderate', 'complex'
    query_patterns = models.JSONField(default=list)  # List of query types to test
    
    # Results tracking
    last_run_at = models.DateTimeField(null=True, blank=True)
    last_run_status = models.CharField(max_length=32, blank=True)  # passed, failed, partial
    performance_metrics = models.JSONField(default=dict)
    
    # Graph metadata
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        unique_together = (('tenant_id', 'scenario_name'),)
        ordering = ('scale_level', 'scenario_name')
        indexes = [
            models.Index(fields=['scale_level', '-last_run_at']),
        ]
    
    def __str__(self):
        return f"{self.scenario_name} ({self.scale_level})"


# ===========================
# CONTINUOUS RISK SIMULATION (CRS) - Phase 2
# ===========================

class DeployedControl(UUIDModel):
    """
    Track control deployments on assets with effectiveness
    
    Links ControlEvent to actual effectiveness measurement.
    Effectiveness determined by:
    - Default: 0.8 (assumed effective)
    - Incident-adjusted: Based on outcomes
    - Manual: Analyst assessment
    
    Reference: CRS Redesign v2 Gap #2
    """
    tenant_id = models.UUIDField(db_index=True)
    asset_id = models.UUIDField(db_index=True)
    control_id = models.UUIDField(db_index=True)
    control_type = models.CharField(
        max_length=32,
        choices=[
            ('preventive', 'Preventive'),
            ('detective', 'Detective'),
            ('corrective', 'Corrective'),
            ('deterrent', 'Deterrent')
        ]
    )
    
    deployed_at = models.DateTimeField()
    
    # Effectiveness (0.0 - 1.0)
    effectiveness = models.FloatField(
        default=0.8,
        help_text='Control effectiveness: 0.0 = not working, 1.0 = perfect'
    )
    
    effectiveness_source = models.CharField(
        max_length=32,
        choices=[
            ('default', 'Default value (0.8)'),
            ('incident_adjusted', 'Adjusted from incident outcomes'),
            ('manual', 'Manually set by analyst'),
        ],
        default='default'
    )
    
    last_effectiveness_update = models.DateTimeField(auto_now=True)
    
    # Metadata
    config_hash = models.CharField(max_length=64, blank=True, help_text='Config checksum')
    is_active = models.BooleanField(default=True)
    
    class Meta:
        unique_together = [['tenant_id', 'asset_id', 'control_id']]
        indexes = [
            models.Index(fields=['asset_id', 'is_active']),
            models.Index(fields=['control_id', 'deployed_at']),
        ]
    
    def __str__(self):
        return f"Control {self.control_id} on {self.asset_id} (eff={self.effectiveness:.2f})"


class Incident(UUIDModel):
    """
    Security incident for CRS learning
    
    Tracks incidents with causality-analyzed control outcomes.
    Used for Bayesian weight estimation.
    
    Reference: CRS Redesign v2 Gap #4
    """
    tenant_id = models.UUIDField(db_index=True)
    asset_id = models.UUIDField(db_index=True)
    
    # Incident details
    severity = models.CharField(
        max_length=16,
        choices=[
            ('critical', 'Critical'),
            ('high', 'High'),
            ('medium', 'Medium'),
            ('low', 'Low')
        ]
    )
    
    occurred_at = models.DateTimeField(db_index=True)
    threat_type = models.CharField(max_length=128, blank=True)
    description = models.TextField()
    
    # Control analysis
    related_control_ids = models.JSONField(
        default=list,
        help_text='All controls present on asset at incident time'
    )
    
    failed_control_ids_true = models.JSONField(
        default=list,
        help_text='Controls that genuinely failed (causality-analyzed)'
    )
    
    control_outcomes = models.JSONField(
        default=dict,
        help_text="""
        Causality analysis per control:
        {
            'control_id': {
                'outcome': 'control_insufficient|contained_effectively|misconfigured|...',
                'should_update_weights': bool,
                'details': '...'
            }
        }
        """
    )
    
    # Outcome
    contained_by_control_id = models.UUIDField(
        null=True,
        blank=True,
        help_text='Control that successfully contained incident'
    )
    
    # Integration
    phoenix_incident_id = models.CharField(max_length=255, blank=True)
    helios_trace_id = models.CharField(max_length=255, blank=True)
    
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        indexes = [
            models.Index(fields=['tenant_id', 'occurred_at']),
            models.Index(fields=['asset_id', 'severity', 'occurred_at']),
        ]
        ordering = ['-occurred_at']
    
    def __str__(self):
        return f"{self.severity} incident on {self.asset_id} at {self.occurred_at}"


class WeightAuditLog(UUIDModel):
    """
    Audit trail for all control weight changes
    
    Immutable record of weight adjustments.
    Integrates with Aegis audit pipeline.
    
    Reference: CRS Redesign v2 Gap #6
    """
    tenant_id = models.UUIDField(db_index=True)
    
    # What changed
    control_type = models.CharField(
        max_length=32,
        choices=[
            ('preventive', 'Preventive'),
            ('detective', 'Detective'),
            ('corrective', 'Corrective')
        ]
    )
    
    old_weight = models.FloatField()
    new_weight = models.FloatField()
    delta = models.FloatField(help_text='new - old')
    
    # Why it changed
    trigger = models.CharField(
        max_length=32,
        choices=[
            ('incident', 'Incident-driven update'),
            ('manual', 'Manual adjustment'),
            ('revert', 'Reverted to base weights'),
            ('periodic', 'Periodic recalibration'),
        ]
    )
    
    incident_refs = models.JSONField(
        default=list,
        help_text='Incident IDs that triggered this update'
    )
    
    # Statistical context
    confidence_interval_lower = models.FloatField()
    confidence_interval_upper = models.FloatField()
    sample_size = models.IntegerField(help_text='Number of incidents in posterior')
    
    # Who and when
    changed_by = models.EmailField()
    changed_at = models.DateTimeField(auto_now_add=True)
    
    # Justification (for manual changes)
    justification = models.TextField(blank=True)
    
    # Break-glass tracking
    break_glass_session_id = models.UUIDField(null=True, blank=True)
    
    class Meta:
        indexes = [
            models.Index(fields=['tenant_id', 'changed_at']),
            models.Index(fields=['control_type', 'changed_at']),
        ]
        ordering = ['-changed_at']
    
    def __str__(self):
        return f"{self.control_type}: {self.old_weight:.3f} → {self.new_weight:.3f}"


class ControlWeightProfile(UUIDModel):
    """
    Time-aware control weight profiles (Bayesian posteriors)
    
    Stores learned control type weights over time.
    Supports versioning and rollback.
    
    Reference: CRS Redesign v2 Section 5
    """
    tenant_id = models.UUIDField(db_index=True)
    control_type = models.CharField(
        max_length=32,
        choices=[
            ('preventive', 'Preventive'),
            ('detective', 'Detective'),
            ('corrective', 'Corrective')
        ]
    )
    
    # Time bounds
    effective_from = models.DateTimeField(db_index=True)
    effective_until = models.DateTimeField(null=True, blank=True)
    
    # Bayesian posterior (Beta distribution)
    alpha = models.FloatField(help_text='Beta distribution α parameter')
    beta = models.FloatField(help_text='Beta distribution β parameter')
    
    # Optional decay (half-life)
    half_life_days = models.IntegerField(
        default=180,
        help_text='Half-life for temporal decay (days)'
    )
    
    # Metadata
    incident_count = models.IntegerField(default=0, help_text='Incidents used for this profile')
    confidence_interval_width = models.FloatField(
        help_text='95% CI width (lower = more confident)'
    )
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        indexes = [
            models.Index(fields=['tenant_id', 'control_type', 'effective_from']),
            models.Index(fields=['effective_from', 'effective_until']),
        ]
        ordering = ['-effective_from']
    
    def __str__(self):
        return f"{self.control_type} weights (α={self.alpha:.1f}, β={self.beta:.1f})"


class SimulationRun(UUIDModel):
    """
    Monte Carlo simulation run record
    
    Stores simulation results for audit and comparison.
    
    Reference: CRS Redesign v2 Section 9
    """
    tenant_id = models.UUIDField(db_index=True)
    
    # Run metadata
    run_at = models.DateTimeField(auto_now_add=True)
    run_by = models.EmailField()
    scenario_name = models.CharField(max_length=128, help_text='Baseline, Add_WAF, etc.')
    
    # Simulation parameters
    asset_ids = models.JSONField(help_text='List of asset UUIDs simulated')
    weight_profile = models.JSONField(help_text='Control weights used')
    iterations = models.IntegerField(default=10000)
    
    # Results (aggregated)
    mean_risk = models.FloatField()
    median_risk = models.FloatField()
    p10_risk = models.FloatField(help_text='10th percentile (optimistic)')
    p90_risk = models.FloatField(help_text='90th percentile (pessimistic)')
    std_risk = models.FloatField(help_text='Standard deviation')
    
    # Per-asset deltas (optional)
    asset_deltas = models.JSONField(
        default=dict,
        help_text='Per-asset risk deltas {asset_id: delta}'
    )
    
    # Performance
    duration_seconds = models.FloatField()
    
    # Status
    status = models.CharField(
        max_length=32,
        choices=[
            ('running', 'Running'),
            ('completed', 'Completed'),
            ('failed', 'Failed')
        ],
        default='running'
    )
    
    error_message = models.TextField(blank=True)
    
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        indexes = [
            models.Index(fields=['tenant_id', 'run_at']),
            models.Index(fields=['scenario_name', 'status']),
        ]
        ordering = ['-run_at']
    
    def __str__(self):
        return f"Simulation {self.scenario_name} (mean={self.mean_risk:.3f})"


# ===========================
# OPEN DATASET INTEGRATION MODELS
# ===========================

class VulnerabilityDatabase(UUIDModel):
    """
    External vulnerability databases (CVE, CWE, etc.)
    Graph node includes: tenant_id, schema_version, source, external_id, title, severity
    """
    tenant_id = models.UUIDField(db_index=True)
    source = models.CharField(max_length=64)  # 'cve', 'cwe', 'attack', 'owasp'
    external_id = models.CharField(max_length=128, db_index=True)  # CVE-2023-1234, CWE-89, T1055
    title = models.CharField(max_length=512)
    description = models.TextField()
    severity = models.CharField(max_length=32, blank=True)
    cvss_score = models.FloatField(null=True, blank=True)
    cvss_vector = models.CharField(max_length=128, blank=True)
    related_cves = models.JSONField(default=list)
    related_cwes = models.JSONField(default=list)
    attack_techniques = models.JSONField(default=list)
    published_date = models.DateTimeField(null=True, blank=True)
    last_modified = models.DateTimeField(null=True, blank=True)
    references = models.JSONField(default=list)
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = (('tenant_id', 'source', 'external_id'),)
        ordering = ('-published_date',)
        indexes = [
            models.Index(fields=['source', 'external_id']),
            models.Index(fields=['severity', '-cvss_score']),
            models.Index(fields=['published_date']),
        ]

    def __str__(self):
        return f"{self.external_id}: {self.title}"


class SecurityStandard(UUIDModel):
    """
    Security standards and frameworks (OWASP, NIST, etc.)
    Graph node includes: tenant_id, schema_version, framework, control_id, title
    """
    tenant_id = models.UUIDField(db_index=True)
    framework = models.CharField(max_length=64)  # 'owasp_top10', 'nist_csf', 'iso27001'
    control_id = models.CharField(max_length=128, db_index=True)  # A01, PR.AC-1, A.9.2.1
    title = models.CharField(max_length=512)
    description = models.TextField()
    category = models.CharField(max_length=128, blank=True)
    priority = models.CharField(max_length=32, blank=True)
    maturity_level = models.CharField(max_length=32, blank=True)
    related_controls = models.JSONField(default=list)
    mapped_vulnerabilities = models.JSONField(default=list)
    implementation_notes = models.TextField(blank=True)
    testing_procedures = models.TextField(blank=True)
    references = models.JSONField(default=list)
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = (('tenant_id', 'framework', 'control_id'),)
        ordering = ('framework', 'control_id')
        indexes = [
            models.Index(fields=['framework', 'control_id']),
            models.Index(fields=['category', 'priority']),
        ]

    def __str__(self):
        return f"{self.framework.upper()} {self.control_id}: {self.title}"


class OpenDatasetSource(UUIDModel):
    """
    Open dataset sources for demo data ingestion
    Graph node includes: tenant_id, schema_version, source_name, data_type, last_sync
    """
    tenant_id = models.UUIDField(db_index=True)
    source_name = models.CharField(max_length=128)  # 'nvd', 'cwe', 'attack', 'owasp'
    data_type = models.CharField(max_length=64)  # 'vulnerabilities', 'standards', 'techniques'
    source_url = models.URLField()
    api_endpoint = models.URLField(blank=True)
    sync_enabled = models.BooleanField(default=True)
    sync_interval_hours = models.IntegerField(default=24)
    last_sync_at = models.DateTimeField(null=True, blank=True)
    next_sync_at = models.DateTimeField(null=True, blank=True)
    total_records = models.IntegerField(default=0)
    last_record_count = models.IntegerField(default=0)
    sync_status = models.CharField(max_length=32, default='pending')
    last_error = models.TextField(blank=True)
    batch_size = models.IntegerField(default=1000)
    rate_limit_per_minute = models.IntegerField(default=60)
    retry_attempts = models.IntegerField(default=3)
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = (('tenant_id', 'source_name', 'data_type'),)
        ordering = ('source_name', 'data_type')
        indexes = [
            models.Index(fields=['sync_enabled', 'next_sync_at']),
            models.Index(fields=['sync_status', '-last_sync_at']),
        ]

    def __str__(self):
        return f"{self.source_name} ({self.data_type})"


class DatasetIngestionLog(UUIDModel):
    """
    Log of dataset ingestion operations
    Tracks sync operations, errors, and performance metrics
    """
    tenant_id = models.UUIDField(db_index=True)
    source = models.ForeignKey(OpenDatasetSource, on_delete=models.CASCADE, related_name='ingestion_logs')
    operation_type = models.CharField(max_length=32)
    started_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=32, default='running')
    records_processed = models.IntegerField(default=0)
    records_created = models.IntegerField(default=0)
    records_updated = models.IntegerField(default=0)
    records_failed = models.IntegerField(default=0)
    duration_seconds = models.IntegerField(null=True, blank=True)
    throughput_records_per_second = models.FloatField(null=True, blank=True)
    memory_peak_mb = models.FloatField(null=True, blank=True)
    error_message = models.TextField(blank=True)
    error_details = models.JSONField(default=dict)
    retry_count = models.IntegerField(default=0)
    batch_id = models.CharField(max_length=255, blank=True)
    source_version = models.CharField(max_length=64, blank=True)

    class Meta:
        ordering = ('-started_at',)
        indexes = [
            models.Index(fields=['source', '-started_at']),
            models.Index(fields=['status', '-started_at']),
            models.Index(fields=['operation_type', '-started_at']),
        ]

    def __str__(self):
        return f"{self.source.source_name} {self.operation_type} - {self.status}"


class DemoDataProfile(UUIDModel):
    """
    Demo data profiles for different scenarios
    Graph node includes: tenant_id, schema_version, profile_name, scenario_type
    """
    tenant_id = models.UUIDField(db_index=True)
    profile_name = models.CharField(max_length=128)
    scenario_type = models.CharField(max_length=64)
    description = models.TextField()
    asset_count = models.IntegerField(default=50)
    finding_count = models.IntegerField(default=200)
    vulnerability_count = models.IntegerField(default=100)
    control_count = models.IntegerField(default=75)
    severity_distribution = models.JSONField(default=dict)
    industry_focus = models.CharField(max_length=64, blank=True)
    compliance_frameworks = models.JSONField(default=list)
    included_sources = models.JSONField(default=list)
    realistic_timestamps = models.BooleanField(default=True)
    include_false_positives = models.BooleanField(default=True)
    include_remediated_findings = models.BooleanField(default=True)
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = (('tenant_id', 'profile_name'),)
        ordering = ('profile_name',)
        indexes = [
            models.Index(fields=['scenario_type', 'industry_focus']),
        ]

    def __str__(self):
        return f"{self.profile_name} ({self.scenario_type})"


class LoadTestScenario(UUIDModel):
    """
    Load testing scenarios for performance validation
    Graph node includes: tenant_id, schema_version, scenario_name, scale_level
    """
    tenant_id = models.UUIDField(db_index=True)
    scenario_name = models.CharField(max_length=128)
    scale_level = models.CharField(max_length=32)
    description = models.TextField()
    asset_count = models.IntegerField()
    finding_count = models.IntegerField()
    user_count = models.IntegerField()
    concurrent_operations = models.IntegerField()
    target_response_time_ms = models.IntegerField()
    target_throughput_ops_per_second = models.IntegerField()
    target_availability_percent = models.FloatField()
    duration_minutes = models.IntegerField(default=60)
    ramp_up_minutes = models.IntegerField(default=10)
    ramp_down_minutes = models.IntegerField(default=10)
    data_complexity = models.CharField(max_length=32)
    query_patterns = models.JSONField(default=list)
    last_run_at = models.DateTimeField(null=True, blank=True)
    last_run_status = models.CharField(max_length=32, blank=True)
    performance_metrics = models.JSONField(default=dict)
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = (('tenant_id', 'scenario_name'),)
        ordering = ('scale_level', 'scenario_name')
        indexes = [
            models.Index(fields=['scale_level', '-last_run_at']),
        ]

    def __str__(self):
        return f"{self.scenario_name} ({self.scale_level})"



# ===========================
# GLOBAL REFERENCE DATA MODELS (NEW ARCHITECTURE)
# ===========================

class GlobalVulnerabilityDatabase(UUIDModel):
    """
    Global CVE/CWE/ATT&CK reference data - shared across all tenants
    This is public, non-sensitive data that doesn't need tenant isolation
    """
    # Core attributes
    source = models.CharField(max_length=64, db_index=True)  # 'cve', 'cwe', 'attack'
    external_id = models.CharField(max_length=128, unique=True, db_index=True)  # CVE-2023-1234, CWE-89, T1055
    title = models.CharField(max_length=512)
    description = models.TextField()
    
    # Classification
    severity = models.CharField(max_length=32, blank=True)
    cvss_score = models.FloatField(null=True, blank=True)
    cvss_vector = models.CharField(max_length=128, blank=True, null=True)
    
    # Relationships
    related_cves = models.JSONField(default=list)
    related_cwes = models.JSONField(default=list)
    attack_techniques = models.JSONField(default=list)
    
    # Metadata
    published_date = models.DateTimeField(null=True, blank=True)
    last_modified = models.DateTimeField(null=True, blank=True)
    references = models.JSONField(default=list)
    
    # Graph metadata
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        db_table = 'ontology_global_vulnerability_database'
        ordering = ('-published_date',)
        indexes = [
            models.Index(fields=['source', 'external_id']),
            models.Index(fields=['severity', '-cvss_score']),
            models.Index(fields=['published_date']),
        ]
    
    def __str__(self):
        return f"{self.external_id}: {self.title}"


class GlobalSecurityStandard(UUIDModel):
    """
    Global security standards (OWASP, NIST, etc.) - shared across all tenants
    """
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
    related_controls = models.JSONField(default=list)
    mapped_vulnerabilities = models.JSONField(default=list)
    
    # Implementation guidance
    implementation_notes = models.TextField(blank=True)
    testing_procedures = models.TextField(blank=True)
    references = models.JSONField(default=list)
    
    # Graph metadata
    neo4j_node_id = models.CharField(max_length=255, unique=True)
    schema_version = models.CharField(max_length=16, default=SCHEMA_VERSION)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        db_table = 'ontology_global_security_standard'
        unique_together = (('framework', 'control_id'),)
        ordering = ('framework', 'control_id')
        indexes = [
            models.Index(fields=['framework', 'control_id']),
            models.Index(fields=['category', 'priority']),
        ]
    
    def __str__(self):
        return f"{self.framework.upper()} {self.control_id}: {self.title}"


class TenantVulnerabilityMetadata(UUIDModel):
    """
    Tenant-specific metadata and customizations for vulnerabilities
    """
    tenant_id = models.UUIDField(db_index=True)
    vulnerability = models.ForeignKey(GlobalVulnerabilityDatabase, on_delete=models.CASCADE, related_name='tenant_metadata')
    
    # Tenant-specific customizations
    custom_priority = models.CharField(max_length=32, blank=True)  # Override global priority
    custom_tags = models.JSONField(default=list)  # Tenant-specific tags
    custom_notes = models.TextField(blank=True, null=True)  # Tenant-specific notes
    
    # Usage tracking
    is_favorite = models.BooleanField(default=False)
    is_hidden = models.BooleanField(default=False)
    last_accessed_at = models.DateTimeField(null=True, blank=True)
    access_count = models.IntegerField(default=0)
    
    # Compliance mapping
    compliance_mappings = models.JSONField(default=dict)  # Map to tenant's compliance frameworks
    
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


class TenantSecurityStandardMetadata(UUIDModel):
    """
    Tenant-specific metadata and customizations for security standards
    """
    tenant_id = models.UUIDField(db_index=True)
    standard = models.ForeignKey(GlobalSecurityStandard, on_delete=models.CASCADE, related_name='tenant_metadata')
    
    # Tenant-specific customizations
    custom_priority = models.CharField(max_length=32, blank=True)
    custom_tags = models.JSONField(default=list)
    custom_notes = models.TextField(blank=True, null=True)
    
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
    compliance_mappings = models.JSONField(default=dict)
    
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


class TenantOpenDatasetPreferences(UUIDModel):
    """
    Tenant preferences for open dataset sources and sync settings
    """
    tenant_id = models.UUIDField(unique=True, db_index=True)
    
    # Source preferences
    enabled_sources = models.JSONField(default=list)  # ['nvd', 'owasp', 'attack', 'cwe']
    sync_frequency_hours = models.IntegerField(default=24)
    auto_sync_enabled = models.BooleanField(default=True)
    
    # Filtering preferences
    severity_threshold = models.CharField(max_length=32, default='low')  # Only sync above this severity
    date_range_days = models.IntegerField(default=365)  # Only sync recent data
    
    # Customization preferences
    default_tags = models.JSONField(default=list)
    default_priority_mapping = models.JSONField(default=dict)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        db_table = 'ontology_tenant_open_dataset_preferences'
    
    def __str__(self):
        return f"Preferences for tenant {self.tenant_id[:8]}..."


class TenantDatasetUsageAnalytics(UUIDModel):
    """
    Track how tenants use open dataset data for analytics and optimization
    """
    tenant_id = models.UUIDField(db_index=True)
    
    # Usage metrics
    most_accessed_vulnerabilities = models.JSONField(default=list)  # Top 10 CVE IDs
    most_accessed_standards = models.JSONField(default=list)  # Top 10 standard IDs
    search_patterns = models.JSONField(default=list)  # Common search terms
    compliance_focus_areas = models.JSONField(default=list)  # Most referenced frameworks
    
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
