# Open Dataset Integration for Project Magellan

## Overview

The Open Dataset Integration module enables Project Magellan to ingest and manage security data from trusted open sources, providing comprehensive vulnerability intelligence, security standards, and attack techniques for enhanced security posture management.

## Features

- **Multi-Source Data Ingestion**: Support for NVD (CVE), CWE, OWASP, and MITRE ATT&CK
- **Automated Synchronization**: Scheduled data updates with configurable intervals
- **Data Normalization**: Consistent format across all sources
- **Demo Data Generation**: Predefined profiles for testing and demonstrations
- **Load Testing**: Performance validation scenarios
- **Comprehensive Logging**: Detailed ingestion tracking and error reporting

## Architecture

### Core Components

1. **Data Models**: Store normalized data from external sources
2. **Adapters**: Source-specific data fetching and normalization
3. **Manager**: Orchestrates ingestion operations
4. **API Endpoints**: RESTful interface for data management
5. **Management Commands**: CLI tools for operations
6. **Scheduling**: Automated sync operations

### Data Flow

```
External Sources → Adapters → Manager → Database → API → Frontend
     ↓              ↓         ↓         ↓        ↓
   NVD/CWE/      Normalize  Validate  Store   Query
   OWASP/ATT&CK   Data      Data      Data    Data
```

## Data Sources

### 1. NVD (National Vulnerability Database)
- **Source**: CVE records from NIST
- **Data Type**: Vulnerabilities
- **Update Frequency**: Daily
- **Rate Limit**: 50 requests/minute
- **Fields**: CVE ID, description, CVSS scores, references, affected products

### 2. CWE (Common Weakness Enumeration)
- **Source**: MITRE CWE database
- **Data Type**: Weakness patterns
- **Update Frequency**: Monthly
- **Rate Limit**: 60 requests/minute
- **Fields**: CWE ID, name, description, mitigations, detection methods

### 3. OWASP (Open Web Application Security Project)
- **Source**: OWASP security standards
- **Data Type**: Security standards
- **Update Frequency**: Quarterly
- **Rate Limit**: 60 requests/minute
- **Fields**: Control ID, title, description, implementation notes

### 4. MITRE ATT&CK
- **Source**: MITRE ATT&CK framework
- **Data Type**: Attack techniques
- **Update Frequency**: Quarterly
- **Rate Limit**: 60 requests/minute
- **Fields**: Technique ID, name, description, mitigations, detection

## Models

### VulnerabilityDatabase
Stores CVE and vulnerability data from NVD and other sources.

```python
class VulnerabilityDatabase(UUIDModel):
    tenant_id = models.UUIDField(db_index=True)
    source = models.CharField(max_length=64)  # 'cve', 'cwe', 'attack', 'owasp'
    external_id = models.CharField(max_length=128, db_index=True)
    title = models.CharField(max_length=512)
    description = models.TextField()
    severity = models.CharField(max_length=32)
    cvss_score = models.FloatField(null=True, blank=True)
    cvss_vector = models.CharField(max_length=128, blank=True)
    related_cves = models.JSONField(default=list)
    related_cwes = models.JSONField(default=list)
    attack_techniques = models.JSONField(default=list)
    published_date = models.DateTimeField(null=True, blank=True)
    last_modified = models.DateTimeField(null=True, blank=True)
    references = models.JSONField(default=list)
    neo4j_node_id = models.CharField(max_length=255, unique=True)
```

### SecurityStandard
Stores security standards and frameworks from OWASP, NIST, etc.

```python
class SecurityStandard(UUIDModel):
    tenant_id = models.UUIDField(db_index=True)
    framework = models.CharField(max_length=64)  # 'owasp_top10', 'nist_csf', 'iso27001'
    control_id = models.CharField(max_length=128, db_index=True)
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
```

### OpenDatasetSource
Manages data source configurations and sync schedules.

```python
class OpenDatasetSource(UUIDModel):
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
```

### DatasetIngestionLog
Tracks ingestion operations and performance metrics.

```python
class DatasetIngestionLog(UUIDModel):
    tenant_id = models.UUIDField(db_index=True)
    source = models.ForeignKey(OpenDatasetSource, on_delete=models.CASCADE)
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
```

### DemoDataProfile
Defines demo data generation scenarios.

```python
class DemoDataProfile(UUIDModel):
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
```

### LoadTestScenario
Defines load testing scenarios for performance validation.

```python
class LoadTestScenario(UUIDModel):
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
```

## API Endpoints

### Vulnerability Database
- `GET /api/v1/ontology/vulnerabilities/` - List vulnerabilities
- `GET /api/v1/ontology/vulnerabilities/by_severity/` - Filter by severity
- `GET /api/v1/ontology/vulnerabilities/by_source/` - Filter by source
- `GET /api/v1/ontology/vulnerabilities/{id}/` - Get specific vulnerability

### Security Standards
- `GET /api/v1/ontology/standards/` - List standards
- `GET /api/v1/ontology/standards/by_framework/` - Filter by framework
- `GET /api/v1/ontology/standards/{id}/` - Get specific standard

### Dataset Sources
- `GET /api/v1/ontology/dataset-sources/` - List data sources
- `POST /api/v1/ontology/dataset-sources/` - Create data source
- `GET /api/v1/ontology/dataset-sources/{id}/` - Get specific source
- `PUT /api/v1/ontology/dataset-sources/{id}/` - Update source
- `DELETE /api/v1/ontology/dataset-sources/{id}/` - Delete source
- `POST /api/v1/ontology/dataset-sources/{id}/sync/` - Trigger sync
- `POST /api/v1/ontology/dataset-sources/sync_all/` - Sync all sources
- `GET /api/v1/ontology/dataset-sources/status/` - Get sync status

### Demo Data Profiles
- `GET /api/v1/ontology/demo-profiles/` - List profiles
- `POST /api/v1/ontology/demo-profiles/` - Create profile
- `GET /api/v1/ontology/demo-profiles/{id}/` - Get specific profile
- `PUT /api/v1/ontology/demo-profiles/{id}/` - Update profile
- `DELETE /api/v1/ontology/demo-profiles/{id}/` - Delete profile
- `POST /api/v1/ontology/demo-profiles/{id}/generate/` - Generate demo data

### Load Test Scenarios
- `GET /api/v1/ontology/load-test-scenarios/` - List scenarios
- `POST /api/v1/ontology/load-test-scenarios/` - Create scenario
- `GET /api/v1/ontology/load-test-scenarios/{id}/` - Get specific scenario
- `PUT /api/v1/ontology/load-test-scenarios/{id}/` - Update scenario
- `DELETE /api/v1/ontology/load-test-scenarios/{id}/` - Delete scenario
- `POST /api/v1/ontology/load-test-scenarios/{id}/run/` - Run load test

### Ingestion Logs
- `GET /api/v1/ontology/ingestion-logs/` - List logs
- `GET /api/v1/ontology/ingestion-logs/{id}/` - Get specific log
- `GET /api/v1/ontology/ingestion-logs/recent/` - Get recent logs
- `GET /api/v1/ontology/ingestion-logs/by_source/` - Filter by source

## Management Commands

### Sync Open Datasets
```bash
# Sync all sources for a tenant
python manage.py sync_open_datasets --tenant-id <tenant-id>

# Sync specific source
python manage.py sync_open_datasets --tenant-id <tenant-id> --source nvd

# Force sync even if not due
python manage.py sync_open_datasets --tenant-id <tenant-id> --force

# Dry run to see what would be synced
python manage.py sync_open_datasets --tenant-id <tenant-id> --dry-run
```

### Generate Demo Data
```bash
# List available profiles
python manage.py generate_demo_data --tenant-id <tenant-id> --list-profiles

# Generate demo data for specific profile
python manage.py generate_demo_data --tenant-id <tenant-id> --profile startup
```

### Run Load Tests
```bash
# List available scenarios
python manage.py run_load_tests --tenant-id <tenant-id> --list-scenarios

# Run specific scenario
python manage.py run_load_tests --tenant-id <tenant-id> --scenario small
```

## Configuration

### Environment Variables
```bash
# NVD API Configuration
NVD_API_KEY=your_api_key_here  # Optional, for higher rate limits

# CWE Configuration
CWE_DATA_URL=https://cwe.mitre.org/data/xml/cwec_v4.12.xml.zip

# OWASP Configuration
OWASP_DATA_URL=https://owasp.org

# ATT&CK Configuration
ATTACK_API_URL=https://attack.mitre.org/api

# Sync Configuration
DEFAULT_SYNC_INTERVAL_HOURS=24
DEFAULT_BATCH_SIZE=1000
DEFAULT_RATE_LIMIT_PER_MINUTE=60
```

### Django Settings
```python
# settings.py
OPEN_DATASET_CONFIG = {
    'NVD': {
        'API_KEY': os.getenv('NVD_API_KEY'),
        'RATE_LIMIT': 50,
        'BATCH_SIZE': 2000,
    },
    'CWE': {
        'RATE_LIMIT': 60,
        'BATCH_SIZE': 1000,
    },
    'OWASP': {
        'RATE_LIMIT': 60,
        'BATCH_SIZE': 1000,
    },
    'ATTACK': {
        'RATE_LIMIT': 60,
        'BATCH_SIZE': 1000,
    },
}
```

## Usage Examples

### 1. Initial Setup
```python
from ontology.models import OpenDatasetSource
from ontology.adapters.open_datasets.manager import OpenDatasetManager

# Create data sources
sources = [
    {
        'source_name': 'nvd',
        'data_type': 'vulnerabilities',
        'source_url': 'https://services.nvd.nist.gov/rest/json/cves/2.0',
        'sync_interval_hours': 24,
        'batch_size': 2000,
        'rate_limit_per_minute': 50,
    },
    {
        'source_name': 'cwe',
        'data_type': 'standards',
        'source_url': 'https://cwe.mitre.org/data/xml/cwec_v4.12.xml.zip',
        'sync_interval_hours': 168,  # Weekly
        'batch_size': 1000,
        'rate_limit_per_minute': 60,
    },
    {
        'source_name': 'owasp',
        'data_type': 'standards',
        'source_url': 'https://owasp.org',
        'sync_interval_hours': 2160,  # Quarterly
        'batch_size': 1000,
        'rate_limit_per_minute': 60,
    },
    {
        'source_name': 'attack',
        'data_type': 'techniques',
        'source_url': 'https://attack.mitre.org/api',
        'sync_interval_hours': 2160,  # Quarterly
        'batch_size': 1000,
        'rate_limit_per_minute': 60,
    },
]

for source_data in sources:
    OpenDatasetSource.objects.create(
        tenant_id=tenant_id,
        **source_data
    )
```

### 2. Manual Sync
```python
# Sync all sources
manager = OpenDatasetManager(tenant_id)
results = manager.sync_all_sources(force=True)

# Sync specific source
source = OpenDatasetSource.objects.get(tenant_id=tenant_id, source_name='nvd')
result = manager.sync_source(source)
```

### 3. Query Data
```python
from ontology.models import VulnerabilityDatabase, SecurityStandard

# Get recent vulnerabilities
recent_vulns = VulnerabilityDatabase.objects.filter(
    tenant_id=tenant_id,
    source='cve',
    published_date__gte=timezone.now() - timedelta(days=7)
).order_by('-published_date')

# Get OWASP controls
owasp_controls = SecurityStandard.objects.filter(
    tenant_id=tenant_id,
    framework='owasp_top10_2021'
).order_by('control_id')

# Get high severity vulnerabilities
high_severity = VulnerabilityDatabase.objects.filter(
    tenant_id=tenant_id,
    severity='high'
).order_by('-cvss_score')
```

### 4. Demo Data Generation
```python
# Create demo profile
profile = DemoDataProfile.objects.create(
    tenant_id=tenant_id,
    profile_name='startup',
    scenario_type='small_company',
    description='Small startup with basic security needs',
    asset_count=25,
    finding_count=100,
    vulnerability_count=50,
    control_count=30,
    severity_distribution={
        'critical': 5,
        'high': 15,
        'medium': 25,
        'low': 5
    },
    industry_focus='technology',
    compliance_frameworks=['SOC2'],
    included_sources=['nvd', 'owasp']
)

# Generate demo data
manager = OpenDatasetManager(tenant_id)
result = manager.create_demo_data('startup')
```

### 5. Load Testing
```python
# Create load test scenario
scenario = LoadTestScenario.objects.create(
    tenant_id=tenant_id,
    scenario_name='medium_load',
    scale_level='medium',
    description='Medium scale load test',
    asset_count=100,
    finding_count=500,
    user_count=50,
    concurrent_operations=25,
    target_response_time_ms=500,
    target_throughput_ops_per_second=100,
    target_availability_percent=99.9,
    duration_minutes=30,
    data_complexity='medium'
)

# Run load test
manager = OpenDatasetManager(tenant_id)
result = manager.run_load_test('medium_load')
```

## Monitoring and Troubleshooting

### Logs
- **Ingestion Logs**: Track sync operations and performance
- **Error Logs**: Detailed error information for failed operations
- **Performance Metrics**: Throughput, duration, and resource usage

### Common Issues

1. **Rate Limiting**
   - Symptoms: 429 HTTP errors, slow sync
   - Solution: Increase rate limit intervals, use API keys

2. **Memory Issues**
   - Symptoms: Out of memory errors during large syncs
   - Solution: Reduce batch size, increase server memory

3. **Network Timeouts**
   - Symptoms: Connection timeouts, incomplete syncs
   - Solution: Increase timeout values, check network connectivity

4. **Data Validation Errors**
   - Symptoms: Records failing validation
   - Solution: Check adapter normalization logic, update data models

### Performance Optimization

1. **Batch Size Tuning**
   - Start with default values
   - Monitor memory usage and adjust accordingly
   - Larger batches = faster sync, more memory usage

2. **Rate Limit Optimization**
   - Use API keys when available
   - Monitor rate limit headers
   - Adjust intervals based on source limits

3. **Database Optimization**
   - Ensure proper indexing
   - Use bulk operations for large datasets
   - Monitor query performance

## Security Considerations

1. **API Keys**: Store securely, rotate regularly
2. **Rate Limiting**: Respect source limits to avoid blocking
3. **Data Validation**: Validate all incoming data
4. **Error Handling**: Don't expose sensitive information in errors
5. **Access Control**: Ensure proper tenant isolation

## Future Enhancements

1. **Additional Sources**: Snyk, GitHub Security Advisories, etc.
2. **Real-time Updates**: Webhook-based updates
3. **Machine Learning**: Automated data enrichment
4. **Graph Integration**: Neo4j relationship mapping
5. **Advanced Analytics**: Trend analysis, correlation detection

## Support

For issues or questions:
1. Check the logs for detailed error information
2. Review the API documentation
3. Test with smaller datasets first
4. Contact the development team for assistance