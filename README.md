# Project Magellan - Security Ontology & SDLC Risk Graph

**Project Magellan** is a graph-based security ontology system that models the entire SDLC with relationships between assets, threats, controls, findings, and risks. It integrates with Project Aegis for authentication and Project Hermes for findings ingestion.

## 🎯 Overview

Magellan provides:
- **Graph-based ontology** with 9 node types and 12 relationship types
- **Deterministic risk engine** with explainability
- **Multi-tool deduplication** (per control type: SAST/DAST/SCA/IaC)
- **Control effectiveness** measurement via negative validation
- **SDLC phase modeling** (Plan → Build → Verify → Operate → Improve)
- **Tenant isolation** enforced at API and graph layers
- **Real-time risk calculation** with async batch processing

## 🏗️ Architecture

```
┌────────────────────────────────────────────┐
│           Kong Gateway (mTLS)              │
└───────┬─────────────┬──────────┬───────────┘
        │             │          │
   ┌────▼───┐   ┌────▼─────┐  ┌─▼────────┐
   │ Aegis  │   │ Hermes   │  │ Magellan │
   │ :8000  │   │ :8001    │  │ :8002    │
   └────┬───┘   └────┬─────┘  └─┬────────┘
        │            │           │
    Postgres     Postgres     Neo4j
```

## 📊 Graph Schema

### Node Types (All include `tenant_id` + `schema_version`)

- **Asset** - Services, repos, hosts, APIs
- **Threat** - STRIDE threats
- **Control** - Security controls
- **Finding** - Vulnerabilities from tools
- **Risk** - Calculated risk scores
- **Phase** - SDLC phases
- **Persona** - Users, teams, owners
- **ComplianceReq** - Compliance mappings
- **ArtifactRef** - Evidence references

### Relationships (12 types)

```cypher
(Asset)-[:IN_PHASE]->(Phase)
(Asset)-[:PROTECTED_BY]->(Control)
(Asset)-[:EXPOSED_TO]->(Threat)
(Threat)-[:MITIGATED_BY]->(Control)
(Finding)-[:AFFECTS {first_seen, last_seen}]->(Asset)
(Finding)-[:VALIDATES]->(Control)  # Negative validation
(Finding)-[:SAME_AS]->(Finding)     # Deduplication
(Risk)-[:COMBINES]->(Asset)
... and more
```

## 🚀 Quick Start

### Prerequisites

- Python 3.9+
- Neo4j 5.x
- Redis (for Celery)
- PostgreSQL (optional, SQLite for dev)

### Installation

```bash
# Clone and setup
cd "Project Magellan"
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Run migrations
python manage.py migrate

# Start development server
python manage.py runserver 8002
```

### Environment Variables

Create a `.env` file:

```bash
# Django
SECRET_KEY=your-secret-key
DEBUG=True

# Neo4j
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=password

# Aegis (Auth)
AEGIS_API_URL=http://localhost:8000
AEGIS_SERVICE_SECRET=your-secret
AEGIS_JWT_AUDIENCE=gosentrix-api

# Celery
CELERY_BROKER_URL=redis://localhost:6379/2
CELERY_RESULT_BACKEND=redis://localhost:6379/2
```

### Apply Neo4j Migrations

```bash
# Run Cypher migrations manually
cat graph/migrations/V1__seed.cypher | cypher-shell -u neo4j -p password
cat graph/migrations/V2__constraints.cypher | cypher-shell -u neo4j -p password
```

### Start Celery Worker

```bash
celery -A magellan_service worker -l info
```

## 📡 API Endpoints

### Import Findings

```bash
POST /api/v1/ontology/import
Headers:
  Authorization: Bearer <JWT>
  X-Tenant-ID: <uuid>
  X-Request-ID: <uuid>

Body:
{
  "tool": "codeql",
  "control": "sast",
  "phase": "build",
  "findings": [...]
}
```

### Query Assets

```bash
GET /api/v1/ontology/assets/
GET /api/v1/ontology/assets/{id}/
GET /api/v1/ontology/assets/{id}/risk_graph/
```

### Risk Graph

```bash
GET /api/v1/ontology/graph/risk?asset_id=<uuid>
```

### Health Check

```bash
GET /api/v1/ontology/health
```

## 📚 Documentation

- **API Docs**: http://localhost:8002/api/docs/
- **OpenAPI Schema**: http://localhost:8002/api/schema/

## 🧪 Testing

### Run Tests

```bash
python manage.py test
```

### Test Fixtures

Sample fixtures in `fixtures/`:
- `sast.sarif.json` - SARIF format (CodeQL)
- `sbom.cyclonedx.json` - CycloneDX SBOM

## 🔧 Components

### Core Services

- **SecurityGraphService** - Neo4j operations
- **RiskEngine** - Deterministic risk calculation
- **FindingDedupService** - Multi-tool deduplication
- **HermesImportService** - Finding ingestion

### Models

- 8 Django models with tenant isolation
- All models reference Neo4j node IDs
- Metadata in Postgres, relationships in Neo4j

### Celery Tasks

- `ingest_normalized_payload` - Async import
- `recompute_control_effectiveness` - Recalculate
- `recompute_risk` - Update risk scores
- `backfill_phase_links` - Maintenance
- `cleanup_expired_artifacts` - Retention

## 📊 Risk Engine

### Formulas (v1.0)

```python
# Control Coverage
C = clamp(1 - Σ(w_i * e_i), 0, 1)

# Finding Pressure
F = Σ(sev_weight(open)) / (1 + Σ(sev_weight(fixed))/2)

# Inherent Risk
R0 = 5 * (likelihood/5) * (impact/5)

# Residual Risk
R = clamp(R0 * (1 - C) + 2 * F, 0, 5)

# Delta
Δ = R0 - R
```

### Explainability

Every risk calculation includes:
- Input values
- Weight configuration
- Component breakdown
- Contributing findings and controls

## 🔒 Security

- **Authentication**: Aegis JWT (RS256, JWKS)
- **Authorization**: Feature-based permissions
- **Tenant Isolation**: Enforced at API + graph layers
- **Rate Limiting**: 10/min for imports
- **Evidence Storage**: URI+hash only (S3/GCS)
- **PII Redaction**: Automatic scrubbing

## 🗄️ Data Retention

- **ArtifactRef**: 365 days
- **FindingObservation**: 180 days (rolled up)
- **Finding/Asset/Control/Risk**: Indefinite

## 📈 Monitoring

### Metrics (Prometheus)

```
magellan_findings_canonical_total
magellan_findings_observed_total
magellan_ingest_latency_ms
magellan_risk_recompute_duration_seconds
magellan_open_findings_total
```

### Dashboards

```promql
# Dedup ratio
sum(rate(magellan_findings_canonical_total[5m])) / 
sum(rate(magellan_findings_observed_total[5m]))

# Ingest p95
histogram_quantile(0.95, 
  sum(rate(magellan_ingest_latency_ms_bucket[5m])) by (le,tool))
```

## 🚢 Deployment

### Docker

```bash
docker-compose up -d
```

### Production Checklist

- [ ] Set strong `SECRET_KEY`
- [ ] Configure Neo4j with authentication
- [ ] Set up Redis cluster
- [ ] Configure `EVIDENCE_BUCKET` (S3/GCS)
- [ ] Enable mTLS between services
- [ ] Configure rate limits in Kong
- [ ] Set up Prometheus + Grafana
- [ ] Configure log aggregation
- [ ] Set up backup for Neo4j + Postgres
- [ ] Run Neo4j migrations
- [ ] Seed SDLC phases

## 🤝 Integration

### With Aegis (Auth)

1. Configure `AEGIS_API_URL`
2. Set `AEGIS_JWT_AUDIENCE`
3. Magellan validates JWTs via JWKS

### With Hermes (Findings)

1. Hermes POSTs to `/api/v1/ontology/import`
2. Magellan normalizes and deduplicates
3. Findings linked to assets in graph

## 📝 License

Proprietary - GoSentrix Engineering

## 👥 Team

GoSentrix Security Engineering Team

---

**Built with ❤️ for enterprise-grade security ontology**

