# Project Magellan Infrastructure Requirements

Magellan delivers the security ontology, risk analytics, and compliance readiness engine relying on Neo4j, Django APIs, and ML pipelines. This document summarizes infrastructure expectations for production.

## 1. Core Services
- **API Layer**: Django 4.2 (GraphQL via Graphene + DRF)
  - 3–5 replicas (`magellan-api`) behind Cassini ingress
  - Resources: 1 CPU / 2 GiB RAM per pod (scale when p95 latency > 750 ms)
- **Worker Layer**: Celery workers executing ingestion + risk recompute
  - 4 replicas baseline, 1.5 CPU / 3 GiB RAM each
  - Scheduler (`magellan-beat`) 1 replica, 250m CPU / 1 GiB RAM
- **ML Assist Service**: FastAPI-based microservice (`ml-assist`) with GPU optional; 1 replica (2 CPU / 4 GiB RAM)

## 2. Data Stores
- **Neo4j Enterprise 5.x**
  - 3-node causal cluster (1 primary, 2 secondaries)
  - Each node: 8 vCPU, 32 GiB RAM, NVMe storage (1 TB baseline)
  - Backup: daily `neo4j-admin backup` to S3 with 14-day retention
- **PostgreSQL** (operational metadata, compliance reporting)
  - Multi-AZ cluster, 100 GB storage, PITR enabled
- **Redis 6.2** for caching risk scores, query results, WebSocket sessions
  - 2 shards with replica, `maxmemory-policy allkeys-lru`
- **Vector Store**: Milvus or OpenSearch HNSW index for semantic search (3 nodes, 16 GiB RAM each)

## 3. Messaging & Streaming
- Kafka topics:
  - `magellan.ontology.ingest` (from Pioneer)
  - `magellan.risk.events` (downstream analytics)
  - `magellan.audit.events`
- Debezium connector exports changes to data lake (`gosentrix-lake-house`)

## 4. Networking & Security
- Ingress via Cassini with mTLS; JWT scopes enforced (`magellan.*`)
- Egress allowlist: Pioneer, Aegis, ML Assist, compliance PDF generator
- Secrets stored in Vault (`secret/magellan/<env>`), rotated every 90 days
- Network policies restricting API pods to mesh traffic only
- Neo4j bolt port (7687) private within VPC; use bastion or Teleport for admin access

## 5. Observability
- Metrics: Prometheus scrapable endpoints `/metrics` (API, workers), Neo4j exporter
- Logs: Fluent Bit → Loki/ELK (`logs/magellan/*.log`, `neo4j/logs/*.log`)
- Traces: OpenTelemetry instrumentation -> Tempo (`service.name=magellan-api`)
- Dashboards:
  - `Magellan - Ontology Health`
  - `Magellan - Risk Engine`
  - `Magellan - Compliance Status`

## 6. CI/CD
- GitHub Actions workflow `.github/workflows/magellan-deploy.yml`
  - Unit tests (`pytest`)
  - GraphQL schema diff check
  - Integration tests with Pioneer fixture data
  - Build/push container images (`magellan-api`, `magellan-worker`, `ml-assist`)
  - Trigger ArgoCD sync

## 7. Compliance & Governance
- SOC 2 controls: access logs retained 1 year, quarterly DR test
- GDPR: `python manage.py purge_tenant` for right-to-be-forgotten
- Role-based access for Neo4j via LDAP/OIDC integration
- Audit logs shipped to SIEM (`magellan.audit` index)

Update this document when topology, capacity, or dependencies change.
