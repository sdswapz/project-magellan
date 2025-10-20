# Project Magellan Troubleshooting Guide

Magellan is the security ontology and risk analytics engine built on Neo4j, Django GraphQL/REST APIs, and ML-assisted scoring. Use this guide to triage incidents affecting graph ingestion, risk computation, or API availability.

## 1. Quick Health Checks
- API readiness: `curl -sS https://magellan.<env>.gosentrix.io/health/ready`
- Neo4j status: `cypher-shell -u neo4j -p $NEO4J_PASSWORD "CALL dbms.cluster.overview()"` (ensure all primaries available)
- Background workers: `kubectl get pods -l app=magellan-worker`
- Integration status: `python manage.py check_integrations`

## 2. Common Issues
| Symptom | Likely Cause | Resolution | Observability |
| --- | --- | --- | --- |
| GraphQL 500 errors | Schema migration pending | Run `python manage.py migrate` and redeploy API pods | Sentry event `GraphQLSchemaError` |
| Missing nodes/edges | Pioneer export backlog | Check Pioneer pipeline; trigger `python manage.py ingest_backlog` | Grafana `Magellan - Ingestion Health` |
| Risk scores stale | Risk engine worker crashed | Restart worker deployment `kubectl rollout restart deploy/magellan-worker` | Metric `risk_recompute_latency_seconds` |
| ML recommendations empty | Embedding service offline | Validate `ml-assist` service and re-run `python manage.py mlassist_refresh` | Logs `ml_assist.log` |
| Slow queries (>3s) | Missing Neo4j index | Run `python manage.py rebuild_indexes` | Neo4j Browser profiling |

## 3. Diagnostic Commands
- `python manage.py tenant_audit --tenant <id>`: verifies RLS and lineage
- `python manage.py dump_ontology --tenant <id> --format json`
- `python manage.py check_crs_status`: compliance readiness status
- Logs located in `logs/magellan/*.log` (API, workers, ML assist)
- Neo4j query log: `/var/lib/neo4j/logs/query.log`

## 4. Emergency Controls
- Pause ingestion: `python manage.py set_ingestion_mode paused`
- Disable ML assists: feature flag `ml_assist_enabled` via LaunchDarkly
- Fail closed for compliance dashboards by toggling `compliance_safe_mode`

## 5. Escalation Criteria
- Neo4j cluster health red
- GraphQL p95 latency > 1.5 s for >15 minutes
- Risk engine backlog > 10k nodes
- Compliance dashboards (SOC2/ISO) stale > 1 hour

If criteria met, page the Ontology & Risk on-call and document actions in incident ticket.
