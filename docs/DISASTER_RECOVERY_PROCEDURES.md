# Project Magellan Disaster Recovery Procedures

Magellan maintains the security ontology, risk engine, and compliance analytics. Target objectives:
- **RPO**: ≤ 15 minutes (Neo4j + Postgres backups, Kafka offsets)
- **RTO**: ≤ 75 minutes for full restoration

## 1. Preparedness
- **Neo4j Backups**: Nightly `neo4j-admin backup --from=<cluster> --backup-dir s3://gosentrix-dr/magellan/neo4j` + weekly restore tests
- **PostgreSQL**: PITR enabled with 7-day retention; nightly logical dump
- **Kafka**: MirrorMaker replicates critical topics to DR cluster
- **Vector Index**: Daily snapshot stored in `s3://gosentrix-dr/magellan/vector`
- **Runbooks**: Reviewed quarterly with Ontology & Risk team
- **Chaos Testing**: Monthly failover simulation using staging environment

## 2. Incident Classification
| Severity | Scenario | Example |
| --- | --- | --- |
| SEV-1 | Complete outage | Neo4j cluster unavailable, API 500s |
| SEV-2 | Data inconsistency | Risk scores incorrect, compliance data stale |
| SEV-3 | Degraded performance | Latency spikes, but service responds |

## 3. Recovery Steps (SEV-1)
1. **Declare Incident** (PagerDuty: Magellan) and freeze deployments (`argocd app suspend magellan-*`)
2. **Neo4j Restoration**
   - Provision standby cluster via Terraform (`terraform apply -target=module.magellan_neo4j`)
   - Restore latest backup: `neo4j-admin restore --from=<backup> --force`
   - Re-point application connection strings to standby
3. **PostgreSQL Failover**
   - Promote replica or restore snapshot to alternate cluster
   - Run migrations (`python manage.py migrate`)
4. **Kafka Sync**
   - Switch consumers to DR Kafka (`magellan.risk.events`)
   - Restore offsets using `kafka-consumer-groups --reset-offsets`
5. **Redeploy Services**
   - ArgoCD sync `magellan-api`, `magellan-worker`, `ml-assist`
   - Validate health endpoints
6. **Pipeline Catch-up**
   - Replay backlog from Pioneer: `python manage.py ingest_backlog --since <timestamp>`
   - Recompute risk: `python manage.py recompute_risk --tenant all`
   - Refresh ML recommendations: `python manage.py mlassist_refresh --all`
7. **Verification**
   - Synthetic GraphQL query `riskLandscape`
   - Compliance report generation
   - Grafana dashboards return to baseline

## 4. Data Inconsistency Recovery (SEV-2)
- Identify corrupted segments using `tenant_audit`
- Restore specific subgraph using `neo4j-admin load --database <tenant>`
- Re-run risk recompute for affected tenants
- Notify compliance stakeholders if CRS impacted

## 5. Communication
- StatusPage update within 20 minutes
- Notify Pioneer + Voyager leads (dependent services)
- Tenant advisory email if RPO exceeded or data integrity affected
- Postmortem due within 5 business days (`docs/postmortems/Magellan.md`)

## 6. Post-Recovery Tasks
- Validate Neo4j cluster sync and re-enable automatic backups
- Resume ArgoCD sync + CI pipelines
- Review incident metrics, update capacity or alert thresholds
- Capture lessons learned and update this runbook
