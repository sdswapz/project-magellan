# Project Magellan API Documentation Links

Magellan exposes GraphQL and REST APIs for querying the security ontology, risk metrics, and compliance data. Use these resources during development and integration work.

## Reference Material
- **GraphQL Playground**: `https://magellan.<env>.gosentrix.io/graphql` (requires Aegis JWT scope `magellan.graphql`)
- **GraphQL Schema SDL**: `docs/ONTOLOGY_COMPLETE.md#graphql-schema`
- **REST OpenAPI UI**: `https://magellan.<env>.gosentrix.io/api/docs/`
- **REST Schema JSON**: `https://magellan.<env>.gosentrix.io/api/schema/`
- **Compliance Report Spec**: `docs/CRS_COMPLETE.md`
- **ML Assist API Notes**: `docs/ML_ASSIST_COMPLETE.md`

## GraphQL Highlights
| Operation | Description | Notes |
| --- | --- | --- |
| `query { assets(filter: ...) }` | Fetch assets with filters (tenant-scoped) | Supports pagination, sorting |
| `mutation ingestFacts` | Bulk ontology fact ingestion from Pioneer | Idempotent via `batchId` |
| `query riskLandscape` | Retrieve aggregated risk metrics per domain | Backed by risk engine pipeline |
| `query complianceReadiness` | SOC2/ISO readiness levels | Uses compliance rules stored in CRS |
| `subscription riskChanges` | Stream risk deltas in near real time | Delivered via WebSocket over mTLS |

## REST Endpoints
| Endpoint | Purpose | Notes |
| --- | --- | --- |
| `GET /api/v1/assets` | REST alternative to GraphQL assets query | Supports `tenant_id`, `risk_level` filters |
| `POST /api/v1/ontology/facts` | Batch ingest facts (Pioneer fallback) | Same schema as GraphQL `ingestFacts` |
| `GET /api/v1/risks/{id}` | Retrieve detailed risk analysis | Includes contributing findings |
| `GET /api/v1/compliance/reports/{framework}` | Download compliance status report | Formats: JSON, PDF (async) |
| `POST /api/v1/ml-assist/recommendations` | Fetch ML-suggested mitigations | Accepts asset/control context payload |

## Environment Matrix
| Environment | Base URL | Notes |
| --- | --- | --- |
| Development | `https://magellan.dev.gosentrix.io` | Neo4j Aura dev cluster, sample data |
| Staging | `https://magellan.stg.gosentrix.io` | Full dataset, mirrors production schema |
| Production | `https://magellan.gosentrix.io` | Customer data, strict rate limits |

## Tooling
- **Python Client**: `pip install gosentrix-magellan`
- **TypeScript SDK**: `npm install @gosentrix/magellan-sdk`
- **GraphQL Docs**: auto generated via `npm run generate:graphql-docs` output located in `docs/graphql/`

Report documentation gaps via Jira component **Magellan :: API**.
