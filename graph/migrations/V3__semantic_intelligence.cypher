-- Project Magellan - Semantic Intelligence Vector Index
-- Reference: SEMANTIC + CONTEXTUAL INTELLIGENCE Plan
-- Version: V3
-- Purpose: Enable semantic search with HNSW vector index, clustering, and analyst overrides

-- ===========================
-- Part 1: HNSW Vector Index (Tuned Parameters)
-- ===========================

-- Create HNSW vector index for Finding embeddings
-- Configuration optimized for 10M+ findings
CREATE VECTOR INDEX finding_embedding_idx IF NOT EXISTS
FOR (f:Finding) ON (f.embedding)
OPTIONS {
  indexConfig: {
    `vector.dimensions`: 384,
    `vector.similarity_function`: 'cosine',
    `hnsw.m`: 16,              -- Connections per layer (balance: accuracy vs memory)
    `hnsw.efConstruction`: 200, -- Build-time accuracy (higher = slower build, better recall)
    `hnsw.efSearch`: 50          -- Query-time recall (tune by ROC analysis)
  }
};

-- Note: efSearch can be overridden per-query for precision/speed tradeoff
-- Typical values: efSearch=50 for p95<150ms, efSearch=100 for higher recall

-- ===========================
-- Part 2: Safety Constraints (Prevent Data Integrity Issues)
-- ===========================

-- Finding identity (composite key: id + tenant_id)
CREATE CONSTRAINT finding_pk IF NOT EXISTS
FOR (f:Finding) REQUIRE (f.id, f.tenant_id) IS NODE KEY;

-- FindingCluster scope uniqueness (prevent duplicate clusters)
CREATE CONSTRAINT cluster_scope_unique IF NOT EXISTS
FOR (c:FindingCluster) REQUIRE (c.scope_key, c.tenant_id) IS UNIQUE;

-- AnalystDecision identity
CREATE CONSTRAINT analyst_decision_pk IF NOT EXISTS
FOR (a:AnalystDecision) REQUIRE (a.id, a.tenant_id) IS NODE KEY;

-- ===========================
-- Part 3: Performance Indexes
-- ===========================

-- Tenant isolation (fast post-filter after vector search)
CREATE INDEX finding_tenant_idx IF NOT EXISTS
FOR (f:Finding) ON (f.tenant_id);

-- Environment-partitioned reads (for context-aware queries)
CREATE INDEX finding_env_idx IF NOT EXISTS
FOR (f:Finding) ON (f.env);

-- Cluster canonical lookup
CREATE INDEX cluster_canonical_idx IF NOT EXISTS
FOR (c:FindingCluster) ON (c.canonical_finding_id);

-- Embedding version for migration queries
CREATE INDEX finding_embedding_version_idx IF NOT EXISTS
FOR (f:Finding) ON (f.embedding_version);

-- ===========================
-- Part 4: Node Schema Documentation
-- ===========================

-- Finding (Enhanced with Semantic Properties)
-- (:Finding {
--     id: uuid,
--     tenant_id: uuid,
--     
--     -- Core properties (existing)
--     title: string,
--     severity: string,
--     status: string,
--     taxonomy: map,
--     
--     -- Semantic properties (NEW)
--     embedding: [384 floats],           -- REQUIRED for semantic features
--     embedding_version: string,          -- e.g., "st/all-MiniLM-L6-v2@sha256:abc123"
--     embedding_source: string,           -- "pioneer"
--     text_fingerprint: string,           -- SHA256 of normalized text
--     semantic_pipeline_version: string,  -- e.g., "sem:v1.0.0"
--     similarity_cluster_id: uuid,        -- Link to FindingCluster
--     
--     -- Contextual properties (NEW)
--     env: string,                        -- dev/staging/prod
--     criticality: int,                   -- 1-5
--     business_unit: string,
--     compliance_frameworks: [string]
-- })

-- FindingCluster (NEW Node Type)
-- (:FindingCluster {
--     id: uuid,
--     tenant_id: uuid,
--     scope_key: string,          -- "{tenant_id}|{asset_urn}|{env}"
--     canonical_finding_id: uuid,  -- Primary finding in cluster
--     observation_count: int,      -- How many findings in cluster
--     avg_similarity: float,       -- Average pairwise similarity
--     created_at: datetime,
--     last_recomputed_at: datetime
-- })

-- AnalystDecision (NEW Node Type)
-- (:AnalystDecision {
--     id: uuid,
--     tenant_id: uuid,
--     action: string,              -- 'split' | 'merge'
--     finding1_id: uuid,
--     finding2_id: uuid,
--     analyst_email: string,
--     analyst_role: string,        -- security_engineer | security_admin
--     requires_approval: boolean,
--     approved_by_email: string,
--     approved_at: datetime,
--     supersedes_decision_id: uuid, -- For rollback chain
--     reason: string,
--     affected_finding_count: int,
--     expires_at: datetime,        -- Optional expiry
--     created_at: datetime
-- })

-- ===========================
-- Part 5: Relationship Types
-- ===========================

-- Finding to Cluster (with explainability)
-- (:Finding)-[:IN_CLUSTER {
--     score: float,               -- Exact cosine similarity (post-HNSW recompute)
--     merged_at: datetime,
--     explain: [string]           -- ["semantic 0.91", "same env=prod", "same file"]
-- }]->(:FindingCluster)

-- Analyst Override (prevents auto-merge)
-- (:Finding)-[:MANUALLY_SPLIT {
--     analyst_email: string,
--     reason: string,
--     created_at: datetime,
--     expires_at: datetime
-- }]->(:Finding)

-- Analyst Override (forces merge)
-- (:Finding)-[:MANUALLY_MERGED {
--     analyst_email: string,
--     reason: string,
--     created_at: datetime
-- }]->(:Finding)

-- ===========================
-- Part 6: Verification Queries
-- ===========================

-- Verify vector index was created
SHOW INDEXES YIELD name, type, labelsOrTypes, properties, options
WHERE name = 'finding_embedding_idx'
RETURN name, type, labelsOrTypes, properties, options;

-- Verify constraints
SHOW CONSTRAINTS YIELD name, type, entityType, labelsOrTypes, properties
WHERE name IN ['finding_pk', 'cluster_scope_unique', 'analyst_decision_pk']
RETURN name, type, entityType, labelsOrTypes, properties;

-- Verify indexes
SHOW INDEXES YIELD name, type, labelsOrTypes, properties
WHERE name IN ['finding_tenant_idx', 'finding_env_idx', 'cluster_canonical_idx']
RETURN name, type, labelsOrTypes, properties;

-- ===========================
-- Part 7: Usage Examples
-- ===========================

-- Example 1: Vector search with tenant isolation
-- CALL db.index.vector.queryNodes('finding_embedding_idx', 50, $query_embedding)
-- YIELD node, score
-- WITH node, score
-- WHERE node.tenant_id = $tenant_id AND score >= 0.70
-- RETURN node, score ORDER BY score DESC LIMIT 50;

-- Example 2: Create cluster
-- CREATE (c:FindingCluster {
--     id: randomUUID(),
--     tenant_id: $tenant_id,
--     scope_key: $scope_key,
--     canonical_finding_id: $canonical_id,
--     observation_count: 1,
--     created_at: datetime()
-- })

-- Example 3: Link finding to cluster
-- MATCH (f:Finding {id: $finding_id, tenant_id: $tenant_id})
-- MATCH (c:FindingCluster {id: $cluster_id, tenant_id: $tenant_id})
-- CREATE (f)-[:IN_CLUSTER {
--     score: $exact_cosine_score,
--     merged_at: datetime(),
--     explain: $explain_array
-- }]->(c)

-- Example 4: Record analyst split decision
-- CREATE (a:AnalystDecision {
--     id: randomUUID(),
--     tenant_id: $tenant_id,
--     action: 'split',
--     finding1_id: $f1_id,
--     finding2_id: $f2_id,
--     analyst_email: $analyst_email,
--     reason: $reason,
--     created_at: datetime()
-- })
-- WITH a
-- MATCH (f1:Finding {id: $f1_id}), (f2:Finding {id: $f2_id})
-- CREATE (f1)-[:MANUALLY_SPLIT {
--     analyst_email: $analyst_email,
--     reason: $reason,
--     created_at: datetime()
-- }]->(f2)

-- ===========================
-- Part 8: Migration Complete
-- ===========================

-- Log completion
-- Note: This migration is idempotent - safe to run multiple times
RETURN 'V3__semantic_intelligence migration complete' as status;

