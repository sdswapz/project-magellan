-- Project Magellan - Vector Index Rebuild Procedure
-- Reference: SEMANTIC + CONTEXTUAL INTELLIGENCE Plan
-- Version: V4
-- Purpose: Zero-downtime index rebuild template

-- ===========================
-- Zero-Downtime Index Rebuild Strategy
-- ===========================

-- This migration provides the TEMPLATE for index rebuilds.
-- Actual rebuild is done via the rebuild_vector_index_zero_downtime() Celery task.

-- Step 1: Create new index with updated parameters (example with _v2 suffix)
-- CREATE VECTOR INDEX finding_embedding_idx_v2 IF NOT EXISTS
-- FOR (f:Finding) ON (f.embedding)
-- OPTIONS {
--   indexConfig: {
--     `vector.dimensions`: 384,
--     `vector.similarity_function`: 'cosine',
--     `hnsw.m`: 32,               -- Example: increased from 16
--     `hnsw.efConstruction`: 300,  -- Example: increased from 200
--     `hnsw.efSearch`: 100          -- Example: increased from 50
--   }
-- };

-- Step 2: Monitor index build progress
-- SHOW INDEXES YIELD name, state, populationPercent
-- WHERE name = 'finding_embedding_idx_v2'
-- RETURN name, state, populationPercent;
-- 
-- Poll every 30 seconds until state = 'ONLINE'
-- Estimated time for 10M findings: 60-90 minutes

-- Step 3: Switch application queries to new index
-- (Done via Celery task updating cache)
-- cache.set('vector_index_name', 'finding_embedding_idx_v2')

-- Step 4: Warmup new index (run sample queries)
-- CALL db.index.vector.queryNodes('finding_embedding_idx_v2', 10, $sample_embedding)
-- YIELD node, score
-- RETURN node, score;

-- Step 5: Monitor traffic on new index
-- Check metrics: query latency, error rate, recall quality
-- Duration: 10-15 minutes

-- Step 6: Drop old index (when confident)
-- DROP INDEX finding_embedding_idx IF EXISTS;

-- Step 7: Rename new index (manual - Neo4j doesn't support index rename)
-- Option A: Live with _v2 suffix
-- Option B: Rebuild again with original name (use v2 as temp)

-- ===========================
-- Rollback Procedure
-- ===========================

-- If new index has issues, instant rollback:
-- cache.set('vector_index_name', 'finding_embedding_idx')  -- Switch back
--
-- Then:
-- DROP INDEX finding_embedding_idx_v2;  -- Clean up new index

-- ===========================
-- Index Health Monitoring
-- ===========================

-- Check index state (used by monitor_vector_index_health task)
-- CALL db.index.vector.queryNodes('finding_embedding_idx', 1, [0.0] * 384)
-- YIELD node, score
-- RETURN 'healthy' as status;

-- If query fails or times out:
-- - Set cache: vector_index_state = 'degraded'
-- - Disable semantic features via kill-switch
-- - Alert operations team

-- ===========================
-- Best Practices
-- ===========================

-- 1. Always create with _v2 suffix first (never overwrite in-place)
-- 2. Monitor build progress (can take 60-90 min for 10M nodes)
-- 3. Test queries before switching traffic
-- 4. Switch traffic via cache (instant, reversible)
-- 5. Monitor for 10-15 min before dropping old index
-- 6. Keep old index for 24h as safety net

-- ===========================
-- Parameter Tuning Guide
-- ===========================

-- m (connections per layer):
-- - Default: 16 (good balance)
-- - Higher (32, 64): Better recall, more memory, slower build
-- - Lower (8): Faster build, less memory, lower recall

-- efConstruction (build-time accuracy):
-- - Default: 200 (good quality)
-- - Higher (300, 400): Better index quality, slower build
-- - Lower (100): Faster build, may need higher efSearch at query time

-- efSearch (query-time recall):
-- - Default: 50 (balance speed/recall)
-- - Higher (100, 200): Better recall, slower queries
-- - Lower (20, 30): Faster queries, may miss relevant results
-- - Can be overridden per-query based on use case

-- Recommended tuning process:
-- 1. Build index with conservative params (m=16, ef=200)
-- 2. Measure recall with test queries
-- 3. If recall < target: increase efSearch first, then efConstruction
-- 4. If query latency > target: decrease efSearch
-- 5. If memory constrained: decrease m

-- ===========================
-- Migration Complete
-- ===========================

RETURN 'V4__index_rebuild_procedure template ready' as status;

