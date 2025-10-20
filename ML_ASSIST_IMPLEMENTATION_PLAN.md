# Project Magellan - ML-Assist & Ontology Integration
## Implementation Plan

**Date**: 2025-10-13  
**Scope**: Control recommendations using semantic clustering + ontology views  
**Target**: Week 1-4 delivery (not separate Project Juno)

---

## Overview

Integrate ML-assisted control recommendations directly into Magellan using:
- Semantic clustering from PIONEER (canonical issues)
- Ontology views (pre-production, production, post-incident, compliance)
- Risk math (residual risk, delta risk)
- Feedback loops for continuous improvement

**Not building**: Separate Project Juno orchestration service  
**Building**: ML-Assist recommendation engine within existing Magellan service

---

## Core Components to Implement

### 1. Canonical Issues from Clustering
**File**: `ontology/models.py` (add CanonicalIssue model)

```python
class CanonicalIssue(UUIDModel):
    tenant_id = models.UUIDField(db_index=True)
    cluster_id = models.UUIDField(db_index=True)  # From PIONEER
    primary_taxonomy = models.JSONField()  # Majority CWE/CVE
    members_count = models.IntegerField(default=0)
    last_seen_at = models.DateTimeField()
    
    class Meta:
        unique_together = [['tenant_id', 'cluster_id']]
        indexes = [
            models.Index(fields=['tenant_id', 'last_seen_at']),
        ]
```

**Integration**: Sync from PIONEER FindingClusters to Magellan CanonicalIssues

---

### 2. Risk Math (Deterministic & Configurable)
**File**: `ontology/risk_calculator.py` (~200 lines)

```python
SEVERITY_WEIGHTS = {'critical': 10, 'high': 5, 'medium': 2, 'low': 1}
ASSET_MULTIPLIER = {1: 0.5, 2: 0.75, 3: 1.0, 4: 1.5, 5: 2.0}

def calculate_residual_risk(asset_id, as_of=None):
    counts = count_open_findings_by_severity(asset_id, as_of)
    m = ASSET_MULTIPLIER[get_asset(asset_id).criticality]
    return m * sum(SEVERITY_WEIGHTS[s] * counts.get(s, 0) for s in SEVERITY_WEIGHTS)

def calculate_delta_risk(asset_id, before_dt, after_dt):
    return (
        calculate_residual_risk(asset_id, after_dt) - 
        calculate_residual_risk(asset_id, before_dt)
    )
```

---

### 3. Ontology View Filters
**File**: `ontology/view_filters.py` (~150 lines)

```python
VIEW_PHASES = {
    "pre-production": ["plan", "build", "verify"],
    "production": ["operate"],
    "post-incident": ["improve"],
}

VIEW_CONTROL_MAP = {
    "pre-production": {
        "repository": ["SAST", "SCA", "secrets", "linter", "branch_protection"],
        "service": ["API_security_testing", "dependency_scanning"],
    },
    "production": {
        "service": ["WAF", "rate_limiting", "authentication", "monitoring"],
        "host": ["HIDS", "patch_mgmt", "config_hardening"],
    }
}

def filter_by_view(controls, asset, view):
    if not view:
        return controls
    
    allowed = VIEW_CONTROL_MAP.get(view, {}).get(asset.type, [])
    return [c for c in controls if c.slug in allowed]
```

---

### 4. Recommendation Engine
**File**: `ontology/recommendation_engine.py` (~400 lines)

```python
class RecommendationEngine:
    WEIGHTS = {
        'assoc': 0.35,      # Taxonomy association
        'neigh': 0.30,      # Neighbor gain
        'prev': 0.20,       # Prevalence
        'rec': 0.10,        # Recency
        'comp': 0.05        # Compliance lift
    }
    
    def recommend_controls(
        self,
        asset_id,
        view=None,
        framework=None,
        limit=10
    ):
        # 1. Cold-start guard (use defaults if no data)
        if is_cold_start(asset_id):
            return get_default_controls(asset, view)
        
        # 2. Get canonical issues for asset
        issues = get_canonical_issues_for_asset(asset_id)
        
        # 3. Get candidate controls (cluster-aware)
        candidates = []
        for issue in issues:
            candidates.extend(
                get_controls_for_taxonomy(issue.primary_taxonomy)
            )
        
        # 4. Filter by view + framework
        if view:
            candidates = filter_by_view(candidates, asset, view)
        if framework:
            candidates = filter_by_framework(candidates, framework)
        
        # 5. Score each candidate
        scored = []
        for control in candidates:
            score = self._calculate_score(control, asset, issues, framework)
            scored.append((control, score))
        
        # 6. Dedupe + sort
        scored = dedupe_by_control_id(scored)
        scored.sort(key=lambda x: x[1], reverse=True)
        
        # 7. Add confidence + explainability
        recommendations = []
        for control, score in scored[:limit]:
            recommendations.append({
                'control_id': str(control.id),
                'control_name': control.name,
                'score': round(score, 3),
                'confidence': self._calculate_confidence(control, asset),
                'explain': self._explain_recommendation(control, asset, issues)
            })
        
        return recommendations
    
    def _calculate_score(self, control, asset, issues, framework):
        # Association (taxonomy match)
        assoc = self._assoc_signal(control, issues)
        
        # Neighbor gain (similar assets)
        neigh = self._neighbor_gain(control, asset, issues)
        
        # Prevalence (how common)
        prev = self._prevalence_signal(control, asset)
        
        # Recency (recent deployments)
        rec = self._recency_signal(control)
        
        # Compliance lift
        comp = self._compliance_lift(control, framework) if framework else 0.0
        
        return (
            self.WEIGHTS['assoc'] * assoc +
            self.WEIGHTS['neigh'] * neigh +
            self.WEIGHTS['prev'] * prev +
            self.WEIGHTS['rec'] * rec +
            self.WEIGHTS['comp'] * comp
        )
```

---

### 5. Telemetry Models
**File**: `ontology/models.py` (add 4 models)

```python
class ControlEvent(UUIDModel):
    tenant_id = models.UUIDField(db_index=True)
    control_id = models.UUIDField()
    asset_id = models.UUIDField()
    event_type = models.CharField(max_length=32)  # deployed, removed, updated
    deployed_at = models.DateTimeField()
    source = models.CharField(max_length=64)  # manual, workflow, recommendation
    metadata = models.JSONField(default=dict)

class FindingLifecycle(UUIDModel):
    finding_id = models.UUIDField(db_index=True)
    cluster_id = models.UUIDField(null=True)
    status = models.CharField(max_length=32)
    severity = models.CharField(max_length=16)
    changed_at = models.DateTimeField()
    reason = models.TextField(blank=True)

class RecommendationFeedback(UUIDModel):
    tenant_id = models.UUIDField(db_index=True)
    asset_id = models.UUIDField()
    control_id = models.UUIDField()
    cluster_id = models.UUIDField(null=True)
    action = models.CharField(max_length=16)  # accepted, rejected, deferred
    score = models.FloatField()
    explain = models.JSONField()
    view = models.CharField(max_length=32, blank=True)
    framework = models.CharField(max_length=32, blank=True)
    outcome_risk_delta = models.FloatField(null=True)  # Measured 30d later
```

---

### 6. API Endpoints
**File**: `ontology/views.py` (add 2 views)

```python
class RecommendationView(APIView):
    """
    GET /api/v1/ontology/recommendations
    
    Params:
        - asset_id (required)
        - view (optional): pre-production, production, post-incident, compliance
        - framework (optional): SOC2, ISO27001, PCI-DSS
        - limit (optional): default 10
    
    Response:
        {
            "asset_id": "uuid",
            "view": "pre-production",
            "framework": null,
            "recommendations": [
                {
                    "control_id": "uuid",
                    "control_name": "SAST",
                    "score": 0.87,
                    "confidence": 0.92,
                    "explain": [
                        "assoc: 0.35 (CWE-89 → parameterized queries)",
                        "neigh: 0.28 (similar assets reduced risk by 40%)",
                        "prev: 0.18 (deployed on 73% of similar assets)",
                        "rec: 0.06 (5 recent deployments)"
                    ]
                }
            ],
            "metadata": {
                "total_candidates": 45,
                "filtered_by_view": 12,
                "cold_start": false
            }
        }
    """

class RecommendationFeedbackView(APIView):
    """
    POST /api/v1/ontology/recommendations/feedback
    
    Body:
        {
            "asset_id": "uuid",
            "control_id": "uuid",
            "cluster_id": "uuid",
            "action": "accepted|rejected|deferred",
            "reason": "...",
            "score": 0.87
        }
    """
```

---

## Implementation Timeline

### Week 1: Foundation
- Create CanonicalIssue model + sync from PIONEER
- Implement risk_calculator.py (residual, delta)
- Create telemetry models (ControlEvent, FindingLifecycle)
- Add taxonomy→control mappings

### Week 2: Recommendation Pipeline
- Implement RecommendationEngine with 5 signals
- Add view_filters.py (ontology view logic)
- Create cold-start defaults (CIS/ASVS)
- Wire neighbor_gain calculation

### Week 3: API + Cache
- Create recommendation API endpoint
- Create feedback API endpoint
- Implement cache with TTL + invalidation
- Add explainability trails

### Week 4: Validation + Tuning
- Test with design partners
- Tune scoring weights (grid search on feedback)
- Add metrics (precision@3, risk delta)
- Validate tenant isolation

---

## Testing Checklist

1. Cold-start returns CIS defaults
2. Tenant isolation (no cross-tenant recommendations)
3. Explainability always present (explain array never empty)
4. Feedback loop updates scores
5. Ontology view filters by phase
6. Cluster signals affect ranking
7. Residual risk deterministic (same inputs → same output)
8. Neighbor gain returns 0.0 when no data
9. Cache invalidates on new finding
10. Compliance mode filters non-applicable controls

---

## Success Criteria

- Precision@3 ≥ 0.6
- Median delta risk ≤ -0.15 (30d post-acceptance)
- API p95 < 300ms
- Explainability coverage 100%
- Zero tenant leakage
- Cache hit ratio ≥70%

---

## Files to Create/Modify

### New Files (8):
1. `ontology/risk_calculator.py` (~200 lines)
2. `ontology/view_filters.py` (~150 lines)
3. `ontology/recommendation_engine.py` (~400 lines)
4. `ontology/cold_start_defaults.py` (~100 lines)
5. `ontology/taxonomy_mappings.py` (~200 lines)
6. `ontology/migrations/00XX_canonical_issues.py`
7. `ontology/migrations/00XX_telemetry_models.py`
8. `tests/test_recommendations.py` (~300 lines)

### Modified Files (3):
1. `ontology/models.py` (+4 models: CanonicalIssue, ControlEvent, FindingLifecycle, RecommendationFeedback)
2. `ontology/views.py` (+2 views: RecommendationView, RecommendationFeedbackView)
3. `ontology/urls.py` (+2 routes)

---

**Ready to implement? This plan adds ML-assisted recommendations to Magellan without creating a separate orchestration service.**

