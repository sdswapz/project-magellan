"""
Neo4j Graph Service for Security Ontology
All operations include tenant_id and schema_version
"""
import logging
import uuid
from datetime import datetime

from django.conf import settings
from neo4j import GraphDatabase

from ontology.embedding_versions import (
    UnsupportedEmbeddingVersion,
    get_search_bias,
    get_search_versions,
    require_supported,
)

logger = logging.getLogger(__name__)

SCHEMA_VERSION = "1.0"


class SecurityGraphService:
    """Service for interacting with Neo4j security graph"""
    
    def __init__(self):
        self.driver = GraphDatabase.driver(
            settings.NEO4J_URI,
            auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD)
        )
    
    def close(self):
        """Close driver connection"""
        self.driver.close()
    
    def verify_connectivity(self):
        """Verify Neo4j connection"""
        self.driver.verify_connectivity()
    
    # ===== ASSET OPERATIONS =====
    
    def upsert_asset(self, tenant_id, asset_data):
        """
        Upsert asset with IN_PHASE relationship
        Cypher: MERGE asset, SET properties, MERGE phase, MERGE relationship
        """
        with self.driver.session() as session:
            result = session.run(
                """
                MERGE (a:Asset {id: $id, tenant_id: $tenant})
                SET a += {
                    name: $name,
                    type: $type,
                    phase: $phase,
                    criticality: $criticality,
                    schema_version: $sv,
                    repo_url: $repo_url,
                    env: $env,
                    tags: $tags,
                    owner_user_id: $owner_user_id
                }
                WITH a
                MERGE (p:Phase {name: $phase})
                SET p.order = CASE $phase
                    WHEN 'plan' THEN 1
                    WHEN 'build' THEN 2
                    WHEN 'verify' THEN 3
                    WHEN 'operate' THEN 4
                    ELSE 5
                END,
                p.tenant_id = $tenant,
                p.schema_version = $sv
                MERGE (a)-[:IN_PHASE]->(p)
                RETURN elementId(a) as node_id
                """,
                id=str(asset_data['id']),
                tenant=str(tenant_id),
                name=asset_data['name'],
                type=asset_data['type'],
                phase=asset_data['phase'],
                criticality=asset_data['criticality'],
                sv=SCHEMA_VERSION,
                repo_url=asset_data.get('repo_url', ''),
                env=asset_data.get('env', ''),
                tags=asset_data.get('tags', []),
                owner_user_id=str(asset_data['owner_user_id']) if asset_data.get('owner_user_id') else None
            )
            return result.single()['node_id']
    
    # ===== FINDING OPERATIONS =====
    
    def upsert_finding_with_asset_link(self, tenant_id, finding_data, asset_id):
        """
        Upsert finding and link to asset with temporal properties
        Cypher: MERGE finding, MERGE asset, MERGE AFFECTS relationship with first_seen/last_seen
        """
        with self.driver.session() as session:
            result = session.run(
                """
                MERGE (a:Asset {id: $asset_id, tenant_id: $tenant})
                MERGE (f:Finding {id: $fid, tenant_id: $tenant})
                SET f += {
                    title: $title,
                    severity: $sev,
                    status: $status,
                    source: 'hermes',
                    taxonomy: $taxonomy,
                    file: $file,
                    line: $line,
                    endpoint: $endpoint,
                    method: $method,
                    component_purl: $component_purl,
                    schema_version: $sv
                }
                MERGE (f)-[r:AFFECTS]->(a)
                SET r.first_seen = coalesce(r.first_seen, datetime($seen)),
                    r.last_seen = datetime($seen),
                    r.severity = $sev
                RETURN elementId(f) as node_id
                """,
                asset_id=str(asset_id),
                tenant=str(tenant_id),
                fid=str(finding_data['id']),
                title=finding_data['title'],
                sev=finding_data['severity'],
                status=finding_data.get('status', 'open'),
                taxonomy=finding_data.get('taxonomy', ''),
                file=finding_data.get('file', ''),
                line=finding_data.get('line', 0),
                endpoint=finding_data.get('endpoint', ''),
                method=finding_data.get('method', ''),
                component_purl=finding_data.get('component_purl', ''),
                sv=SCHEMA_VERSION,
                seen=finding_data.get('observed_at', datetime.utcnow().isoformat())
            )
            return result.single()['node_id']
    
    def link_duplicate_findings(self, canonical_finding_id, duplicate_finding_id, tenant_id):
        """Create SAME_AS edge for deduplication"""
        with self.driver.session() as session:
            session.run(
                """
                MATCH (f1:Finding {id: $canonical, tenant_id: $tenant})
                MATCH (f2:Finding {id: $duplicate, tenant_id: $tenant})
                MERGE (f2)-[:SAME_AS]->(f1)
                """,
                canonical=str(canonical_finding_id),
                duplicate=str(duplicate_finding_id),
                tenant=str(tenant_id)
            )

    # ===== COMPLIANCE QUERIES =====

    def get_compliance_control_mappings(self, tenant_id, framework, phase=None, control_ids=None):
        """
        Query compliance control mappings for a framework.

        Returns controls with required tools, phases, and severity thresholds.
        """
        control_ids = control_ids or []
        logger.info(
            "Querying compliance control mappings",
            extra={"tenant_id": str(tenant_id), "framework": framework, "phase": phase, "control_ids": control_ids},
        )

        filters = ""
        if control_ids:
            filters += " AND c.id IN $control_ids"

        phase_clause = ""
        if phase:
            phase_clause = "AND (phase.name = $phase OR c.phase = $phase)"

        query = f"""
            MATCH (fw:ComplianceFramework {{tenant_id: $tenant}})
            WHERE fw.slug = $framework OR fw.id = $framework OR fw.name = $framework
            MATCH (fw)-[:INCLUDES]->(c:Control {{tenant_id: $tenant}})
            {filters}
            OPTIONAL MATCH (c)-[:REQUIRES_TOOL]->(tool:Tool)
            OPTIONAL MATCH (c)-[:APPLIES_TO_PHASE]->(phase:Phase)
            {phase_clause}
            OPTIONAL MATCH (c)-[:HAS_THRESHOLD]->(threshold:SeverityThreshold)
            WITH fw, c, collect(DISTINCT tool.name) AS required_tools,
                 collect(DISTINCT phase.name) AS phases,
                 collect(DISTINCT threshold) AS thresholds
            RETURN fw{{ .id, .name, .slug }} AS framework,
                   c{{ .id, .title, .description, .category, .phase,
                      required_tools: required_tools,
                      phases: phases,
                      severity_thresholds: [thr IN thresholds | {{ level: thr.level, value: thr.value }}]
                   }} AS control
        """

        with self.driver.session() as session:
            records = session.run(
                query,
                tenant=str(tenant_id),
                framework=framework,
                phase=phase,
                control_ids=control_ids,
            )

            framework_info = None
            controls = []
            for record in records:
                if not framework_info:
                    framework_info = record.get("framework")
                control = record.get("control") or {}
                if control:
                    # Ensure deterministic arrays
                    control["required_tools"] = sorted(set(control.get("required_tools") or []))
                    control["phases"] = sorted(set(filter(None, control.get("phases") or [])))
                    controls.append(control)

        return {
            "framework": framework_info or {"id": framework, "name": framework, "slug": framework},
            "controls": controls,
        }

    def get_compliance_context_for_finding(self, tenant_id, identifiers):
        """
        Resolve compliance context for a finding (frameworks, controls, risk score).
        Identifiers can include finding IDs, external IDs, CVE/CWE references.
        """
        identifiers = [str(i) for i in identifiers or []]
        logger.info(
            "Querying compliance context for finding",
            extra={"tenant_id": str(tenant_id), "identifiers": identifiers},
        )

        with self.driver.session() as session:
            result = session.run(
                """
                MATCH (f:Finding {tenant_id: $tenant})
                WHERE f.id IN $identifiers
                   OR f.external_id IN $identifiers
                   OR any(ref IN coalesce(f.references, []) WHERE ref IN $identifiers)
                OPTIONAL MATCH (f)-[:VIOLATES]->(c:Control {tenant_id: $tenant})
                OPTIONAL MATCH (c)<-[:INCLUDES]-(fw:ComplianceFramework {tenant_id: $tenant})
                OPTIONAL MATCH (f)-[:AFFECTS]->(asset:Asset {tenant_id: $tenant})
                WITH f, collect(DISTINCT c) AS controls, collect(DISTINCT fw) AS frameworks, asset
                RETURN {
                    finding_id: f.id,
                    external_id: f.external_id,
                    controls: [ctrl IN controls | ctrl{{ .id, .title, .category, .phase }}],
                    frameworks: [framework IN frameworks | framework{{ .id, .name, .slug }}],
                    asset_id: asset.id,
                    severity: f.severity,
                    status: f.status
                } AS context
                """,
                tenant=str(tenant_id),
                identifiers=identifiers,
            )

            rows = [record["context"] for record in result if record.get("context")]

        # Calculate basic compliance risk score (number of violated controls weighted by severity)
        risk_score = 0.0
        violated_controls = []
        frameworks = set()
        for row in rows:
            severity = (row.get("severity") or "").lower()
            weight = {"critical": 5, "high": 4, "medium": 3, "low": 2}.get(severity, 1)
            controls = row.get("controls") or []
            violated_controls.extend(controls)
            frameworks.update(
                fw.get("slug") or fw.get("id") for fw in row.get("frameworks") or [] if fw
            )
            risk_score += len(controls) * weight

        if rows:
            risk_score = round(risk_score / max(len(rows), 1), 2)

        return {
            "findings": rows,
            "frameworks": sorted(filter(None, frameworks)),
            "controls": violated_controls,
            "risk_score": risk_score,
        }

    def get_compliance_status(self, tenant_id, framework):
        """
        Aggregate compliance status for a framework.
        Computes control coverage, open findings, and completion percentage.
        """
        logger.info(
            "Computing compliance status",
            extra={"tenant_id": str(tenant_id), "framework": framework},
        )

        with self.driver.session() as session:
            result = session.run(
                """
                MATCH (fw:ComplianceFramework {tenant_id: $tenant})
                WHERE fw.slug = $framework OR fw.id = $framework OR fw.name = $framework
                OPTIONAL MATCH (fw)-[:INCLUDES]->(c:Control {tenant_id: $tenant})
                OPTIONAL MATCH (c)<-[:VIOLATES]-(finding:Finding {tenant_id: $tenant})
                WITH fw, c, collect(DISTINCT finding) AS findings
                RETURN fw{{ .id, .name, .slug }} AS framework,
                       count(DISTINCT c) AS total_controls,
                       count(DISTINCT CASE WHEN size(findings) = 0 THEN c END) AS compliant_controls,
                       count(DISTINCT finding) AS open_findings,
                       collect(DISTINCT {
                           id: c.id,
                           title: c.title,
                           open_findings: size(findings)
                       }) AS control_breakdown
                """,
                tenant=str(tenant_id),
                framework=framework,
            )

            record = result.single()

        if not record:
            return {
                "framework": {"id": framework, "name": framework, "slug": framework},
                "total_controls": 0,
                "compliant_controls": 0,
                "open_findings": 0,
                "compliance_percentage": 0.0,
                "controls": [],
            }

        total_controls = record.get("total_controls") or 0
        compliant_controls = record.get("compliant_controls") or 0
        compliance_pct = round(
            (compliant_controls / total_controls) * 100, 2
        ) if total_controls else 0.0

        return {
            "framework": record.get("framework") or {"id": framework, "name": framework, "slug": framework},
            "total_controls": total_controls,
            "compliant_controls": compliant_controls,
            "open_findings": record.get("open_findings") or 0,
            "compliance_percentage": compliance_pct,
            "controls": record.get("control_breakdown") or [],
        }
    
    # ===== CONTROL OPERATIONS =====
    
    def upsert_control(self, tenant_id, control_data):
        """Upsert control with COVERS_PHASE relationship"""
        with self.driver.session() as session:
            result = session.run(
                """
                MERGE (c:Control {id: $id, tenant_id: $tenant})
                SET c += {
                    name: $name,
                    type: $control_type,
                    phase: $phase,
                    implementation_status: $impl_status,
                    effectiveness_score: $effectiveness,
                    schema_version: $sv
                }
                WITH c
                MERGE (p:Phase {name: $phase})
                SET p.tenant_id = $tenant, p.schema_version = $sv
                MERGE (c)-[:COVERS_PHASE]->(p)
                RETURN elementId(c) as node_id
                """,
                id=str(control_data['id']),
                tenant=str(tenant_id),
                name=control_data['name'],
                control_type=control_data['type'],
                phase=control_data['phase'],
                impl_status=control_data.get('implementation_status', 'not_implemented'),
                effectiveness=control_data.get('effectiveness_score', 0.0),
                sv=SCHEMA_VERSION
            )
            return result.single()['node_id']
    
    def compute_control_effectiveness(self, control_id, tenant_id):
        """
        Calculate control effectiveness from open findings
        Formula: effectiveness = clamp(1 - (α*critical + β*high + γ*medium)/N, 0, 1)
        """
        with self.driver.session() as session:
            result = session.run(
                """
                MATCH (c:Control {id: $cid, tenant_id: $tenant})-[:PROTECTS]->(a:Asset)
                OPTIONAL MATCH (f:Finding {tenant_id: $tenant, status: 'open'})-[:AFFECTS]->(a)
                WITH c,
                     sum(CASE f.severity
                       WHEN 'critical' THEN 1.0
                       WHEN 'high' THEN 0.7
                       WHEN 'medium' THEN 0.4
                       ELSE 0
                     END) AS score,
                     count(a) AS n
                SET c.effectiveness_score = apoc.math.clamp(1 - score / toFloat(max(n, 1)), 0, 1)
                RETURN c.effectiveness_score AS effectiveness
                """,
                cid=str(control_id),
                tenant=str(tenant_id)
            )
            record = result.single()
            return record['effectiveness'] if record else 0.0
    
    def link_control_to_asset(self, control_id, asset_id, tenant_id):
        """Create PROTECTED_BY relationship"""
        with self.driver.session() as session:
            session.run(
                """
                MATCH (c:Control {id: $control_id, tenant_id: $tenant})
                MATCH (a:Asset {id: $asset_id, tenant_id: $tenant})
                MERGE (a)-[:PROTECTED_BY]->(c)
                """,
                control_id=str(control_id),
                asset_id=str(asset_id),
                tenant=str(tenant_id)
            )
    
    # ===== THREAT OPERATIONS =====
    
    def upsert_threat(self, tenant_id, threat_data, asset_id):
        """Upsert threat and link to asset"""
        with self.driver.session() as session:
            result = session.run(
                """
                MERGE (t:Threat {id: $id, tenant_id: $tenant})
                SET t += {
                    category: $category,
                    title: $title,
                    likelihood: $likelihood,
                    impact: $impact,
                    risk_score: $risk_score,
                    description: $description,
                    status: $status,
                    schema_version: $sv
                }
                WITH t
                MATCH (a:Asset {id: $asset_id, tenant_id: $tenant})
                MERGE (a)-[:EXPOSED_TO]->(t)
                RETURN elementId(t) as node_id
                """,
                id=str(threat_data['id']),
                tenant=str(tenant_id),
                category=threat_data['category'],
                title=threat_data['title'],
                likelihood=threat_data['likelihood'],
                impact=threat_data['impact'],
                risk_score=threat_data['risk_score'],
                description=threat_data.get('description', ''),
                status=threat_data.get('status', 'open'),
                sv=SCHEMA_VERSION,
                asset_id=str(asset_id)
            )
            return result.single()['node_id']
    
    def link_threat_to_control(self, threat_id, control_id, tenant_id):
        """Create MITIGATED_BY relationship"""
        with self.driver.session() as session:
            session.run(
                """
                MATCH (t:Threat {id: $threat_id, tenant_id: $tenant})
                MATCH (c:Control {id: $control_id, tenant_id: $tenant})
                MERGE (t)-[:MITIGATED_BY]->(c)
                """,
                threat_id=str(threat_id),
                control_id=str(control_id),
                tenant=str(tenant_id)
            )
    
    # ===== EVIDENCE & ARTIFACTS =====
    
    def link_finding_to_artifact(self, finding_id, artifact_id, tenant_id):
        """Create EVIDENCE relationship"""
        with self.driver.session() as session:
            session.run(
                """
                MATCH (f:Finding {id: $finding_id, tenant_id: $tenant})
                MATCH (ar:ArtifactRef {id: $artifact_id, tenant_id: $tenant})
                MERGE (f)-[:EVIDENCE]->(ar)
                """,
                finding_id=str(finding_id),
                artifact_id=str(artifact_id),
                tenant=str(tenant_id)
            )
    
    def upsert_artifact_ref(self, tenant_id, artifact_data):
        """Create or update ArtifactRef node representation"""
        with self.driver.session() as session:
            result = session.run(
                """
                MERGE (ar:ArtifactRef {id: $id, tenant_id: $tenant})
                SET ar += {
                    uri: $uri,
                    sha256: $sha256,
                    content_type: $content_type,
                    size: $size,
                    redaction_level: $redaction_level,
                    schema_version: $sv
                }
                RETURN elementId(ar) as node_id
                """,
                id=str(artifact_data['id']),
                tenant=str(tenant_id),
                uri=artifact_data['uri'],
                sha256=artifact_data['sha256'],
                content_type=artifact_data['content_type'],
                size=artifact_data.get('size'),
                redaction_level=artifact_data.get('redaction_level', 'none'),
                sv=SCHEMA_VERSION
            )
            record = result.single()
            return record['node_id'] if record else None
    
    # ===== COMPLIANCE OPERATIONS =====
    
    def link_control_to_compliance(self, control_id, compliance_req_id, tenant_id):
        """Create SATISFIED_BY relationship"""
        with self.driver.session() as session:
            session.run(
                """
                MATCH (cr:ComplianceReq {id: $comp_id, tenant_id: $tenant})
                MATCH (c:Control {id: $control_id, tenant_id: $tenant})
                MERGE (cr)-[:SATISFIED_BY]->(c)
                """,
                comp_id=str(compliance_req_id),
                control_id=str(control_id),
                tenant=str(tenant_id)
            )
    
    def link_finding_violates_compliance(self, finding_id, compliance_req_id, tenant_id):
        """Create VIOLATES relationship"""
        with self.driver.session() as session:
            session.run(
                """
                MATCH (f:Finding {id: $finding_id, tenant_id: $tenant})
                MATCH (cr:ComplianceReq {id: $comp_id, tenant_id: $tenant})
                MERGE (f)-[:VIOLATES {discovered_at: datetime()}]->(cr)
                """,
                finding_id=str(finding_id),
                comp_id=str(compliance_req_id),
                tenant=str(tenant_id)
            )
    
    # ===== QUERY OPERATIONS =====
    
    def get_risk_graph(self, tenant_id, asset_id=None, phase=None):
        """
        Get risk graph for visualization
        Always filters by tenant_id for isolation
        """
        with self.driver.session() as session:
            query = "MATCH (a:Asset {tenant_id: $tenant})"
            
            if phase:
                query += " WHERE a.phase = $phase"
            if asset_id:
                query += " AND a.id = $asset_id" if phase else " WHERE a.id = $asset_id"
            
            query += """
            OPTIONAL MATCH (a)-[:EXPOSED_TO]->(t:Threat)
            OPTIONAL MATCH (a)-[:PROTECTED_BY]->(c:Control)
            OPTIONAL MATCH (f:Finding)-[:AFFECTS]->(a)
            WHERE f.tenant_id = $tenant
            RETURN a,
                   collect(DISTINCT t) as threats,
                   collect(DISTINCT c) as controls,
                   collect(DISTINCT f) as findings
            """
            
            params = {'tenant': str(tenant_id)}
            if asset_id:
                params['asset_id'] = str(asset_id)
            if phase:
                params['phase'] = phase
            
            result = session.run(query, params)
            return [record.data() for record in result]
    
    def get_asset_with_details(self, asset_id, tenant_id):
        """Get single asset with all relationships"""
        with self.driver.session() as session:
            result = session.run(
                """
                MATCH (a:Asset {id: $asset_id, tenant_id: $tenant})
                OPTIONAL MATCH (a)-[:IN_PHASE]->(p:Phase)
                OPTIONAL MATCH (a)-[:OWNED_BY]->(owner:Persona)
                OPTIONAL MATCH (a)-[:PROTECTED_BY]->(c:Control)
                OPTIONAL MATCH (a)-[:EXPOSED_TO]->(t:Threat)
                OPTIONAL MATCH (f:Finding)-[:AFFECTS]->(a)
                WHERE f.tenant_id = $tenant AND f.status = 'open'
                RETURN a,
                       p.name as phase_name,
                       owner.email as owner_email,
                       collect(DISTINCT {id: c.id, name: c.name, effectiveness: c.effectiveness_score}) as controls,
                       collect(DISTINCT {id: t.id, title: t.title, risk_score: t.risk_score}) as threats,
                       collect(DISTINCT {id: f.id, title: f.title, severity: f.severity}) as findings
                """,
                asset_id=str(asset_id),
                tenant=str(tenant_id)
            )
            record = result.single()
            return record.data() if record else None
    
    def find_open_findings_by_severity(self, tenant_id, severity=None):
        """Get open findings filtered by severity"""
        with self.driver.session() as session:
            query = "MATCH (f:Finding {tenant_id: $tenant, status: 'open'})"
            if severity:
                query += " WHERE f.severity = $severity"
            query += " RETURN f ORDER BY f.severity DESC"
            
            params = {'tenant': str(tenant_id)}
            if severity:
                params['severity'] = severity
            
            result = session.run(query, params)
            return [record['f'] for record in result]
    
    def get_asset_id_for_finding(self, tenant_id, finding_id):
        """Return the asset ID linked to a finding"""
        with self.driver.session() as session:
            result = session.run(
                """
                MATCH (f:Finding {id: $finding_id, tenant_id: $tenant})-[:AFFECTS]->(a:Asset)
                RETURN a.id as asset_id
                """,
                finding_id=str(finding_id),
                tenant=str(tenant_id)
            )
            record = result.single()
            return record['asset_id'] if record else None
    
    # ===== RISK OPERATIONS =====
    
    def create_risk_node(self, tenant_id, risk_data):
        """Create risk node with explainability"""
        with self.driver.session() as session:
            result = session.run(
                """
                MERGE (r:Risk {id: $id, tenant_id: $tenant})
                SET r += {
                    inherent: $inherent,
                    residual: $residual,
                    delta: $delta,
                    status: $status,
                    calc_version: $calc_version,
                    explainability: $explainability,
                    schema_version: $sv
                }
                WITH r
                MATCH (a:Asset {id: $asset_id, tenant_id: $tenant})
                MERGE (r)-[:COMBINES {threat_id: $threat_id}]->(a)
                RETURN elementId(r) as node_id
                """,
                id=str(risk_data['id']),
                tenant=str(tenant_id),
                inherent=risk_data['inherent'],
                residual=risk_data['residual'],
                delta=risk_data['delta'],
                status=risk_data.get('status', 'open'),
                calc_version=risk_data.get('calc_version', '1.0'),
                explainability=risk_data.get('explainability', {}),
                sv=SCHEMA_VERSION,
                asset_id=str(risk_data['asset_id']),
                threat_id=str(risk_data['threat_id'])
            )
            return result.single()['node_id']
    
    # ===== UTILITY OPERATIONS =====
    
    def backfill_phase_links(self, tenant_id):
        """Ensure all assets have IN_PHASE relationships"""
        with self.driver.session() as session:
            result = session.run(
                """
                MATCH (a:Asset {tenant_id: $tenant})
                WHERE NOT (a)-[:IN_PHASE]->(:Phase)
                WITH a
                MERGE (p:Phase {name: a.phase})
                SET p.tenant_id = $tenant, p.schema_version = $sv
                MERGE (a)-[:IN_PHASE]->(p)
                RETURN count(a) as backfilled
                """,
                tenant=str(tenant_id),
                sv=SCHEMA_VERSION
            )
            record = result.single()
            return record['backfilled'] if record else 0
    
    def get_tenant_stats(self, tenant_id):
        """Get tenant statistics"""
        with self.driver.session() as session:
            result = session.run(
                """
                MATCH (n {tenant_id: $tenant})
                RETURN labels(n)[0] as label, count(n) as count
                """,
                tenant=str(tenant_id)
            )
            stats = {}
            for record in result:
                stats[record['label']] = record['count']
            return stats
    
    # ===== SEMANTIC INTELLIGENCE OPERATIONS =====
    
    def upsert_finding_with_embedding(self, tenant_id, finding_data, embedding, embedding_meta):
        """
        Idempotent upsert of finding with embedding
        
        Write-amplification guard: Skip writes if (id, version, fingerprint) unchanged
        OR if embedding array is byte-wise identical
        
        Args:
            tenant_id: Tenant UUID
            finding_data: Dict with finding properties
            embedding: List of 384 floats
            embedding_meta: Dict with version, text_fingerprint, source, pipeline_version
        
        Returns:
            Dict with status ('created', 'updated', 'skipped', 'metadata_only')
        """
        version = embedding_meta.get('embedding_version')
        try:
            require_supported(version)
        except UnsupportedEmbeddingVersion as exc:
            logger.error("Unsupported embedding version %s", version, exc_info=False)
            raise

        with self.driver.session() as session:
            # Check existing
            existing = session.run(
                """
                MATCH (f:Finding {id: $id, tenant_id: $tenant})
                RETURN f.embedding as emb, f.embedding_version as ver, 
                       f.text_fingerprint as fp
                """,
                id=str(finding_data['id']),
                tenant=str(tenant_id)
            ).single()
            
            if existing:
                # Write-amp guard 1: Meta unchanged → skip entirely
                if (existing['ver'] == embedding_meta['embedding_version'] and
                    existing['fp'] == embedding_meta['text_fingerprint']):
                    return {'status': 'skipped', 'reason': 'meta_unchanged'}
                
                # Write-amp guard 2: Embedding bytes identical → update meta only
                if existing['emb'] and self._embeddings_equal(existing['emb'], embedding):
                    session.run(
                        """
                        MATCH (f:Finding {id: $id, tenant_id: $tenant})
                        SET f.embedding_version = $ver,
                            f.text_fingerprint = $fp,
                            f.embedding_source = $source,
                            f.semantic_pipeline_version = $pipeline_ver
                        """,
                        id=str(finding_data['id']),
                        tenant=str(tenant_id),
                        ver=embedding_meta['embedding_version'],
                        fp=embedding_meta['text_fingerprint'],
                        source=embedding_meta.get('embedding_source', 'pioneer'),
                        pipeline_ver=embedding_meta.get('semantic_pipeline_version', 'sem:v1.0.0')
                    )
                    return {'status': 'metadata_only', 'reason': 'embedding_bytes_identical'}
            
            # Full upsert
            result = session.run(
                """
                MERGE (f:Finding {id: $id, tenant_id: $tenant})
                SET f.embedding = $embedding,
                    f.embedding_version = $ver,
                    f.text_fingerprint = $fp,
                    f.embedding_source = $source,
                    f.semantic_pipeline_version = $pipeline_ver,
                    f.title = $title,
                    f.severity = $severity,
                    f.status = $status,
                    f.env = $env
                RETURN f
                """,
                id=str(finding_data['id']),
                tenant=str(tenant_id),
                embedding=embedding,
                ver=embedding_meta['embedding_version'],
                fp=embedding_meta['text_fingerprint'],
                source=embedding_meta.get('embedding_source', 'pioneer'),
                pipeline_ver=embedding_meta.get('semantic_pipeline_version', 'sem:v1.0.0'),
                title=finding_data.get('title', ''),
                severity=finding_data.get('severity', ''),
                status=finding_data.get('status', ''),
                env=finding_data.get('env', '')
            )
            
            return {'status': 'updated' if existing else 'created'}
    
    def semantic_search_findings(
        self,
        query_embedding,
        tenant_id,
        min_score=0.70,
        limit=50,
        embedding_version=None,
    ):
        """
        Semantic search with tenant isolation and exact cosine guardrail
        
        Process:
        1. HNSW returns top-N approximate neighbors (fast)
        2. Recompute exact cosine in Python (guardrail against HNSW approximation)
        3. Re-rank by exact score
        4. Filter by min_score
        
        Args:
            query_embedding: List of 384 floats
            tenant_id: Tenant UUID
            min_score: Minimum similarity score (0.0-1.0)
            limit: Maximum results
        
        Returns:
            List of dicts with finding, hnsw_score, exact_score
        """
        import numpy as np
        
        allowed_versions = None
        if embedding_version:
            try:
                allowed_versions = set(get_search_versions(embedding_version))
            except UnsupportedEmbeddingVersion as exc:
                logger.error("Unsupported query embedding version %s", embedding_version)
                raise

        with self.driver.session() as session:
            # Query HNSW index with tenant isolation
            # Request 2x results to account for filtering
            results = session.run(
                """
                CALL db.index.vector.queryNodes('finding_embedding_idx', $k, $vec)
                YIELD node, score
                WITH node, score
                WHERE node.tenant_id = $tenant AND score >= $minScore
                RETURN node, score ORDER BY score DESC LIMIT $k
                """,
                k=limit * 2,  # Over-fetch for filtering
                vec=query_embedding,
                tenant=str(tenant_id),
                minScore=min_score
            )
            
            # Recompute exact cosine (HNSW is approximate)
            findings = []
            for record in results:
                node = dict(record['node'])
                hnsw_score = record['score']
                
                # Exact cosine similarity
                if 'embedding' in node and node['embedding']:
                    node_version = node.get('embedding_version')
                    if allowed_versions and node_version not in allowed_versions:
                        continue
                    
                    exact_score = self._cosine_similarity(query_embedding, node['embedding'])
                    
                    # Only include if exact score still meets threshold
                    if exact_score >= min_score:
                        bias = get_search_bias(node_version)
                        adjusted_score = exact_score + bias
                        adjusted_score = max(0.0, min(1.0, adjusted_score))
                        findings.append({
                            'finding': node,
                            'hnsw_score': float(hnsw_score),
                            'exact_score': float(exact_score),
                            'adjusted_score': float(adjusted_score),
                            'embedding_version': node_version,
                            'version_bias': bias,
                        })
            
            # Re-rank by exact score (HNSW order may not be perfect)
            findings.sort(key=lambda x: (x['adjusted_score'], x['exact_score']), reverse=True)
            
            return findings[:limit]
    
    def check_analyst_override(self, finding1_id, finding2_id, tenant_id):
        """
        Check if analyst manually split these findings
        
        Args:
            finding1_id: First finding UUID
            finding2_id: Second finding UUID
            tenant_id: Tenant UUID
        
        Returns:
            Dict with override info or None if no override exists
        """
        with self.driver.session() as session:
            result = session.run(
                """
                MATCH (f1:Finding {id: $f1, tenant_id: $tenant})
                      -[s:MANUALLY_SPLIT]->
                      (f2:Finding {id: $f2, tenant_id: $tenant})
                WHERE s.created_at > datetime() - duration({days: 365})
                  AND (s.expires_at IS NULL OR s.expires_at > datetime())
                RETURN s.analyst_email as analyst,
                       s.reason as reason,
                       s.created_at as created_at
                ORDER BY s.created_at DESC
                LIMIT 1
                """,
                f1=str(finding1_id),
                f2=str(finding2_id),
                tenant=str(tenant_id)
            ).single()
            
            if result:
                return {
                    'analyst': result['analyst'],
                    'reason': result['reason'],
                    'created_at': result['created_at']
                }
            
            return None
    
    def create_analyst_decision(self, tenant_id, action, finding1_id, finding2_id, 
                                analyst_email, analyst_role, reason, 
                                requires_approval=False, expires_days=None):
        """
        Create analyst decision node and relationship
        
        Args:
            action: 'split' or 'merge'
            expires_days: Optional expiry (for temporary overrides)
        
        Returns:
            UUID of created AnalystDecision
        """
        from datetime import timedelta
        
        decision_id = uuid.uuid4()
        expires_at = None
        if expires_days:
            expires_at = datetime.now() + timedelta(days=expires_days)
        
        with self.driver.session() as session:
            # Create AnalystDecision node
            session.run(
                """
                CREATE (a:AnalystDecision {
                    id: $id,
                    tenant_id: $tenant,
                    action: $action,
                    finding1_id: $f1,
                    finding2_id: $f2,
                    analyst_email: $email,
                    analyst_role: $role,
                    requires_approval: $requires_approval,
                    reason: $reason,
                    affected_finding_count: 2,
                    created_at: datetime()
                })
                """,
                id=str(decision_id),
                tenant=str(tenant_id),
                action=action,
                f1=str(finding1_id),
                f2=str(finding2_id),
                email=analyst_email,
                role=analyst_role,
                requires_approval=requires_approval,
                reason=reason
            )
            
            # Create relationship based on action
            if action == 'split':
                session.run(
                    """
                    MATCH (f1:Finding {id: $f1, tenant_id: $tenant})
                    MATCH (f2:Finding {id: $f2, tenant_id: $tenant})
                    CREATE (f1)-[:MANUALLY_SPLIT {
                        analyst_email: $email,
                        reason: $reason,
                        created_at: datetime(),
                        expires_at: $expires
                    }]->(f2)
                    """,
                    f1=str(finding1_id),
                    f2=str(finding2_id),
                    tenant=str(tenant_id),
                    email=analyst_email,
                    reason=reason,
                    expires=expires_at
                )
            elif action == 'merge':
                session.run(
                    """
                    MATCH (f1:Finding {id: $f1, tenant_id: $tenant})
                    MATCH (f2:Finding {id: $f2, tenant_id: $tenant})
                    MERGE (f1)-[m:MANUALLY_MERGED]->(f2)
                    SET m.analyst_email = $email,
                        m.reason = $reason,
                        m.created_at = datetime(),
                        m.expires_at = $expires
                    """,
                    f1=str(finding1_id),
                    f2=str(finding2_id),
                    tenant=str(tenant_id),
                    email=analyst_email,
                    reason=reason,
                    expires=expires_at
                )
                session.run(
                    """
                    MATCH (f1:Finding {id: $f1, tenant_id: $tenant})
                    MATCH (f2:Finding {id: $f2, tenant_id: $tenant})
                    MERGE (f2)-[m:MANUALLY_MERGED]->(f1)
                    SET m.analyst_email = $email,
                        m.reason = $reason,
                        m.created_at = datetime(),
                        m.expires_at = $expires
                    """,
                    f1=str(finding1_id),
                    f2=str(finding2_id),
                    tenant=str(tenant_id),
                    email=analyst_email,
                    reason=reason,
                    expires=expires_at
                )
            
            return decision_id

    def rollback_analyst_decision(self, decision_id, tenant_id, actor_email, reason=None):
        """
        Roll back a prior analyst decision by removing manual links and emitting audit metadata.
        """
        if not tenant_id:
            raise ValueError("tenant_id is required to rollback an analyst decision")

        rollback_id = uuid.uuid4()

        with self.driver.session() as session:
            record = session.run(
                """
                MATCH (a:AnalystDecision {id: $id, tenant_id: $tenant})
                RETURN a.action as action,
                       a.finding1_id as f1,
                       a.finding2_id as f2
                """,
                id=str(decision_id),
                tenant=str(tenant_id)
            ).single()

            if not record:
                raise ValueError("Analyst decision not found")

            action = record['action']
            finding1_id = record['f1']
            finding2_id = record['f2']

            if action == 'split':
                session.run(
                    """
                    MATCH (f1:Finding {id: $f1, tenant_id: $tenant})
                          -[rel:MANUALLY_SPLIT]->
                          (f2:Finding {id: $f2, tenant_id: $tenant})
                    DELETE rel
                    """,
                    f1=finding1_id,
                    f2=finding2_id,
                    tenant=str(tenant_id)
                )
            elif action == 'merge':
                session.run(
                    """
                    MATCH (f1:Finding {id: $f1, tenant_id: $tenant})
                          -[rel:MANUALLY_MERGED]->
                          (f2:Finding {id: $f2, tenant_id: $tenant})
                    DELETE rel
                    """,
                    f1=finding1_id,
                    f2=finding2_id,
                    tenant=str(tenant_id)
                )
                session.run(
                    """
                    MATCH (f2:Finding {id: $f2, tenant_id: $tenant})
                          -[rel:MANUALLY_MERGED]->
                          (f1:Finding {id: $f1, tenant_id: $tenant})
                    DELETE rel
                    """,
                    f1=finding1_id,
                    f2=finding2_id,
                    tenant=str(tenant_id)
                )

            session.run(
                """
                MATCH (a:AnalystDecision {id: $id, tenant_id: $tenant})
                SET a.superseded_at = datetime(),
                    a.superseded_by = $actor
                """,
                id=str(decision_id),
                tenant=str(tenant_id),
                actor=actor_email
            )

            session.run(
                """
                CREATE (r:AnalystDecision {
                    id: $rollback_id,
                    tenant_id: $tenant,
                    action: 'rollback',
                    finding1_id: $f1,
                    finding2_id: $f2,
                    analyst_email: $actor,
                    reason: coalesce($reason, 'rollback'),
                    created_at: datetime(),
                    supersedes_decision_id: $id
                })
                """,
                rollback_id=str(rollback_id),
                tenant=str(tenant_id),
                f1=finding1_id,
                f2=finding2_id,
                actor=actor_email,
                reason=reason,
                id=str(decision_id)
            )

            return {
                'rollback_id': str(rollback_id),
                'action': action,
                'finding1_id': finding1_id,
                'finding2_id': finding2_id
            }
    
    def create_similarity_cluster(self, tenant_id, scope_key, canonical_finding_id, 
                                   findings_to_cluster, explain_trails):
        """
        Create FindingCluster and link findings
        
        Args:
            scope_key: "{tenant_id}|{asset_urn}|{env}"
            canonical_finding_id: Primary finding in cluster
            findings_to_cluster: List of (finding_id, score, explain) tuples
            explain_trails: Dict of finding_id -> explain array
        
        Returns:
            UUID of created cluster
        """
        cluster_id = uuid.uuid4()
        
        with self.driver.session() as session:
            # Create cluster
            session.run(
                """
                CREATE (c:FindingCluster {
                    id: $id,
                    tenant_id: $tenant,
                    scope_key: $scope_key,
                    canonical_finding_id: $canonical_id,
                    observation_count: $count,
                    created_at: datetime(),
                    last_recomputed_at: datetime()
                })
                """,
                id=str(cluster_id),
                tenant=str(tenant_id),
                scope_key=scope_key,
                canonical_id=str(canonical_finding_id),
                count=len(findings_to_cluster)
            )
            
            # Link findings to cluster
            for finding_id, score, explain in findings_to_cluster:
                session.run(
                    """
                    MATCH (f:Finding {id: $fid, tenant_id: $tenant})
                    MATCH (c:FindingCluster {id: $cid, tenant_id: $tenant})
                    CREATE (f)-[:IN_CLUSTER {
                        score: $score,
                        merged_at: datetime(),
                        explain: $explain
                    }]->(c)
                    SET f.similarity_cluster_id = $cid
                    """,
                    fid=str(finding_id),
                    cid=str(cluster_id),
                    tenant=str(tenant_id),
                    score=score,
                    explain=explain
                )
            
            return cluster_id

    def count_embedding_backlog(self, tenant_id=None):
        """Return number of findings lacking embeddings."""
        with self.driver.session() as session:
            query = "MATCH (f:Finding) WHERE f.embedding IS NULL"
            params = {}
            if tenant_id:
                query += " AND f.tenant_id = $tenant"
                params['tenant'] = str(tenant_id)
            query += " RETURN count(f) as backlog"
            record = session.run(query, **params).single()
            return record['backlog'] if record else 0

    def get_findings_missing_embeddings(self, tenant_id=None, limit=100):
        """Fetch a limited list of findings needing embedding backfill."""
        with self.driver.session() as session:
            query = "MATCH (f:Finding) WHERE f.embedding IS NULL"
            params = {'limit': limit}
            if tenant_id:
                query += " AND f.tenant_id = $tenant"
                params['tenant'] = str(tenant_id)
            query += (
                " RETURN f.id as id, f.tenant_id as tenant_id, f.title as title,"
                " f.severity as severity, f.status as status, f.env as env,"
                " f.taxonomy as taxonomy, f.file as file, f.line as line,"
                " f.endpoint as endpoint, f.method as method, f.component_purl as component_purl,"
                " f.description as description, f.summary as summary"
                " ORDER BY f.created_at ASC LIMIT $limit"
            )
            return [record.data() for record in session.run(query, **params)]

    @staticmethod
    def _cosine_similarity(vec1, vec2):
        """
        Exact cosine similarity (guardrail after HNSW approximation)
        
        Args:
            vec1: List/array of floats
            vec2: List/array of floats
        
        Returns:
            Cosine similarity (0.0-1.0)
        """
        import numpy as np
        
        v1 = np.array(vec1)
        v2 = np.array(vec2)
        
        dot_product = np.dot(v1, v2)
        norm_product = np.linalg.norm(v1) * np.linalg.norm(v2)
        
        if norm_product == 0:
            return 0.0
        
        return float(dot_product / norm_product)
    
    @staticmethod
    def _embeddings_equal(emb1, emb2, tolerance=1e-6):
        """
        Check if two embeddings are byte-wise equal (within tolerance)

        Used for write-amplification guard
        """
        import numpy as np

        if not emb1 or not emb2:
            return False

        return np.allclose(np.array(emb1), np.array(emb2), atol=tolerance)

    @staticmethod
    def _has_corroboration(candidate_a, candidate_b) -> bool:
        """Return True if two findings share corroborating attributes."""

        def extract(value, key):
            if value is None:
                return None
            if isinstance(value, dict):
                return value.get(key)
            return getattr(value, key, None)

        def nested_get(source, *path):
            current = source
            for key in path:
                current = extract(current, key)
                if current is None:
                    break
            return current

        def both_present_and_equal(val1, val2):
            return val1 is not None and val2 is not None and val1 == val2

        file_a = nested_get(candidate_a, 'finding_location', 'file')
        file_b = nested_get(candidate_b, 'file') if isinstance(candidate_b, dict) else None
        endpoint_a = nested_get(candidate_a, 'finding_location', 'endpoint')
        endpoint_b = nested_get(candidate_b, 'endpoint') if isinstance(candidate_b, dict) else None
        package_a = nested_get(candidate_a, 'asset_metadata', 'package')
        package_b = nested_get(candidate_b, 'package') if isinstance(candidate_b, dict) else None

        return (
            both_present_and_equal(file_a, file_b) or
            both_present_and_equal(endpoint_a, endpoint_b) or
            both_present_and_equal(package_a, package_b)
        )
