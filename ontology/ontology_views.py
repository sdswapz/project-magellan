"""
Ontology View Service
Provides different ontology perspectives based on SDLC phase groupings
"""
import logging
from typing import Dict, List, Any, Optional
from ontology.graph_service import SecurityGraphService

logger = logging.getLogger(__name__)


class OntologyViewType:
    """Ontology view type constants"""
    PRE_PRODUCTION = 'pre-production'
    PRODUCTION = 'production'
    POST_INCIDENT = 'post-incident'
    COMPLIANCE = 'compliance'
    CUSTOM = 'custom'
    
    ALL_VIEWS = [PRE_PRODUCTION, PRODUCTION, POST_INCIDENT, COMPLIANCE, CUSTOM]
    
    PHASE_MAPPINGS = {
        PRE_PRODUCTION: ['plan', 'build', 'verify'],
        PRODUCTION: ['operate'],
        POST_INCIDENT: ['improve']
    }


class OntologyViewService:
    """
    Service for retrieving ontology-specific graph views
    
    Supports 5 ontology types:
    1. Pre-Production Ontology (Plan + Build + Verify)
    2. Production Ontology (Operate)
    3. Post-Incident Ontology (Improve)
    4. Compliance Ontologies (Cross-SDLC)
    5. Custom Ontology (User-defined)
    """
    
    def __init__(self):
        self.graph = SecurityGraphService()
    
    def get_ontology_view(
        self,
        view_type: str,
        tenant_id: str,
        workspace_id: Optional[str] = None,
        project_id: Optional[str] = None,
        filters: Optional[Dict] = None
    ) -> Dict[str, Any]:
        """
        Get ontology graph based on view type
        
        Args:
            view_type: One of pre-production, production, post-incident, compliance, custom
            tenant_id: Tenant UUID
            workspace_id: Optional workspace UUID
            project_id: Optional project UUID
            filters: Additional filters (asset_type, criticality, etc.)
        
        Returns:
            Dictionary with nodes, edges, stats, and metadata
        """
        if view_type == OntologyViewType.PRE_PRODUCTION:
            return self._get_pre_production_view(tenant_id, workspace_id, project_id, filters)
        
        elif view_type == OntologyViewType.PRODUCTION:
            return self._get_production_view(tenant_id, workspace_id, project_id, filters)
        
        elif view_type == OntologyViewType.POST_INCIDENT:
            return self._get_post_incident_view(tenant_id, workspace_id, project_id, filters)
        
        elif view_type == OntologyViewType.COMPLIANCE:
            framework = filters.get('framework') if filters else None
            return self._get_compliance_view(tenant_id, framework, workspace_id, project_id)
        
        elif view_type == OntologyViewType.CUSTOM:
            return self._get_custom_view(tenant_id, filters, workspace_id, project_id)
        
        else:
            raise ValueError(f"Invalid ontology view type: {view_type}")
    
    def _get_pre_production_view(
        self,
        tenant_id: str,
        workspace_id: Optional[str],
        project_id: Optional[str],
        filters: Optional[Dict]
    ) -> Dict[str, Any]:
        """
        Pre-Production Ontology (Plan + Build + Verify)
        
        Focus: Threat modeling, SAST, SCA, DAST, IaC findings
        Phases: plan, build, verify
        Typical Assets: Repositories, Pipelines, Design docs
        """
        with self.graph.driver.session() as session:
            result = session.run(
                """
                MATCH (a:Asset {tenant_id: $tenant})
                WHERE a.phase IN ['plan', 'build', 'verify']
                OPTIONAL MATCH (a)-[:IN_PHASE]->(p:Phase)
                OPTIONAL MATCH (a)-[:PROTECTED_BY]->(c:Control)
                WHERE c.phase IN ['plan', 'build', 'verify']
                OPTIONAL MATCH (a)-[:EXPOSED_TO]->(t:Threat)
                OPTIONAL MATCH (f:Finding {tenant_id: $tenant})-[:AFFECTS]->(a)
                WHERE f.source IN ['hermes'] AND f.status = 'open'
                RETURN 
                    collect(DISTINCT a) as assets,
                    collect(DISTINCT p) as phases,
                    collect(DISTINCT c) as controls,
                    collect(DISTINCT t) as threats,
                    collect(DISTINCT f) as findings
                """,
                tenant=str(tenant_id)
            )
            
            data = result.single()
            
            return {
                'view_type': 'pre-production',
                'scope': {
                    'phases': ['plan', 'build', 'verify'],
                    'focus': 'Threat Modeling, SAST, SCA, DAST, IaC',
                    'typical_sources': ['Threat Modeling Tools', 'SAST', 'SCA', 'DAST', 'IaC Scanners']
                },
                'nodes': {
                    'assets': [dict(a) for a in data['assets'] if a],
                    'controls': [dict(c) for c in data['controls'] if c],
                    'threats': [dict(t) for t in data['threats'] if t],
                    'findings': [dict(f) for f in data['findings'] if f]
                },
                'stats': {
                    'total_assets': len([a for a in data['assets'] if a]),
                    'total_controls': len([c for c in data['controls'] if c]),
                    'total_threats': len([t for t in data['threats'] if t]),
                    'open_findings': len([f for f in data['findings'] if f])
                }
            }
    
    def _get_production_view(
        self,
        tenant_id: str,
        workspace_id: Optional[str],
        project_id: Optional[str],
        filters: Optional[Dict]
    ) -> Dict[str, Any]:
        """
        Production Ontology (Operate)
        
        Focus: Cloud, Container, PTaaS, SIEM findings
        Phase: operate
        Typical Assets: Infrastructure, Hosts, Containers, Networks
        """
        with self.graph.driver.session() as session:
            result = session.run(
                """
                MATCH (a:Asset {tenant_id: $tenant})
                WHERE a.phase = 'operate'
                OPTIONAL MATCH (a)-[:IN_PHASE]->(p:Phase)
                OPTIONAL MATCH (a)-[:PROTECTED_BY]->(c:Control)
                WHERE c.phase = 'operate'
                OPTIONAL MATCH (a)-[:EXPOSED_TO]->(t:Threat)
                OPTIONAL MATCH (f:Finding {tenant_id: $tenant})-[:AFFECTS]->(a)
                WHERE f.status = 'open'
                OPTIONAL MATCH (r:Risk {tenant_id: $tenant})-[:COMBINES]->(a)
                RETURN 
                    collect(DISTINCT a) as assets,
                    collect(DISTINCT p) as phases,
                    collect(DISTINCT c) as controls,
                    collect(DISTINCT t) as threats,
                    collect(DISTINCT f) as findings,
                    collect(DISTINCT r) as risks
                """,
                tenant=str(tenant_id)
            )
            
            data = result.single()
            
            return {
                'view_type': 'production',
                'scope': {
                    'phases': ['operate'],
                    'focus': 'Cloud Security, Container Security, PTaaS, SIEM',
                    'typical_sources': ['Cloud Scanners', 'Container Scanners', 'PTaaS', 'SIEM']
                },
                'nodes': {
                    'assets': [dict(a) for a in data['assets'] if a],
                    'controls': [dict(c) for c in data['controls'] if c],
                    'threats': [dict(t) for t in data['threats'] if t],
                    'findings': [dict(f) for f in data['findings'] if f],
                    'risks': [dict(r) for r in data['risks'] if r]
                },
                'stats': {
                    'total_assets': len([a for a in data['assets'] if a]),
                    'total_controls': len([c for c in data['controls'] if c]),
                    'total_threats': len([t for t in data['threats'] if t]),
                    'open_findings': len([f for f in data['findings'] if f]),
                    'active_risks': len([r for r in data['risks'] if r])
                }
            }
    
    def _get_post_incident_view(
        self,
        tenant_id: str,
        workspace_id: Optional[str],
        project_id: Optional[str],
        filters: Optional[Dict]
    ) -> Dict[str, Any]:
        """
        Post-Incident Ontology (Improve)
        
        Focus: Incident response, Lessons learned, Control tuning
        Phase: improve
        Tracks: Control effectiveness, Risk delta trends, Fixed findings
        """
        with self.graph.driver.session() as session:
            result = session.run(
                """
                MATCH (a:Asset {tenant_id: $tenant})
                WHERE a.phase = 'improve'
                OPTIONAL MATCH (a)-[:PROTECTED_BY]->(c:Control)
                OPTIONAL MATCH (f_fixed:Finding {tenant_id: $tenant})-[:AFFECTS]->(a)
                WHERE f_fixed.status IN ['fixed', 'false_positive']
                OPTIONAL MATCH (f_open:Finding {tenant_id: $tenant})-[:AFFECTS]->(a)
                WHERE f_open.status = 'open'
                OPTIONAL MATCH (r:Risk {tenant_id: $tenant})-[:COMBINES]->(a)
                RETURN 
                    collect(DISTINCT a) as assets,
                    collect(DISTINCT c) as controls,
                    collect(DISTINCT f_fixed) as fixed_findings,
                    collect(DISTINCT f_open) as open_findings,
                    collect(DISTINCT r) as risks,
                    avg(c.effectiveness_score) as avg_effectiveness,
                    avg(r.risk_delta) as avg_risk_reduction
                """,
                tenant=str(tenant_id)
            )
            
            data = result.single()
            
            return {
                'view_type': 'post-incident',
                'scope': {
                    'phases': ['improve'],
                    'focus': 'Incident Response, Lessons Learned, Control Tuning',
                    'typical_sources': ['Incident Reports', 'Retrospectives', 'Control Assessments']
                },
                'nodes': {
                    'assets': [dict(a) for a in data['assets'] if a],
                    'controls': [dict(c) for c in data['controls'] if c],
                    'fixed_findings': [dict(f) for f in data['fixed_findings'] if f],
                    'open_findings': [dict(f) for f in data['open_findings'] if f],
                    'risks': [dict(r) for r in data['risks'] if r]
                },
                'stats': {
                    'total_assets': len([a for a in data['assets'] if a]),
                    'total_controls': len([c for c in data['controls'] if c]),
                    'fixed_findings_count': len([f for f in data['fixed_findings'] if f]),
                    'open_findings_count': len([f for f in data['open_findings'] if f]),
                    'avg_control_effectiveness': float(data['avg_effectiveness'] or 0),
                    'avg_risk_reduction': float(data['avg_risk_reduction'] or 0)
                },
                'insights': {
                    'remediation_velocity': self._calculate_remediation_velocity(tenant_id),
                    'control_improvement_trend': self._calculate_control_trend(tenant_id)
                }
            }
    
    def _get_compliance_view(
        self,
        tenant_id: str,
        framework: Optional[str],
        workspace_id: Optional[str],
        project_id: Optional[str]
    ) -> Dict[str, Any]:
        """
        Compliance Ontology (Cross-SDLC)
        
        Focus: SOC 2, ISO 27001, PCI DSS, NIST 800-53
        Tracks: Evidence, Audit findings, Policy mappings
        """
        framework_filter = f"AND cr.framework = '{framework}'" if framework else ""
        
        with self.graph.driver.session() as session:
            result = session.run(
                f"""
                MATCH (cr:ComplianceReq {{tenant_id: $tenant}})
                {framework_filter.replace('AND', 'WHERE')}
                OPTIONAL MATCH (cr)-[:SATISFIED_BY]->(c:Control)
                OPTIONAL MATCH (f:Finding {{tenant_id: $tenant}})-[:VIOLATES]->(cr)
                WHERE f.status = 'open'
                OPTIONAL MATCH (c)-[:PROTECTS]->(a:Asset)
                RETURN 
                    collect(DISTINCT cr) as compliance_reqs,
                    collect(DISTINCT c) as controls,
                    collect(DISTINCT f) as violations,
                    collect(DISTINCT a) as assets,
                    count(DISTINCT cr) as total_requirements,
                    count(DISTINCT CASE WHEN c IS NOT NULL THEN cr END) as satisfied_requirements
                """,
                tenant=str(tenant_id)
            )
            
            data = result.single()
            
            total_reqs = data['total_requirements'] or 0
            satisfied_reqs = data['satisfied_requirements'] or 0
            compliance_percentage = (satisfied_reqs / total_reqs * 100) if total_reqs > 0 else 0
            
            return {
                'view_type': 'compliance',
                'scope': {
                    'framework': framework or 'all',
                    'focus': 'Evidence, Audit Findings, Policy Mappings',
                    'typical_sources': ['Compliance Tools', 'Audit Reports', 'Policy Docs']
                },
                'nodes': {
                    'compliance_requirements': [dict(cr) for cr in data['compliance_reqs'] if cr],
                    'controls': [dict(c) for c in data['controls'] if c],
                    'violations': [dict(f) for f in data['violations'] if f],
                    'assets': [dict(a) for a in data['assets'] if a]
                },
                'stats': {
                    'total_requirements': total_reqs,
                    'satisfied_requirements': satisfied_reqs,
                    'compliance_percentage': round(compliance_percentage, 2),
                    'open_violations': len([f for f in data['violations'] if f]),
                    'total_controls': len([c for c in data['controls'] if c])
                }
            }
    
    def _get_custom_view(
        self,
        tenant_id: str,
        filters: Optional[Dict],
        workspace_id: Optional[str],
        project_id: Optional[str]
    ) -> Dict[str, Any]:
        """
        Custom Ontology (User-defined)
        
        Allows arbitrary filtering and custom taxonomy
        """
        # TODO: Implement custom schema upload and dynamic querying
        return {
            'view_type': 'custom',
            'scope': {
                'focus': 'User-defined taxonomy',
                'filters': filters or {}
            },
            'nodes': {},
            'stats': {},
            'message': 'Custom ontology views coming soon - upload your schema JSON'
        }
    
    def _calculate_remediation_velocity(self, tenant_id: str) -> float:
        """Calculate average time to fix findings"""
        # TODO: Implement based on FindingObservation temporal data
        return 0.0
    
    def _calculate_control_trend(self, tenant_id: str) -> str:
        """Calculate control effectiveness trend"""
        # TODO: Implement based on historical effectiveness scores
        return "improving"
    
    def list_available_views(self) -> List[Dict[str, Any]]:
        """List all available ontology views with descriptions"""
        return [
            {
                'view_type': 'pre-production',
                'name': 'Pre-Production Ontology',
                'description': 'Plan + Build + Verify phases',
                'phases': ['plan', 'build', 'verify'],
                'focus': 'Threat Modeling, SAST, SCA, DAST, IaC',
                'icon': '🔧'
            },
            {
                'view_type': 'production',
                'name': 'Production Ontology',
                'description': 'Operate phase',
                'phases': ['operate'],
                'focus': 'Cloud, Container, PTaaS, SIEM',
                'icon': '🚀'
            },
            {
                'view_type': 'post-incident',
                'name': 'Post-Incident Ontology',
                'description': 'Improve phase',
                'phases': ['improve'],
                'focus': 'Incident Response, Lessons Learned, Control Tuning',
                'icon': '📈'
            },
            {
                'view_type': 'compliance',
                'name': 'Compliance Ontologies',
                'description': 'Cross-SDLC compliance frameworks',
                'phases': ['all'],
                'focus': 'SOC 2, ISO 27001, PCI DSS, NIST 800-53',
                'icon': '✅'
            },
            {
                'view_type': 'custom',
                'name': 'Custom Ontology',
                'description': 'User-defined taxonomy',
                'phases': ['custom'],
                'focus': 'Arbitrary user-defined mappings',
                'icon': '⚙️'
            }
        ]

