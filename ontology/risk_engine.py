"""
Deterministic Risk Calculation Engine with Explainability
All formulas are versioned and documented for audit trail
"""
import logging
from typing import Dict, List, Any

logger = logging.getLogger(__name__)


class RiskEngine:
    """
    Deterministic risk calculation with explainability
    
    Formulas (v1.0):
    - Control Coverage (C): clamp(1 - Σ(w_i * e_i), 0, 1)
    - Finding Pressure (F): Σ(sev_weight(open)) / (1 + Σ(sev_weight(fixed))/2)
    - Inherent Risk (R0): 5 * (likelihood/5) * (impact/5)
    - Residual Risk (R): clamp(R0 * (1 - C) + 2 * F, 0, 5)
    - Delta (Δ): R0 - R
    """
    
    VERSION = "1.0"
    
    # Severity weights for finding pressure calculation
    SEVERITY_WEIGHTS = {
        'critical': 1.0,
        'high': 0.7,
        'medium': 0.4,
        'low': 0.2,
        'info': 0.0
    }
    
    # Control type weights for coverage calculation
    CONTROL_WEIGHTS = {
        'preventive': 0.5,
        'detective': 0.35,
        'corrective': 0.15,
        'deterrent': 0.0
    }
    
    def calculate_control_coverage(self, controls: List[Dict]) -> float:
        """
        Calculate control coverage factor
        
        Formula: C = clamp(1 - Σ(w_i * e_i), 0, 1)
        where:
            w_i = control type weight (preventive: 0.5, detective: 0.35, corrective: 0.15)
            e_i = ineffectiveness (1 - effectiveness_score)
        
        Returns: 0.0 (no coverage) to 1.0 (full coverage)
        """
        if not controls:
            return 0.0
        
        total_ineffectiveness = 0.0
        
        for control in controls:
            control_type = control.get('type', 'preventive')
            weight = self.CONTROL_WEIGHTS.get(control_type, 0.5)
            effectiveness = control.get('effectiveness_score', 0.0)
            ineffectiveness = 1 - effectiveness
            total_ineffectiveness += weight * ineffectiveness
        
        coverage = max(0.0, min(1.0, 1 - total_ineffectiveness))
        return coverage
    
    def calculate_finding_pressure(self, findings_open: List[Dict], findings_fixed: List[Dict]) -> float:
        """
        Calculate finding pressure factor
        
        Formula: F = Σ(sev_weight(open)) / (1 + Σ(sev_weight(fixed))/2)
        Then normalize to 0..1 (assuming max pressure ~1.5)
        
        Weights: critical=1.0, high=0.7, medium=0.4, low=0.2
        
        Returns: 0.0 (no pressure) to 1.0 (maximum pressure)
        """
        open_pressure = sum(
            self.SEVERITY_WEIGHTS.get(f.get('severity', 'low'), 0)
            for f in findings_open
        )
        
        fixed_pressure = sum(
            self.SEVERITY_WEIGHTS.get(f.get('severity', 'low'), 0)
            for f in findings_fixed
        )
        
        if open_pressure == 0 and fixed_pressure == 0:
            return 0.0
        
        # Finding pressure increases with open findings, decreases with fixed findings
        raw_pressure = open_pressure / (1 + fixed_pressure / 2)
        
        # Normalize to 0..1 (assuming max raw pressure ~1.5)
        normalized = min(1.0, raw_pressure / 1.5)
        
        return normalized
    
    def calculate_inherent_risk(self, likelihood: int, impact: int) -> float:
        """
        Calculate inherent risk (before controls)
        
        Formula: R0 = 5 * (likelihood/5) * (impact/5)
        
        Args:
            likelihood: 1-5 scale
            impact: 1-5 scale
        
        Returns: 0.0 to 5.0
        """
        return 5.0 * (likelihood / 5.0) * (impact / 5.0)
    
    def calculate_residual_risk(
        self,
        inherent_risk: float,
        control_coverage: float,
        finding_pressure: float
    ) -> float:
        """
        Calculate residual risk (after controls and with finding pressure)
        
        Formula: R = clamp(R0 * (1 - C) + 2 * F, 0, 5)
        where:
            R0 = inherent risk
            C = control coverage
            F = finding pressure
        
        Returns: 0.0 to 5.0
        """
        residual = inherent_risk * (1 - control_coverage) + 2 * finding_pressure
        return max(0.0, min(5.0, residual))
    
    def calculate_risk_with_explainability(
        self,
        threat: Dict,
        controls: List[Dict],
        findings_open: List[Dict],
        findings_fixed: List[Dict],
        asset: Dict
    ) -> Dict[str, Any]:
        """
        Calculate complete risk with full explainability payload
        
        Returns: {
            'inherent': float,
            'residual': float,
            'delta': float,
            'status': str,
            'calc_version': str,
            'explainability': {
                'inputs': {...},
                'weights': {...},
                'components': {...},
                'contributors': {...}
            }
        }
        """
        # Calculate components
        R0 = self.calculate_inherent_risk(threat['likelihood'], threat['impact'])
        C = self.calculate_control_coverage(controls)
        F = self.calculate_finding_pressure(findings_open, findings_fixed)
        R = self.calculate_residual_risk(R0, C, F)
        delta = R0 - R
        
        # Build explainability payload
        explainability = {
            'inputs': {
                'likelihood': threat['likelihood'],
                'impact': threat['impact'],
                'control_count': len(controls),
                'open_findings_count': len(findings_open),
                'fixed_findings_count': len(findings_fixed),
                'asset_criticality': asset.get('criticality', 3)
            },
            'weights': {
                'severity': self.SEVERITY_WEIGHTS,
                'control_type': self.CONTROL_WEIGHTS
            },
            'components': {
                'inherent_risk': round(R0, 2),
                'control_coverage': round(C, 3),
                'finding_pressure': round(F, 3),
                'residual_risk': round(R, 2),
                'delta': round(delta, 2)
            },
            'contributors': {
                'findings': {
                    'open': [
                        {
                            'id': f.get('id'),
                            'title': f.get('title'),
                            'severity': f.get('severity')
                        } for f in findings_open[:10]  # Limit to top 10 for payload size
                    ],
                    'fixed': len(findings_fixed)
                },
                'controls': [
                    {
                        'id': c.get('id'),
                        'name': c.get('name'),
                        'type': c.get('type'),
                        'effectiveness': round(c.get('effectiveness_score', 0.0), 3)
                    } for c in controls
                ]
            }
        }
        
        # Determine status
        if R < 2.0:
            status = 'mitigated'
        elif R < 3.5:
            status = 'accepted'
        else:
            status = 'open'
        
        return {
            'inherent': round(R0, 2),
            'residual': round(R, 2),
            'delta': round(delta, 2),
            'status': status,
            'calc_version': self.VERSION,
            'explainability': explainability
        }
    
    def fetch_risk_data_from_graph(self, asset_id: str, threat_id: str, tenant_id: str):
        """
        Fetch all data needed for risk calculation from Neo4j
        Returns: (asset, threat, controls, findings_open, findings_fixed)
        """
        from ontology.graph_service import SecurityGraphService
        
        graph = SecurityGraphService()
        
        with graph.driver.session() as session:
            result = session.run(
                """
                MATCH (a:Asset {id: $asset_id, tenant_id: $tenant})
                MATCH (t:Threat {id: $threat_id, tenant_id: $tenant})
                OPTIONAL MATCH (a)-[:PROTECTED_BY]->(c:Control)
                OPTIONAL MATCH (f_open:Finding {tenant_id: $tenant, status: 'open'})-[:AFFECTS]->(a)
                OPTIONAL MATCH (f_fixed:Finding {tenant_id: $tenant})-[:AFFECTS]->(a)
                WHERE f_fixed.status IN ['fixed', 'false_positive']
                RETURN a,
                       t,
                       collect(DISTINCT c) as controls,
                       collect(DISTINCT f_open) as findings_open,
                       collect(DISTINCT f_fixed) as findings_fixed
                """,
                asset_id=asset_id,
                threat_id=threat_id,
                tenant=tenant_id
            )
            
            record = result.single()
            if not record:
                return None, None, [], [], []
            
            return (
                dict(record['a']),
                dict(record['t']),
                [dict(c) for c in record['controls'] if c],
                [dict(f) for f in record['findings_open'] if f],
                [dict(f) for f in record['findings_fixed'] if f]
            )

