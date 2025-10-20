# Project Magellan - Continuous Risk Simulation (CRS)
# Monte Carlo Simulation Engine
# Reference: CRS Redesign v2 Section 6

"""
Monte Carlo simulation for risk uncertainty quantification

Uses posterior sampling from Bayesian estimator to quantify:
- Mean/median risk
- Confidence intervals (p10, p90)
- Standard deviation
- Probability distributions

Process:
========
1. Sample control weights from posterior Beta distributions
2. Normalize sampled weights (sum = 1.0)
3. Calculate residual risk with sampled weights
4. Repeat N times (default: 10,000 iterations)
5. Aggregate: mean, median, percentiles, std

Features:
=========
- Uncertainty quantification
- Scenario analysis
- What-if simulations
- Distribution visualization
"""

import logging
import numpy as np
from typing import Dict, List, Any, Optional
from uuid import UUID
from datetime import datetime

logger = logging.getLogger(__name__)


class MonteCarloSimulator:
    """
    Monte Carlo simulator for risk uncertainty
    
    Uses Bayesian weight estimator to sample from posterior distributions.
    
    Example:
        from ontology.bayesian_estimator import ControlWeightEstimator
        
        estimator = ControlWeightEstimator(BASE_CONTROL_WEIGHTS, k=100)
        # ... update with incident outcomes ...
        
        simulator = MonteCarloSimulator()
        result = simulator.simulate_risk_uncertainty(
            asset_id=asset_id,
            tenant_id=tenant_id,
            estimator=estimator,
            iterations=10000
        )
        
        print(f"Mean risk: {result['mean']:.3f}")
        print(f"90% CI: [{result['p10']:.3f}, {result['p90']:.3f}]")
    """
    
    def simulate_risk_uncertainty(
        self,
        asset_id: UUID,
        tenant_id: UUID,
        estimator,  # ControlWeightEstimator instance
        iterations: int = 10000,
        as_of: Optional[datetime] = None
    ) -> Dict[str, float]:
        """
        Run Monte Carlo simulation for risk uncertainty
        
        Args:
            asset_id: Asset UUID
            tenant_id: Tenant UUID
            estimator: ControlWeightEstimator with learned posteriors
            iterations: Number of Monte Carlo samples (default: 10,000)
            as_of: Point in time (default: now)
        
        Returns:
            Dict with:
                - mean: Mean risk across simulations
                - median: Median risk
                - p10: 10th percentile (optimistic)
                - p90: 90th percentile (pessimistic)
                - std: Standard deviation
                - samples: Full array of samples (optional)
        
        Example:
            result = simulator.simulate_risk_uncertainty(
                asset_id=asset_id,
                tenant_id=tenant_id,
                estimator=estimator,
                iterations=10000
            )
            
            # Result:
            {
                'mean': 0.452,
                'median': 0.448,
                'p10': 0.398,
                'p90': 0.512,
                'std': 0.042
            }
        """
        from ontology.risk_calculator import RiskCalculator
        
        calculator = RiskCalculator(tenant_id)
        
        simulations = []
        
        for i in range(iterations):
            # 1. Sample control weights from posterior Beta distributions
            sampled = {}
            for control_type in estimator.post:
                alpha = estimator.post[control_type]['alpha']
                beta = estimator.post[control_type]['beta']
                
                # Sample from Beta(α, β)
                sampled[control_type] = np.random.beta(alpha, beta)
            
            # 2. Normalize sampled weights (sum = 1.0)
            total = sum(sampled.values())
            if total > 0:
                sampled_normalized = {k: v / total for k, v in sampled.items()}
            else:
                sampled_normalized = estimator.base_weights.copy()
            
            # 3. Calculate residual risk with sampled weights
            risk = calculator.calculate_residual_risk(
                asset_id=asset_id,
                as_of=as_of,
                weights=sampled_normalized
            )
            
            simulations.append(risk)
        
        # 4. Aggregate statistics
        simulations_array = np.array(simulations)
        
        result = {
            'mean': float(np.mean(simulations_array)),
            'median': float(np.median(simulations_array)),
            'p10': float(np.percentile(simulations_array, 10)),
            'p90': float(np.percentile(simulations_array, 90)),
            'std': float(np.std(simulations_array)),
            'iterations': iterations
        }
        
        logger.info(
            f"Monte Carlo simulation complete for asset {asset_id}",
            extra={
                'asset_id': str(asset_id),
                'iterations': iterations,
                'mean_risk': result['mean'],
                'ci_90': f"[{result['p10']:.3f}, {result['p90']:.3f}]"
            }
        )
        
        return result
    
    def simulate_scenario(
        self,
        asset_id: UUID,
        tenant_id: UUID,
        scenario: Dict[str, Any],
        estimator,
        iterations: int = 10000
    ) -> Dict[str, Any]:
        """
        Simulate "what-if" scenario
        
        Scenarios:
        - Add control: What if we deploy WAF?
        - Remove control: What if we disable SAST?
        - Change criticality: What if asset becomes critical?
        
        Args:
            asset_id: Asset UUID
            tenant_id: Tenant UUID
            scenario: Dict with scenario parameters
            estimator: ControlWeightEstimator
            iterations: Monte Carlo iterations
        
        Returns:
            Simulation results + delta vs baseline
        
        Example:
            scenario = {
                'type': 'add_control',
                'control': {
                    'type': 'preventive',
                    'effectiveness': 0.85
                }
            }
            
            result = simulator.simulate_scenario(
                asset_id, tenant_id, scenario, estimator
            )
            
            # Returns:
            {
                'baseline': {'mean': 0.45, 'p10': 0.40, 'p90': 0.51},
                'scenario': {'mean': 0.28, 'p10': 0.23, 'p90': 0.33},
                'delta': {'mean': -0.17, 'p10': -0.17, 'p90': -0.18}
            }
        """
        # 1. Run baseline simulation
        baseline = self.simulate_risk_uncertainty(
            asset_id, tenant_id, estimator, iterations
        )
        
        # 2. Apply scenario modifications
        # TODO: Implement scenario application
        # For now, return baseline only
        
        scenario_result = baseline.copy()
        
        # 3. Calculate delta
        delta = {
            key: scenario_result[key] - baseline[key]
            for key in ['mean', 'median', 'p10', 'p90']
        }
        
        return {
            'baseline': baseline,
            'scenario': scenario_result,
            'delta': delta,
            'scenario_definition': scenario
        }

