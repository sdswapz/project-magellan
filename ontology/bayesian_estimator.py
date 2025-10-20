# Project Magellan - Continuous Risk Simulation (CRS)
# Bayesian Control Weight Estimator
# Reference: CRS Redesign v2 Section 2

"""
Statistically sound control weight learning using Bayesian estimation

Approach:
=========
- Posterior Beta distribution per control type
- Updates only on genuine control outcomes (incidents)
- Confidence intervals for uncertainty quantification
- Normalized weights (sum = 1.0)

Formula:
========
posterior ~ Beta(α, β)
- α (alpha): Success count (control prevented/detected/corrected incident)
- β (beta): Failure count (control failed to prevent/detect/correct)

Mean: α / (α + β)
CI: Beta.ppf((1-conf)/2, α, β), Beta.ppf(1-(1-conf)/2, α, β)

Features:
=========
- Cold-start with informative priors (BASE_WEIGHTS × k=100)
- Incremental updates (no recomputation)
- Confidence intervals (95% default)
- Convergence checks (CI width < threshold)
"""

import logging
import numpy as np
from typing import Dict, Tuple, Optional
from uuid import UUID

logger = logging.getLogger(__name__)


class ControlWeightEstimator:
    """
    Bayesian estimator for control type weights
    
    Uses Beta distribution posteriors with informative priors.
    
    Example:
        estimator = ControlWeightEstimator(
            base_weights={'preventive': 0.50, 'detective': 0.35, 'corrective': 0.15},
            k=100
        )
        
        # Update with incident outcome
        estimator.update('preventive', success=False, weight=1.0)
        estimator.update('detective', success=True, weight=1.0)
        
        # Get current weights
        weights = estimator.normalized_weights()
        # {'preventive': 0.49, 'detective': 0.36, 'corrective': 0.15}
        
        # Get confidence interval
        ci_low, ci_high = estimator.ci('preventive', conf=0.95)
    """
    
    def __init__(self, base_weights: Dict[str, float], k: int = 100):
        """
        Initialize estimator with informative priors
        
        Args:
            base_weights: Base weights for cold-start
                {'preventive': 0.50, 'detective': 0.35, 'corrective': 0.15}
            k: Prior strength (default: 100 pseudo-observations)
                Higher k = slower convergence but more stable
        
        Priors:
            alpha = base_weight × k
            beta = (1 - base_weight) × k
        """
        self.post = {}
        
        for control_type, weight in base_weights.items():
            self.post[control_type] = {
                'alpha': weight * k,
                'beta': (1 - weight) * k
            }
        
        self.k = k
        self.base_weights = base_weights.copy()
    
    def update(self, control_type: str, success: bool, weight: float = 1.0):
        """
        Update posterior with control outcome
        
        Args:
            control_type: 'preventive', 'detective', or 'corrective'
            success: True if control was effective, False if failed
            weight: Recency weight (0-1, recent outcomes weighted higher)
        
        Example:
            # Incident where preventive control failed
            estimator.update('preventive', success=False, weight=1.0)
            
            # Incident where detective control worked
            estimator.update('detective', success=True, weight=0.8)
        """
        if control_type not in self.post:
            logger.warning(f"Unknown control type: {control_type}")
            return
        
        d = self.post[control_type]
        
        if success:
            d['alpha'] += weight
        else:
            d['beta'] += weight
        
        logger.debug(
            f"Updated {control_type}: α={d['alpha']:.2f}, β={d['beta']:.2f}",
            extra={'control_type': control_type, 'success': success, 'weight': weight}
        )
    
    def mean(self, control_type: str) -> float:
        """
        Get posterior mean for a control type
        
        Formula: α / (α + β)
        
        Returns:
            Mean weight (0-1)
        """
        if control_type not in self.post:
            return 0.0
        
        a = self.post[control_type]['alpha']
        b = self.post[control_type]['beta']
        
        return a / (a + b)
    
    def ci(self, control_type: str, conf: float = 0.95) -> Tuple[float, float]:
        """
        Get confidence interval for a control type
        
        Args:
            control_type: 'preventive', 'detective', or 'corrective'
            conf: Confidence level (default: 0.95 for 95% CI)
        
        Returns:
            (lower_bound, upper_bound)
        
        Example:
            ci_low, ci_high = estimator.ci('preventive', conf=0.95)
            # Returns: (0.47, 0.53) - 95% confident true weight is in this range
        """
        try:
            from scipy.stats import beta as Beta
            
            if control_type not in self.post:
                return (0.0, 0.0)
            
            a = self.post[control_type]['alpha']
            b = self.post[control_type]['beta']
            
            lower = Beta.ppf((1 - conf) / 2, a, b)
            upper = Beta.ppf(1 - (1 - conf) / 2, a, b)
            
            return (float(lower), float(upper))
        
        except ImportError:
            # scipy not available - return approximate CI
            logger.warning("scipy not available, using approximate CI")
            mean_val = self.mean(control_type)
            # Simple approximation: ±2 standard errors
            n = self.post[control_type]['alpha'] + self.post[control_type]['beta']
            se = np.sqrt(mean_val * (1 - mean_val) / n)
            return (max(0, mean_val - 2*se), min(1, mean_val + 2*se))
    
    def normalized_weights(self) -> Dict[str, float]:
        """
        Get normalized weights (sum = 1.0)
        
        Returns:
            Dict of normalized weights
        
        Example:
            weights = estimator.normalized_weights()
            # {'preventive': 0.49, 'detective': 0.36, 'corrective': 0.15}
            # sum(weights.values()) == 1.0
        """
        means = {ct: self.mean(ct) for ct in self.post}
        total = sum(means.values())
        
        if total == 0:
            # Fallback to base weights
            return self.base_weights.copy()
        
        normalized = {ct: means[ct] / total for ct in means}
        
        return normalized
    
    def has_converged(self, max_ci_width: float = 0.10) -> bool:
        """
        Check if estimator has converged
        
        Convergence = all CIs narrower than threshold
        
        Args:
            max_ci_width: Maximum CI width for convergence (default: 0.10)
        
        Returns:
            True if converged
        
        Example:
            if estimator.has_converged(max_ci_width=0.10):
                print("Estimator has converged, switch to dynamic weights")
        """
        for control_type in self.post:
            ci_low, ci_high = self.ci(control_type, conf=0.95)
            ci_width = ci_high - ci_low
            
            if ci_width > max_ci_width:
                return False
        
        return True
    
    def to_dict(self) -> Dict:
        """Export estimator state for storage"""
        return {
            'posteriors': self.post,
            'base_weights': self.base_weights,
            'k': self.k,
            'normalized_weights': self.normalized_weights(),
            'confidence_intervals': {
                ct: {'95%': self.ci(ct, 0.95)}
                for ct in self.post
            },
            'converged': self.has_converged()
        }
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'ControlWeightEstimator':
        """Load estimator from stored state"""
        estimator = cls(data['base_weights'], data['k'])
        estimator.post = data['posteriors']
        return estimator


def recency_weight(incident_date, reference_date=None) -> float:
    """
    Calculate recency weight for incident
    
    More recent incidents get higher weight in learning.
    Half-life: 180 days (weight = 0.5 at 180 days old)
    
    Args:
        incident_date: When incident occurred
        reference_date: Reference date (default: now)
    
    Returns:
        Recency weight (0-1)
    
    Example:
        # Incident today
        weight = recency_weight(datetime.now())
        # Returns: 1.0
        
        # Incident 180 days ago
        weight = recency_weight(datetime.now() - timedelta(days=180))
        # Returns: 0.5
    """
    from datetime import datetime
    
    if reference_date is None:
        reference_date = datetime.now()
    
    days_old = (reference_date - incident_date).days
    half_life = 180  # days
    
    weight = 0.5 ** (days_old / half_life)
    
    return max(0.01, min(1.0, weight))  # Clamp to [0.01, 1.0]

