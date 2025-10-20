# Project Magellan - Continuous Risk Simulation (CRS)
# Validation Framework (Backtests + A/B Gates)
# Reference: CRS Redesign v2 Section 3

"""
Validation framework for dynamic weight learning

Gates:
======
1. Backtest Gate: Dynamic weights must improve AUC by ≥10% vs static
2. A/B Test Gate: Live validation with p-value <0.05
3. Cold-Start Gate: ≥50 incidents, ≥180 days, ≥10 outcomes per type

Features:
=========
- Train/test split for temporal validation
- ROC AUC comparison (dynamic vs static)
- RMSE for calibration
- Causality-aware labeling
- A/B testing framework
"""

import logging
import numpy as np
from typing import Dict, List, Any, Tuple, Optional
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)


class WeightValidationFramework:
    """
    Validate dynamic weight learning against static baseline
    
    Process:
    ========
    1. Split incidents into train/test by date
    2. Train estimator on training incidents
    3. Predict risk on test incidents (static vs dynamic)
    4. Compare AUC and RMSE
    5. Gate: Dynamic must beat static by ≥10% AUC
    
    Example:
        framework = WeightValidationFramework()
        
        result = framework.backtest(
            incidents=all_incidents,
            train_end=datetime(2025, 9, 1)
        )
        
        if result['improvement'] >= 0.10:
            print("✓ Backtest passed, deploy dynamic weights")
        else:
            print("✗ Backtest failed, keep static weights")
    """
    
    def backtest(
        self,
        incidents: List[Dict[str, Any]],
        train_end: datetime
    ) -> Dict[str, Any]:
        """
        Backtest dynamic vs static weights
        
        Args:
            incidents: List of incident dicts with:
                - date: Incident datetime
                - asset_id: Affected asset
                - severity: Incident severity
                - related_controls: List of controls
                - failed_control_ids: Controls that failed (causality-aware)
            train_end: Split date (train before, test after)
        
        Returns:
            Dict with:
                - static_auc: Static weights AUC
                - dynamic_auc: Dynamic weights AUC
                - improvement: Dynamic - Static
                - static_rmse: Static weights RMSE
                - dynamic_rmse: Dynamic weights RMSE
                - gate_passed: improvement ≥ 0.10
        
        Example:
            incidents = [
                {
                    'date': datetime(2025, 1, 15),
                    'asset_id': uuid,
                    'severity': 'critical',
                    'related_controls': [...],
                    'failed_control_ids': [...]
                },
                ...
            ]
            
            result = framework.backtest(incidents, datetime(2025, 9, 1))
            # {
            #   'static_auc': 0.72,
            #   'dynamic_auc': 0.84,
            #   'improvement': 0.12,  # 12% improvement
            #   'gate_passed': True
            # }
        """
        from ontology.bayesian_estimator import ControlWeightEstimator, recency_weight, BASE_CONTROL_WEIGHTS
        from ontology.risk_calculator import RiskCalculator
        from sklearn.metrics import roc_auc_score, mean_squared_error
        
        # Split into train/test
        train = [i for i in incidents if i['date'] < train_end]
        test = [i for i in incidents if i['date'] >= train_end]
        
        if len(test) < 10:
            logger.warning(f"Test set too small ({len(test)} incidents), backtest unreliable")
            return {'error': 'insufficient_test_data'}
        
        # 1. Static weights baseline
        static_weights = BASE_CONTROL_WEIGHTS
        static_predictions = []
        
        for inc in test:
            calculator = RiskCalculator(inc['tenant_id'])
            risk = calculator.calculate_residual_risk(
                asset_id=inc['asset_id'],
                as_of=inc['date'],
                weights=static_weights
            )
            static_predictions.append(risk)
        
        # 2. Train dynamic estimator
        estimator = ControlWeightEstimator(BASE_CONTROL_WEIGHTS, k=100)
        
        for inc in train:
            for ctrl in inc.get('related_controls', []):
                # Causality-aware: Did this control fail?
                success = ctrl['id'] not in inc.get('failed_control_ids', [])
                weight = recency_weight(inc['date'], train_end)
                
                estimator.update(ctrl['type'], success, weight)
        
        # 3. Dynamic predictions
        dynamic_weights = estimator.normalized_weights()
        dynamic_predictions = []
        
        for inc in test:
            calculator = RiskCalculator(inc['tenant_id'])
            risk = calculator.calculate_residual_risk(
                asset_id=inc['asset_id'],
                as_of=inc['date'],
                weights=dynamic_weights
            )
            dynamic_predictions.append(risk)
        
        # 4. Ground truth labels (1 = critical, 0 = non-critical)
        y_true = [1 if i['severity'] == 'critical' else 0 for i in test]
        
        # 5. Calculate metrics
        try:
            static_auc = roc_auc_score(y_true, static_predictions)
            dynamic_auc = roc_auc_score(y_true, dynamic_predictions)
            improvement = dynamic_auc - static_auc
            
            static_rmse = mean_squared_error(y_true, static_predictions, squared=False)
            dynamic_rmse = mean_squared_error(y_true, dynamic_predictions, squared=False)
            
            gate_passed = improvement >= 0.10  # ≥10% AUC improvement required
            
            result = {
                'static_auc': float(static_auc),
                'dynamic_auc': float(dynamic_auc),
                'improvement': float(improvement),
                'static_rmse': float(static_rmse),
                'dynamic_rmse': float(dynamic_rmse),
                'gate_passed': gate_passed,
                'train_size': len(train),
                'test_size': len(test),
                'static_weights': static_weights,
                'dynamic_weights': dynamic_weights,
                'estimator_state': estimator.to_dict()
            }
            
            logger.info(
                f"Backtest complete: AUC improvement = {improvement:.3f}",
                extra={
                    'static_auc': static_auc,
                    'dynamic_auc': dynamic_auc,
                    'improvement': improvement,
                    'gate_passed': gate_passed
                }
            )
            
            return result
        
        except Exception as e:
            logger.error(f"Backtest failed: {e}")
            return {'error': str(e)}
    
    def check_cold_start_gate(
        self,
        tenant_id: UUID,
        min_incidents: int = 50,
        min_days: int = 180,
        min_outcomes_per_type: int = 10
    ) -> Dict[str, Any]:
        """
        Check if tenant meets cold-start exit criteria
        
        Requirements:
        - ≥50 total incidents
        - ≥180 days of data
        - ≥10 control outcomes per type (preventive, detective, corrective)
        
        Args:
            tenant_id: Tenant UUID
            min_incidents: Minimum incident count (default: 50)
            min_days: Minimum days of data (default: 180)
            min_outcomes_per_type: Minimum outcomes per control type (default: 10)
        
        Returns:
            Dict with:
                - passed: True if all gates passed
                - incident_count: Total incidents
                - data_days: Days of data
                - outcomes_per_type: {preventive: 15, detective: 12, corrective: 8}
                - reasons: List of failures (if any)
        """
        from ontology.models import ControlEvent
        from django.db.models import Count
        from django.utils import timezone
        
        reasons = []
        
        # Check incident count
        # TODO: Query incident table when Phoenix integration complete
        incident_count = 0  # Placeholder
        
        if incident_count < min_incidents:
            reasons.append(f"Only {incident_count} incidents (need {min_incidents})")
        
        # Check data age
        first_event = ControlEvent.objects.filter(
            tenant_id=tenant_id
        ).order_by('deployed_at').first()
        
        if first_event:
            data_days = (timezone.now() - first_event.deployed_at).days
        else:
            data_days = 0
        
        if data_days < min_days:
            reasons.append(f"Only {data_days} days of data (need {min_days})")
        
        # Check outcomes per control type
        outcomes_per_type = {}
        for control_type in ['preventive', 'detective', 'corrective']:
            count = ControlEvent.objects.filter(
                tenant_id=tenant_id,
                # TODO: Join with control to get type
            ).count()
            
            outcomes_per_type[control_type] = count
            
            if count < min_outcomes_per_type:
                reasons.append(
                    f"Only {count} {control_type} outcomes (need {min_outcomes_per_type})"
                )
        
        passed = len(reasons) == 0
        
        return {
            'passed': passed,
            'incident_count': incident_count,
            'data_days': data_days,
            'outcomes_per_type': outcomes_per_type,
            'reasons': reasons
        }
    
    def ab_test_comparison(
        self,
        static_predictions: List[float],
        dynamic_predictions: List[float],
        y_true: List[int]
    ) -> Dict[str, Any]:
        """
        Compare static vs dynamic predictions with statistical test
        
        Args:
            static_predictions: Risk predictions using static weights
            dynamic_predictions: Risk predictions using dynamic weights
            y_true: Ground truth labels (1 = incident, 0 = no incident)
        
        Returns:
            Dict with:
                - static_auc: Static AUC
                - dynamic_auc: Dynamic AUC
                - p_value: Statistical significance
                - significant: p < 0.05
                - winner: 'dynamic' or 'static' or 'tie'
        """
        from sklearn.metrics import roc_auc_score
        from scipy.stats import mannwhitneyu
        
        try:
            static_auc = roc_auc_score(y_true, static_predictions)
            dynamic_auc = roc_auc_score(y_true, dynamic_predictions)
            
            # Mann-Whitney U test for significance
            statistic, p_value = mannwhitneyu(
                static_predictions,
                dynamic_predictions,
                alternative='two-sided'
            )
            
            significant = p_value < 0.05
            
            if dynamic_auc > static_auc and significant:
                winner = 'dynamic'
            elif static_auc > dynamic_auc and significant:
                winner = 'static'
            else:
                winner = 'tie'
            
            return {
                'static_auc': float(static_auc),
                'dynamic_auc': float(dynamic_auc),
                'p_value': float(p_value),
                'significant': significant,
                'winner': winner
            }
        
        except Exception as e:
            logger.error(f"A/B test comparison failed: {e}")
            return {'error': str(e)}


def control_outcome_label(incident: Dict[str, Any], control: Dict[str, Any]) -> str:
    """
    Causality-aware control outcome labeling
    
    Labels:
    =======
    - 'not_deployed': Control wasn't deployed before incident
    - 'misconfigured': Control was misconfigured at incident time
    - 'out_of_scope': Control doesn't cover this threat type
    - 'alert_ignored': Control generated alert but was ignored
    - 'contained_effectively': Control contained/mitigated incident
    - 'control_insufficient': Control failed to prevent/detect
    
    Args:
        incident: Incident dict
        control: Control dict
    
    Returns:
        Outcome label
    
    Example:
        label = control_outcome_label(incident, control)
        
        if label == 'control_insufficient':
            # This is a genuine failure - update estimator
            estimator.update(control['type'], success=False)
        elif label == 'contained_effectively':
            # Success - update estimator
            estimator.update(control['type'], success=True)
        else:
            # Not a genuine test (misconfigured, not deployed, etc.) - skip
            pass
    """
    # 1. Was control deployed before incident?
    if not _deployed_before(incident['date'], control):
        return 'not_deployed'
    
    # 2. Was control misconfigured?
    if _config_invalid(control, incident['date']):
        return 'misconfigured'
    
    # 3. Was incident in scope of control?
    if not _in_scope(control, incident.get('threat')):
        return 'out_of_scope'
    
    # 4. Did control generate alerts that were ignored?
    if _alerts_ignored(control, incident):
        return 'alert_ignored'
    
    # 5. Did control contain the incident?
    if _incident_contained_by(control, incident):
        return 'contained_effectively'
    
    # 6. Default: Control was insufficient
    return 'control_insufficient'


# Helper functions for outcome labeling

def _deployed_before(incident_date: datetime, control: Dict) -> bool:
    """Check if control was deployed before incident"""
    return control.get('deployed_at') and control['deployed_at'] < incident_date


def _config_invalid(control: Dict, incident_date: datetime) -> bool:
    """Check if control was misconfigured at incident time"""
    # TODO: Query control config audit trail
    return False


def _in_scope(control: Dict, threat: Optional[Dict]) -> bool:
    """Check if control covers this threat type"""
    if not threat:
        return True  # Assume in scope if threat unknown
    
    # TODO: Check control → threat mappings from graph
    return True


def _alerts_ignored(control: Dict, incident: Dict) -> bool:
    """Check if control generated ignored alerts"""
    # TODO: Query alert/SIEM data
    return False


def _incident_contained_by(control: Dict, incident: Dict) -> bool:
    """Check if control successfully contained incident"""
    # Check if incident severity was reduced/contained
    return incident.get('contained_by_control_id') == control.get('id')

