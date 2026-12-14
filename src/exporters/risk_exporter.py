from prometheus_client import Gauge
from src.models.risk import RiskResult

class RiskExporter:
    def __init__(self):
        
        labels = [
            "project",
            "namespace",
            "service",
            "risk_type"
        ]

        # risk_type 用於顯示garafana
        self.security_risk_gauge = Gauge(
            'mso_risk_score', 'Calculated risk score', labels
        )
        self.score_a_gauge = Gauge(
            'mso_risk_component_a', 'Behavior Score A', labels
        )
        self.score_b_gauge = Gauge(
            'mso_risk_component_b', 'Metric Score B', labels
        )

    def expose_metrics(self, result: RiskResult):
        labels = {
            "project": result.project,
            "namespace": result.namespace,
            "service": result.target_service,
            "risk_type": result.risk_type
        }

        self.security_risk_gauge.labels(
             **labels
        ).set(result.risk_score)
        
        self.score_a_gauge.labels(
             **labels
        ).set(result.score_a)
        
        self.score_b_gauge.labels(
             **labels
        ).set(result.score_b)