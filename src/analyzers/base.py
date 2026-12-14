from src.clients.prometheus import PrometheusClient
from src.clients.config_scan import ConfigScanClient
from src.models.risk import RiskResult

class AbstractRiskAnalyzer:

    def __init__(
        self,
        prom_client: PrometheusClient,
        config_client: ConfigScanClient
    ):
        self.prom_client = prom_client
        self.config_client = config_client

        self.weight_a = 0.6
        self.weight_b = 0.4
        self.risk_type = "Unknown"

    def analyze(
        self,
        target_service: str,
        namespace: str = "default",
        project: str = "unknown"
    ) -> RiskResult:

        score_c = self.calculate_config_vulnerability(
            target_service, namespace
        )

        score_a = self.calculate_behavior_score(
            target_service, namespace
        )

        score_b = self.calculate_metric_score(
            target_service, namespace
        )

        final_risk = self.compute_final_risk(
            score_c, score_a, score_b
        )
        return RiskResult(
            target_service=target_service,
            namespace=namespace,
            project=project,
            risk_type=self.risk_type,
            risk_score=final_risk,
            score_c=score_c,
            score_a=score_a,
            score_b=score_b,
            details={
                "weight_a": self.weight_a,
                "weight_b": self.weight_b
            }
        )

    def calculate_config_vulnerability(
        self, target_service: str, namespace="default"
    ) -> float:
        raise NotImplementedError

    def calculate_behavior_score(
        self, target_service: str, namespace="default"
    ) -> float:
        raise NotImplementedError

    def calculate_metric_score(
        self, target_service: str, namespace="default"
    ) -> float:
        raise NotImplementedError

    def compute_final_risk(
        self,
        score_c: float,
        score_a: float,
        score_b: float
    ) -> float:

        risk = score_c * (
            self.weight_a * score_a
            + self.weight_b * score_b
        )

        return min(1.0, risk)
