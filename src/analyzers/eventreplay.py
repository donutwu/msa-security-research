import math
from src.analyzers.base import AbstractRiskAnalyzer
from src.clients.prometheus import PrometheusClient
from src.clients.config_scan import ConfigScanClient

class EventReplayRiskAnalyzer(AbstractRiskAnalyzer):
    def __init__(self, prom_client: PrometheusClient, config_client: ConfigScanClient):
        super().__init__(prom_client, config_client)
        self.risk_type = "Event Replay"
        self.default_window = "1h"
        # ���e�P�F�����Y�� (������������)
        self.theta = 100.0           # ���P���Y�� �c
        self.expected_retries = 3  # �t���w�]���\���j��������
        self.max_capacity = 500.0  # �A�����o�B�z���O���� (���� B ����)
        
        # �v�����t
        self.weight_a = 0.7  # Trace Duplication Rate �v��
        self.weight_b = 0.3  # DB/Service Saturation �v��

    def get_replay_params(
        self,
        target_service: str,
        namespace: str = "default"
    ) -> dict:

        # Bookinfo: details
        if namespace == "default" and target_service == "details":
            return {
                "window": "1m",
                "theta": 60.0,
                "max_capacity": 250.0
            }

        # Shoe-Shop: order-service
        if namespace == "default" and target_service == "order-service":
            return {
                "window": "2m",
                "theta": 120.0,
                "max_capacity": 500.0
            }

        # All other services: original defaults
        return {
            "window": self.default_window,
            "theta": self.theta,
            "max_capacity": self.max_capacity
        }

    def calculate_config_vulnerability(self, target_service: str,  namespace="default") -> float:
        """
       
        
        """
        try:
            print(f"DEBUG: [Event Replay] Checking config for {target_service}...")
            score_c = 0.5

            # I: Idempotency Protection
            if not self.config_client.has_idempotency_key(target_service, namespace):
                score_c += 0.2

            # T: Replay ID Protection
            if not self.config_client.has_replay_id_protection(target_service, namespace):
                score_c += 0.2

            # W: Replay Time Window
            if not self.config_client.has_request_ttl(target_service, namespace):
                score_c += 0.1

            return min(1.0, score_c)
        except Exception as exc:
            print(f'[EventReplay-C] Config scan failed for {namespace}/{target_service}: {exc}', flush=True)
            return 1.0

    def calculate_behavior_score(self, target_service: str,  namespace="default") -> float:
        
        # Metric labels vary with OTel collector / spanmetrics configuration.
        # No namespace matcher is assumed until the exported labels are verified.
        """
        Step 2: Trace_Duplication (A)
        ����: A = min(1, (Count(TraceID_repeat) - Expected_Retries) / theta)
        """
        params = self.get_replay_params(
            target_service, namespace
        )

        window = params["window"]
        theta = params["theta"]
        metric = "traces_span_metrics_duration_milliseconds_count"
        #取1小時內,單一trace id被重複呼叫的最大次數
        q_max_repeats = (
            f'max(increase({metric}{{'
            f'service_name=~".*{target_service}.*",'
            f'span_kind="SPAN_KIND_SERVER"'
            f'}}[{window}]))'
        )
        try:
            max_span_increase = (
                self.prom_client.query_metric(q_max_repeats) or 0.0
            )

            score_a = min(
                1.0,
                max(
                    0.0,
                    (
                        max_span_increase - self.expected_retries
                    ) / theta
                )
            )

            score_a = round(score_a, 4)

            print(
                f'[EventReplay-A] {namespace}/{target_service} '
                f'window={window} '
                f'theta={theta:.0f} '
                f'expected_retries={self.expected_retries} '
                f'span_count_increase={max_span_increase:.2f} '
                f'A={score_a:.4f}',
                flush=True
            )

            return score_a

        except Exception as exc:
            print(
                f'[EventReplay-A] Query failed for '
                f'{namespace}/{target_service}: {exc}',
                flush=True
            )
            return 0.0
        

    def calculate_metric_score(self, target_service: str,  namespace="default") -> float:
        """
         請求是否過大導致後端爆掉
        Step 3: (B)
         B = min(1, Active_Requests / Max_Capacity)
        """
        params = self.get_replay_params(
            target_service, namespace
        )

        window = params["window"]
        capacity = max(1.0, params["max_capacity"])

        selector = (
            f'destination_service_name="{target_service}",'
            f'destination_workload_namespace="{namespace}",'
            f'reporter="destination"'
        )

        q_load = (
            f'sum(increase(istio_requests_total'
            f'{{{selector}}}[{window}]))'
        )

        try:
            requests = (
                self.prom_client.query_metric(q_load) or 0.0
            )

            score_b = min(
                1.0,
                max(0.0, requests / capacity)
            )

            score_b = round(score_b, 4)

            print(
                f'[EventReplay-B] {namespace}/{target_service} '
                f'window={window} '
                f'max_capacity={capacity:.0f} '
                f'requests={requests:.2f} '
                f'B={score_b:.4f}',
                flush=True
            )

            return score_b

        except Exception as exc:
            print(
                f'[EventReplay-B] Query failed for '
                f'{namespace}/{target_service}: {exc}',
                flush=True
            )
            return 0.0