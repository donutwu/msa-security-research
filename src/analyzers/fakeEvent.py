import math
from src.analyzers.base import AbstractRiskAnalyzer
from src.clients.prometheus import PrometheusClient
from src.clients.config_scan import ConfigScanClient

class FakeEventInjectionRiskAnalyzer(AbstractRiskAnalyzer):
    def __init__(self, prom_client: PrometheusClient, config_client: ConfigScanClient):
        super().__init__(prom_client, config_client)
        self.risk_type = "FakeEventInjection"
        # �����v�����t (w1: �]�G��, w2: �������`)
        self.weight_a = 0.6  
        self.weight_b = 0.4  

    def calculate_config_vulnerability(self, target_service: str) -> float:
        """
        Step 1: �|�}�n�S���� (C)
        �q�������G���� 0.5�A�����w�����t�m�h�[���C
        """
        score_c = 0.5

        # (1) ���d���� NetworkPolicy (���F�����j��)
        if not self.config_client.has_network_policy(target_service):
            score_c += 0.25

        # (2) ���d�����T������ (Signing/mTLS)
        # ���]�z�L Istio PeerAuthentication �P�w
        if not self.config_client.has_mtls(target_service):
            score_c += 0.25

        return min(1.0, score_c)

    def calculate_behavior_score(self, target_service: str) -> float:
        """
        Step 2: �]�G������ Causal Gap (A)
        �q�������G���������A���P�J�f������ TraceID ���X�C
        """
        q_server = f'sum(increase(traces_span_metrics_duration_milliseconds_count{{span_kind="SPAN_KIND_SERVER", span_name=~".*{target_service}.*"}}[1h]))'
        # ������
        q_gateway = f'sum(increase(traces_span_metrics_duration_milliseconds_count{{span_kind="SPAN_KIND_CLIENT", span_name=~".*outbound.*{target_service}.*"}}[1h]))'

        server_val = self.prom_client.query_metric(q_server) or 0.0
        gateway_val = self.prom_client.query_metric(q_gateway) or 0.0

        print(f"DEBUG: [Causal A Check] Service: {target_service} | Server: {server_val} | Gateway: {gateway_val}")

        if server_val > (gateway_val + 5):
            return 0.8
            
        return 0.0

    def calculate_metric_score(self, target_service: str) -> float:
        """
        Step 3: �����������` Source Anomaly (B)
        �q�������G�Q�� Istio �������d�O�_�s�b�������� (unknown) �����D�C
        """
        q_source = f'sum(increase(istio_requests_total{{destination_app=~".*{target_service}.*", source_workload="unknown"}}[1h]))'
        
        unknown_request_count = self.prom_client.query_metric(q_source) or 0.0
        
        print(f"DEBUG: [Source B Check] Service: {target_service} | Unknown Count: {unknown_request_count}")
        
        # �u�n���W�L 5 �� unknown ���D�AB �����N�� 1.0 (�� 0.8)
        if unknown_request_count > 5:
            return 1.0
        
        return 0.0