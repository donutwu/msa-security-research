import math
from src.analyzers.base import AbstractRiskAnalyzer
from src.clients.prometheus import PrometheusClient
from src.clients.config_scan import ConfigScanClient

class SlowAttackRiskAnalyzer(AbstractRiskAnalyzer):
    def __init__(self, prom_client: PrometheusClient, config_client: ConfigScanClient):
        super().__init__(prom_client, config_client)
        self.risk_type = "Slow Attack"
        self.theta = 10  # 容忍門檻 (�������� A)
        
        # ���� Slow Attack �S�������v��
        # A (�s�u���d����) �b�C�t���������������A�v���]���@�I
        self.weight_a = 0.7  # Connection Stuck Score
        self.weight_b = 0.3  # Connection Saturation Score

    def calculate_config_vulnerability(self, target_service: str) -> float:
        """
          Step 1: 基礎脆弱性 (C)
        """
        try:
            print(f"DEBUG: [Slow Attack] Checking config for {target_service}...")
            score_c = 0.5

        # (1) ���� Client Header Timeout: +0.3
        # �o���P�_�O�_�u�S���v�]�w�W���A���]�w�o�u���e�P�v(���p > 60s)
            if not self.config_client.has_secure_header_timeout(target_service):
                score_c += 0.3

        # (2) ���� Client Body Timeout: +0.1
            if not self.config_client.has_body_timeout(target_service):
                score_c += 0.1

        # (3) ���� Request Size Limit (�����j���]�����s�u): +0.1
            if not self.config_client.has_request_size_limit(target_service):
                score_c += 0.1
            return min(1.0, score_c)   
        except Exception as e:
            print(f"ERROR: [Slow Attack] Config scan failed: {e}")
            return 1.0 # �X�������������I��
        
        

    def calculate_behavior_score(self, target_service: str) -> float:
        """
        Step 2: 指標AConnection_Stuck 連線滯留公式
        公式A = min(1, (P99_now / (Avg_base * theta)) * (RPS_base / RPS_now))
        """
        q_p99 = f'histogram_quantile(0.99, sum(rate(istio_request_duration_milliseconds_bucket{{destination_service_name="{target_service}"}}[1m])) by (le))'
    
    # 3. ���� 1 �p���������������@������ (Baseline)
        q_mu_latency = f'avg_over_time(histogram_quantile(0.99, sum(rate(istio_request_duration_milliseconds_bucket{{destination_service_name="{target_service}"}}[1m])) by (le))[1h:1m])'

        p99_now = self.prom_client.query_metric(q_p99) or 0.0
        mu_latency = self.prom_client.query_metric(q_mu_latency) or 100.0 # ���]�w�] 100ms

    # �B�z NaN
        if math.isnan(p99_now): return 1.0

    # �p�� A �����G�����W�����v
    # �p�G�{�b�������O�������� 2 ���H�W�A�����N�|�}�l�t��
        if p99_now > mu_latency:
        
            diff = p99_now - mu_latency
            score_a = 1 / (1 + math.exp(-(diff / 100 - 3))) # �������W�[ 300ms ���A�������� 0.5
            return round(score_a, 2)
    
        return 0.0

    def calculate_metric_score(self, target_service: str) -> float:
        
      # �������� destination_service_name
        q_err = f'sum(rate(istio_requests_total{{destination_service_name="{target_service}", response_code=~"5.."}}[1m]))'
        q_total = f'sum(rate(istio_requests_total{{destination_service_name="{target_service}"}}[1m]))'
    
        err_rps = self.prom_client.query_metric(q_err) or 0.0
        total_rps = self.prom_client.query_metric(q_total) or 1.0
    
        error_rate = err_rps / max(total_rps, 0.1)
    # ���~�v�F�� 20% �N�� 1.0 ��
        return round(min(1.0, error_rate * 5.0), 2)  