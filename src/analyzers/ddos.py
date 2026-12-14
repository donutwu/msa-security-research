import math
import os
import json
from src.analyzers.base import AbstractRiskAnalyzer
from src.clients.prometheus import PrometheusClient
from src.clients.config_scan import ConfigScanClient

class DDoSRiskAnalyzer(AbstractRiskAnalyzer):
    def __init__(self, prom_client: PrometheusClient, config_client: ConfigScanClient):
        super().__init__(prom_client, config_client)
        self.risk_type = "DDoS"
        self.weight_a = 0.7  # 流量異常
        self.weight_b = 0.3  # 內部積壓
        # Baseline modes:
        # dynamic: Prometheus sliding 1-hour baseline
        # fixed:   All monitored services require fixed baselines
        # hybrid:  Fixed when available, dynamic otherwise
        self.baseline_mode = os.getenv(
            "DDOS_BASELINE_MODE", "dynamic"
        ).strip().lower()

        self.baseline_file = os.getenv(
            "DDOS_BASELINE_FILE",
            "/app/config/ddos_baseline.json"
        )

        if self.baseline_mode not in (
            "dynamic", "fixed", "hybrid"
        ):
            raise ValueError(
                f"Invalid DDOS_BASELINE_MODE: {self.baseline_mode}"
            )

        self.fixed_baselines = {}

        if self.baseline_mode in ("fixed", "hybrid"):
            with open(
                self.baseline_file,
                "r",
                encoding="utf-8"
            ) as f:
                self.fixed_baselines = json.load(f)

            if not isinstance(self.fixed_baselines, dict):
                raise ValueError(
                    "DDoS baseline JSON must be an object"
                )

        print(
            f"[DDoS-INIT] "
            f"baseline_mode={self.baseline_mode} "
            f"baseline_file={self.baseline_file} "
            f"loaded_services={len(self.fixed_baselines)}",
            flush=True
        )

    def calculate_config_vulnerability(self, target_service: str, namespace="default") -> float:
        """Step 1: 基礎脆弱性 (C)"""
        # 預設0.5
        score_c = 0.5

        # (1) 檢查有無限流
        if not self.config_client.has_rate_limiting(target_service,namespace):
            score_c += 0.3

        # (2) 檢查resource
        if not self.config_client.has_resource_limits(target_service,namespace):
            score_c += 0.1

        # (3) 檢查HPA 
        if not self.config_client.has_hpa(target_service,namespace):
            score_c += 0.1

        # 取最小值
        return min(1.0, score_c)

    def calculate_behavior_score(self, target_service: str, namespace="default") -> float:
        """Step 2: 流量異常(A) -> Z-Score + Sigmoid"""
        selector = (f'destination_service_name="{target_service}",'
                    f'destination_workload_namespace="{namespace}",reporter="destination"')
        rps_expr = f'sum(rate(istio_requests_total{{{selector}}}[1m]))'
    
        # 2. 獲取1小時平均RPS
        q_mu = f'avg_over_time(({rps_expr})[1h:1m])'

        # 3.  獲取1小時ˊRPS標準差
        q_sigma = f'stddev_over_time(({rps_expr})[1h:1m])' 

        rps_now = self.prom_client.query_metric(rps_expr) or 0.0

        key = f"{namespace}/{target_service}"

        if self.baseline_mode not in ("fixed", "dynamic", "hybrid"):
            raise ValueError(
                f"Unsupported DDoS baseline mode: {self.baseline_mode}"
            )

        if (
            self.baseline_mode in ("fixed", "hybrid")
            and key in self.fixed_baselines
        ):
        # �T�w Baseline
            baseline = self.fixed_baselines[key]
            mu = float(baseline["mu"])
            sigma = float(baseline["sigma"])
            effective_mode = "fixed"

        elif self.baseline_mode == "fixed":
        # Fixed ���������s�b���� Baseline
            raise ValueError(
                f"Missing fixed DDoS baseline for {key}"
            )

        else:
        # Dynamic �����A�� Hybrid �����������T�w Baseline
            q_mu = f'avg_over_time(({rps_expr})[1h:1m])'
            q_sigma = f'stddev_over_time(({rps_expr})[1h:1m])'

            mu = self.prom_client.query_metric(q_mu) or 0.0
            sigma = self.prom_client.query_metric(q_sigma) or 0.0
            effective_mode = "dynamic"

        # 避免除以0
        if sigma < 0.1:
            sigma = 1.0

        # �計算 Z-Score
        z_rps = (rps_now - mu) / sigma if rps_now > mu else 0.0

        # 做Sigmoid 讓值介在 [0, 1]
        score_a = 1 / (1 + math.exp(-(z_rps - 3)))
        print(f'[DDoS-A] {namespace}/{target_service} RPS={rps_now:.4f} '
              f'mu={mu:.4f} sigma={sigma:.4f} Z={z_rps:.4f} A={score_a:.4f}', flush=True)
        
        return score_a

    def calculate_metric_score(self, target_service: str, namespace="default") -> float:
        """Step 3: 內部積壓(B) -> Max(U_cpu, U_mem, U_net)"""
        pod_selector = f'namespace="{namespace}",pod=~"{target_service}.*"'
        
        # --- (1) CPU 使用率 ---
        q_cpu_usage = (
            f'sum(rate(container_cpu_usage_seconds_total'
            f'{{{pod_selector}}}[1m]))'
        )
        q_cpu_limit = (f'sum(kube_pod_container_resource_limits{{{pod_selector},'
                       f'resource="cpu"}})')
        cpu_usage = self.prom_client.query_metric(q_cpu_usage) or 0.0
        cpu_limit = self.prom_client.query_metric(q_cpu_limit) or 0.0
        
        # 預設基準 (沒設 limit 預設 1.0 core)
        if cpu_limit == 0.0:
            cpu_limit = 1.0  # original fallback: one CPU core
        u_cpu = min(1.0, cpu_usage / cpu_limit)

        # --- (2) 記憶體使用率 ---
        q_mem_usage = (
            f'sum(container_memory_working_set_bytes'
            f'{{{pod_selector}}})'
        )
        q_mem_limit = (f'sum(kube_pod_container_resource_limits{{{pod_selector},'
                       f'resource="memory"}})')
        mem_usage = self.prom_client.query_metric(q_mem_usage) or 0.0
        mem_limit = self.prom_client.query_metric(q_mem_limit) or 0.0
        # 預設基準 (沒 limit 的話設 1 GB)
        if mem_limit == 0.0:
            mem_limit = 1073741824.0
        u_mem = min(1.0, mem_usage / mem_limit)
        
        # --- (3) 入站飽和度 ---
        q_net_inbound = (f'sum(rate(container_network_receive_bytes_total{{'
                         f'{pod_selector}}}[1m]))')
        net_inbound = self.prom_client.query_metric(q_net_inbound) or 0.0
        
        # 預設最大頻寬1 Gbps (125 MB/s = 125,000,000 bytes/sec)
        max_interface_bandwidth = 125000000.0
        u_net = min(1.0, net_inbound / max_interface_bandwidth)
        
        # 取最大值
        score_b = max(u_cpu, u_mem, u_net)
        print(
            f"[DDoS-B] Service={target_service}, "
            f"CPU={u_cpu:.4f}, "
            f"MEM={u_mem:.4f}, "
            f"NET={u_net:.4f}, "
            f"B={score_b:.4f}",
            flush=True
        )
        return score_b