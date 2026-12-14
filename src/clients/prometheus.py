import math
import requests
from prometheus_api_client import PrometheusConnect

class PrometheusClient:
    def __init__(self, endpoint: str):
        self.prom = PrometheusConnect(url=endpoint, disable_ssl=True)

    def query_metric(self, promql: str) -> float:
        """執行PromQL 並回傳單一浮點數值"""
        try:
            result = self.prom.custom_query(query=promql)
            if not result:
                return 0.0
            val = float(result[0]['value'][1])
            if math.isnan(val) or math.isinf(val):
                return 0.0
            return val
        except Exception as e:
            print(f"[Prometheus] Query Error: {e}")
            return 0.0
    def query_metric_list(self, query: str):
        """
        ���^���l�� Prometheus ���G�M���A�������X�����]�p trace_id�^
        """
        try:
            # ���������A�w�g���l���n�� self.prom ����
            result = self.prom.custom_query(query=query)
            
            # custom_query �^�����N�O�@�� list ���c
            if not result:
                return []
            return result
        except Exception as e:
            print(f"ERROR: Prometheus query_list failed: {e}")
            return []