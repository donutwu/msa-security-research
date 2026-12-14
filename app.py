import math
import time
import requests
from prometheus_api_client import PrometheusConnect
from prometheus_client import start_http_server, Gauge

# 1. 連線到 Prometheus
prom = PrometheusConnect(url="http://prometheus.istio-system.svc.cluster.local:9090", disable_ssl=True)

# 2. 定義指標
security_risk_gauge = Gauge('msa_security_risk_score', 'Calculated risk score', ['service'])
traffic_gauge = Gauge('msa_traffic_rate', 'Current traffic rate', ['service'])

def analyze_all_services():
    try:
        # 查詢指標
        q_obs = 'sum by (destination_service_name) (rate(istio_request_duration_milliseconds_sum{destination_service_namespace="default"}[1m])) / sum by (destination_service_name) (rate(istio_requests_total{destination_service_namespace="default"}[1m]))'
        q_mu = 'avg_over_time((sum by (destination_service_name) (rate(istio_request_duration_milliseconds_sum{destination_service_namespace="default"}[1m])) / sum by (destination_service_name) (rate(istio_requests_total{destination_service_namespace="default"}[1m])))[10m:])'
        q_sigma = 'stddev_over_time((sum by (destination_service_name) (rate(istio_request_duration_milliseconds_sum{destination_service_namespace="default"}[1m])) / sum by (destination_service_name) (rate(istio_requests_total{destination_service_namespace="default"}[1m])))[10m:])'

        results_obs = prom.custom_query(query=q_obs)
        results_mu = {res['metric']['destination_service_name']: float(res['value'][1]) for res in prom.custom_query(query=q_mu)}
        results_sigma = {res['metric']['destination_service_name']: float(res['value'][1]) for res in prom.custom_query(query=q_sigma)}

        for res in results_obs:
            svc = res['metric'].get('destination_service_name', 'unknown')
            val = res['value'][1]
            
            if val.lower() in ['nan', 'none', 'inf']:
                continue
            t_obs = float(val)

            # 計算 Z-Score
            mu = results_mu.get(svc, 5.0) 
            sigma = results_sigma.get(svc, 2.0)
            if math.isnan(sigma) or sigma < 0.1: sigma = 2.0
            if math.isnan(mu): mu = 5.0

            z_score = abs(t_obs - mu) / sigma
            latency_risk = min(1.0, z_score * 0.33)

            ## 執行因果風險
            causal_risk = verify_trace_causality(svc)

            ## 整合風險取最大值
            final_risk = max(latency_risk, causal_risk)

            # 5. 輸出日誌
            status = " ANOMALY" if final_risk > 0.5 else " NORMAL"
            
            print(f"Svc: {svc:12} | Latency: {t_obs:6.2f}ms | Z: {z_score:4.2f} | Latency_Risk: {latency_risk:.2f} | Causal_Risk: {causal_risk:.2f} | Final: {final_risk:.2f} | {status}")
            
            ## 把分數送到 Prometheus
            security_risk_gauge.labels(service=svc).set(final_risk)

    except Exception as e:
        print(f"Analysis Error: {e}")

def verify_trace_causality(service_name):
    """
    Indicator A驗證
    """
   
    # 1.偵測 Context
    query_context = f'count(istio_requests_total{{destination_service_name="{service_name}", source_workload="attacker"}})'
    
    ## 呼叫rometheus 物件
    res_context = prom.custom_query(query=query_context)
    
    if res_context and int(res_context[0]['value'][1]) > 0:
        # print(f"ALERT [1.0]: No Trace Context for {service_name}")
        return 1.0

    # 2. 偵測TraceID 是否在 Jaeger
    trace_id = get_current_trace_id(service_name) 
    
    if trace_id:
        jaeger_url = f"http://jaeger-query.istio-system.svc.cluster.local:16686/api/traces/{trace_id}"
        try:
            resp = requests.get(jaeger_url, timeout=2)
            if resp.status_code != or not resp.json().get('data'):
                # print(f"ALERT [0.8]: TraceID {trace_id} not found in Jaeger")
                return 0.8
        except:
            pass 

    return 0.0

def get_current_trace_id(service_name):
    # curl 偽造 ID
    return "4bf92f3577b34da6a3ce929d0e0e4736"

if __name__ == '__main__':
    start_http_server(8000)
    print("MSA Global Security Analyzer started on port 8000")
    while True:
        analyze_all_services()
        time.sleep(10)