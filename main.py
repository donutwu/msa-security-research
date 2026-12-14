import os
from src.clients.prometheus import PrometheusClient
from src.clients.config_scan import ConfigScanClient
from src.analyzers.ddos import DDoSRiskAnalyzer
from src.scheduler import RiskAnalysisScheduler
from src.analyzers.slowattack import SlowAttackRiskAnalyzer
from src.analyzers.eventreplay import EventReplayRiskAnalyzer
from src.analyzers.fakeEvent import FakeEventInjectionRiskAnalyzer
from src.analyzers.mitm import MITMRiskAnalyzer
def main():
    # 1. 初始化注入文件 
    prom_url= os.getenv("PROM_ENDPOINT", "http://prometheus.istio-system.svc.cluster.local:9090")
    print(f"Connecting to Prometheus at: {prom_url}")
    prom_client = PrometheusClient(endpoint=prom_url)
    config_client = ConfigScanClient()

    # 2. 建立 DDoS分析器
    ddos_analyzer = DDoSRiskAnalyzer(prom_client, config_client)
    slow_attack_analyzer = SlowAttackRiskAnalyzer(prom_client, config_client)
    event_replay_analyzer = EventReplayRiskAnalyzer(prom_client, config_client)
    fake_event_analyzer = FakeEventInjectionRiskAnalyzer(prom_client, config_client)
    mitm_analyzer = MITMRiskAnalyzer(prom_client, config_client)
    # 3.定義要監控的為服務清單
    target_services = [                   
        # Bookinfo
        {"project": "bookinfo", "namespace": "default", "service": "productpage"},
        {"project": "bookinfo", "namespace": "default", "service": "details"},
        {"project": "bookinfo", "namespace": "default", "service": "ratings"},
        {"project": "bookinfo", "namespace": "default", "service": "reviews"},
         # Shoe-Shop
        {"project": "shoe-shop", "namespace": "default", "service": "api-gateway"},
        {"project": "shoe-shop", "namespace": "default", "service": "auth-service"},
        {"project": "shoe-shop", "namespace": "default", "service": "product-service"},
        {"project": "shoe-shop", "namespace": "default", "service": "eureka-service"},
        {"project": "shoe-shop", "namespace": "default", "service": "order-service"},
        # AICS
        {"project": "aics", "namespace": "aics", "service": "core-service"},
        {"project": "aics", "namespace": "aics", "service": "config-service"},
        {"project": "aics", "namespace": "aics", "service": "data-service"},
    
    ]

    # 4. 啟動排程器
    mitm_analyzer.initialize_baselines(target_services)

    scheduler = RiskAnalysisScheduler(services=target_services)
    scheduler.register_analyzer(ddos_analyzer)
    #scheduler.register_analyzer(slow_attack_analyzer)
    scheduler.register_analyzer(event_replay_analyzer)
    #scheduler.register_analyzer(fake_event_analyzer)
    scheduler.register_analyzer(mitm_analyzer)
    # 啟動主程式迴圈
    scheduler.run()

if __name__ == "__main__":
    main()