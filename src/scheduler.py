import time
import logging
from typing import List,Dict
from prometheus_client import start_http_server
from src.analyzers.base import AbstractRiskAnalyzer
from src.exporters.risk_exporter import RiskExporter

class RiskAnalysisScheduler:
    def __init__(self, services: List[str]):
        self.services = services
        self.analyzers: List[AbstractRiskAnalyzer] = []
        self.exporter = RiskExporter()

    def register_analyzer(self, analyzer: AbstractRiskAnalyzer):
        self.analyzers.append(analyzer)

    def run(self):
        print("Starting Risk Analysis Scheduler...")
        start_http_server(8000)
        print("Prometheus metrics exposed on http://localhost:8000/metrics")
        
        while True:
            for target in self.services:
                
                project = target["project"]
                namespace = target["namespace"]
                service = target["service"]
                for analyzer in self.analyzers:
                    if (
                        analyzer.risk_type == "MITM"
                        and project not in {"bookinfo", "shoe-shop"}
                    ):
                        continue

                    try:

                        result = analyzer.analyze(
                            target_service=service,
                            namespace=namespace,
                            project=project
                        )
                        self.exporter.expose_metrics(result)

                        status = " ALERT" if result.risk_score > 0.5 else " NORMAL"
                        print(
                            f"[{result.risk_type}] "
                            f"Project: {project:12} | "
                            f"Namespace: {namespace:10} | "
                            f"Service: {service:18} | "
                            f"C (Configuration factor): {result.score_c:.2f} | "
                            f"A (Anomaly score): {result.score_a:.2f} | "
                            f"B (Bottleneck score): {result.score_b:.2f} | "
                            f"Final Risk: {result.risk_score:.2f} | "
                            f"{status}"
                        )
                    except Exception:
                        logging.exception(
                            "Analysis failed: %s/%s/%s (%s)",
                            project,
                            namespace,
                            service,
                            analyzer.risk_type
                        )
            time.sleep(15)