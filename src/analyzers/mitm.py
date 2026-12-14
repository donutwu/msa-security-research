import json
import math
import os
from pathlib import Path
from src.analyzers.base import AbstractRiskAnalyzer
from src.clients.config_scan import ConfigScanClient
from src.clients.prometheus import PrometheusClient


class MITMRiskAnalyzer(AbstractRiskAnalyzer):
    """MitM risk analyzer with project-specific, startup-frozen dependency baselines."""

    PROJECT_CONFIG = {
        "bookinfo": {
        "baseline_window": "10m",
        "observation_window": "1m",
        "normalization_threshold": 25.0,
        "duration_threshold_ms": 300.0,
        },
        "shoe-shop": {
        "baseline_window": "10m",
        "observation_window": "2m",
        "normalization_threshold": 40.0,
        "duration_threshold_ms": 50.0,
        },

    }
    VERIFIED_EMPTY_BASELINES = {
        ("shoe-shop", "default", "order-service"),
        ("bookinfo", "default", "productpage"),
    }

    def __init__(self, prom_client: PrometheusClient, config_client: ConfigScanClient):
        super().__init__(prom_client, config_client)
        self.risk_type = "MITM"
        self.weight_a = 0.6
        self.weight_b = 0.4
        self.dependency_baseline = {}
        self.baseline_status = {}
        self._active_project = None
        self.latency_baselines = {}
        baseline_path = os.environ.get(
            "MITM_LATENCY_BASELINE_PATH",
            "/home/newknowledge2/msa-security-research/experiments/baselines/mitm_latency_baselines.json"
        )
        self.load_latency_baselines(baseline_path)
    def load_latency_baselines(self, path):
        path = Path(path)

        if not path.is_file():
            raise FileNotFoundError(
                "MITM latency baseline file not found: {}".format(path)
            )

        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)

        if not isinstance(data, dict) or not isinstance(data.get("services"), list):
            raise ValueError("Invalid MITM baseline JSON format")

        loaded = {}

        for item in data["services"]:
            key = (
                item["project"],
                item["namespace"],
                item["service"]
            )

            if key[0] not in self.PROJECT_CONFIG:
                raise ValueError("Unknown project: {}".format(key[0]))

            if key in loaded:
                raise ValueError("Duplicate baseline: {}".format(key))

            mu = float(item["mu_ms"])
            sigma = float(item["sigma_ms"])

            if not math.isfinite(mu) or not math.isfinite(sigma):
                raise ValueError("Non-finite baseline: {}".format(key))

            if mu < 0 or sigma < 0:
                raise ValueError("Negative baseline: {}".format(key))

            loaded[key] = (mu, sigma)

            print(
                "[MITM-LATENCY-BASELINE] "
                "Project={} Namespace={} Service={} "
                "Mu={:.6f}ms Sigma={:.6f}ms".format(
                    key[0], key[1], key[2], mu, sigma
                ),
                flush=True
            )

        if not loaded:
            raise ValueError("No MITM latency baselines configured")

        self.latency_baselines = loaded
  
    def _settings(self, project):
        if project not in self.PROJECT_CONFIG:
            raise ValueError("MITM project is not configured: {}".format(project))
        return self.PROJECT_CONFIG[project]

    def analyze(self, target_service: str, namespace: str = "default", project: str = "unknown"):
        if project not in self.PROJECT_CONFIG:
            # The scheduler also runs AICS; explicitly skip MitM until configured.
            raise ValueError("MITM analysis is not configured for project: {}".format(project))
        self._active_project = project
        try:
            return super().analyze(target_service, namespace, project)
        finally:
            self._active_project = None

    def initialize_baselines(self, services):
        print("\n========== MITM BASELINE INITIALIZATION ==========", flush=True)
        total = loaded = 0
        for target in services:
            project = target["project"]
            if project not in self.PROJECT_CONFIG:
                continue
            total += 1
            namespace, service = target["namespace"], target["service"]
            key = (project, namespace, service)
            try:
                self.get_dependency_baseline(service, namespace, project)
                if self.baseline_status[key] in ("READY", "READY_EMPTY"):
                    loaded += 1
            except Exception as exc:
                self.baseline_status[key] = "ERROR"
                print("[MITM-BASELINE-ERROR] Project={} Namespace={} Service={} Error={}".format(
                    project, namespace, service, exc), flush=True)
        print("[MITM-BASELINE-SUMMARY] Ready={}/{} Unavailable={}".format(
            loaded, total, total-loaded), flush=True)
        print("========== MITM BASELINE INITIALIZATION FINISHED ==========\n", flush=True)
        return loaded == total

    def calculate_config_vulnerability(self, target_service: str, namespace: str = "default") -> float:
        score_c = 0.5
        if not self.config_client.has_tls(target_service, namespace):
            score_c += 0.25
        if not self.config_client.has_mtls(target_service, namespace):
            score_c += 0.25
        score_c = min(1.0, score_c)
        print("[MITM-C] Project={} Namespace={} Service={} C={:.4f}".format(
            self._active_project, namespace, target_service, score_c), flush=True)
        return score_c

    def _dependency_query(self, target_service: str, namespace: str, window: str) -> str:
        return '''
        sum by (
            source_workload_namespace,
            source_workload,
            destination_workload_namespace,
            destination_workload
        ) (
            increase(
                istio_requests_total{{
                    destination_service_name="{service}",
                    destination_workload_namespace="{namespace}",
                    reporter="destination",
                    source_workload!="",
                    destination_workload!=""
                }}[{window}]
            )
        )
        '''.format(service=target_service, namespace=namespace, window=window)

    @staticmethod
    def _extract_dependencies(result):
        dependencies = []
        for item in result or []:
            metric = item.get("metric", {})
            value = item.get("value", [0, 0])
            try:
                request_count = float(value[1])
            except (IndexError, TypeError, ValueError):
                continue
            if request_count <= 0:
                continue
            dependency = (
                metric.get("source_workload_namespace", ""),
                metric.get("source_workload", ""),
                metric.get("destination_workload_namespace", ""),
                metric.get("destination_workload", ""),
            )
            dependencies.append((dependency, request_count))
        return dependencies

    def get_dependency_baseline(self, target_service: str, namespace: str = "default", project: str = None):
        project = project or self._active_project
        settings = self._settings(project)
        key = (project, namespace, target_service)

        # Baseline �w�����A�����s����
        if key in self.baseline_status:
            return self.dependency_baseline.get(
                key, frozenset()
            )

        # �w�T�{���`���p�U�S�������I�s�������A��
        if key in self.VERIFIED_EMPTY_BASELINES:

            baseline = frozenset()
            status = "READY_EMPTY"

        else:

            # �u���@���A���~�q Prometheus ���� Baseline
            query = self._dependency_query(
                target_service,
                namespace,
                settings["baseline_window"]
            )

            result = self.prom_client.query_metric_list(query)

            baseline = frozenset(
                dependency
                for dependency, _ in self._extract_dependencies(result)
            )

            status = "READY" if baseline else "EMPTY"

        # ���@�x�s Baseline
        self.dependency_baseline[key] = baseline
        self.baseline_status[key] = status

        print(
            "[MITM-BASELINE] Project={} Namespace={} Service={} "
            "Window={} Status={} Dependencies={}".format(
                project,
                namespace,
                target_service,
                settings["baseline_window"],
                status,
                len(baseline)
            ),
            flush=True
        )

        for source_ns, source, dest_ns, dest in sorted(baseline):
            print(
                "[MITM-BASELINE] EXPECTED {}/{} -> {}/{}".format(
                    source_ns,
                    source,
                    dest_ns,
                    dest
                ),
                flush=True
            )

        return baseline

    def calculate_behavior_score(self, target_service: str, namespace: str = "default") -> float:
        project = self._active_project
        settings = self._settings(project)
        key = (project, namespace, target_service)
        status = self.baseline_status.get(key)
        if status not in ("READY", "READY_EMPTY"):
            raise RuntimeError(
                 "MITM baseline unavailable for {}/{}/{}; "
                 "Status={}".format(
                     project,
                     namespace,
                     target_service,
                     status
                 )
            )

        baseline = self.dependency_baseline[key]
        query = self._dependency_query(target_service, namespace, settings["observation_window"])
        current_dependencies = self._extract_dependencies(self.prom_client.query_metric_list(query))
        if not current_dependencies:
            print("[MITM-A] Project={} Namespace={} Service={} No current requests. A=0.0".format(
                project, namespace, target_service), flush=True)
            return 0.0
        total_requests = unexpected_requests = 0.0
        for dependency, request_count in current_dependencies:
            total_requests += request_count
            status = "EXPECTED" if dependency in baseline else "UNEXPECTED"
            if status == "UNEXPECTED":
                unexpected_requests += request_count
            src_ns, src, dst_ns, dst = dependency
            print("[MITM-A] {}: {}/{} -> {}/{}, Requests={:.2f}".format(
                status, src_ns, src, dst_ns, dst, request_count), flush=True)
        threshold = settings["normalization_threshold"]
        if threshold <= 0:
            raise ValueError("normalization_threshold must be positive")
        score_a = max(0.0, min(1.0, unexpected_requests / threshold))
        print("[MITM-A] Project={} Namespace={} Service={} Window={} Unexpected={:.2f} Total={:.2f} Threshold={:.0f} A={:.4f}".format(
            project, namespace, target_service, settings["observation_window"],
            unexpected_requests, total_requests, threshold, score_a), flush=True)
        return round(score_a, 4)

    def calculate_metric_score(self, target_service: str, namespace: str = "default") -> float:
        project = self._active_project
        settings = self._settings(project)
        key = (project, namespace, target_service)

        window = settings["observation_window"]
        threshold_ms = settings["duration_threshold_ms"]

        if threshold_ms <= 0:
            raise ValueError(
                "duration_threshold_ms must be positive"
            )

    # ======================================================
    # Step 1: Verify the dependency baseline
    # ======================================================

        baseline_status = self.baseline_status.get(key)

        if baseline_status not in ("READY", "READY_EMPTY"):
            raise RuntimeError(
                "MITM dependency baseline unavailable: "
                "{} Status={}".format(key, baseline_status)
            )

        expected_edges = self.dependency_baseline[key]

    # ======================================================
    # Step 2: Find unexpected request paths
    # ======================================================

        request_query = self._dependency_query(
            target_service,
            namespace,
            window
        )

        request_results = self.prom_client.query_metric_list(
            request_query
        )

        current_dependencies = self._extract_dependencies(
            request_results
        )

        unexpected_edges = set()
        unexpected_requests = 0.0

        for edge, request_count in current_dependencies:

            if edge not in expected_edges and request_count > 0:
                unexpected_edges.add(edge)
                unexpected_requests += request_count

        if not unexpected_edges:

            print(
                "[MITM-B] Project={} Namespace={} Service={} "
                "Window={} No unexpected traffic. "
                "TotalDuration=0.0000ms B=0.0000".format(
                    project,
                    namespace,
                    target_service,
                    window
                ),
                flush=True
            )

            return 0.0
        duration_query = """
            sum by (
                source_workload_namespace,
                source_workload,
                destination_workload_namespace,
                destination_workload
            ) (
                increase(
                    istio_request_duration_milliseconds_sum{{
                        destination_service_name="{service}",
                        destination_workload_namespace="{namespace}",
                        reporter="destination",
                        source_workload!="",
                        destination_workload!=""
                    }}[{window}]
                )
            )
            """.format(
                service=target_service,
                namespace=namespace,
                window=window
            )

        duration_results = self.prom_client.query_metric_list(
            duration_query
        ) or []

        total_duration_ms = 0.0
        matched_edges = set()

        for item in duration_results:

            metric = item.get("metric", {})

            edge = (
                metric.get("source_workload_namespace", ""),
                metric.get("source_workload", ""),
                metric.get("destination_workload_namespace", ""),
                metric.get("destination_workload", "")
            )

            # Ignore expected request paths
            if edge not in unexpected_edges:
                continue

            try:
                duration_ms = float(item["value"][1])
            except (KeyError, IndexError, TypeError, ValueError) as exc:
                raise RuntimeError(
                    "Invalid MITM duration metric: {}".format(edge)
                ) from exc

            if not math.isfinite(duration_ms) or duration_ms < 0:
                raise RuntimeError(
                    "Invalid duration for edge {}: {}".format(
                        edge,
                        duration_ms
                    )
                )

            total_duration_ms += duration_ms
            matched_edges.add(edge)

            print(
                "[MITM-B-EDGE] Project={} "
                "Source={}/{} Destination={}/{} "
                "Duration={:.4f}ms".format(
                    project,
                    edge[0],
                    edge[1],
                    edge[2],
                    edge[3],
                    duration_ms
                ),
                flush=True
            )

# ======================================================
# Step 4: Check missing duration metrics
# ======================================================

        missing_edges = unexpected_edges - matched_edges

        if missing_edges:
            raise RuntimeError(
                "MITM duration metrics missing for "
                "unexpected edges: {}".format(
                    sorted(missing_edges)
                )
            )

# ======================================================
# Step 5: Normalize cumulative duration to [0, 1]
#
# B = min(1, TotalDuration / Threshold)
# ======================================================

        score_b = max(
            0.0,
            min(1.0, total_duration_ms / threshold_ms)
        )

# ======================================================
# Step 6: Print observation result
# ======================================================

        print(
            "[MITM-B] Project={} Namespace={} Service={} "
            "Window={} "
            "UnexpectedEdges={} "
            "UnexpectedRequests={:.2f} "
            "TotalDuration={:.4f}ms "
            "Threshold={:.1f}ms "
            "B={:.4f}".format(
                project,
                namespace,
                target_service,
                window,
                len(unexpected_edges),
                unexpected_requests,
                total_duration_ms,
                threshold_ms,
                score_b
            ),
            flush=True
        )

        return round(score_b, 4)