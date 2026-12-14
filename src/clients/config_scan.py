from kubernetes import client, config
import logging

logging.basicConfig(level=logging.INFO)
class ConfigScanClient:
    def __init__(self):
        try:
        
            config.load_incluster_config()
            logging.info("Successfully loaded in-cluster config")
        except Exception as e:
            try:
                config.load_kube_config()
                logging.info("Successfully loaded local kube-config")
            except Exception as e_inner:
                logging.error(f"Failed to load any k8s config: {e_inner}")
                raise

        self.apps_v1 = client.AppsV1Api()
        self.autoscaling_v1 = client.AutoscalingV1Api()
        self.networking_v1 = client.NetworkingV1Api()
        self.custom_api = client.CustomObjectsApi()
    def _get_deployment(self, service_name: str, namespace="default"):
        """ service_name  Deployment"""
        try:
            deploys = self.apps_v1.list_namespaced_deployment(namespace=namespace)
            for d in deploys.items:
                if service_name in d.metadata.name:
                    return d
            return None
        except Exception:
            return None

    def _to_float(self, value):
        """�N�r�������� float�A�����h�^�� None"""
        try:
            return float(value) if value is not None else None
        except (ValueError, TypeError):
            return None

    def _get_annotations(self, service_name: str, namespace="default"):
        """�������w�A���� Annotations �r��"""
        deploy = self._get_deployment(service_name, namespace)
        if deploy:
            return deploy.metadata.annotations or {}
        return {}
    def ensure_rate_limit_filter(self, service_name: str, namespace="default"):
        """
        �j���N EnvoyFilter �g�J Kubernetes�C
        �p�G�w�g�s�b�A�h�|���X 409 ���~ (�A�i�H�������������s)�C
        """
        filter_name = f"{service_name}-rate-limit"
        body = {
            "apiVersion": "networking.istio.io/v1alpha3",
            "kind": "EnvoyFilter",
            "metadata": {"name": filter_name},
            "spec": {
                "workloadSelector": {"labels": {"app": service_name}},
                "configPatches": [{
                    "applyTo": "HTTP_FILTER",
                    "match": {
                        "context": "SIDECAR_INBOUND",
                        "listener": {"filterChain": {"filter": {"name": "envoy.filters.network.http_connection_manager"}}}
                    },
                    "patch": {
                        "operation": "INSERT_BEFORE",
                        "value": {
                            "name": "envoy.filters.http.local_ratelimit",
                            "typed_config": {
                                "@type": "type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit",
                                "stat_prefix": "http_local_rate_limiter",
                                "token_bucket": {"max_tokens": 10, "tokens_per_fill": 1, "fill_interval": "1s"}
                            }
                        }
                    }
                }]
            }
        }
        try:
            self.custom_api.create_namespaced_custom_object(
                group="networking.istio.io", 
                version="v1alpha3", 
                namespace=namespace, 
                plural="envoyfilters", 
                body=body
            )
            logging.info(f"? Successfully created EnvoyFilter: {filter_name}")
        except client.exceptions.ApiException as e:
            if e.status == 409:
                logging.info(f"?? EnvoyFilter {filter_name} already exists.")
            else:
                logging.error(f"? Failed to create EnvoyFilter: {e}")

    def has_rate_limiting(self, service_name: str, namespace="default"):
        """(1). 檢查Ingress 或 Service Mesh是否開啟了限流"""
        try:  
        # 1. ���o Deployment
            deploy = self._get_deployment(service_name, namespace)
            if not deploy:
                return False
            
            annotations = deploy.metadata.annotations or {}
            is_enabled = annotations.get("security.mso.research/rate-limit") == "enabled"
        
        # 2. �p�G�����}���A���d������
            if is_enabled:
            # �o���������n�@�������G�����d�O�_�w�g���o�� Filter
            # ���K���� Apply
                if not self._envoy_filter_exists(service_name, namespace):
                    logging.info(f"Detected rate-limit enabled for {service_name}, applying EnvoyFilter...")
                    self.ensure_rate_limit_filter(service_name, namespace)
                return True
            
            return False
       
        except Exception as e:
            print(f"Error scanning/enforcing rate-limiting: {e}")
            return False
        
    def _envoy_filter_exists(self, service_name: str, namespace="default"):
        """���d EnvoyFilter �O�_�w�g�s�b�A���K��������"""
        try:
            self.custom_api.get_namespaced_custom_object(
                group="networking.istio.io",
                version="v1alpha3",
                namespace=namespace,
                plural="envoyfilters",
                name=f"{service_name}-rate-limit"
            )
            return True # �����F
        except client.exceptions.ApiException as e:
            return False # �S����
        

    def has_resource_limits(self, service_name: str, namespace="default"):
        """
        偵測服務是否有設定CPU/Memory Limits
        """
        try:
            deploys = self.apps_v1.list_namespaced_deployment(namespace)
            for d in deploys.items:
                # 模糊比對服務名稱
                if service_name in d.metadata.name:
                    containers = d.spec.template.spec.containers
                    for container in containers:
                        # 檢查limits欄位是否存在 
                        if container.resources and container.resources.limits:
                            return True
            return False
        except Exception as e:
            logging.error(f"Error accessing K8s API (Deployments): {e}")
            return False

    def has_hpa(self, service_name: str, namespace="default"):
        """
         HorizontalPodAutoscaler
        """
        try:
            hpas = self.autoscaling_v1.list_namespaced_horizontal_pod_autoscaler(namespace)
            for hpa in hpas.items:
                if service_name in hpa.spec.scale_target_ref.name:
                    return True
            return False
        except Exception as e:
            logging.error(f"Error accessing K8s API (HPA): {e}")
            return False
## replay
# --- 2. 安全檢查 (MitM / Replay / Injection) ---
    def has_mtls(self, service_name: str, namespace="default"):
        """Check MSO mTLS annotation."""
        try:
            annotations = self._get_annotations(service_name, namespace)
            return annotations.get("security.mso.research/mtls") == "strict"
        except Exception as e:
            logging.error(f"Error scanning mtls: {e}")
            return False

    def ensure_peer_authentication(self, service_name: str, namespace="default"):
        """�������� PeerAuthentication ���� (�u������ STRICT)"""
        body = {
            "apiVersion": "security.istio.io/v1beta1",
            "kind": "PeerAuthentication",
            "metadata": {"name": f"{service_name}-strict"},
            "spec": {
                "selector": {"matchLabels": {"app": service_name}},
                "mtls": {"mode": "STRICT"}
            }
        }
        # ���� self.custom_api ��������
        self.custom_api.create_namespaced_custom_object(
            group="security.istio.io",
            version="v1beta1",
            namespace=namespace,
            plural="peerauthentications",
            body=body
        )
    def ensure_authorization_policy(self, service_name: str, namespace="default"):
        """�������� AuthorizationPolicy �H�����S�w ServiceAccount ���D�k�s��"""
        policy_name = f"{service_name}-deny-policy"
        body = {
            "apiVersion": "security.istio.io/v1beta1",
            "kind": "AuthorizationPolicy",
            "metadata": {"name": policy_name},
            "spec": {
                "selector": {"matchLabels": {"app": service_name}},
                "action": "DENY",
                "rules": [{
                    "from": [{
                        "source": {
                            "principals": [f"cluster.local/ns/{namespace}/sa/default"]
                        }
                    }]
                }]
            }
        }
        
        try:
            self.custom_api.create_namespaced_custom_object(
                group="security.istio.io",
                version="v1beta1",
                namespace=namespace,
                plural="authorizationpolicies",
                body=body
            )
            logging.info(f" AuthorizationPolicy: {policy_name}")
        except Exception as e:
            logging.error(f" AuthorizationPolicy : {e}")

    def has_tls(self, service_name: str, namespace="default"):
        try:
            annotations = self._get_annotations(service_name, namespace)

            return (
                annotations.get("security.mso.research/tls") == "enabled"
            )

        except Exception as e:
            logging.error(f"Error scanning tls: {e}")
            return False

    # --- 3. �O���P�s�u���� (Slow Attack) ---
    def get_max_connection_limit(self, service_name: str) -> int:
        """�q K8s Annotation �������j�s�u����"""
        # �����A�w�g�g�n�� _get_annotations
        anno = self._get_annotations(service_name)
        
        # ���o���w�q��������
        val = anno.get("security.mso.research/max-connections")
        
        try:
            # �����������A�Y�L�]�w�h�^�� 0
            return int(val) if val else 0
        except (ValueError, TypeError):
            return 0

    def has_secure_header_timeout(self, service_name: str) -> bool:
        """
        ���d�O�_���]�w�w���� Header Timeout�C
        �p�G�S�]�A���]�w�W�L 60 ���A�������w�� (False)�C
        """
        anno = self._get_annotations(service_name)
        val = anno.get("security.mso.research/header-timeout")
        timeout = self._to_float(val)
        
        if timeout is None:
            return False
        if timeout > 60: # �o���i�H�����A�������w�q�������e
            return False
        return True

    def has_body_timeout(self, service_name: str) -> bool:
        """���d�O�_���]�w Body Timeout"""
        anno = self._get_annotations(service_name)
        return "security.mso.research/body-timeout" in anno

    def has_request_size_limit(self, service_name: str) -> bool:
        """���d�O�_���]�w���D�j�p����"""
        anno = self._get_annotations(service_name)
        return "security.mso.research/request-size-limit" in anno
    # --- 4. �T���w������ (Event Replay / Fake Event) ---
    def has_idempotency_key(self, service_name: str, namespace="default"):
        """(2) ���d�O�_���@�������K�_ (Idempotency-Key)"""
        try:
            annotations = self._get_annotations(service_name, namespace)
            if annotations.get("security.mso.research/idempotency") == "enabled":
                return True
            return False
        except Exception as e:
            logging.error(f"Error scanning idempotency: {e}")
            return False

    def has_api_auth(self, service_name: str, namespace="default"):
        """(3) ���d�O�_�� API �j���{������ (JWT/API Key)"""
        try:
            deploy = self._get_deployment(service_name, namespace)
            if deploy:
                # �����d����
                annotations = deploy.metadata.annotations or {}
                if annotations.get("security.mso.research/api-auth") == "enabled":
                    return True
                
                # �A���d��������
                containers = deploy.spec.template.spec.containers
                for container in containers:
                    env_vars = container.env or []
                    # ���d�`�����{���K�_�����r
                    if any(e.name in ['JWT_SECRET', 'API_KEY', 'AUTH_TOKEN'] for e in env_vars):
                        return True
            return False
        except Exception as e:
            logging.error(f"Error scanning api_auth: {e}")
            return False
    def has_request_ttl(self, service_name: str, namespace="default"):
        """(4) ���d�O�_�����D���������d (Request TTL/Timestamp)"""
        try:
            annotations = self._get_annotations(service_name, namespace)
            # �u�n���]�w TTL �����Y���������B���@
            if "security.mso.research/request-ttl" in annotations:
                return True
            return False
        except Exception as e:
            logging.error(f"Error scanning request_ttl: {e}")
            return False

    def has_digital_signature(self, service_name: str):
        anno = self._get_annotations(service_name)
        return anno.get("security.mso.research/digital-signature") == "enabled"

    # --- 5. �������c���d ---
    def has_network_policy(self, service_name: str, namespace="default"):
        try:
            policies = self.networking_v1.list_namespaced_network_policy(namespace)
            return len(policies.items) > 0
        except Exception:
            return False

    def has_sensitive_port_exposed(self, service_name: str, namespace="default"):
        try:
            sensitive_ports = {22, 3306, 6379, 5432}
            deploys = self.apps_v1.list_namespaced_deployment(namespace)
            for d in deploys.items:
                if service_name in d.metadata.name:
                    for container in d.spec.template.spec.containers:
                        if container.ports:
                            for p in container.ports:
                                if p.container_port in sensitive_ports:
                                    return True
            return False
        except Exception:
            return False

    def has_replay_id_protection(
        self, service_name: str, namespace="default"
    ) -> bool:
        """
        ���d Replay ID Protection �t�m�C
        """
        annotations = self._get_annotations(
            service_name, namespace
        )

        return (
            annotations.get(
                "security.mso.research/replay-id-protection"
            ) == "enabled"
        )