#!/usr/bin/env bash
set -Eeuo pipefail

NS="${NS:-default}"
DEPLOY="${DEPLOY:-order-service}"
SVC="${SVC:-order-service}"

BASE="${BASE:-experiments/configs/shoe-shop/mitm}"
BACKUP="$BASE/backups/e2-1"

CM="mso-shoeshop-mitm-e2-1-nginx"
SECRET="mso-shoeshop-mitm-e2-1-tls"
SIDECAR="mso-tls-proxy"
PORT=9443
ANNO="security.mso.research/tls"

mkdir -p "$BACKUP"

for c in kubectl python3 openssl; do
  command -v "$c" >/dev/null || {
    echo "Missing: $c" >&2
    exit 1
  }
done

exists() {
  kubectl get "$1" "$2" -n "$NS" >/dev/null 2>&1
}

get_annotation() {
  kubectl get deployment "$DEPLOY" -n "$NS" -o json |
    python3 -c '
import json,sys
x=json.load(sys.stdin)
print((x["metadata"].get("annotations") or {}).get(
    "security.mso.research/tls", ""
))
'
}

case "${1:-}" in

enable)
  echo "===== E2-1: Enable TLS ====="

  if [[ -e "$BACKUP/state.json" ]]; then
    echo "ERROR: Existing backup. Disable first." >&2
    exit 1
  fi

  if exists configmap "$CM" || exists secret "$SECRET"; then
    echo "ERROR: E2-1 resources already exist." >&2
    exit 1
  fi

  kubectl get deployment "$DEPLOY" -n "$NS" \
    -o json > "$BACKUP/deployment.before.json"

  kubectl get svc "$SVC" -n "$NS" \
    -o json > "$BACKUP/service.before.json"

  python3 - "$BACKUP" <<'PY'
import json
import sys
from pathlib import Path

b = Path(sys.argv[1])
d = json.loads((b / "deployment.before.json").read_text())
s = json.loads((b / "service.before.json").read_text())

assert not any(
    c["name"] == "mso-tls-proxy"
    for c in d["spec"]["template"]["spec"]["containers"]
), "TLS sidecar already exists"

assert not any(
    p.get("port") == 9443 or p.get("name") == "mso-tls"
    for p in s["spec"]["ports"]
), "TLS port already exists"

state = {
    "annotation": (
        d["metadata"].get("annotations") or {}
    ).get("security.mso.research/tls")
}

(b / "state.json").write_text(
    json.dumps(state, indent=2)
)
PY

  # Generate experiment CA
  openssl genrsa \
    -out "$BACKUP/ca.key" 2048

  openssl req -x509 -new -nodes \
    -key "$BACKUP/ca.key" \
    -sha256 \
    -days 30 \
    -subj '/CN=MSO Shoe-Shop MitM E2-1 Experiment CA' \
    -out "$BACKUP/ca.crt"

  # Generate TLS server key
  openssl genrsa \
    -out "$BACKUP/tls.key" 2048

  cat > "$BACKUP/server.cnf" <<CERT
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no

[dn]
CN = $SVC.$NS.svc.cluster.local

[v3_req]
subjectAltName = @alt_names
extendedKeyUsage = serverAuth

[alt_names]
DNS.1 = $SVC
DNS.2 = $SVC.$NS
DNS.3 = $SVC.$NS.svc
DNS.4 = $SVC.$NS.svc.cluster.local
CERT

  openssl req -new \
    -key "$BACKUP/tls.key" \
    -out "$BACKUP/tls.csr" \
    -config "$BACKUP/server.cnf"

  openssl x509 -req \
    -in "$BACKUP/tls.csr" \
    -CA "$BACKUP/ca.crt" \
    -CAkey "$BACKUP/ca.key" \
    -CAcreateserial \
    -out "$BACKUP/tls.crt" \
    -days 30 \
    -sha256 \
    -extensions v3_req \
    -extfile "$BACKUP/server.cnf"

  chmod 600 "$BACKUP"/*.key

  # Nginx TLS reverse proxy
  cat > "$BACKUP/nginx.conf" <<'NGINX'
events {
    worker_connections 1024;
}

http {
    server {
        listen 9443 ssl;
        server_name _;

        ssl_certificate /etc/mso/tls/tls.crt;
        ssl_certificate_key /etc/mso/tls/tls.key;

        ssl_protocols TLSv1.2 TLSv1.3;

        location / {
            proxy_pass http://127.0.0.1:8081;

            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Request-ID $request_id;
        }
    }
}
NGINX

  kubectl create secret tls "$SECRET" \
    -n "$NS" \
    --cert="$BACKUP/tls.crt" \
    --key="$BACKUP/tls.key"

  kubectl create configmap "$CM" \
    -n "$NS" \
    --from-file=nginx.conf="$BACKUP/nginx.conf"

  # Build Deployment and Service patches
  python3 - "$BACKUP" <<'PY'
import json
import sys
from pathlib import Path

b = Path(sys.argv[1])
d = json.loads((b / "deployment.before.json").read_text())

sidecar = {
    "name": "mso-tls-proxy",
    "image": "nginx:1.27-alpine",
    "ports": [{
        "name": "mso-tls",
        "containerPort": 9443,
        "protocol": "TCP"
    }],
    "volumeMounts": [
        {
            "name": "mso-e2-1-tls",
            "mountPath": "/etc/mso/tls",
            "readOnly": True
        },
        {
            "name": "mso-e2-1-nginx",
            "mountPath": "/etc/nginx/nginx.conf",
            "subPath": "nginx.conf",
            "readOnly": True
        }
    ],
    "readinessProbe": {
        "tcpSocket": {"port": 9443},
        "initialDelaySeconds": 2,
        "periodSeconds": 5
    },
    "resources": {
        "requests": {
            "cpu": "10m",
            "memory": "24Mi"
        },
        "limits": {
            "cpu": "100m",
            "memory": "96Mi"
        }
    }
}

ops = [{
    "op": "add",
    "path": "/spec/template/spec/containers/-",
    "value": sidecar
}]

spec = d["spec"]["template"]["spec"]

if "volumes" not in spec:
    ops.append({
        "op": "add",
        "path": "/spec/template/spec/volumes",
        "value": []
    })

ops.extend([
    {
        "op": "add",
        "path": "/spec/template/spec/volumes/-",
        "value": {
            "name": "mso-e2-1-tls",
            "secret": {
                "secretName": "mso-shoeshop-mitm-e2-1-tls"
            }
        }
    },
    {
        "op": "add",
        "path": "/spec/template/spec/volumes/-",
        "value": {
            "name": "mso-e2-1-nginx",
            "configMap": {
                "name": "mso-shoeshop-mitm-e2-1-nginx"
            }
        }
    }
])

(b / "deployment.patch.json").write_text(
    json.dumps(ops)
)

(b / "service.patch.json").write_text(
    json.dumps([{
        "op": "add",
        "path": "/spec/ports/-",
        "value": {
            "name": "mso-tls",
            "port": 9443,
            "targetPort": 9443,
            "protocol": "TCP"
        }
    }])
)
PY

  kubectl patch deployment "$DEPLOY" \
    -n "$NS" \
    --type=json \
    --patch-file="$BACKUP/deployment.patch.json"

  kubectl patch service "$SVC" \
    -n "$NS" \
    --type=json \
    --patch-file="$BACKUP/service.patch.json"

  kubectl rollout status deployment/"$DEPLOY" \
    -n "$NS" \
    --timeout=240s

  echo
  echo "TLS endpoint deployed."
  echo "Enabling MSO TLS Annotation..."

  kubectl annotate deployment "$DEPLOY" \
    -n "$NS" \
    "$ANNO=enabled" \
    --overwrite

  echo "MSO TLS Annotation enabled."
  echo "WARNING: Original HTTP port remains accessible unless separately restricted."
  echo "WARNING: Confirm MSO configuration scoring reads this annotation."
  echo
  echo "CA Certificate: $BACKUP/ca.crt"
  ;;

verify)
  echo "===== E2-1: Verify TLS ====="

  echo
  echo "Deployment:"
  kubectl get deployment "$DEPLOY" -n "$NS"

  echo
  echo "Service:"
  kubectl get svc "$SVC" -n "$NS"

  echo
  echo "TLS Secret:"
  kubectl get secret "$SECRET" -n "$NS" || true

  echo
  echo "Nginx ConfigMap:"
  kubectl get configmap "$CM" -n "$NS" || true

  echo
  echo "TLS Annotation:"
  get_annotation

  echo
  echo "Pods:"
  kubectl get pods -n "$NS" -l io.kompose.service=order-service

  echo
  echo "Verify HTTPS with:"
  echo "kubectl port-forward -n $NS svc/$SVC 19443:9443"
  echo
  echo "curl --cacert '$BACKUP/ca.crt' \\"
  echo "  --resolve '$SVC.$NS.svc.cluster.local:19443:127.0.0.1' \\"
  echo "  'https://$SVC.$NS.svc.cluster.local:19443/'"
  ;;

disable)
  echo "===== E2-1: Disable TLS ====="

  [[ -f "$BACKUP/state.json" ]] || {
    echo "ERROR: Missing backup."
    exit 1
  }

  # Remove TLS sidecar and volumes
  kubectl get deployment "$DEPLOY" -n "$NS" -o json |
    python3 -c '
import json,sys

spec = json.load(sys.stdin)["spec"]["template"]["spec"]
ops = []

for i in reversed(range(len(spec["containers"]))):
    if spec["containers"][i]["name"] == "mso-tls-proxy":
        ops.append({
            "op": "remove",
            "path": f"/spec/template/spec/containers/{i}"
        })

for i in reversed(range(len(spec.get("volumes", [])))):
    if spec["volumes"][i]["name"] in (
        "mso-e2-1-tls",
        "mso-e2-1-nginx"
    ):
        ops.append({
            "op": "remove",
            "path": f"/spec/template/spec/volumes/{i}"
        })

print(json.dumps(ops))
' > "$BACKUP/remove-deployment.patch.json"

  if [[ "$(cat "$BACKUP/remove-deployment.patch.json")" != "[]" ]]; then
    kubectl patch deployment "$DEPLOY" \
      -n "$NS" \
      --type=json \
      --patch-file="$BACKUP/remove-deployment.patch.json"
  fi

  # Remove HTTPS Service port
  kubectl get svc "$SVC" -n "$NS" -o json |
    python3 -c '
import json,sys

ports = json.load(sys.stdin)["spec"]["ports"]

ops = [
    {
        "op": "remove",
        "path": f"/spec/ports/{i}"
    }
    for i in reversed(range(len(ports)))
    if ports[i].get("name") == "mso-tls"
    and ports[i].get("port") == 9443
]

print(json.dumps(ops))
' > "$BACKUP/remove-service.patch.json"

  if [[ "$(cat "$BACKUP/remove-service.patch.json")" != "[]" ]]; then
    kubectl patch service "$SVC" \
      -n "$NS" \
      --type=json \
      --patch-file="$BACKUP/remove-service.patch.json"
  fi

  # Restore original Annotation
  ORIGINAL="$(
    python3 - "$BACKUP/state.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    data = json.load(f)

print(data["annotation"] or "")
PY
  )"

  if [[ -z "$ORIGINAL" ]]; then
    kubectl annotate deployment "$DEPLOY" \
      -n "$NS" \
      "$ANNO-" --overwrite || true
  else
    kubectl annotate deployment "$DEPLOY" \
      -n "$NS" \
      "$ANNO=$ORIGINAL" --overwrite
  fi

  kubectl rollout status deployment/"$DEPLOY" \
    -n "$NS" \
    --timeout=240s

  kubectl delete configmap "$CM" \
    -n "$NS" --ignore-not-found

  kubectl delete secret "$SECRET" \
    -n "$NS" --ignore-not-found

  mv "$BACKUP/state.json" "$BACKUP/state.restored.json"

  echo
  echo "E2-1 TLS configuration removed."
  ;;

*)
  echo "Usage: $0 {enable|verify|disable}"
  exit 1
  ;;
esac
