#!/usr/bin/env bash
set -Eeuo pipefail

NS="${NS:-default}"
DEPLOY="${DEPLOY:-order-service}"
SVC="${SVC:-order-service}"

BASE="${BASE:-experiments/configs/shoe-shop/mitm}"
BACKUP="$BASE/backups/e2-2"

POLICY="mso-shoeshop-mitm-e2-2-strict"
ANNO="security.mso.research/mtls"

for c in kubectl python3; do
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
    "security.mso.research/mtls", ""
))
'
}

case "${1:-}" in

enable)
  echo "===== E2-2: Enable STRICT mTLS ====="

  mkdir -p "$BACKUP"

  if [[ -f "$BACKUP/state.json" ]]; then
    echo "ERROR: Existing E2-2 state. Disable first." >&2
    exit 1
  fi

  if exists peerauthentication "$POLICY"; then
    echo "ERROR: E2-2 PeerAuthentication already exists." >&2
    exit 1
  fi

  kubectl get deployment "$DEPLOY" -n "$NS" \
    -o json > "$BACKUP/deployment.before.json"

  kubectl get svc "$SVC" -n "$NS" \
    -o json > "$BACKUP/service.before.json"

  # Verify Istio PeerAuthentication CRD
  kubectl get crd \
    peerauthentications.security.istio.io >/dev/null

  # Generate policy and backup annotation state
  python3 - "$BACKUP" "$NS" "$POLICY" <<'PY'
import json
import sys
from pathlib import Path

b = Path(sys.argv[1])
namespace = sys.argv[2]
policy_name = sys.argv[3]

d = json.loads(
    (b / "deployment.before.json").read_text()
)

labels = (
    d["spec"]["template"]["metadata"]
    .get("labels", {})
)

if labels.get("io.kompose.service") == "order-service":
    selector = {"io.kompose.service": "order-service"}
elif labels.get("app") == "order-service":
    selector = {"app": "order-service"}
else:
    raise SystemExit(
        "ERROR: Cannot identify order-service Pod label. "
        "Inspect deployment Pod labels first."
    )

state = {
    "annotation": (
        d["metadata"].get("annotations") or {}
    ).get("security.mso.research/mtls"),
    "selector": selector
}

(b / "state.json").write_text(
    json.dumps(state, indent=2)
)

policy = {
    "apiVersion": "security.istio.io/v1beta1",
    "kind": "PeerAuthentication",
    "metadata": {
        "name": policy_name,
        "namespace": namespace
    },
    "spec": {
        "selector": {
            "matchLabels": selector
        },
        "mtls": {
            "mode": "STRICT"
        }
    }
}

(b / "peerauthentication.json").write_text(
    json.dumps(policy, indent=2)
)
PY

  echo
  echo "Applying STRICT PeerAuthentication..."

  kubectl apply \
    -f "$BACKUP/peerauthentication.json"

  echo
  echo "Enabling MSO mTLS Annotation..."

  kubectl annotate deployment "$DEPLOY" \
    -n "$NS" \
    "$ANNO=strict" \
    --overwrite

  echo
  echo "STRICT mTLS policy deployed."
  echo "Policy: $POLICY"
  echo "Namespace: $NS"
  echo "Backup: $BACKUP"
  ;;

verify)
  echo "===== E2-2: Verify STRICT mTLS ====="

  echo
  echo "Deployment:"
  kubectl get deployment "$DEPLOY" -n "$NS"

  echo
  echo "Service:"
  kubectl get svc "$SVC" -n "$NS"

  echo
  echo "PeerAuthentication:"
  kubectl get peerauthentication "$POLICY" \
    -n "$NS" -o yaml

  echo
  echo "All namespace PeerAuthentication policies:"
  kubectl get peerauthentication -n "$NS"

  echo
  echo "MSO mTLS Annotation:"
  get_annotation

  echo
  echo "Pods:"
  kubectl get pods -n "$NS" \
    -l io.kompose.service=order-service

  echo
  echo "Istio sidecar status:"
  kubectl get pods -n "$NS" \
    -l io.kompose.service=order-service \
    -o jsonpath='{range .items[*]}{.metadata.name}{"  "}{.spec.containers[*].name}{"\n"}{end}'

  echo
  echo "NOTE: Check that the destination Pod has istio-proxy."
  echo "NOTE: STRICT mTLS does not block authorized mesh callers."
  ;;

disable)
  echo "===== E2-2: Disable STRICT mTLS ====="

  [[ -f "$BACKUP/state.json" ]] || {
    echo "ERROR: Missing E2-2 backup."
    exit 1
  }

  echo
  echo "Removing E2-2 PeerAuthentication..."

  kubectl delete peerauthentication "$POLICY" \
    -n "$NS" \
    --ignore-not-found

  ORIGINAL="$(
    python3 - "$BACKUP/state.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    state = json.load(f)

print(state["annotation"] or "")
PY
  )"

  echo
  echo "Restoring MSO mTLS Annotation..."

  if [[ -z "$ORIGINAL" ]]; then
    kubectl annotate deployment "$DEPLOY" \
      -n "$NS" \
      "$ANNO-" --overwrite
  else
    kubectl annotate deployment "$DEPLOY" \
      -n "$NS" \
      "$ANNO=$ORIGINAL" --overwrite
  fi

  mv "$BACKUP/state.json" \
     "$BACKUP/state.restored.json"

  echo
  echo "E2-2 STRICT mTLS configuration removed."
  ;;

*)
  echo "Usage: $0 {enable|verify|disable}"
  exit 1
  ;;
esac
