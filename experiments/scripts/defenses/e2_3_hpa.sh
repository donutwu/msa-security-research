#!/usr/bin/env bash
set -euo pipefail

NS="default"
DEPLOY="productpage-v1"
CONTAINER="productpage"
HPA="e2-3-productpage-hpa"
ANNOTATION="security.mso.research/hpa"

BACKUP_DIR="experiments/configs/bookinfo/ddos/backups"
RES_BACKUP="$BACKUP_DIR/productpage-resources-before-e2-3.json"
REPLICA_BACKUP="$BACKUP_DIR/productpage-replicas-before-e2-3.txt"

mkdir -p "$BACKUP_DIR"

get_resources() {
  kubectl get deployment "$DEPLOY" -n "$NS" \
    -o jsonpath='{.spec.template.spec.containers[?(@.name=="productpage")].resources}'
}

get_container_index() {
  kubectl get deployment "$DEPLOY" -n "$NS" -o json |
    python3 -c '
import json,sys
containers=json.load(sys.stdin)["spec"]["template"]["spec"]["containers"]
for i,c in enumerate(containers):
    if c["name"]=="productpage":
        print(i)
        break
else:
    sys.exit("productpage container not found")
'
}

restore_resources() {
  local original current index op
  original="$(cat "$RES_BACKUP")"
  current="$(get_resources)"
  index="$(get_container_index)"

  if [[ "$original" == "{}" ]]; then
    if [[ -n "$current" && "$current" != "{}" ]]; then
      kubectl patch deployment "$DEPLOY" -n "$NS" \
        --type=json \
        -p="[{\"op\":\"remove\",\"path\":\"/spec/template/spec/containers/$index/resources\"}]"
    fi
  else
    op="replace"
    [[ -z "$current" ]] && op="add"

    kubectl patch deployment "$DEPLOY" -n "$NS" \
      --type=json \
      -p="[{\"op\":\"$op\",\"path\":\"/spec/template/spec/containers/$index/resources\",\"value\":$original}]"
  fi
}

case "${1:-}" in
  enable)
    echo "===== E2-3: Enable HPA ====="

    if kubectl get hpa "$HPA" -n "$NS" >/dev/null 2>&1; then
      echo "ERROR: E2-3 HPA already exists."
      exit 1
    fi

    if kubectl get hpa -n "$NS" \
      -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.scaleTargetRef.name}{"\n"}{end}' \
      | awk -v d="$DEPLOY" '$2==d{found=1} END{exit !found}'; then
      echo "ERROR: Another HPA controls $DEPLOY."
      exit 1
    fi

    if [[ "$(get_resources)" != "{}" ]]; then
      echo "ERROR: Productpage Resources are not original."
      exit 1
    fi

    if [[ -f "$RES_BACKUP" || -f "$REPLICA_BACKUP" ]]; then
      echo "ERROR: E2-3 backup already exists."
      exit 1
    fi

    get_resources > "$RES_BACKUP"
    kubectl get deployment "$DEPLOY" -n "$NS" \
      -o jsonpath='{.spec.replicas}' > "$REPLICA_BACKUP"

    # �u���� productpage�A���v�T istio-proxy
    kubectl set resources deployment "$DEPLOY" \
      -n "$NS" -c "$CONTAINER" \
      --requests=cpu=100m,memory=128Mi

    kubectl rollout status deployment/"$DEPLOY" \
      -n "$NS" --timeout=180s

    # ContainerResource HPA�G�u���� productpage CPU
    cat <<YAML | kubectl apply -f -
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: $HPA
  namespace: $NS
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: $DEPLOY
  minReplicas: 1
  maxReplicas: 5
  metrics:
    - type: ContainerResource
      containerResource:
        name: cpu
        container: $CONTAINER
        target:
          type: Utilization
          averageUtilization: 50
YAML

    kubectl annotate deployment "$DEPLOY" -n "$NS" \
      "$ANNOTATION=enabled" --overwrite

    echo "E2-3 enabled."
    ;;

  verify)
    echo "===== E2-3: Verify ====="

    echo "Resources:"
    get_resources
    echo

    echo "Annotation:"
    kubectl get deployment "$DEPLOY" -n "$NS" \
      -o jsonpath='{.metadata.annotations.security\.mso\.research/hpa}{"\n"}'

    echo "HPA:"
    kubectl get hpa "$HPA" -n "$NS"

    echo "HPA Details:"
    kubectl describe hpa "$HPA" -n "$NS"

    echo "Pods:"
    kubectl get pods -n "$NS" -l app=productpage
    ;;

  disable)
    echo "===== E2-3: Disable ====="

    if [[ ! -f "$RES_BACKUP" || ! -f "$REPLICA_BACKUP" ]]; then
      echo "ERROR: Backup missing."
      exit 1
    fi

    kubectl delete hpa "$HPA" -n "$NS" --ignore-not-found

    kubectl annotate deployment "$DEPLOY" -n "$NS" \
      "$ANNOTATION-" --overwrite

    restore_resources

    kubectl rollout status deployment/"$DEPLOY" \
      -n "$NS" --timeout=180s

    kubectl scale deployment "$DEPLOY" -n "$NS" \
      --replicas="$(cat "$REPLICA_BACKUP")"

    kubectl rollout status deployment/"$DEPLOY" \
      -n "$NS" --timeout=180s

    echo "E2-3 disabled and original configuration restored."
    ;;

  *)
    echo "Usage: $0 {enable|verify|disable}"
    exit 1
    ;;
esac
