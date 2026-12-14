#!/usr/bin/env bash
set -euo pipefail

NS="default"
DEPLOY="product-service"
CONTAINER="product-service"

ANNOTATION="security.mso.research/resource-limit"

BACKUP_DIR="experiments/configs/shoeshop/ddos/backups"
BACKUP_FILE="$BACKUP_DIR/product-service-resources-before-e2-2.json"

POD_SELECTOR="io.kompose.service=product-service"

mkdir -p "$BACKUP_DIR"

# Get current product-service Resources
get_resources() {
  kubectl get deployment "$DEPLOY" -n "$NS" \
    -o jsonpath='{.spec.template.spec.containers[?(@.name=="product-service")].resources}'
}

# Find product-service container index in Deployment
get_container_index() {
  kubectl get deployment "$DEPLOY" -n "$NS" -o json |
    python3 -c '
import json, sys
data = json.load(sys.stdin)
containers = data["spec"]["template"]["spec"]["containers"]
for i, container in enumerate(containers):
    if container["name"] == "product-service":
        print(i)
        break
else:
    sys.exit("ERROR: product-service container not found")
'
}

# Restore original Resources
restore_resources() {
  local original current index

  original="$(cat "$BACKUP_FILE")"
  current="$(get_resources)"
  index="$(get_container_index)"

  [[ -n "$original" ]] || original='{}'

  if [[ "$original" == "{}" ]]; then

    if [[ -n "$current" && "$current" != "{}" ]]; then
      echo "Removing CPU / Memory Requests and Limits..."

      kubectl patch deployment "$DEPLOY" -n "$NS" \
        --type=json \
        -p="[{\"op\":\"remove\",\"path\":\"/spec/template/spec/containers/$index/resources\"}]"
    else
      echo "Resources already restored."
    fi

  else
    echo "Restoring original Resources..."

    local patch_op="replace"

    if [[ -z "$current" ]]; then
      patch_op="add"
    fi

    kubectl patch deployment "$DEPLOY" -n "$NS" \
      --type=json \
      -p="[{\"op\":\"$patch_op\",\"path\":\"/spec/template/spec/containers/$index/resources\",\"value\":$original}]"
  fi
}

case "${1:-}" in

  enable)
    echo "===== Shoe-Shop E2-2: Enable Resource Limit ====="

    # Backup original Resources before E2-2
    if [[ ! -f "$BACKUP_FILE" ]]; then
      get_resources > "$BACKUP_FILE"

      if [[ ! -s "$BACKUP_FILE" ]]; then
        echo '{}' > "$BACKUP_FILE"
      fi

      echo "Original Resources backed up."
    else
      echo "Existing Resources backup preserved."
    fi

    # Apply CPU / Memory Requests and Limits
    kubectl set resources deployment "$DEPLOY" \
      -n "$NS" \
      -c "$CONTAINER" \
      --requests=cpu=250m,memory=256Mi \
      --limits=cpu=2000m,memory=1Gi

    kubectl rollout status deployment/"$DEPLOY" \
      -n "$NS" --timeout=180s

    # Add MSO Annotation
    kubectl annotate deployment "$DEPLOY" -n "$NS" \
      "$ANNOTATION=enabled" --overwrite

    echo
    echo "Resource Limit enabled."
    echo "MSO Annotation added."
    ;;

  verify)
    echo "===== Shoe-Shop E2-2: Verify Resource Limit ====="

    echo
    echo "Resources:"
    get_resources
    echo

    echo
    echo "MSO Annotation:"
    kubectl get deployment "$DEPLOY" -n "$NS" \
      -o jsonpath='{.metadata.annotations.security\.mso\.research/resource-limit}{"\n"}'

    echo
    echo "Pods:"
    kubectl get pods -n "$NS" -l "$POD_SELECTOR"

    echo
    echo "HPA:"
    kubectl get hpa -n "$NS"
    ;;

  disable)
    echo "===== Shoe-Shop E2-2: Disable Resource Limit ====="

    if [[ ! -f "$BACKUP_FILE" ]]; then
      echo "ERROR: Original Resources backup not found."
      exit 1
    fi

    # Restore original CPU / Memory configuration
    restore_resources

    kubectl rollout status deployment/"$DEPLOY" \
      -n "$NS" --timeout=180s

    # Remove MSO Annotation
    kubectl annotate deployment "$DEPLOY" -n "$NS" \
      "$ANNOTATION-" --overwrite

    echo
    echo "===== Verify Cleanup ====="

    echo "Resources:"
    get_resources
    echo

    echo "MSO Annotation:"
    kubectl get deployment "$DEPLOY" -n "$NS" \
      -o jsonpath='{.metadata.annotations.security\.mso\.research/resource-limit}{"\n"}'

    echo
    echo "Shoe-Shop E2-2 configuration disabled."
    ;;

  *)
    echo "Usage: $0 {enable|verify|disable}"
    exit 1
    ;;
esac
