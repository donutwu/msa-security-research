#!/usr/bin/env bash
set -Eeuo pipefail

NS="${NS:-default}"
DEPLOY="${DEPLOY:-details-v1}"
CONTAINER="mitm-curl-client"

ACTION="${1:-}"

case "$ACTION" in

enable)
  echo "Enabling MitM curl client..."

  kubectl get deployment "$DEPLOY" -n "$NS" \
    -o json | python3 -c '
import json, sys

d = json.load(sys.stdin)
containers = d["spec"]["template"]["spec"]["containers"]

if any(c["name"] == "mitm-curl-client" for c in containers):
    print("Curl client already exists.")
    sys.exit(2)
' || {
    RC=$?
    if [[ "$RC" == "2" ]]; then
      exit 0
    fi
    exit "$RC"
  }

  kubectl patch deployment "$DEPLOY" \
    -n "$NS" \
    --type=strategic \
    -p '{
      "spec": {
        "template": {
          "spec": {
            "containers": [
              {
                "name": "mitm-curl-client",
                "image": "curlimages/curl:8.12.1",
                "command": ["sh", "-c", "sleep 365d"],
                "resources": {
                  "requests": {
                    "cpu": "10m",
                    "memory": "16Mi"
                  },
                  "limits": {
                    "cpu": "100m",
                    "memory": "64Mi"
                  }
                }
              }
            ]
          }
        }
      }
    }'

  kubectl rollout status deployment/"$DEPLOY" \
    -n "$NS" --timeout=240s

  echo "Curl client enabled."
  ;;

verify)
  echo "Checking curl client..."

  POD="$(
    kubectl get pods -n "$NS" \
      -l app=details,version=v1 \
      -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' |
      head -n 1
  )"

  [[ -n "$POD" ]] || {
    echo "ERROR: details Pod not found."
    exit 1
  }

  kubectl exec -n "$NS" "$POD" \
    -c "$CONTAINER" -- curl --version

  echo "Curl client is available."
  ;;

disable)
  echo "Removing MitM curl client..."

  kubectl get deployment "$DEPLOY" -n "$NS" -o json |
    python3 -c '
import json,sys
d=json.load(sys.stdin)
cs=d["spec"]["template"]["spec"]["containers"]
ops=[
  {"op":"remove","path":f"/spec/template/spec/containers/{i}"}
  for i in reversed(range(len(cs)))
  if cs[i]["name"]=="mitm-curl-client"
]
print(json.dumps(ops))
' > /tmp/mso-remove-curl-client.json

  if [[ "$(cat /tmp/mso-remove-curl-client.json)" != "[]" ]]; then
    kubectl patch deployment "$DEPLOY" \
      -n "$NS" \
      --type=json \
      --patch-file=/tmp/mso-remove-curl-client.json
  fi

  kubectl rollout status deployment/"$DEPLOY" \
    -n "$NS" --timeout=240s

  echo "Curl client removed."
  ;;

*)
  echo "Usage: $0 {enable|verify|disable}"
  exit 1
  ;;
esac
