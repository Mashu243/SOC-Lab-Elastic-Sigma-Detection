#!/usr/bin/env bash
# Konwersja reguły Sigma YAML -> Lucene (ECS) i wdrożenie przez Kibana Detection Engine API

KIBANA_URL="http://192.168.118.142:5601/api/detection_engine/rules"
ELASTIC_USER="elastic"
ELASTIC_PASS="${ELASTIC_PASS:-YOUR_ELASTIC_PASSWORD}"

RULE_FILE="$1"
RULE_NAME="$2"
RULE_DESC="$3"
SEVERITY="${4:-high}"
RISK_SCORE="${5:-73}"

if [ -z "$RULE_FILE" ] || [ -z "$RULE_NAME" ]; then
  echo "Użycie: $0 <sciezka_do_reguly.yml> <nazwa_reguly> <opis> [severity] [risk_score]"
  exit 1
fi

# Konwersja Sigma -> Lucene z usunięciem .caseless
SIGMA_QUERY=$(sigma convert -t lucene -p ecs_windows "$RULE_FILE" | sed 's/\.caseless//g')

jq -n \
  --arg name "$RULE_NAME" \
  --arg desc "$RULE_DESC" \
  --arg query "$SIGMA_QUERY" \
  --arg severity "$SEVERITY" \
  --argjson risk "$RISK_SCORE" \
  '{
    name: $name,
    description: $desc,
    risk_score: $risk,
    severity: $severity,
    enabled: true,
    type: "query",
    index: ["winlogbeat-*"],
    language: "lucene",
    query: $query,
    interval: "1m",
    from: "now-2m",
    to: "now"
  }' | curl -k -s -X POST "$KIBANA_URL" \
    -u "$ELASTIC_USER:$ELASTIC_PASS" \
    -H "kbn-xsrf: true" \
    -H "Content-Type: application/json" \
    -d @- | jq '{id, rule_id, name, severity, enabled, query}'