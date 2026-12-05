import os
import requests
import urllib3
from datetime import datetime
from collections import defaultdict

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ES_URL = "https://192.168.118.142:9200/.alerts-security.alerts-default/_search"
AUTH = ("elastic", os.getenv("ELASTIC_PASS", "YOUR_ELASTIC_PASSWORD"))

query = {
    "size": 200,
    "sort": [{"@timestamp": "desc"}],
    "query": {"match_all": {}}
}

resp = requests.post(ES_URL, auth=AUTH, json=query, verify=False).json()
hits = resp.get("hits", {}).get("hits", [])

stats = defaultdict(list)

def get_nested(d, path):
    if path in d:
        return d[path]
    cur = d
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur

def parse_ts(ts_str):
    if not ts_str or not isinstance(ts_str, str):
        return None
    return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))

for h in hits:
    src = h.get("_source", {})
    rule_name = get_nested(src, "kibana.alert.rule.name") or "Unknown"
    if "[Sigma]" not in str(rule_name):
        continue

    alert_ts = parse_ts(get_nested(src, "@timestamp"))
    orig_str = (
        get_nested(src, "kibana.alert.original_time")
        or get_nested(src, "winlog.time_created")
        or get_nested(src, "event.created")
    )
    orig_ts = parse_ts(orig_str)

    if alert_ts and orig_ts:
        delay = (alert_ts - orig_ts).total_seconds()
        if 0 <= delay < 600:
            stats[rule_name].append(delay)

print(f"{'Reguła Sigma':<52} | {'Alerty':<6} | {'Min [s]':<8} | {'Śr. MTTD [s]':<12} | {'Max [s]':<8}")
print("-" * 98)

all_delays = []
for rule, delays in sorted(stats.items()):
    all_delays.extend(delays)
    print(f"{rule:<52} | {len(delays):<6} | {min(delays):<8.2f} | {sum(delays)/len(delays):<12.2f} | {max(delays):<8.2f}")

if all_delays:
    print("-" * 98)
    print(f"{'CAŁY PIPELINE (ŁĄCZNIE)':<52} | {len(all_delays):<6} | {min(all_delays):<8.2f} | {sum(all_delays)/len(all_delays):<12.2f} | {max(all_delays):<8.2f}")