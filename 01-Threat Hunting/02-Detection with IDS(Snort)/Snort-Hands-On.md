
# Playbook
## Step 1 — Writing Rule

```bash
cat > local.rules <<'EOF'
alert {protocol} {source_ip} {source_port} -> {destination_ip} {destination_port} (
    msg:"{rule_message}";
    sid:{signature_id}; rev:{revision_number};
    --- Other Rule Options ---
)
```

---
## Step 2 — First Validation
```bash
sudo snort -c {snort.lua} -r {packet_caputure.pcap} \ | awk '/\{TCP\}|\{UDP\}/{s=$(NF-2); sub(/:[^:]*$/,"",s); print s}' \ | sort | uniq -c | sort -rn \ | awk 'BEGIN{print "SUBJECT ALERTS"} {printf "%-18s %s\n", $2, $1}'
```


---

## Step 3 — Tuning/Suppression (filtering legit ip/ false positive) 

```bash
cat > {threshold.conf.lua} <<'EOF'
suppress =
{
    { gid = <gid>, sid = <rule_sid>, track = '<track_method>', ip = '<noisy_source_ip>' }
}
EOF
```

---
## Step 4 — Blocklisting  (preventing bad ip/ true positive) 
### Step 4.1 Blocklist Bad ip
```bash
grep -oE '^\|[[:space:]]*[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' {collect_bad_ip_from_previous.md} \
  | grep -oE '[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' \
  | grep -vE '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)' \
  | sort -u \
  > {blocklist_ip_to_exec.txt}
```
### Step 4.2 — Enabling Reputation Blocklist

```python
python3 - <<'PYEOF'
import re
p = '<snort.lua>'
s = open(p).read()
new = """reputation =
{
    blocklist = '<blocklist_ip_to_exec.txt>',
    memcap = <memcap_value>,
    priority = '<priority_value>',
    nested_ip = '<nested_ip_value>',
}"""
s = re.sub(r"(?:--\s*)?reputation\s*=\s*(?:--\s*)?\{.*?\}", new, s, count=1, flags=re.S)
open(p, 'w').write(s)
PYEOF

```

## Step 6 — 2nd Validation 

```bash
sudo snort -c {snort.lua} -R {local.rules} -r {packet_caputure.pcap} -A alert_fast -q --tweaks {threshold.conf.lua} \ | awk '/\{TCP\}|\{UDP\}/{s=$(NF-2); sub(/:[^:]*$/,"",s); print s}' \ | sort | uniq -c | sort -rn \ | awk 'BEGIN{print "SUBJECT ALERTS"} {printf "%-18s %s\n", $2, $1}'
```

# Case
Alert Case: Operation SILENT TRANSFER — Finance Subnet (10.14.22.0/24)

Trigger & Alert Context

Endpoint telemetry flagged three Finance workstations overnight, and an internal threat intelligence brief (Ticket NFG-2145, TLP:AMBER) reported active Operation SILENT TRANSFER (T1071.001) activity targeting the Finance subnet with small periodic connections (under 100 bytes, ~60s interval with jitter, SNI update.softpatch-cdn.com) and twelve C2 addresses in its infrastructure table, including 194.165.16.56 and 185.213.154.201. Monitoring a 30-minute, 310 MB capture (task-07-challenge.pcap) surfaced two internal hosts repeating the small outbound packet pattern under SID 1000100 (145 alerts from 10.14.22.99 and 25 alerts from 10.14.22.88 in your initial run), alongside external volume on 10.14.22.77.

## Implementation
