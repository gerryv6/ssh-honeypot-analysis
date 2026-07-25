# SSH Honeypot Attack Analysis

A Cowrie SSH honeypot deployed on a Google Cloud VM to capture and analyze
real-world attacker behavior, with a Python pipeline to parse logs and
surface attack patterns.

## Why I built this

I wanted hands-on exposure to the kind of data a SOC analyst reviews
daily — real attacker traffic instead of a simulated lab. This project
let me practice deploying and hardening infrastructure, parsing large
volumes of log data, identifying attack patterns, and communicating
findings clearly — all core SOC skills.

## Architecture

```
Internet → Google Cloud VM (Ubuntu 22.04, e2-micro)
              │
              ├── Real SSH management on port 2200
              └── Cowrie honeypot on port 2222
                     (redirected from port 22 via iptables)
                     │
                     └── cowrie.json logs (rotated daily) → Python analysis → charts
```

## What Cowrie does

Cowrie is a medium-interaction SSH/Telnet honeypot — it presents a fake
shell that logs every login attempt, command, and file upload without
giving attackers real system access. Cowrie's default configuration
accepts nearly any username/password combination on purpose — the goal
isn't to block attackers, it's to let them "in" so their post-login
behavior can be observed. [cowrie.org](https://github.com/cowrie/cowrie)

## Data collection

- **Deployment period:** July 15 - July 25, 2026 (10 days)
- **Total events captured:** 155,383
- **Total sessions:** 21,137
- **Unique attacking IPs:** 739
- **Note:** collection paused for roughly 24 hours on July 22 after the
  volume of incoming traffic exhausted the VM's 1 GB of RAM, triggering
  a Linux out-of-memory kill of the Cowrie process. A 2 GB swap file was
  added afterward to stabilize collection for the remainder of the run
  — itself a real finding about how much load a single small honeypot
  can attract.

## Key findings

- **739 unique IPs** made contact over 10 days, generating **21,137
  sessions** and **155,383** logged events — averaging roughly 2,100
  connection attempts per day, confirming that an exposed SSH port
  draws continuous automated scanning within hours of going live.
- The top attacking IP (`45.153.34.165`) alone accounted for over
  **12,000 events** (about 8% of all activity), and several other IPs
  in the top 10 each generated a nearly identical count (6,086 events)
  — a strong signature of coordinated, scripted scanning rather than
  organic or manual probing.
- `root` was by far the most attempted username (4,290 attempts),
  consistent with attackers targeting default Linux administrative
  accounts. The top attempted passwords were `123456`, `123`, and
  `1234` — low-effort defaults consistent with credential-stuffing
  lists built for IoT and cloud-server botnets, not targeted attacks.
- **37 file upload events** were captured across the collection window.
  One attacker (`77.90.185.20`) uploaded a complete **"redtail" botnet
  toolkit** — five architecture-specific binaries (ARM, i686, RISC-V,
  x86_64) plus install/cleanup shell scripts — indicating an attacker
  who didn't know what CPU architecture the target ran and simply
  uploaded every version to let the target self-select. This exact
  upload sequence recurred from the same IP multiple times during the
  window.
- Several unrelated attackers uploaded files named `sshd` — a classic
  technique used to replace or backdoor the real SSH daemon binary,
  a common step in SSH worm propagation.
- Multiple sessions ran reconnaissance commands (`uname -a`, checks for
  a running cryptominer process, GPU/CPU fingerprinting) before
  attempting to fetch a payload via `wget`/`curl` from external IPs
  (e.g. `41.216.189.236`, `5.182.210.61`) — a standard "profile the
  target, then drop malware" pattern used by IoT/Linux botnets like
  Mirai variants.

## Charts

![Top Attacker IPs](final_analysis/top_ips.png)
![Attack Volume Over Time](final_analysis/attacks_over_time.png)
![Top Commands](final_analysis/top_commands.png)

## How to reproduce

1. Deploy Cowrie following [`01_setup_guide.md`](./01_setup_guide.md)
2. Let it collect data for 1-2 weeks (add a swap file if using a
   memory-constrained instance like `e2-micro`)
3. Combine the rotated daily logs into one file and pull it down:
   ```
   cat cowrie.json.* cowrie.json > all_cowrie_logs.json
   gcloud compute scp instance-name:~/all_cowrie_logs.json ./ --zone=ZONE --scp-flag="-P PORT"
   ```
4. Run the analyzer:
   ```
   pip install pandas matplotlib
   python analyze_cowrie_logs.py all_cowrie_logs.json
   ```

## Tools used

Python (pandas, matplotlib), Cowrie, Linux/iptables, Google Cloud
Compute Engine, gcloud CLI

## What I'd do next

Add IP geolocation to map attacker origins, correlate observed IPs and
file hashes against threat intel feeds like AbuseIPDB and VirusTotal
to confirm the "redtail" and `sshd`-replacement samples against known
malware families, and extend this into a lightweight alerting pipeline
that flags file upload events in near-real-time rather than only on
manual log review.
