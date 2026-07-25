# Cowrie SSH Honeypot — Setup Guide

## Overview
You'll deploy Cowrie (a fake SSH/Telnet server that logs everything attackers do)
on a cheap cloud VM, let it collect real attack traffic for 1-2 weeks, then
analyze the logs with Python. End result: a GitHub repo with real data,
your analysis, and a writeup — the kind of thing that gets you a callback
for a SOC internship.

**Total cost:** $0-6 (most providers have a free tier or ~$4-6/mo droplet)
**Total time:** ~1 hour setup, then 1-2 weeks of passive data collection

---

## Step 1: Choose and spin up a VM

Any of these work. Pick whichever you're most comfortable with:

- **Oracle Cloud Free Tier** — genuinely free forever, 1-4 CPUs, most generous option
- **AWS Free Tier** — free for 12 months (t2.micro)
- **DigitalOcean** — not free, but $200 free credit for new accounts, otherwise ~$4/mo droplet

Choose **Ubuntu 22.04 LTS**, smallest instance size available.

**Important:** Cowrie listens on port 2222, not the real SSH port 22.
This is intentional — you leave the VM's real SSH (22) for you to manage
it, and Cowrie pretends to be SSH on port 22 to the outside world via a
redirect (see Step 3). Never expose your real management SSH to attackers.

---

## Step 2: Install Cowrie

SSH into your new VM as your normal user (not root), then run:

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y git python3-venv python3-dev libssl-dev libffi-dev build-essential

git clone http://github.com/cowrie/cowrie
cd cowrie
python3 -m venv cowrie-env
source cowrie-env/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

Copy the default config:

```bash
cp etc/cowrie.cfg.dist etc/cowrie.cfg
```

Open `etc/cowrie.cfg` and set a believable hostname (e.g. `srv-prod-01`)
under `[honeypot]` — generic hostnames like "honeypot" or "test" will tip
off more sophisticated bots/attackers.

---

## Step 3: Redirect port 22 traffic to Cowrie (port 2222)

Cowrie runs on 2222 by default and shouldn't run as root. Use `iptables`
to forward real port 22 traffic to it, while keeping your actual SSH
management access on a different port (e.g. 2200) so you don't lock
yourself out.

```bash
# Move your real SSH to port 2200 FIRST — edit /etc/ssh/sshd_config,
# change "Port 22" to "Port 2200", then:
sudo systemctl restart sshd

# Test the new port works in a SEPARATE terminal before closing this one:
# ssh -p 2200 youruser@your-vm-ip

# Once confirmed, forward port 22 -> 2222 (Cowrie):
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
sudo apt install -y iptables-persistent
sudo netfilter-persistent save
```

**Do not skip testing the new SSH port before closing your session** —
this is the step people lock themselves out on.

---

## Step 4: Start Cowrie

```bash
cd ~/cowrie
bin/cowrie start
```

Check it's listening:
```bash
bin/cowrie status
```

Logs live in `~/cowrie/var/log/cowrie/cowrie.json` — this is what you'll
analyze later. Each line is one JSON event (login attempt, command run, etc).

---

## Step 5: Let it run

Leave it running for **1-2 weeks minimum**. The longer it runs, the more
interesting your dataset. Check in every few days:

```bash
tail -f ~/cowrie/var/log/cowrie/cowrie.json
```

You'll likely see attacks within hours — the internet is constantly
scanning for exposed SSH servers.

---

## Step 6: Pull the logs down and analyze

Once you've got 1-2 weeks of data, copy the log file to your own machine:

```bash
scp -P 2200 youruser@your-vm-ip:~/cowrie/var/log/cowrie/cowrie.json ./
```

Then run the analysis script (see `analyze_cowrie_logs.py`) against it.

---

## Safety notes

- This is a low-interaction honeypot — it doesn't give attackers real
  system access, but treat the VM as disposable. Don't reuse it or put
  personal data on it.
- Snapshot/destroy the VM when you're done to avoid ongoing charges.
- Don't honeypot from your home network or a network tied to your
  university — use a cloud VM specifically for this.
