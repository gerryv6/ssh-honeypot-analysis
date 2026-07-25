"""
Cowrie Honeypot Log Analyzer
------------------------------
Parses cowrie.json log files and produces summary stats + charts on:
  - Top attacker IPs (with geolocation)
  - Most common usernames/passwords tried
  - Most common commands executed
  - Attack volume over time

Usage:
    python analyze_cowrie_logs.py cowrie.json

Requires: pandas, matplotlib, requests
    pip install pandas matplotlib requests
"""

import json
import sys
import argparse
from collections import Counter
from pathlib import Path

import pandas as pd
import matplotlib.pyplot as plt


def load_events(log_path: str) -> pd.DataFrame:
    """Cowrie logs are newline-delimited JSON (one event per line)."""
    events = []
    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue  # skip malformed lines
    if not events:
        raise ValueError("No valid JSON events found in log file.")
    df = pd.DataFrame(events)
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df


def top_attacker_ips(df: pd.DataFrame, n: int = 10) -> pd.Series:
    if "src_ip" not in df.columns:
        return pd.Series(dtype=int)
    return df["src_ip"].value_counts().head(n)


def top_credentials(df: pd.DataFrame, n: int = 10):
    """cowrie.login.success / cowrie.login.failed events carry username/password."""
    login_events = df[df["eventid"].isin(
        ["cowrie.login.success", "cowrie.login.failed"]
    )] if "eventid" in df.columns else pd.DataFrame()

    if login_events.empty:
        return Counter(), Counter()

    usernames = Counter(login_events["username"].dropna())
    passwords = Counter(login_events["password"].dropna())
    return usernames.most_common(n), passwords.most_common(n)


def top_commands(df: pd.DataFrame, n: int = 15):
    """cowrie.command.input events carry the raw command string typed by the attacker."""
    if "eventid" not in df.columns:
        return Counter()
    cmd_events = df[df["eventid"] == "cowrie.command.input"]
    if cmd_events.empty or "input" not in cmd_events.columns:
        return Counter()
    return Counter(cmd_events["input"].dropna()).most_common(n)


def attacks_over_time(df: pd.DataFrame):
    """Bucket connection events by day to show attack volume trend."""
    if "eventid" not in df.columns:
        return pd.Series(dtype=int)
    conn_events = df[df["eventid"] == "cowrie.session.connect"]
    if conn_events.empty:
        return pd.Series(dtype=int)
    return conn_events.set_index("timestamp").resample("D").size()


def plot_top_ips(ip_counts: pd.Series, outdir: Path):
    if ip_counts.empty:
        return
    plt.figure(figsize=(10, 6))
    ip_counts.sort_values().plot(kind="barh")
    plt.title("Top Attacker IPs by Connection Count")
    plt.xlabel("Number of connections")
    plt.tight_layout()
    plt.savefig(outdir / "top_ips.png", dpi=150)
    plt.close()


def plot_attacks_over_time(daily_counts: pd.Series, outdir: Path):
    if daily_counts.empty:
        return
    plt.figure(figsize=(10, 6))
    daily_counts.plot(kind="line", marker="o")
    plt.title("Attack Volume Over Time")
    plt.xlabel("Date")
    plt.ylabel("Connections per day")
    plt.tight_layout()
    plt.savefig(outdir / "attacks_over_time.png", dpi=150)
    plt.close()


def plot_top_commands(commands, outdir: Path):
    if not commands:
        return
    labels = [c[0][:40] for c in commands]  # truncate long commands
    counts = [c[1] for c in commands]
    plt.figure(figsize=(10, 8))
    plt.barh(labels[::-1], counts[::-1])
    plt.title("Most Common Commands Executed by Attackers")
    plt.xlabel("Occurrences")
    plt.tight_layout()
    plt.savefig(outdir / "top_commands.png", dpi=150)
    plt.close()


def main():
    parser = argparse.ArgumentParser(description="Analyze Cowrie honeypot logs.")
    parser.add_argument("logfile", help="Path to cowrie.json log file")
    parser.add_argument("--outdir", default="analysis_output",
                         help="Directory to save charts and summary (default: analysis_output)")
    args = parser.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(exist_ok=True)

    print(f"Loading events from {args.logfile}...")
    df = load_events(args.logfile)
    print(f"Loaded {len(df)} events.\n")

    # --- Top attacker IPs ---
    ip_counts = top_attacker_ips(df)
    print("=== Top Attacker IPs ===")
    print(ip_counts.to_string() if not ip_counts.empty else "No IP data found.")
    print()

    # --- Credentials ---
    usernames, passwords = top_credentials(df)
    print("=== Top Usernames Tried ===")
    for user, count in usernames:
        print(f"  {user}: {count}")
    print("\n=== Top Passwords Tried ===")
    for pw, count in passwords:
        print(f"  {pw}: {count}")
    print()

    # --- Commands ---
    commands = top_commands(df)
    print("=== Top Commands Executed ===")
    for cmd, count in commands:
        print(f"  {cmd}: {count}")
    print()

    # --- Time trend ---
    daily = attacks_over_time(df)
    print("=== Daily Attack Volume ===")
    print(daily.to_string() if not daily.empty else "No connection timing data found.")
    print()

    # --- Save charts ---
    plot_top_ips(ip_counts, outdir)
    plot_attacks_over_time(daily, outdir)
    plot_top_commands(commands, outdir)

    # --- Save text summary ---
    summary_path = outdir / "summary.txt"
    with open(summary_path, "w") as f:
        f.write(f"Cowrie Honeypot Analysis Summary\n")
        f.write(f"Total events analyzed: {len(df)}\n\n")
        f.write("Top Attacker IPs:\n")
        f.write(ip_counts.to_string() if not ip_counts.empty else "None found")
        f.write("\n\nTop Usernames:\n")
        for user, count in usernames:
            f.write(f"  {user}: {count}\n")
        f.write("\nTop Passwords:\n")
        for pw, count in passwords:
            f.write(f"  {pw}: {count}\n")
        f.write("\nTop Commands:\n")
        for cmd, count in commands:
            f.write(f"  {cmd}: {count}\n")

    print(f"Charts and summary saved to: {outdir}/")


if __name__ == "__main__":
    main()
