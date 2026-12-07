"""Build the console summary and write the Markdown and CSV reports."""

import csv

# The order the checks appear in, in the summary and the report
RULES = [
    "Brute force login",
    "404 burst (scanning)",
    "Probe paths",
    "Scanner user agent",
]


def format_time(time):
    """Turn a datetime into readable text such as 2026-12-07 10:15:32."""
    if time is None:
        return ""
    return time.strftime("%Y-%m-%d %H:%M:%S")


def count_by_rule(findings):
    """Return a dictionary of how many findings each rule made."""
    counts = {}
    for rule in RULES:
        counts[rule] = 0
    for finding in findings:
        counts[finding["rule"]] = counts[finding["rule"]] + 1
    return counts


def rules_by_ip(findings):
    """Return a dictionary of each flagged IP and the list of rules it set off."""
    ips = {}
    for finding in findings:
        ip = finding["ip"]
        if ip not in ips:
            ips[ip] = []
        if finding["rule"] not in ips[ip]:
            ips[ip].append(finding["rule"])
    return ips


def count_unique_ips(entries):
    """Return how many different IPs appear in the log."""
    seen = {}
    for entry in entries:
        seen[entry["ip"]] = True
    return len(seen)


def build_summary(log_name, entries, skipped, findings):
    """Return the console summary as one block of text."""
    lines = []
    lines.append(f"log-watch summary for {log_name}")
    lines.append("=" * 60)
    lines.append(f"Lines read:    {len(entries)}")
    lines.append(f"Lines skipped: {skipped}")
    lines.append(f"Unique IPs:    {count_unique_ips(entries)}")
    lines.append("")

    counts = count_by_rule(findings)
    lines.append("Findings by check")
    for rule in RULES:
        lines.append(f"  {rule:<24} {counts[rule]:>3}")
    lines.append("")

    if len(findings) == 0:
        lines.append("Nothing suspicious found.")
        return "\n".join(lines)

    lines.append("Findings")
    lines.append(f"  {'Check':<22} {'IP':<16} {'Count':>5}  {'First seen':<19}  Detail")
    for finding in findings:
        lines.append(
            f"  {finding['rule']:<22} {finding['ip']:<16} {finding['count']:>5}  "
            f"{format_time(finding['first_seen']):<19}  {finding['detail']}"
        )
    lines.append("")

    ips = rules_by_ip(findings)
    lines.append("IPs caught by more than one check")
    found_one = False
    for ip, rules in ips.items():
        if len(rules) > 1:
            lines.append(f"  {ip:<16} {', '.join(rules)}")
            found_one = True
    if not found_one:
        lines.append("  none")
    return "\n".join(lines)


def write_markdown(report_path, log_name, entries, skipped, findings):
    """Write a short Markdown report of the findings."""
    counts = count_by_rule(findings)
    with open(report_path, "w", encoding="utf-8") as file:
        file.write(f"# log-watch report: {log_name}\n\n")
        file.write(f"- Lines read: {len(entries)}\n")
        file.write(f"- Lines skipped: {skipped}\n")
        file.write(f"- Unique IPs: {count_unique_ips(entries)}\n")
        file.write(f"- Findings: {len(findings)}\n\n")

        file.write("## Findings by check\n\n")
        file.write("| Check | Findings |\n|---|---:|\n")
        for rule in RULES:
            file.write(f"| {rule} | {counts[rule]} |\n")
        file.write("\n")

        file.write("## Findings\n\n")
        if len(findings) == 0:
            file.write("Nothing suspicious found.\n")
            return
        file.write("| Check | IP | Count | First seen | Detail |\n|---|---|---:|---|---|\n")
        for finding in findings:
            # A | inside a path would break the table, so swap it for /
            detail = finding["detail"].replace("|", "/")
            file.write(
                f"| {finding['rule']} | {finding['ip']} | {finding['count']} | "
                f"{format_time(finding['first_seen'])} | {detail} |\n"
            )


def write_csv(csv_path, findings):
    """Write the findings to a CSV file that opens in Excel."""
    # newline="" stops Windows adding a blank line between rows
    with open(csv_path, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["rule", "ip", "count", "first_seen", "detail"])
        for finding in findings:
            writer.writerow([
                finding["rule"],
                finding["ip"],
                finding["count"],
                format_time(finding["first_seen"]),
                finding["detail"],
            ])
