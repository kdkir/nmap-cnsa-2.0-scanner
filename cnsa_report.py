#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kdkir. See the LICENSE file in the repository root.
"""Optional report generator for the cnsa-* NSE scripts (standard library only).

    nmap ... --script ./nse/ -oX scan.xml
    python cnsa_report.py scan.xml [more.xml ...] [-o report_dir]

Writes report.html, findings.csv and inventory.csv. All probing and grading happens in the NSE
scripts; this only reformats their structured XML output.
"""

import argparse
import csv
import html
import os
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

SCRIPT_IDS = {"cnsa-tls": "TLS", "cnsa-ssh": "SSH", "cnsa-ike": "IKE"}
STATUS_RANK = {"CNSA2": 0, "INFO": 0, "CNSA1": 1, "UNKNOWN": 2, "NONCOMPLIANT": 3}
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
FINDING_FIELDS = ["host", "hostname", "port", "transport", "protocol", "category", "item",
                  "status", "severity", "note"]
INVENTORY_FIELDS = ["host", "hostname", "port", "transport", "protocol", "service", "product", "version",
                    "rating", "overall", "pqc_kex", "max_severity", "noncompliant", "cnsa1", "cnsa2",
                    # For the team to fill in (CSA step 1: owners, long-term data, mission criticality)
                    "owner", "mission_critical", "long_term_data", "internet_facing", "mitigation_plan"]


# ---------------------------------------------------------------------------
# nmap XML parsing
# ---------------------------------------------------------------------------
def _table(t):
    keyed, unkeyed = {}, []
    for child in t:
        val = _table(child) if child.tag == "table" else (child.text or "")
        if child.get("key") is None:
            unkeyed.append(val)
        else:
            keyed[child.get("key")] = val
    return keyed if keyed else unkeyed


def _endpoint(base, protocol, port, transport, data, svc=None):
    findings = []
    for f in data.get("findings", []) if isinstance(data.get("findings"), list) else []:
        if isinstance(f, dict):
            findings.append({**base, "port": port, "transport": transport, "protocol": protocol,
                             **{k: f.get(k, "") for k in ("category", "item", "status", "severity", "note")}})
    summary = data.get("summary", {}) if isinstance(data.get("summary"), dict) else {}
    return {**base, "port": port, "transport": transport, "protocol": protocol,
            "service": svc.get("name", "") if svc is not None else "",
            "product": svc.get("product", "") if svc is not None else "",
            "version": svc.get("version", "") if svc is not None else "",
            "summary": summary, "findings": findings}


def parse_nmap_xml(path):
    endpoints = []
    for host in ET.parse(path).getroot().findall("host"):
        ip = next((a.get("addr") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), "")
        hn = host.find("hostnames/hostname[@type='user']")
        base = {"host": ip, "hostname": hn.get("name") if hn is not None else ""}
        for port in host.findall("ports/port"):
            for s in port.findall("script"):
                if s.get("id") in SCRIPT_IDS:
                    endpoints.append(_endpoint(base, SCRIPT_IDS[s.get("id")], int(port.get("portid")),
                                               port.get("protocol"), _table(s), port.find("service")))
        for s in host.findall("hostscript/script"):
            if s.get("id") in SCRIPT_IDS:
                for key, data in _table(s).items():
                    if isinstance(data, dict):
                        endpoints.append(_endpoint(base, SCRIPT_IDS[s.get("id")], int(data.get("port", 0)),
                                                   data.get("transport", "udp"), data))
    return endpoints


# ---------------------------------------------------------------------------
# Endpoint severity rating
# ---------------------------------------------------------------------------
RATINGS = [("high", "High"), ("medium", "Medium"), ("low", "Low"), ("compliant", "Compliant (CNSA 2.0)")]
TILE_LABELS = {"high": "high-severity endpoints", "medium": "medium-severity endpoints",
               "low": "low-severity endpoints", "compliant": "CNSA 2.0-compliant endpoints"}


def rating(ep):
    """Endpoint rating = worst severity among its non-CNSA 2.0 findings (CNSA 1.0 interim items count
    as low); 'compliant' only when every graded item is CNSA 2.0."""
    s = ep["summary"]
    if s.get("overall") == "CNSA 2.0":
        return "compliant"
    return s.get("max_severity") if s.get("max_severity") in ("high", "medium", "low") else "unrated"


def severity_counts(endpoints):
    """-> (protocols, {rating: {protocol: count}})"""
    protocols = [p for p in ("TLS", "SSH", "IKE") if any(ep["protocol"] == p for ep in endpoints)]
    counts = {r: {p: 0 for p in protocols} for r, _ in RATINGS + [("unrated", "Unrated")]}
    for ep in endpoints:
        counts[rating(ep)][ep["protocol"]] += 1
    return protocols, counts


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
def _sort_key(f):
    return (-STATUS_RANK.get(f["status"], 2), -SEVERITY_RANK.get(f["severity"], 0), f["host"], f["port"],
            f["category"])


def write_csv(out_dir, endpoints):
    findings = [f for ep in endpoints for f in ep["findings"]]
    with open(os.path.join(out_dir, "findings.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, FINDING_FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(sorted(findings, key=_sort_key))
    with open(os.path.join(out_dir, "inventory.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, INVENTORY_FIELDS, extrasaction="ignore")
        w.writeheader()
        for ep in endpoints:
            w.writerow({**ep, **ep["summary"], "rating": rating(ep)})


CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;color:#1d2433;background:#f6f7f9}
header{background:#1d2433;color:#fff;padding:20px 32px}
header h1{margin:0 0 4px;font-size:20px;font-weight:600}
header p{margin:0;color:#b8c0cf;font-size:13px}
main{padding:24px 32px;max-width:1400px}
h2{font-size:16px;margin:28px 0 10px}
.tiles{display:flex;gap:12px;flex-wrap:wrap}
.tile{background:#fff;border:1px solid #e2e5ea;border-radius:8px;padding:12px 16px;min-width:150px}
.tile .v{font-size:26px;font-weight:600}.tile .l{font-size:12px;color:#5b6475}
table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #e2e5ea;font-size:13px}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid #eef0f3;vertical-align:top}
th{background:#f0f2f5;font-weight:600;position:sticky;top:0}
.b{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;white-space:nowrap}
.CNSA2{background:#dff3e4;color:#17602c}.CNSA1{background:#fff1d6;color:#7a4a00}
.NONCOMPLIANT{background:#fde2e1;color:#9b1c1c}.UNKNOWN{background:#e8e3f8;color:#4b3a8c}
.INFO{background:#e7edf5;color:#34507a}
.high{color:#9b1c1c;font-weight:600}.medium{color:#a04d00}.low{color:#5b6475}
input{padding:6px 10px;border:1px solid #c9ced8;border-radius:6px;width:320px;margin-bottom:8px}
.note{color:#5b6475}
.sev .tile{border-left:5px solid #c9ced8}.sev .t-high{border-left-color:#9b1c1c}
.sev .t-medium{border-left-color:#d97706}.sev .t-low{border-left-color:#8a94a6}.sev .t-compliant{border-left-color:#17602c}
table.sevtab{width:auto;min-width:480px}table.sevtab td.n,table.sevtab th.n{text-align:right}
table.sevtab tr.total td{font-weight:600;border-top:2px solid #e2e5ea}
"""
JS = """function filt(){const q=document.getElementById('q').value.toLowerCase();
for(const r of document.querySelectorAll('#ft tbody tr')){r.style.display=r.textContent.toLowerCase().includes(q)?'':'none'}}"""
OVERALL_STATUS = {"CNSA 2.0": "CNSA2", "CNSA 1.0 (interim)": "CNSA1", "NON-COMPLIANT": "NONCOMPLIANT"}


def _badge(status):
    label = {"CNSA2": "CNSA 2.0", "CNSA1": "CNSA 1.0", "NONCOMPLIANT": "Non-compliant"}.get(status, status.title())
    return f'<span class="b {html.escape(status)}">{html.escape(label)}</span>'


def render_html(endpoints, sources):
    e = html.escape
    findings = [f for ep in endpoints for f in ep["findings"]]
    tiles = [(len(endpoints), "endpoints assessed"),
             (sum(ep["summary"].get("overall") == "NON-COMPLIANT" for ep in endpoints), "non-compliant endpoints")]
    rows_ep = []
    for ep in sorted(endpoints, key=lambda x: (x["summary"].get("overall") != "NON-COMPLIANT", x["host"], x["port"])):
        s = ep["summary"]
        prod = " ".join(p for p in (ep["product"], ep["version"]) if p)
        rows_ep.append(
            f"<tr><td>{e(ep['hostname'] or ep['host'])}</td><td>{ep['port']}/{e(ep['transport'])}</td>"
            f"<td>{e(ep['protocol'])}</td><td>{e(ep['service'])}</td><td>{e(prod)}</td>"
            f"<td>{_badge(OVERALL_STATUS.get(s.get('overall', ''), 'UNKNOWN'))}</td><td>{e(s.get('pqc_kex', ''))}</td>"
            f"<td class='{e(s.get('max_severity', ''))}'>{e(s.get('max_severity', ''))}</td>"
            f"<td>{e(str(s.get('noncompliant', '')))}</td></tr>")
    rows_f = [
        f"<tr><td>{e(f['hostname'] or f['host'])}:{f['port']}</td><td>{e(f['protocol'])}</td>"
        f"<td>{e(f['category'])}</td><td><code>{e(f['item'])}</code></td><td>{_badge(f['status'])}</td>"
        f"<td class='{e(f['severity'])}'>{e(f['severity'])}</td><td class='note'>{e(f['note'])}</td></tr>"
        for f in sorted(findings, key=_sort_key)]
    tiles_html = "".join(f'<div class="tile"><div class="v">{v}</div><div class="l">{e(l)}</div></div>'
                         for v, l in tiles)
    protocols, counts = severity_counts(endpoints)
    rows = [r for r in RATINGS] + ([("unrated", "Unrated (no graded items)")]
                                    if sum(counts["unrated"].values()) else [])
    sev_tiles = "".join(
        f'<div class="tile t-{r}"><div class="v">{sum(counts[r].values())}</div>'
        f'<div class="l">{e(TILE_LABELS[r])}</div></div>' for r, _ in RATINGS)
    head = "".join(f'<th class="n">{e(p)}</th>' for p in protocols)
    body = "".join(
        f"<tr><td class='{r}'>{e(label)}</td>" + "".join(f"<td class='n'>{counts[r][p]}</td>" for p in protocols)
        + f"<td class='n'>{sum(counts[r].values())}</td></tr>" for r, label in rows)
    totals = "".join(f"<td class='n'>{sum(counts[r][p] for r, _ in rows)}</td>" for p in protocols)
    sev_table = (f"<table class='sevtab'><thead><tr><th>Endpoint rating</th>{head}<th class='n'>Total</th></tr>"
                 f"</thead><tbody>{body}<tr class='total'><td>Total</td>{totals}<td class='n'>{len(endpoints)}</td>"
                 f"</tr></tbody></table>")
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>CNSA 2.0 Cryptographic Compliance Scan</title>
<style>{CSS}</style><script>{JS}</script></head><body>
<header><h1>CNSA 2.0 Cryptographic Compliance Scan</h1>
<p>Generated {e(generated)} from {e(', '.join(os.path.basename(s) for s in sources))} &middot;
policy: CNSS Policy 15 (CNSA 2.0 / 1.0) and NSA CSA PP-26-4956 (Dec 2026)</p></header>
<main>
<div class="tiles">{tiles_html}</div>
<h2>Service endpoints by severity</h2>
<div class="tiles sev">{sev_tiles}</div>
<p class="note" style="font-size:13px">Each endpoint is rated by its worst open finding: High / Medium / Low is the highest severity among
items that are not CNSA 2.0 (CNSA 1.0 interim items count as Low); Compliant means every graded item is CNSA 2.0.</p>
{sev_table}
<h2>Endpoint inventory</h2>
<table><thead><tr><th>Host</th><th>Port</th><th>Protocol</th><th>Service</th><th>Product</th><th>Overall</th>
<th>PQC KEX</th><th>Max severity</th><th>Non-compliant items</th></tr></thead><tbody>{''.join(rows_ep)}</tbody></table>
<h2>Findings</h2>
<input id="q" placeholder="Filter findings (host, algorithm, status...)" oninput="filt()">
<table id="ft"><thead><tr><th>Endpoint</th><th>Protocol</th><th>Category</th><th>Item</th><th>Status</th>
<th>Severity</th><th>Note</th></tr></thead><tbody>{''.join(rows_f)}</tbody></table>
<h2>Legend</h2>
<p>{_badge('CNSA2')} approved in CNSA 2.0 &nbsp; {_badge('CNSA1')} CNSA 1.0 only: acceptable as an interim
measure, still quantum-vulnerable &nbsp; {_badge('NONCOMPLIANT')} approved in neither suite &nbsp;
{_badge('INFO')} context. Network scanning only observes what endpoints offer on the wire; code signing,
Wi-Fi, identity credentials and data-at-rest cryptography (CSA step 1) need separate inventory.</p>
</main></body></html>"""


def main(argv=None):
    ap = argparse.ArgumentParser(description="Build HTML/CSV reports from cnsa-* NSE script XML output.")
    ap.add_argument("xml", nargs="+", help="nmap -oX output file(s); later files override earlier ones per endpoint")
    ap.add_argument("-o", "--out-dir", default=".", help="output directory (default: current directory)")
    args = ap.parse_args(argv)
    merged = {}  # later files override earlier ones for the same endpoint (e.g. a targeted re-scan)
    for x in args.xml:
        for ep in parse_nmap_xml(x):
            merged[(ep["host"], ep["port"], ep["transport"], ep["protocol"])] = ep
    endpoints = list(merged.values())
    os.makedirs(args.out_dir, exist_ok=True)
    write_csv(args.out_dir, endpoints)
    with open(os.path.join(args.out_dir, "report.html"), "w", encoding="utf-8") as fh:
        fh.write(render_html(endpoints, args.xml))
    _, counts = severity_counts(endpoints)
    print(f"{len(endpoints)} endpoints, {sum(len(ep['findings']) for ep in endpoints)} findings -> "
          f"{os.path.abspath(args.out_dir)} (report.html, findings.csv, inventory.csv)")
    print("endpoints by severity: " + ", ".join(f"{label} {sum(counts[r].values())}" for r, label in RATINGS)
          + (f", Unrated {sum(counts['unrated'].values())}" if sum(counts["unrated"].values()) else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
