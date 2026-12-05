#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kdkir. See the LICENSE file in the repository root.
"""Optional report generator for the cnsa-* NSE scripts (standard library only).

    nmap ... --script ./nse/ -oX scan.xml
    python cnsa_report.py scan.xml [more.xml ...] [-o report_dir]

Writes report.html, findings.csv, inventory.csv and certificates.csv. All probing and grading
happens in the NSE scripts; this only reformats their structured XML output. DNS names come from
Nmap's reverse DNS (PTR) lookups, or the target name you scanned.
"""

import argparse
import csv
import html
import ipaddress
import os
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

SCRIPT_IDS = {"cnsa-tls": "TLS", "cnsa-ssh": "SSH", "cnsa-ike": "IKE"}
STATUS_RANK = {"CNSA2": 0, "INFO": 0, "CNSA1": 1, "UNKNOWN": 2, "NONCOMPLIANT": 3}
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
FINDING_FIELDS = ["host", "dns_name", "port", "transport", "protocol", "category", "item",
                  "status", "severity", "note"]
INVENTORY_FIELDS = ["host", "dns_name", "port", "transport", "protocol", "service", "product", "version",
                    "rating", "overall", "pqc_kex", "max_severity", "noncompliant", "cnsa1", "cnsa2",
                    # For the team to fill in (CSA step 1: owners, long-term data, mission criticality)
                    "owner", "mission_critical", "long_term_data", "internet_facing", "mitigation_plan"]
CERT_FIELDS = ["role", "subject", "issuer", "serial", "not_before", "not_after", "key", "key_status",
               "signature", "signature_status", "ca", "san", "ski", "aki", "sha256", "endpoints"]
ROLE_ORDER = {"root": 0, "sub-CA": 1, "leaf": 2, "self-signed leaf": 3}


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
    certs = [c for c in data.get("certificates", []) if isinstance(c, dict)] \
        if isinstance(data.get("certificates"), list) else []
    return {**base, "port": port, "transport": transport, "protocol": protocol, "certificates": certs,
            "service": svc.get("name", "") if svc is not None else "",
            "product": svc.get("product", "") if svc is not None else "",
            "version": svc.get("version", "") if svc is not None else "",
            "summary": summary, "findings": findings}


def parse_nmap_xml(path):
    endpoints = []
    for host in ET.parse(path).getroot().findall("host"):
        ip = next((a.get("addr") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), "")
        # Nmap resolves PTR records by default (unless -n); fall back to the name the user scanned
        ptr = host.find("hostnames/hostname[@type='PTR']")
        user = host.find("hostnames/hostname[@type='user']")
        dns = (ptr.get("name") if ptr is not None else "") or (user.get("name") if user is not None else "")
        base = {"host": ip, "dns_name": dns}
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
# Certificate inventory
# ---------------------------------------------------------------------------
def endpoint_label(ep):
    return f"{ep['host']}:{ep['port']}" + (f" ({ep['dns_name']})" if ep.get("dns_name") else "")


def certificate_inventory(endpoints):
    """Unique certificates observed across all endpoints (keyed by SHA-256 fingerprint, or by
    issuer + serial when no fingerprint is available), with the endpoints that presented them."""
    certs = {}
    for ep in endpoints:
        for c in ep.get("certificates", []):
            key = c.get("sha256") or f"{c.get('issuer', '')}|{c.get('serial', '')}|{c.get('subject', '')}"
            entry = certs.setdefault(key, {**{f: c.get(f, "") for f in CERT_FIELDS}, "roles": set(), "eps": []})
            for dn in ("subject", "issuer"):  # some appliances issue certificates with an empty name
                entry[dn] = entry[dn] or "(empty DN)"
            entry["roles"].add(c.get("role", ""))
            label = endpoint_label(ep)
            if label not in entry["eps"]:
                entry["eps"].append(label)
    out = []
    for entry in certs.values():
        entry["role"] = " / ".join(sorted(entry.pop("roles"), key=lambda r: ROLE_ORDER.get(r, 9)))
        entry["endpoints"] = "; ".join(entry.pop("eps"))
        out.append(entry)
    out.sort(key=lambda c: (c["issuer"].lower(), ROLE_ORDER.get(c["role"].split(" / ")[0], 9), c["subject"].lower()))
    return out


def certificates_by_issuer(certs):
    """-> list of (issuer, {role: count}, endpoint count), most certificates first."""
    groups = {}
    for c in certs:
        g = groups.setdefault(c["issuer"], {"roles": {r: 0 for r in ROLE_ORDER}, "eps": set()})
        for r in c["role"].split(" / "):
            if r in g["roles"]:
                g["roles"][r] += 1
        g["eps"].update(x for x in c["endpoints"].split("; ") if x)
    rows = [(issuer, g["roles"], len(g["eps"])) for issuer, g in groups.items()]
    rows.sort(key=lambda r: (-sum(r[1].values()), r[0].lower()))
    return rows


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
    with open(os.path.join(out_dir, "certificates.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, CERT_FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(certificate_inventory(endpoints))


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
th{background:#f0f2f5;font-weight:600}
.b{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;white-space:nowrap}
.CNSA2{background:#dff3e4;color:#17602c}.CNSA1{background:#fff1d6;color:#7a4a00}
.NONCOMPLIANT{background:#fde2e1;color:#9b1c1c}.UNKNOWN{background:#e8e3f8;color:#4b3a8c}
.INFO{background:#e7edf5;color:#34507a}
.high{color:#9b1c1c;font-weight:600}.medium{color:#a04d00}.low{color:#5b6475}
.toolbar{display:flex;gap:10px;align-items:center;margin-bottom:8px;font-size:13px;color:#5b6475}
.toolbar input{padding:6px 10px;border:1px solid #c9ced8;border-radius:6px;width:320px}
.toolbar button{padding:6px 12px;border:1px solid #c9ced8;border-radius:6px;background:#fff;cursor:pointer}
.toolbar button:hover{background:#f0f2f5}
table.dt thead{position:sticky;top:0;z-index:2}
table.dt th.sortable{cursor:pointer;user-select:none;white-space:nowrap}
table.dt th.sortable:hover{background:#e6e9ee}
table.dt th.sortable::after{content:" ↕";color:#9aa3b2;font-weight:400}
table.dt th[aria-sort=ascending]::after{content:" ▲";color:#1d2433}
table.dt th[aria-sort=descending]::after{content:" ▼";color:#1d2433}
table.dt th.frow{background:#f7f8fa;padding:4px 6px;font-weight:400}
table.dt th.frow input,table.dt th.frow select{width:100%;box-sizing:border-box;font-size:12px;padding:3px 6px;
border:1px solid #c9ced8;border-radius:4px;background:#fff}
.note{color:#5b6475}
.dns{display:block;color:#5b6475;font-size:12px}
td.wrap{word-break:break-word;max-width:320px}
code.fp{font-size:11px;color:#5b6475}
.sev .tile{border-left:5px solid #c9ced8}.sev .t-high{border-left-color:#9b1c1c}
.sev .t-medium{border-left-color:#d97706}.sev .t-low{border-left-color:#8a94a6}.sev .t-compliant{border-left-color:#17602c}
table.sevtab{width:auto;min-width:480px}table.sevtab td.n,table.sevtab th.n{text-align:right}
table.sevtab tr.total td{font-weight:600;border-top:2px solid #e2e5ea}
"""
JS = """
// Sortable + filterable tables. Header attributes: data-filter="select|text|none", data-first="desc".
// Cells may carry data-sort (sort key; numeric keys sort numerically).
function cellKey(c){const v=c.dataset.sort!==undefined?c.dataset.sort:c.textContent.trim().toLowerCase();
  const n=Number(v);return v!==''&&!isNaN(n)?n:v}
function cmp(a,b){return typeof a==='number'&&typeof b==='number'?a-b:String(a).localeCompare(String(b),undefined,{numeric:true})}
function initTable(t){
  const ths=[...t.tHead.rows[0].cells],body=t.tBodies[0],rows=[...body.rows],filters=[];
  const fr=t.tHead.insertRow(),counter=document.getElementById(t.dataset.counter),
        search=document.getElementById(t.dataset.search);
  let col=-1,dir=1;
  ths.forEach((th,i)=>{
    const cell=document.createElement('th');cell.className='frow';fr.appendChild(cell);
    const kind=th.dataset.filter||'text';let el=null;
    if(kind==='select'){
      el=document.createElement('select');const vals=new Map();
      rows.forEach(r=>vals.set(r.cells[i].textContent.trim(),cellKey(r.cells[i])));
      const desc=th.dataset.first==='desc';
      el.add(new Option('All',''));
      [...vals.entries()].sort((a,b)=>desc?cmp(b[1],a[1]):cmp(a[1],b[1])).forEach(([v])=>el.add(new Option(v,v)));
    }else if(kind==='text'){el=document.createElement('input');el.type='search';el.placeholder='Filter'}
    if(el){el.dataset.kind=kind;el.setAttribute('aria-label','Filter '+th.textContent);el.addEventListener('input',apply);cell.appendChild(el)}
    filters.push(el);
    th.classList.add('sortable');th.tabIndex=0;th.title='Click to sort';
    const go=()=>{dir=(col===i)?-dir:(th.dataset.first==='desc'?-1:1);col=i;
      ths.forEach(h=>h.removeAttribute('aria-sort'));th.setAttribute('aria-sort',dir>0?'ascending':'descending');
      rows.sort((a,b)=>dir*cmp(cellKey(a.cells[i]),cellKey(b.cells[i])));rows.forEach(r=>body.appendChild(r))};
    th.addEventListener('click',go);
    th.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();go()}});
  });
  function apply(){
    const q=search?search.value.toLowerCase():'';let shown=0;
    rows.forEach(r=>{let ok=!q||r.textContent.toLowerCase().includes(q);
      filters.forEach((f,i)=>{if(!ok||!f||!f.value)return;const v=r.cells[i].textContent.trim();
        ok=f.dataset.kind==='select'?v===f.value:v.toLowerCase().includes(f.value.toLowerCase())});
      r.style.display=ok?'':'none';if(ok)shown++});
    if(counter)counter.textContent='Showing '+shown+' of '+rows.length;
  }
  if(search)search.addEventListener('input',apply);
  t.resetFilters=()=>{filters.forEach(f=>{if(f)f.value=''});if(search)search.value='';apply()};
  apply();
}
document.addEventListener('DOMContentLoaded',()=>document.querySelectorAll('table.dt').forEach(initTable));
"""
OVERALL_STATUS = {"CNSA 2.0": "CNSA2", "CNSA 1.0 (interim)": "CNSA1", "NON-COMPLIANT": "NONCOMPLIANT"}


STATUS_ORDER = {"INFO": 0, "CNSA2": 1, "CNSA1": 2, "UNKNOWN": 3, "NONCOMPLIANT": 4}
OVERALL_ORDER = {"CNSA 2.0": 0, "CNSA 1.0 (interim)": 1, "REVIEW": 2, "NON-COMPLIANT": 3}


def _host_key(host):
    """Sort key that orders IP addresses numerically (hostnames sort alphabetically after them)."""
    try:
        ip = ipaddress.ip_address(host)
        # digits only: the browser compares with numeric collation, which mis-orders hex strings
        return ("0" if ip.version == 4 else "1") + str(int(ip)).zfill(39)
    except ValueError:
        return "2" + host.lower()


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
        sev = s.get("max_severity", "")
        rows_ep.append(
            f"<tr><td data-sort='{e(_host_key(ep['host']))}'>{e(ep['host'])}</td><td>{e(ep['dns_name'])}</td>"
            f"<td data-sort='{ep['port']}'>{ep['port']}/{e(ep['transport'])}</td>"
            f"<td>{e(ep['protocol'])}</td><td>{e(ep['service'])}</td><td>{e(prod)}</td>"
            f"<td data-sort='{OVERALL_ORDER.get(s.get('overall', ''), 2)}'>"
            f"{_badge(OVERALL_STATUS.get(s.get('overall', ''), 'UNKNOWN'))}</td><td>{e(s.get('pqc_kex', ''))}</td>"
            f"<td class='{e(sev)}' data-sort='{SEVERITY_RANK.get(sev, 0)}'>{e(sev)}</td>"
            f"<td>{e(str(s.get('noncompliant', '')))}</td></tr>")
    rows_f = [
        f"<tr><td data-sort='{e(_host_key(f['host']))}:{int(f['port']):05d}'>{e(f['host'])}:{f['port']}"
        f"<span class='dns'>{e(f['dns_name'])}</span></td>"
        f"<td>{e(f['protocol'])}</td><td>{e(f['category'])}</td><td><code>{e(f['item'])}</code></td>"
        f"<td data-sort='{STATUS_ORDER.get(f['status'], 3)}'>{_badge(f['status'])}</td>"
        f"<td class='{e(f['severity'])}' data-sort='{SEVERITY_RANK.get(f['severity'], 0)}'>{e(f['severity'])}</td>"
        f"<td class='note'>{e(f['note'])}</td></tr>"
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
    certs = certificate_inventory(endpoints)
    role_counts = {r: sum(1 for c in certs if r in c["role"].split(" / ")) for r in ROLE_ORDER}
    by_issuer = certificates_by_issuer(certs)
    cert_tiles = "".join(f'<div class="tile"><div class="v">{v}</div><div class="l">{e(l)}</div></div>' for v, l in (
        (len(certs), "unique certificates"), (len(by_issuer), "issuers"), (role_counts["leaf"], "leaf"),
        (role_counts["self-signed leaf"], "self-signed leaf"), (role_counts["sub-CA"], "sub-CA"),
        (role_counts["root"], "root (sent by servers)")))
    rows_iss = "".join(
        f"<tr><td class='wrap'>{e(iss)}</td>" + "".join(f"<td class='n'>{roles[r]}</td>" for r in ROLE_ORDER)
        + f"<td class='n'>{sum(roles.values())}</td><td class='n'>{neps}</td></tr>" for iss, roles, neps in by_issuer)
    rows_cert = "".join(
        f"<tr><td data-sort='{ROLE_ORDER.get(c['role'].split(' / ')[0], 9)}'>{e(c['role'])}</td>"
        f"<td class='wrap'>{e(c['subject'])}</td><td class='wrap'>{e(c['issuer'])}</td>"
        f"<td>{e(c['key'])}</td><td data-sort='{STATUS_ORDER.get(c['key_status'], 3)}'>{_badge(c['key_status'] or 'UNKNOWN')}</td>"
        f"<td>{e(c['signature'])}</td><td data-sort='{STATUS_ORDER.get(c['signature_status'], 0)}'>"
        f"{_badge(c['signature_status']) if c['signature_status'] in STATUS_ORDER else e(c['signature_status'])}</td>"
        f"<td>{e(c['not_after'])}</td><td class='wrap'>{e(c['san'])}</td><td class='wrap'>{e(c['endpoints'])}</td>"
        f"<td><code class='fp' title='{e(c['sha256'])}'>{e(c['sha256'][:16])}</code></td></tr>"
        for c in certs)
    cert_section = f"""<h2>Certificate inventory</h2>
<div class="tiles">{cert_tiles}</div>
<p class="note" style="font-size:13px">Unique certificates seen in server handshakes. The first certificate a server sends is a
<b>leaf</b> (or <b>self-signed leaf</b>); later ones are <b>sub-CAs</b>, or <b>roots</b> when self-issued. Servers rarely send
their root and TLS 1.3-only servers expose only the leaf, so roots and sub-CAs listed here are those actually observed.</p>
<h3 style="font-size:14px;margin:18px 0 8px">Certificates by issuer</h3>
<div class="toolbar"><button onclick="document.getElementById('it').resetFilters()">Clear filters</button>
<span id="ic"></span></div>
<table id="it" class="dt" data-counter="ic"><thead><tr><th>Issuer</th>
<th class="n" data-filter="none" data-first="desc">Root</th><th class="n" data-filter="none" data-first="desc">Sub-CA</th>
<th class="n" data-filter="none" data-first="desc">Leaf</th><th class="n" data-filter="none" data-first="desc">Self-signed leaf</th>
<th class="n" data-filter="none" data-first="desc">Total</th><th class="n" data-filter="none" data-first="desc">Endpoints</th>
</tr></thead><tbody>{rows_iss}</tbody></table>
<h3 style="font-size:14px;margin:18px 0 8px">All certificates</h3>
<div class="toolbar"><button onclick="document.getElementById('ct').resetFilters()">Clear filters</button>
<span id="cc"></span><span>&middot; click a column header to sort</span></div>
<table id="ct" class="dt" data-counter="cc"><thead><tr><th data-filter="select">Role</th><th>Subject</th>
<th data-filter="select">Issuer</th><th data-filter="select">Key</th><th data-filter="select" data-first="desc">Key grade</th>
<th data-filter="select">Signature</th><th data-filter="select" data-first="desc">Signature grade</th><th>Valid until</th>
<th>Subject alt names</th><th>Endpoints</th><th>SHA-256</th></tr></thead><tbody>{rows_cert}</tbody></table>"""
    if not certs:
        cert_section = ""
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
<div class="toolbar"><button onclick="document.getElementById('et').resetFilters()">Clear filters</button>
<span id="ec"></span><span>&middot; click a column header to sort</span></div>
<table id="et" class="dt" data-counter="ec"><thead><tr><th>IP address</th><th>DNS name</th><th>Port</th>
<th data-filter="select">Protocol</th><th data-filter="select">Service</th><th>Product</th>
<th data-filter="select" data-first="desc">Overall</th><th data-filter="select">PQC KEX</th>
<th data-filter="select" data-first="desc">Max severity</th><th data-first="desc">Non-compliant items</th>
</tr></thead><tbody>{''.join(rows_ep)}</tbody></table>
{cert_section}
<h2>Findings</h2>
<div class="toolbar"><input id="q" type="search" placeholder="Search all columns (host, algorithm, note...)">
<button onclick="document.getElementById('ft').resetFilters()">Clear filters</button>
<span id="fc"></span><span>&middot; click a column header to sort</span></div>
<table id="ft" class="dt" data-counter="fc" data-search="q"><thead><tr><th>Endpoint</th>
<th data-filter="select">Protocol</th><th data-filter="select">Category</th><th>Item</th>
<th data-filter="select" data-first="desc">Status</th><th data-filter="select" data-first="desc">Severity</th>
<th>Note</th></tr></thead><tbody>{''.join(rows_f)}</tbody></table>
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
          f"{os.path.abspath(args.out_dir)} (report.html, findings.csv, inventory.csv, certificates.csv)")
    print("endpoints by severity: " + ", ".join(f"{label} {sum(counts[r].values())}" for r, label in RATINGS)
          + (f", Unrated {sum(counts['unrated'].values())}" if sum(counts["unrated"].values()) else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
