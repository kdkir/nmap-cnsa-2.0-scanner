# CNSA 2.0 / post-quantum crypto compliance scanning with nmap

Three nmap scripts that report which cryptography a network service accepts and grade it against
**NSA CNSA 2.0** (CNSS Policy 15, March 2025). They cover the network-observable parts of NSA's
advisory *Immediate Actions to Push Toward Post-Quantum* (PP-26-4956, December 2026).

**nmap is the only requirement.** Python is needed only for the optional HTML/CSV report.

> Only scan networks and systems you own or are explicitly authorized to test.

| Script | Checks |
|---|---|
| `nse/cnsa-tls.nse` | TLS versions; every cipher suite; TLS 1.3 key-exchange groups including **ML-KEM-1024** and **SecP384r1MLKEM1024**; TLS ≤ 1.2 ECDHE curves and DHE size; the certificate chain, with each certificate's role (leaf, self-signed leaf, sub-CA, root), subject, issuer, serial, validity, SANs, CA flag, key identifiers, SHA-256 fingerprint, and graded key and signature algorithms (ML-DSA, EdDSA, DSA, RSA-PSS…). Works over STARTTLS for everything nmap's `sslcert` library supports: SMTP, LMTP, IMAP, POP3, FTP, NNTP, LDAP, XMPP, PostgreSQL, MySQL, MS-SQL and VNC. |
| `nse/cnsa-ssh.nse` | SSH key exchange (incl. ML-KEM hybrids), host key algorithms and sizes, ciphers, MACs |
| `nse/cnsa-ike.nse` | IKEv2 groups (incl. deprecated groups 22–24), encryption, PRF, integrity, and **ML-KEM-1024** as an RFC 9370 additional key exchange |
| `nse/cnsa.lua` | Shared library: the CNSA 2.0/1.0 policy tables, grading logic, X.509 parser and output formatting. Must stay in the same folder as the scripts. |

## Usage

```bash
# Ports: direct TLS, STARTTLS, SSH
PORTS=443,8443,9443,4443,10443,6443,2376,465,636,853,989,990,992,993,994,995,3269,5061,5986,8883,9093,5671,21,25,110,143,389,587,5432,22,2222

nmap -sV -p $PORTS --script ./nse/cnsa-tls.nse,./nse/cnsa-ssh.nse -oA cnsa 10.0.0.0/24

# TLS + SSH: discovery, service detection, grading
nmap -sV -p $PORTS --script ./nse/cnsa-tls.nse,./nse/cnsa-ssh.nse -oA cnsa 10.0.0.0/24

# Add IKEv2 (sends its own UDP probes to UDP/500, so no -sU and no admin rights needed)
nmap -sV -p $PORTS --script ./nse/ -oA cnsa 10.0.0.0/24

# IKEv2 only, including NAT-T port 4500
nmap -sn --script ./nse/cnsa-ike.nse --script-args cnsa-ike.ports=500,4500 10.0.0.0/24

# Hostnames are sent as SNI
nmap -sV -p 443 --script ./nse/cnsa-tls.nse www.example.com
```

Notes:

- `-sV` is recommended. It lets the scripts find TLS and SSH on non-standard ports and puts product
  and version into the inventory.
- **DNS names:** nmap does reverse DNS (PTR) lookups by default, and the report shows each host's
  DNS name next to its IP address. Don't use `-n`, which turns lookups off. If names are missing,
  point nmap at your internal DNS server with `--dns-servers <ip>`, or try `--system-dns` to use the
  operating system's resolver. Hosts without a PTR record show no name.
- Add `-v` to see the reason for each grade in nmap's normal output. The XML output (`-oX` / `-oA`)
  always includes the reasons.
- On Windows, the `-sS` scan type needs Npcap and administrator rights; `-sT` works without them.
  The cnsa scripts themselves need neither.
- Script arguments:
  - `cnsa-tls.timeout`: per-connection timeout in seconds (default 5).
  - `cnsa-ike.ports`: UDP ports to probe (default 500).
  - `cnsa-ike.timeout`: per-probe timeout in seconds (default 2).
  - `tls.servername`: forces a specific SNI name.

Sample output:

```
443/tcp open  https
| cnsa-tls:
|   overall: NON-COMPLIANT | PQC key exchange: yes | max severity: medium | non-compliant items: 2
|   [FAIL/medium] cipher-suite: TLS_AES_128_GCM_SHA256
|   [FAIL/medium] cipher-suite: TLS_CHACHA20_POLY1305_SHA256
|   [CNSA1/low] cert-key (leaf): ec P-384
|   [CNSA1/low] key-exchange (TLS 1.3): secp384r1
|   [CNSA2] cipher-suite: TLS_AES_256_GCM_SHA384
|   [CNSA2] key-exchange (TLS 1.3): MLKEM1024
|   [CNSA2] key-exchange (TLS 1.3): SecP384r1MLKEM1024
|   [CNSA2] protocol-version: TLSv1.3
|   certificates:
|     [leaf] C=US, O=Example, CN=www.example.test | issuer: C=US, O=Example, CN=Example Issuing CA | ec P-384, ecdsa-with-SHA384 | valid until 2027-06-30
|_    [sub-CA] C=US, O=Example, CN=Example Issuing CA | issuer: C=US, O=Example, CN=Example Root CA | rsa-3072, sha384WithRSAEncryption | valid until 2031-01-01
```

### Optional report (Python 3, standard library only)

```bash
python cnsa_report.py cnsa.xml -o report/
python cnsa_report.py cnsa.xml rescan.xml -o report/   # later files override earlier ones per endpoint
```

This writes four files:

- `report.html`: a self-contained page (no external scripts, so it works offline) with:
  - summary tiles, and a count of service endpoints by severity (High / Medium / Low /
    CNSA 2.0-compliant, broken down by protocol)
  - the endpoint inventory, with IP address and DNS name
  - a certificate inventory: counts by role, a "Certificates by issuer" table (roots, sub-CAs,
    leaves and self-signed leaves per issuer), and a list of all certificates
  - the findings list

  Every table can be sorted by clicking a column header (click again to reverse). IP addresses
  sort numerically; status and severity sort worst-first. A filter row under the headers has
  dropdowns for categorical columns (for example Protocol, Status, Severity, Role, Issuer) and text
  boxes for the others. The findings table also has a search box across all columns, and each
  table has a Clear filters button and a "Showing N of M" count.
- `findings.csv`: one row per algorithm or setting, sorted worst-first.
- `certificates.csv`: one row per unique certificate (by SHA-256), with role, subject, issuer,
  serial, validity, key and signature grades, SANs, key identifiers, and every endpoint that
  presented it.
- `inventory.csv`: one row per endpoint with product, version and severity rating. It also has
  empty `owner`, `mission_critical`, `long_term_data`, `internet_facing` and `mitigation_plan`
  columns for the team to fill in, matching the inventory the advisory asks for in step 1.

An endpoint's rating is its worst open finding. High, Medium and Low are the highest severity among
items that are not CNSA 2.0; CNSA 1.0 interim items count as Low. Compliant means every graded item
is CNSA 2.0.

Scan output names internal hosts, addresses and weaknesses. Treat it as sensitive; `.gitignore`
excludes it.

## How it works (no PQC code needed in nmap)

nmap's built-in TLS handshakes can't test CNSA 2.0 key exchange, whatever OpenSSL version nmap is
linked against:

- Builds linked against OpenSSL older than 3.5 (for example 7.98, which ships OpenSSL 3.0.17) have
  no ML-KEM at all.
- Builds linked against OpenSSL 3.5 or later (for example 7.993, which ships 3.5.9) support it, but
  they use OpenSSL's default client groups. Those offer only X25519MLKEM768, which is not
  CNSA-compliant, and NSE scripts have no way to change them. So nmap cannot handshake with a
  server that accepts only MLKEM1024 or SecP384r1MLKEM1024. This was verified against a local
  test server.

So the scripts send hand-built packets and read the server's answers. No key exchange is ever
completed, and the results don't depend on nmap's OpenSSL version.

- **TLS 1.3 groups:** the script offers one group with an empty `key_share`. A server that supports
  the group must reply with a HelloRetryRequest naming it (RFC 8446 §4.2.8). The same reply names
  the selected cipher suite, so TLS 1.3 suites are enumerated the same way. nmap's own
  `ssl-enum-ciphers` cannot handshake with servers that accept only P-384 or ML-KEM groups.
- **TLS ≤ 1.2:** the script checks each protocol version, then enumerates cipher suites by repeatedly
  removing the server's choice from the offer. Curves, DH size and the certificate chain come from
  the cleartext handshake messages.
- **TLS 1.3-only servers:** these encrypt their certificate, so the leaf certificate is fetched with
  nmap's OpenSSL instead. If that fails (for example, a server that accepts only ML-KEM-1024
  groups), the result says so.
- **IKEv2:** the script proposes one candidate algorithm with a deliberately mismatched KE payload.
  RFC 7296 requires the responder to answer `INVALID_KE_PAYLOAD` if it would accept the proposal, or
  `NO_PROPOSAL_CHOSEN` if not. A control probe with a bogus transform detects responders that
  ignore unknown transforms.
- **Certificates:** they are parsed by a small DER parser in `cnsa.lua`, so ML-DSA and SLH-DSA OIDs
  are recognised on any nmap build (OpenSSL older than 3.5 doesn't know them).

## Grading

| Grade | Meaning |
|---|---|
| **CNSA2** | Approved in CNSA 2.0: AES-256, SHA-384/512, ML-KEM-1024, ML-DSA-87. TLS 1.3. |
| **CNSA1** | Approved in CNSA 1.0 only: P-384 (and P-521, which the advisory lists alongside P-384), RSA/DH ≥ 3072, SHA-384, TLS 1.2 with RFC 9151 suites. Acceptable as an interim measure, but still quantum-vulnerable. |
| **FAIL** | Approved in neither suite, for example: TLS ≤ 1.1, AES-128, ChaCha20, SHA-256 signatures, RSA-2048, P-256, X25519, EdDSA, DSA, DH < 3072, IKE groups 22–24, and ML-KEM-768 / X25519MLKEM768 (PQC, but not CNSA parameters). |

Each finding cites its source, for example `[CSA s2]` (the advisory, section 2), `[CNSS15-2025]`
or `[RFC9151]`. Edit the tables in `nse/cnsa.lua` if your program uses different rules.

| Advisory step | What is checked |
|---|---|
| 1. Inventory | Every protocol and algorithm offered, per endpoint, with product and version (`-sV`). |
| 2. TLS 1.3 with approved profiles | TLS 1.3 presence; deprecated versions; non-CNSA suites; missing ML-KEM-1024; hybrids per RFC 10024; weak curves and DH. |
| 3. PQC roots of trust | Root key (RSA-3072 / P-384) when the server sends it; otherwise an action item to verify the trust anchor. |
| 4. Certificates and PKI | Key and signature algorithm of every certificate in the chain, plus a certificate inventory by issuer and role (`certificates.csv`). |
| 5. Updates enabling PQC | "No ML-KEM-1024 key exchange" findings for TLS, SSH and IKE. |
| 6. Triage | `findings.csv` and `inventory.csv` feed the mitigation plan. |

## Limitations

- **Network scanning only sees what a service offers on the wire.** Code signing, Wi-Fi, identity
  credentials, data at rest, and cryptography inside applications need other inventory methods.
  Live traffic detection (advisory step 6) needs passive monitoring, for example Zeek.
- **Certificate chains:** only the leaf is available for TLS 1.3-only servers, and roots are only
  inventoried and graded when the server sends them (most don't).
- **SSH host key sizes** are fetched with nmap's SSH library, which uses classic DH key exchange.
  Hardened servers may refuse it; those keys are then graded by algorithm name only.
- **SSH and IKE PQC names are still settling.** SSH ML-KEM/ML-DSA algorithm names are matched by
  substring, and IKE ML-KEM uses transform IDs 35–37. Check them against vendor documentation.
- **IKEv1-only responders** are reported, but their transforms are not enumerated.
- **Not yet validated against live servers:** the IKEv2 script and STARTTLS. Check them against a
  known VPN gateway or mail server before relying on their results.
- **Not probed:** DTLS, QUIC and RDP's TLS.
