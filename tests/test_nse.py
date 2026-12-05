# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kdkir. See the LICENSE file in the repository root.
"""Integration tests for the cnsa-* NSE scripts.

Starts local servers (TLS via Python ssl / OpenSSL >= 3.5, a fake SSH server, a fake IKEv2
responder), runs real nmap with the scripts, and checks the graded XML output.

    python -m unittest discover -s tests -v
"""

import os
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import warnings
import xml.etree.ElementTree as ET

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)
import cnsa_report  # noqa: E402

NSE = os.path.join(REPO, "nse")
OPENSSL = shutil.which("openssl")
NMAP = shutil.which("nmap") or next((p for p in (r"C:\Program Files (x86)\Nmap\nmap.exe",
                                                 r"C:\Program Files\Nmap\nmap.exe") if os.path.exists(p)), None)
PQC_PY = hasattr(ssl.SSLContext, "set_groups") and "MLKEM1024" in ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).get_groups()


def run_nmap(*args):
    xml = os.path.join(tempfile.mkdtemp(), "out.xml")
    subprocess.run([NMAP, *args, "-oX", xml], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return xml


def findings_by_port(xml):
    return {ep["port"]: ep for ep in cnsa_report.parse_nmap_xml(xml)}


def items(ep, status):
    return {f["item"] for f in ep["findings"] if f["status"] == status}


# ---------------------------------------------------------------------------
# Test PKI and servers
# ---------------------------------------------------------------------------
def sh(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def make_pki(d):
    subj = lambda cn: ["-subj", f"/CN={cn}", "-days", "30", "-nodes"]  # noqa: E731
    sh(OPENSSL, "req", "-x509", "-newkey", "rsa:3072", "-sha384", "-keyout", "ca.key", "-out", "ca.crt",
       *subj("Test Root RSA3072"), cwd=d)
    sh(OPENSSL, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-keyout", "p384.key",
       "-out", "p384.csr", *subj("pqc.test"), cwd=d)
    sh(OPENSSL, "x509", "-req", "-in", "p384.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
       "-sha384", "-out", "p384.crt", "-days", "30", cwd=d)
    sh(OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-keyout", "legacy.key", "-out", "legacy.crt",
       *subj("legacy.test"), cwd=d)
    sh(OPENSSL, "req", "-x509", "-newkey", "ed25519", "-keyout", "ed.key", "-out", "ed.crt", *subj("ed.test"), cwd=d)
    sh(OPENSSL, "req", "-newkey", "rsa:3072", "-keyout", "pss.key", "-out", "pss.csr", *subj("pss.test"), cwd=d)
    sh(OPENSSL, "x509", "-req", "-in", "pss.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
       "-sha384", "-sigopt", "rsa_padding_mode:pss", "-out", "pss.crt", "-days", "30", cwd=d)
    sh(OPENSSL, "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", "group:ffdhe2048", "-out", "dh.pem", cwd=d)
    with open(os.path.join(d, "ca_ext.cnf"), "w") as f:
        f.write("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
                "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    with open(os.path.join(d, "leaf_ext.cnf"), "w") as f:
        f.write("basicConstraints=CA:FALSE\nsubjectAltName=DNS:chain.test,DNS:www.chain.test,IP:127.0.0.1\n"
                "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    sh(OPENSSL, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-keyout", "subca.key",
       "-out", "subca.csr", "-subj", "/C=US/O=Test Org/CN=Test Issuing CA", "-nodes", cwd=d)
    sh(OPENSSL, "x509", "-req", "-in", "subca.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
       "-sha384", "-extfile", "ca_ext.cnf", "-out", "subca.crt", "-days", "30", cwd=d)
    sh(OPENSSL, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-keyout", "chainleaf.key",
       "-out", "chainleaf.csr", "-subj", "/C=US/O=Test Org/CN=chain.test", "-nodes", cwd=d)
    sh(OPENSSL, "x509", "-req", "-in", "chainleaf.csr", "-CA", "subca.crt", "-CAkey", "subca.key",
       "-CAcreateserial", "-sha384", "-extfile", "leaf_ext.cnf", "-out", "chainleaf.crt", "-days", "30", cwd=d)
    with open(os.path.join(d, "fullchain.pem"), "w") as f:
        for n in ("chainleaf.crt", "subca.crt", "ca.crt"):
            with open(os.path.join(d, n)) as src:
                f.write(src.read())
    with open(os.path.join(d, "chain.pem"), "w") as f:
        for n in ("p384.crt", "ca.crt"):
            with open(os.path.join(d, n)) as src:
                f.write(src.read())


class ThreadedServer:
    def __init__(self, handle):
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    handle(self.request)
                except (OSError, ssl.SSLError):
                    pass

        socketserver.ThreadingTCPServer.allow_reuse_address = True
        self.srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.srv.daemon_threads = True
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def tls_server(ctx):
    def handle(conn):
        with ctx.wrap_socket(conn, server_side=True) as s:
            s.settimeout(3)
            try:
                s.recv(1024)
            except (OSError, ssl.SSLError):
                pass
            s.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
    return ThreadedServer(handle)


def pqc_ctx(d):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_groups("MLKEM1024:SecP384r1MLKEM1024:secp384r1")
    ctx.load_cert_chain(os.path.join(d, "chain.pem"), os.path.join(d, "p384.key"))
    return ctx


def fullchain_ctx(d):
    """TLS 1.2 server sending leaf -> sub-CA -> root (cleartext Certificate message)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE-ECDSA-AES256-GCM-SHA384")
    ctx.load_cert_chain(os.path.join(d, "fullchain.pem"), os.path.join(d, "chainleaf.key"))
    return ctx


def legacy_ctx(d):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256:"
                    "ECDHE-RSA-AES128-SHA:@SECLEVEL=0")
    ctx.set_groups("secp256r1:x25519:secp384r1")
    ctx.load_dh_params(os.path.join(d, "dh.pem"))
    ctx.load_cert_chain(os.path.join(d, "legacy.crt"), os.path.join(d, "legacy.key"))
    return ctx


def ssh_server():
    def nl(lst):
        b = ",".join(lst).encode()
        return struct.pack(">I", len(b)) + b
    payload = (b"\x14" + os.urandom(16) +
               nl(["mlkem768x25519-sha256", "curve25519-sha256", "ecdh-sha2-nistp384",
                   "diffie-hellman-group16-sha512", "ext-info-s", "kex-strict-s-v00@openssh.com",
                   "kexguess2@matt.ucc.asn.au"]) +
               nl(["rsa-sha2-512", "ecdsa-sha2-nistp384", "ssh-ed25519"]) +
               nl(["aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com", "aes128-ctr"]) * 2 +
               nl(["hmac-sha2-512-etm@openssh.com", "hmac-sha1"]) * 2 +
               nl(["none"]) * 2 + nl([]) * 2 + b"\x00" + b"\x00\x00\x00\x00")
    pad = 8 - ((5 + len(payload)) % 8)
    pad += 8 if pad < 4 else 0
    packet = struct.pack(">IB", 1 + len(payload) + pad, pad) + payload + b"\x00" * pad

    def handle(conn):
        conn.settimeout(3)
        conn.sendall(b"SSH-2.0-OpenSSH_9.9 cnsa-test\r\n")
        conn.recv(256)            # client banner (often with its KEXINIT)
        conn.sendall(packet)
        conn.recv(4096)           # client KEXINIT / KEXDH_INIT -> we can't continue; close
    return ThreadedServer(handle)


class FakeIKEv2Responder:
    """RFC 7296 proposal selection + INVALID_KE behaviour for a fixed policy."""
    POLICY = {1: {(20, 256)}, 2: {6}, 3: {13}, 4: {14, 20}, 6: {37}}

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.running = True
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        self.sock.settimeout(0.2)
        while self.running:
            try:
                data, addr = self.sock.recvfrom(65535)
                self.sock.sendto(self.respond(data), addr)
            except (socket.timeout, OSError):
                continue

    @staticmethod
    def parse(data):
        nxt, p, sa, ke = data[16], 28, None, None
        while nxt:
            cur = nxt
            nxt, _, ln = struct.unpack(">BBH", data[p:p + 4])
            if cur == 33:
                sa = data[p + 4:p + ln]
            elif cur == 34:
                ke = struct.unpack(">H", data[p + 4:p + 6])[0]
            p += ln
        props, q = [], 0
        while q < len(sa):
            _, _, plen, _, _, spi, nt = struct.unpack(">BBHBBBB", sa[q:q + 8])
            t, r = [], q + 8 + spi
            for _ in range(nt):
                _, _, tlen, ttype, _, tid = struct.unpack(">BBHBBH", sa[r:r + 8])
                kl = struct.unpack(">H", sa[r + 10:r + 12])[0] if tlen == 12 else None
                t.append((ttype, (tid, kl) if ttype == 1 else tid))
                r += tlen
            props.append(t)
            q += plen
        return props, ke

    def respond(self, data):
        props, _ke = self.parse(data)
        chosen = None
        for t in props:
            types = {}
            for ttype, val in t:
                types.setdefault(ttype, []).append(val)
            ok = all(any(v in self.POLICY.get(tt, set()) for v in vals) for tt, vals in types.items())
            aead = any(v[0] == 20 for v in types.get(1, []))
            if ok and 1 in types and 2 in types and 4 in types and (aead or 3 in types):
                chosen = next(v for v in types[4] if v in self.POLICY[4])
                break
        body = struct.pack(">BBH", 0, 0, 14) if chosen is None else struct.pack(">BBHH", 0, 0, 17, chosen)
        pl = struct.pack(">BBH", 0, 0, 4 + len(body)) + body
        return data[:8] + os.urandom(8) + struct.pack(">BBBBII", 41, 0x20, 34, 0x20, 0, 28 + len(pl)) + pl

    def close(self):
        self.running = False
        self.sock.close()


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
@unittest.skipUnless(NMAP and OPENSSL and PQC_PY, "needs nmap, openssl CLI, and Python linked to OpenSSL >= 3.5")
class TestTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        make_pki(cls.d)
        cls.pqc = tls_server(pqc_ctx(cls.d))
        cls.legacy = tls_server(legacy_ctx(cls.d))
        cls.chain = tls_server(fullchain_ctx(cls.d))
        cls.xml = run_nmap("-sT", "-Pn", "-sV", "--version-light", "-p",
                           f"{cls.pqc.port},{cls.legacy.port},{cls.chain.port}",
                           "--script", os.path.join(NSE, "cnsa-tls.nse"), "127.0.0.1")
        cls.eps = findings_by_port(cls.xml)

    @classmethod
    def tearDownClass(cls):
        cls.pqc.close()
        cls.legacy.close()
        cls.chain.close()

    def test_pqc_server(self):
        ep = self.eps[self.pqc.port]
        self.assertEqual(items(ep, "CNSA2"), {"TLSv1.3", "TLS_AES_256_GCM_SHA384", "MLKEM1024", "SecP384r1MLKEM1024"})
        self.assertEqual(items(ep, "NONCOMPLIANT"), {"TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"})
        self.assertIn("secp384r1", items(ep, "CNSA1"))
        self.assertIn("ec P-384", items(ep, "CNSA1"))  # leaf certificate via Nmap's OpenSSL
        self.assertNotIn("x25519", items(ep, "NONCOMPLIANT"))
        self.assertEqual(ep["summary"]["pqc_kex"], "yes")

    def test_legacy_server(self):
        ep = self.eps[self.legacy.port]
        bad = items(ep, "NONCOMPLIANT")
        for expected in ("TLSv1.0", "TLSv1.1", "TLS 1.3 not supported", "No ML-KEM-1024 key exchange",
                         "secp256r1", "x25519", "DH-2048", "rsa-2048", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                         "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"):
            self.assertIn(expected, bad)
        self.assertEqual(items(ep, "CNSA1"), {"TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "secp384r1"})
        self.assertEqual(ep["summary"]["overall"], "NON-COMPLIANT")

    def test_certificate_chain_capture(self):
        certs = self.eps[self.chain.port]["certificates"]
        self.assertEqual([c["role"] for c in certs], ["leaf", "sub-CA", "root"])
        leaf, subca, root = certs
        self.assertEqual(leaf["subject"], "C=US, O=Test Org, CN=chain.test")
        self.assertEqual(leaf["issuer"], "C=US, O=Test Org, CN=Test Issuing CA")
        self.assertEqual(leaf["san"], "DNS:chain.test, DNS:www.chain.test, IP:127.0.0.1")
        self.assertEqual((leaf["ca"], subca["ca"]), ("false", "true"))
        self.assertEqual(leaf["aki"], subca["ski"])               # key identifiers link the chain
        self.assertEqual(subca["issuer"], root["subject"])
        self.assertEqual(root["subject"], "CN=Test Root RSA3072")
        self.assertEqual((root["key"], root["key_status"], root["signature_status"]),
                         ("rsa-3072", "CNSA1", "n/a (self-signed)"))
        self.assertRegex(leaf["sha256"], r"^[0-9A-F]{64}$")
        self.assertRegex(leaf["serial"], r"^[0-9A-F]+$")
        self.assertRegex(leaf["not_before"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(leaf["source"], "handshake")

    def test_certificate_roles_other_servers(self):
        legacy = self.eps[self.legacy.port]["certificates"]
        self.assertEqual([(c["role"], c["subject"]) for c in legacy], [("self-signed leaf", "CN=legacy.test")])
        pqc = self.eps[self.pqc.port]["certificates"]   # TLS 1.3-only: leaf via Nmap's OpenSSL
        self.assertEqual([(c["role"], c["issuer"], c["source"]) for c in pqc],
                         [("leaf", "CN=Test Root RSA3072", "nmap-openssl (leaf only)")])

    def test_report(self):
        out = tempfile.mkdtemp()
        cnsa_report.main([self.xml, "-o", out])
        with open(os.path.join(out, "report.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("MLKEM1024", page)
        self.assertIn("Service endpoints by severity", page)
        # sortable/filterable tables: both tables opt in, categorical columns get dropdown filters
        self.assertEqual(page.count('class="dt"'), 4)  # inventory, certs by issuer, all certs, findings
        self.assertIn("Certificate inventory", page)
        self.assertIn('data-filter="select" data-first="desc">Severity', page)
        self.assertIn("function initTable", page)
        eps = [self.eps[p] for p in (self.pqc.port, self.legacy.port)]
        _, counts = cnsa_report.severity_counts(eps)
        # PQC server: worst open item is medium (AES-128/ChaCha suites); legacy server: high (TLS 1.0/1.1)
        self.assertEqual({r: sum(c.values()) for r, c in counts.items()},
                         {"high": 1, "medium": 1, "low": 0, "compliant": 0, "unrated": 0})
        with open(os.path.join(out, "inventory.csv"), encoding="utf-8") as f:
            self.assertEqual(len(f.read().strip().splitlines()), 4)
        # Certificate inventory: 5 unique certs (pqc leaf, legacy self-signed, chain leaf, sub-CA, root)
        certs = cnsa_report.certificate_inventory(list(self.eps.values()))
        self.assertEqual(sorted(c["role"] for c in certs), ["leaf", "leaf", "root", "self-signed leaf", "sub-CA"])
        by_issuer = {iss: roles for iss, roles, _ in cnsa_report.certificates_by_issuer(certs)}
        self.assertEqual(by_issuer["CN=Test Root RSA3072"], {"root": 1, "sub-CA": 1, "leaf": 1, "self-signed leaf": 0})
        self.assertEqual(by_issuer["C=US, O=Test Org, CN=Test Issuing CA"]["leaf"], 1)
        with open(os.path.join(out, "certificates.csv"), encoding="utf-8") as f:
            self.assertEqual(len(f.read().strip().splitlines()), 6)


@unittest.skipUnless(NMAP, "needs nmap")
class TestSSH(unittest.TestCase):
    def test_kexinit_grading(self):
        srv = ssh_server()
        try:
            xml = run_nmap("-sT", "-Pn", "-sV", "--version-light", "-p", str(srv.port),
                           "--script", os.path.join(NSE, "cnsa-ssh.nse"), "127.0.0.1")
        finally:
            srv.close()
        ep = findings_by_port(xml)[srv.port]
        bad = items(ep, "NONCOMPLIANT")
        for expected in ("mlkem768x25519-sha256", "curve25519-sha256", "ssh-ed25519", "chacha20-poly1305@openssh.com",
                         "aes128-ctr", "hmac-sha1", "No ML-KEM-1024 key exchange"):
            self.assertIn(expected, bad)
        self.assertTrue({"ecdh-sha2-nistp384", "diffie-hellman-group16-sha512", "rsa-sha2-512",
                         "ecdsa-sha2-nistp384"} <= items(ep, "CNSA1"))
        self.assertTrue({"aes256-gcm@openssh.com", "hmac-sha2-512-etm@openssh.com"} <= items(ep, "CNSA2"))
        graded = {f["item"] for f in ep["findings"]}
        self.assertNotIn("kex-strict-s-v00@openssh.com", graded)
        self.assertNotIn("kexguess2@matt.ucc.asn.au", graded)  # Dropbear signalling pseudo-algorithm


@unittest.skipUnless(NMAP, "needs nmap")
class TestIKE(unittest.TestCase):
    def test_enumeration(self):
        srv = FakeIKEv2Responder()
        try:
            xml = run_nmap("-sn", "-Pn", "--script", os.path.join(NSE, "cnsa-ike.nse"),
                           "--script-args", f"cnsa-ike.ports={srv.port},cnsa-ike.timeout=1", "127.0.0.1")
        finally:
            srv.close()
        ep = findings_by_port(xml)[srv.port]
        self.assertEqual(ep["transport"], "udp")
        self.assertEqual(items(ep, "NONCOMPLIANT"), {"modp2048"})
        self.assertEqual(items(ep, "CNSA1"), {"ecp384", "AES-GCM-16-256", "PRF_HMAC_SHA2_384"})
        self.assertEqual(items(ep, "CNSA2"), {"ADDKE ML-KEM-1024"})
        self.assertEqual(ep["summary"]["pqc_kex"], "yes")


@unittest.skipUnless(NMAP and OPENSSL, "needs nmap and openssl CLI")
class TestCertificateParser(unittest.TestCase):
    @staticmethod
    def synthetic_mldsa87_pem(path):
        def tlv(tag, body):
            n = len(body)
            ln = bytes([n]) if n < 128 else bytes([0x82]) + n.to_bytes(2, "big")
            return bytes([tag]) + ln + body
        alg = tlv(0x30, bytes.fromhex("0609608648016503040313"))
        name = tlv(0x30, tlv(0x31, tlv(0x30, bytes.fromhex("0603550403") + tlv(0x0C, b"mldsa.test"))))
        validity = tlv(0x30, tlv(0x17, b"260101000000Z") + tlv(0x17, b"270101000000Z"))
        spki = tlv(0x30, alg + tlv(0x03, b"\x00" + b"\x11" * 2592))
        tbs = tlv(0x30, tlv(0xA0, tlv(0x02, b"\x02")) + tlv(0x02, b"\x01") + alg + name + validity + name + spki)
        der = tlv(0x30, tbs + alg + tlv(0x03, b"\x00" + b"\x22" * 4627))
        with open(path, "w") as f:
            f.write("-----BEGIN CERTIFICATE-----\n" + ssl.DER_cert_to_PEM_cert(der).split("-----")[2].strip()
                    + "\n-----END CERTIFICATE-----\n")

    def test_lua_der_parser(self):
        d = tempfile.mkdtemp()
        make_pki(d)
        self.synthetic_mldsa87_pem(os.path.join(d, "mldsa.crt"))
        files = ";".join(os.path.join(d, n).replace("\\", "/")
                         for n in ("ca.crt", "p384.crt", "legacy.crt", "ed.crt", "pss.crt", "mldsa.crt"))
        xml = run_nmap("-sn", "-Pn", "--script", os.path.join(REPO, "tests", "cnsa-selftest.nse"),
                       "--script-args", f"files={files}", "127.0.0.1")
        script = ET.parse(xml).getroot().find("host/hostscript/script")
        r = cnsa_report._table(script)
        self.assertEqual((r["ca.crt"]["key_alg"], r["ca.crt"]["key_bits"], r["ca.crt"]["key_status"]),
                         ("rsa", "3072", "CNSA1"))
        self.assertEqual((r["p384.crt"]["curve"], r["p384.crt"]["sig_alg"], r["p384.crt"]["sig_status"]),
                         ("P-384", "sha384WithRSAEncryption", "CNSA1"))
        self.assertEqual((r["legacy.crt"]["key_bits"], r["legacy.crt"]["key_status"], r["legacy.crt"]["sig_status"]),
                         ("2048", "NONCOMPLIANT", "NONCOMPLIANT"))
        self.assertEqual((r["ed.crt"]["key_alg"], r["ed.crt"]["key_status"]), ("ed25519", "NONCOMPLIANT"))
        self.assertEqual(r["pss.crt"]["sig_alg"], "RSASSA-PSS-SHA384")
        self.assertEqual((r["mldsa.crt"]["key_alg"], r["mldsa.crt"]["key_status"], r["mldsa.crt"]["sig_status"]),
                         ("ML-DSA-87", "CNSA2", "CNSA2"))


class TestReportParsing(unittest.TestCase):
    def test_reverse_dns_name(self):
        xml = """<?xml version="1.0"?><nmaprun>
<host><address addr="192.0.2.10" addrtype="ipv4"/><hostnames><hostname name="srv.example.test" type="PTR"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/>
<script id="cnsa-tls" output=""><table key="summary"><elem key="overall">NON-COMPLIANT</elem></table>
<table key="findings"></table></script></port></ports></host>
<host><address addr="192.0.2.11" addrtype="ipv4"/><hostnames><hostname name="named.example.test" type="user"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/>
<script id="cnsa-tls" output=""><table key="summary"><elem key="overall">NON-COMPLIANT</elem></table>
<table key="findings"></table></script></port></ports></host>
<host><address addr="192.0.2.12" addrtype="ipv4"/><hostnames/>
<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/>
<script id="cnsa-tls" output=""><table key="summary"><elem key="overall">NON-COMPLIANT</elem></table>
<table key="findings"></table></script></port></ports></host></nmaprun>"""
        path = os.path.join(tempfile.mkdtemp(), "dns.xml")
        with open(path, "w") as f:
            f.write(xml)
        names = {ep["host"]: ep["dns_name"] for ep in cnsa_report.parse_nmap_xml(path)}
        self.assertEqual(names, {"192.0.2.10": "srv.example.test", "192.0.2.11": "named.example.test",
                                 "192.0.2.12": ""})


if __name__ == "__main__":
    unittest.main()
