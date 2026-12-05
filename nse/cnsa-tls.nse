-- SPDX-License-Identifier: MIT
-- Copyright (c) 2026 kdkir. See the LICENSE file in the repository root.
local nmap = require "nmap"
local rand = require "rand"
local shortport = require "shortport"
local sslcert = require "sslcert"
local stdnse = require "stdnse"
local base64 = require "base64"
local tls = require "tls"

description = [[
Grades a TLS service against NSA CNSA 2.0 / CNSA 1.0 (CNSS Policy 15) and the NSA CSA
"Immediate Actions to Push Toward Post-Quantum" (PP-26-4956, Dec 2026).

Everything is done with hand-built ClientHellos, so no post-quantum crypto is needed in Nmap:
* TLS 1.3 key-exchange groups, including ML-KEM-1024 and the SecP384r1MLKEM1024 hybrid:
  one group is offered with an empty key_share; a server that supports it must reply with a
  HelloRetryRequest naming it (RFC 8446 4.2.8).
* TLS 1.3 cipher suites (the HelloRetryRequest also carries the selected suite).
* SSLv3 - TLS 1.2 protocol versions and every supported cipher suite.
* TLS <= 1.2 ECDHE curves and DHE modulus size from the ServerKeyExchange.
* The certificate chain (from the cleartext TLS <= 1.2 Certificate message; leaf via Nmap's
  OpenSSL for TLS 1.3-only servers), parsed for key and signature algorithms incl. ML-DSA.

STARTTLS is handled for every protocol Nmap's sslcert library supports.
]]

---
-- @usage
-- nmap -sV -p 443,8443,25,587,636,993 --script ./nse/cnsa-tls.nse <target>
--
-- @args cnsa-tls.timeout Per-connection timeout (default 5s)
--
-- @output
-- 443/tcp open  https
-- | cnsa-tls:
-- |   overall: NON-COMPLIANT | PQC key exchange: no | max severity: high | non-compliant items: 9
-- |   [FAIL/high] protocol-version: TLSv1.0
-- |   [FAIL/medium] key-exchange (PQC): No ML-KEM-1024 key exchange
-- |   [CNSA1/low] key-exchange (TLS 1.3): secp384r1
-- |_  [CNSA2] protocol-version: TLSv1.3

author = "cnsa_scan"
license = "MIT -- see the LICENSE file in the repository root"
categories = {"discovery", "safe"}

-- NSE only searches nselib/ for modules, so register the shared library that sits next to this script.
local function load_cnsa()
  if not package.loaded.cnsa and not package.preload.cnsa then
    local dir = SCRIPT_PATH:match("^(.*[/\\])") or "./"
    package.preload.cnsa = assert(loadfile(dir .. "cnsa.lua"))
  end
  return require "cnsa"
end
local cnsa = load_cnsa()

portrule = function(host, port)
  return port.protocol == "tcp" and (shortport.ssl(host, port) or sslcert.getPrepareTLSWithoutReconnect(port) ~= nil)
end

local TIMEOUT = 5000
local HRR_RANDOM = stdnse.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
local TLS13_SUITES = {0x1302, 0x1301, 0x1303, 0x1304, 0x1305}
local TLS13_NAMES = {[0x1301] = "TLS_AES_128_GCM_SHA256", [0x1302] = "TLS_AES_256_GCM_SHA384",
                     [0x1303] = "TLS_CHACHA20_POLY1305_SHA256", [0x1304] = "TLS_AES_128_CCM_SHA256",
                     [0x1305] = "TLS_AES_128_CCM_8_SHA256"}
local SIGALGS = {0x0905, 0x0906, 0x0904, 0x0503, 0x0603, 0x0403, 0x0805, 0x0806, 0x0804, 0x080A, 0x080B,
                 0x0809, 0x0501, 0x0601, 0x0401, 0x0807, 0x0808, 0x0203, 0x0201, 0x0202}
local ECDHE_SUITES = {0xC02C, 0xC030, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC024, 0xC028, 0xC023, 0xC027,
                      0xC00A, 0xC014, 0xC009, 0xC013, 0xC012, 0xC008, 0xC011, 0xC007}
local DHE_SUITES = {0x009F, 0x009E, 0x00A3, 0x00A2, 0xCCAA, 0x006B, 0x0067, 0x006A, 0x0040, 0x0039,
                    0x0033, 0x0038, 0x0032, 0x0016, 0x0013}
local LEGACY_VERSIONS = {0x0303, 0x0302, 0x0301, 0x0300}

-- All non-TLS1.3, non-SCSV suites Nmap knows, in chunks; common suites first.
local SUITE_NAME, SUITE_CHUNKS = {}, {}
do
  local codes, seen = {}, {}
  for name, code in pairs(tls.CIPHERS) do
    if code ~= 0x00FF and code ~= 0x5600 and (code < 0x1300 or code > 0x13FF) then
      SUITE_NAME[code] = name
      codes[#codes + 1] = code
    end
  end
  table.sort(codes)
  local first = {}
  for _, c in ipairs(ECDHE_SUITES) do first[#first + 1] = c; seen[c] = true end
  for _, c in ipairs(DHE_SUITES) do first[#first + 1] = c; seen[c] = true end
  for _, c in ipairs({0x009D, 0x009C, 0x003D, 0x003C, 0x0035, 0x002F, 0x000A, 0x0005, 0x0004}) do
    first[#first + 1] = c; seen[c] = true
  end
  SUITE_CHUNKS[1] = first
  local chunk = {}
  for _, c in ipairs(codes) do
    if not seen[c] then
      chunk[#chunk + 1] = c
      if #chunk == 64 then SUITE_CHUNKS[#SUITE_CHUNKS + 1] = chunk; chunk = {} end
    end
  end
  if #chunk > 0 then SUITE_CHUNKS[#SUITE_CHUNKS + 1] = chunk end
end

local function suite_name(code)
  return SUITE_NAME[code] or TLS13_NAMES[code] or ("0x%04X"):format(code)
end

---------------------------------------------------------------------------
-- ClientHello construction
---------------------------------------------------------------------------
local function u16list(t)
  local b = {}
  for i, v in ipairs(t) do b[i] = string.pack(">I2", v) end
  return string.pack(">s2", table.concat(b))
end

local function ext(t, body) return string.pack(">I2s2", t, body) end

local function client_hello(o)
  local version = o.version or 0x0303
  local e = {}
  if o.sni then e[#e + 1] = ext(0x0000, string.pack(">s2", "\0" .. string.pack(">s2", o.sni))) end
  if o.groups then e[#e + 1] = ext(0x000A, u16list(o.groups)) end
  if not o.no_point_formats then e[#e + 1] = ext(0x000B, "\1\0") end
  if version >= 0x0303 then e[#e + 1] = ext(0x000D, u16list(SIGALGS)) end
  e[#e + 1] = ext(0xFF01, "\0")
  if o.tls13 then
    e[#e + 1] = ext(0x002B, "\2\3\4")   -- supported_versions: TLS 1.3 only
    e[#e + 1] = ext(0x002D, "\1\1")     -- psk_key_exchange_modes
    e[#e + 1] = ext(0x0033, "\0\0")     -- key_share with no client shares
  end
  local sid = rand.random_string(32)
  local function body(exts)
    return string.pack(">I2", version) .. rand.random_string(32) .. string.pack(">s1", sid) ..
      u16list(o.suites) .. "\1\0" .. string.pack(">s2", exts)
  end
  local exts = table.concat(e)
  local b = body(exts)
  -- RFC 7685 padding: some middleboxes hang on ClientHellos of 256-511 bytes
  if #b + 4 >= 256 and #b + 4 < 512 then
    exts = exts .. ext(0x0015, string.rep("\0", math.max(1, 512 - (#b + 4) - 4)))
    b = body(exts)
  end
  local hs = "\1" .. string.pack(">I3", #b) .. b
  return string.pack(">BI2s2", 22, version == 0x0300 and 0x0300 or 0x0301, hs)
end

---------------------------------------------------------------------------
-- Connection and record handling
---------------------------------------------------------------------------
local function connect(host, port)
  local special = sslcert.getPrepareTLSWithoutReconnect(port)
  if special then
    local ok, sock = special(host, port)
    if not ok then return nil, sock end
    sock:set_timeout(TIMEOUT)
    return sock
  end
  local sock = nmap.new_socket()
  sock:set_timeout(TIMEOUT)
  local ok, err = sock:connect(host, port)
  if not ok then return nil, err end
  return sock
end

local Reader = {}
Reader.__index = Reader

local function need(r, n)
  while #r.buf < n do
    local ok, data = r.sock:receive_bytes(1)
    if not ok then return nil, data end
    r.buf = r.buf .. data
  end
  return true
end

-- Returns msg_type, body  |  nil, kind ("alert"|"closed"|"error"), detail
function Reader:next()
  while true do
    if #self.hs >= 4 then
      local mlen = string.unpack(">I3", self.hs, 2)
      if #self.hs >= 4 + mlen then
        local t, b = self.hs:byte(1), self.hs:sub(5, 4 + mlen)
        self.hs = self.hs:sub(5 + mlen)
        return t, b
      end
    end
    local ok, err = need(self, 5)
    if not ok then return nil, (err == "EOF" and "closed" or "error"), err end
    local ct, _, len = string.unpack(">BI2I2", self.buf)
    if ct < 20 or ct > 23 or len > 18432 then return nil, "error", "non-TLS response" end
    ok, err = need(self, 5 + len)
    if not ok then return nil, (err == "EOF" and "closed" or "error"), err end
    local frag = self.buf:sub(6, 5 + len)
    self.buf = self.buf:sub(6 + len)
    if ct == 21 then return nil, "alert", frag:byte(2) or 0 end
    if ct == 22 then
      self.hs = self.hs .. frag
    elseif ct == 23 then
      return nil, "error", "unexpected application data"
    end
  end
end

local function parse_server_hello(b)
  local version, pos = string.unpack(">I2", b, 1)
  local random = b:sub(3, 34)
  local sid_len = b:byte(35)
  pos = 36 + sid_len
  local suite = string.unpack(">I2", b, pos)
  pos = pos + 3
  local exts = {}
  if pos + 1 <= #b then
    local elen = string.unpack(">I2", b, pos)
    pos = pos + 2
    local stop = pos + elen
    while pos + 3 < stop do
      local et, el = string.unpack(">I2I2", b, pos)
      exts[et] = b:sub(pos + 4, pos + 3 + el)
      pos = pos + 4 + el
    end
  end
  if exts[0x002B] and #exts[0x002B] >= 2 then version = string.unpack(">I2", exts[0x002B]) end
  local group
  if exts[0x0033] and #exts[0x0033] >= 2 then group = string.unpack(">I2", exts[0x0033]) end
  return {version = version, hrr = (random == HRR_RANDOM), suite = suite, group = group}
end

-- Send a hello; returns sh, reader  |  nil, kind, detail
local function exchange(host, port, hello)
  local sock, err = connect(host, port)
  if not sock then return nil, "error", err end
  local ok, serr = sock:send(hello)
  if not ok then sock:close(); return nil, "error", serr end
  local r = setmetatable({sock = sock, buf = "", hs = ""}, Reader)
  local t, b, d = r:next()
  if not t then sock:close(); return nil, b, d end
  if t ~= 2 then sock:close(); return nil, "error", "expected ServerHello" end
  local pok, sh = pcall(parse_server_hello, b)
  if not pok then sock:close(); return nil, "error", "malformed ServerHello" end
  return sh, r
end

-- Read messages after ServerHello until ServerHelloDone; collect Certificate + ServerKeyExchange
local function read_flight(r)
  local chain, ske = {}, nil
  while true do
    local t, b = r:next()
    if not t or t == 14 then break end
    if t == 11 and #b >= 3 then
      local total = string.unpack(">I3", b, 1)
      local pos = 4
      while pos + 2 <= math.min(#b, total + 3) do
        local len = string.unpack(">I3", b, pos)
        chain[#chain + 1] = b:sub(pos + 3, pos + 2 + len)
        pos = pos + 3 + len
      end
    elseif t == 12 then
      ske = b
    end
  end
  return chain, ske
end

---------------------------------------------------------------------------
-- Probes
---------------------------------------------------------------------------
local function in_list(t, v)
  for _, x in ipairs(t) do if x == v then return true end end
  return false
end

-- TLS 1.3: returns status ("supported"|"rejected"|"no-tls13"|"error"), group, suite, detail
local function probe13(host, port, sni, groups, suites)
  local sh, r, d = exchange(host, port, client_hello{suites = suites or TLS13_SUITES, groups = groups,
                                                     sni = sni, tls13 = true})
  if not sh then
    if r == "alert" then return (d == 70) and "no-tls13" or "rejected", nil, nil, "alert " .. d end
    if r == "closed" then return "rejected", nil, nil, "connection closed" end
    return "error", nil, nil, tostring(d)
  end
  r.sock:close()
  if sh.version ~= 0x0304 then return "no-tls13", nil, nil, ("negotiated 0x%04x"):format(sh.version) end
  if sh.group and in_list(groups, sh.group) then return "supported", sh.group, sh.suite, "" end
  return "error", sh.group, sh.suite, "server selected a group that was not offered"
end

-- TLS <= 1.2: offer suites at a given version; returns sh, chain, ske  |  nil, kind, detail
local function probe_legacy(host, port, sni, version, suites, groups, want_flight)
  local grp = groups
  if grp == nil then grp = cnsa.TLS12_PROBE_GROUPS elseif grp == false then grp = nil end
  local sh, r, d = exchange(host, port, client_hello{version = version, suites = suites, sni = sni,
                                                     groups = grp, no_point_formats = (groups == false)})
  if not sh then return nil, r, d end
  local chain, ske
  if want_flight and sh.version == version then chain, ske = read_flight(r) end
  r.sock:close()
  return sh, chain, ske
end

local function enumerate_suites(host, port, sni, version)
  local found = {}
  for _, chunk in ipairs(SUITE_CHUNKS) do
    local remaining = {table.unpack(chunk)}
    while #remaining > 0 do
      local sh = probe_legacy(host, port, sni, version, remaining)
      if not sh or sh.version ~= version or not in_list(remaining, sh.suite) then break end
      found[#found + 1] = sh.suite
      for i, c in ipairs(remaining) do
        if c == sh.suite then table.remove(remaining, i); break end
      end
    end
  end
  return found
end

---------------------------------------------------------------------------
-- Evaluation
---------------------------------------------------------------------------
-- Role of a certificate in the presented chain. The first certificate is the server's own (leaf, or
-- self-signed leaf if it is self-issued); later ones are roots if self-issued, otherwise sub-CAs.
local function cert_role(c, position)
  if position == 1 then return c.self_issued and "self-signed leaf" or "leaf" end
  return c.self_issued and "root" or "sub-CA"
end

local function key_desc(c)
  if c.key_bits and (c.key_alg == "rsa" or c.key_alg == "rsa-pss" or c.key_alg == "dsa") then
    return c.key_alg .. "-" .. c.key_bits
  elseif c.curve then
    return c.key_alg .. " " .. c.curve
  end
  return c.key_alg
end

-- Grades the chain and returns (certificate inventory list for the structured output, text lines)
local function evaluate_chain(F, chain, leaf_only)
  local certs, inventory, lines = {}, {}, {}
  for _, der in ipairs(chain) do
    local ok, c = pcall(cnsa.parse_certificate, der)
    if ok then certs[#certs + 1] = c else F:info("certificate", "parse error", tostring(c), nil, "low") end
  end
  for i, c in ipairs(certs) do
    local role = cert_role(c, i)
    local is_root = c.self_issued
    local label = ("%s: %s"):format(role, c.subject_cn or c.subject)
    local key_rule = cnsa.classify_cert_key(c.key_alg, c.key_bits, c.curve, is_root)
    F:add(("cert-key (%s)"):format(role), key_desc(c), key_rule, ("%s; expires %s"):format(label, c.not_after))
    local sig_status = "n/a (self-signed)"
    if not c.self_issued then
      local sig_rule = cnsa.classify_cert_sig(c.sig_alg, c.sig_family, c.sig_hash)
      sig_status = sig_rule.status
      F:add(("cert-signature (%s)"):format(role), c.sig_alg, sig_rule,
        ("%s; issued by %s"):format(label, c.issuer_cn or c.issuer))
    end

    local entry = stdnse.output_table()
    entry.position = i
    entry.role = role
    entry.subject = c.subject
    entry.issuer = c.issuer
    entry.serial = c.serial
    entry.not_before = c.not_before
    entry.not_after = c.not_after
    entry.key = key_desc(c)
    entry.key_status = key_rule.status
    entry.signature = c.sig_alg
    entry.signature_status = sig_status
    entry.ca = (c.is_ca == nil) and "not specified" or tostring(c.is_ca)
    entry.san = c.san
    entry.ski = c.ski
    entry.aki = c.aki
    entry.sha256 = c.sha256
    entry.source = leaf_only and "nmap-openssl (leaf only)" or "handshake"
    inventory[#inventory + 1] = entry
    lines[#lines + 1] = ("  [%s] %s | issuer: %s | %s, %s | valid until %s"):format(
      role, c.subject ~= "" and c.subject or "(empty DN)", c.issuer ~= "" and c.issuer or "(empty DN)",
      key_desc(c), c.sig_alg, c.not_after)
  end
  if #certs > 0 and not certs[#certs].self_issued then
    F:info("cert-key (root)", leaf_only and "chain not retrievable (TLS 1.3 only)" or "root not sent by server",
      ("Verify trust anchor '%s' uses RSA >= 3072 or P-384 [CSA s3]"):format(certs[#certs].issuer_cn or certs[#certs].issuer),
      nil, "low")
  end
  if #lines > 0 then table.insert(lines, 1, "certificates:") end
  return inventory, lines
end

local function pem_to_der(pem)
  local b64 = pem:match("%-%-%-%-%-BEGIN CERTIFICATE%-%-%-%-%-(.-)%-%-%-%-%-END CERTIFICATE%-%-%-%-%-")
  return b64 and base64.dec((b64:gsub("%s", ""))) or nil
end

action = function(host, port)
  TIMEOUT = (tonumber(stdnse.get_script_args(SCRIPT_NAME .. ".timeout")) or 5) * 1000
  local sni = tls.servername(host)
  if sni and (sni:match("^[%d%.]+$") or sni:find(":", 1, true)) then sni = nil end
  local F = cnsa.new_findings()
  local versions, suites_by_version = {}, {}
  local errors = {}

  -- TLS 1.3 ---------------------------------------------------------------
  local st, pref, _, detail = probe13(host, port, sni, cnsa.TLS13_PROBE_GROUPS)
  local tls13 = (st == "supported")
  local groups13 = {}
  if tls13 then
    versions[#versions + 1] = "TLSv1.3"
    for _, g in ipairs(cnsa.TLS13_PROBE_GROUPS) do
      local s, _, _, d = probe13(host, port, sni, {g})
      if s == "supported" then groups13[#groups13 + 1] = g
      elseif s == "error" then errors[#errors + 1] = ("TLS1.3 %s: %s"):format(cnsa.tls_group_name(g), d) end
    end
    suites_by_version["TLSv1.3"] = {}
    for _, s in ipairs(TLS13_SUITES) do
      local ss, _, sel = probe13(host, port, sni, cnsa.TLS13_PROBE_GROUPS, {s})
      if ss == "supported" and sel == s then table.insert(suites_by_version["TLSv1.3"], s) end
    end
  elseif st == "error" then
    errors[#errors + 1] = "TLS1.3 probe: " .. detail
  end

  -- SSLv3 - TLS 1.2 -------------------------------------------------------
  local chain, top_legacy = {}, nil
  for _, v in ipairs(LEGACY_VERSIONS) do
    local vname = cnsa.TLS_VERSION_CODES[v]
    local supported = false
    for _, chunk in ipairs(SUITE_CHUNKS) do
      local sh, c, d = probe_legacy(host, port, sni, v, chunk, nil, top_legacy == nil)
      if sh then
        if sh.version == v then
          supported = true
          if top_legacy == nil then top_legacy = v; chain = c or {} end
        end
        break -- either supported, or the server answered with a different version
      end
      if c == "alert" and d == 70 then break end -- protocol_version: definitely unsupported
      -- other failures (e.g. handshake_failure = no common suite in this chunk): try the next chunk
    end
    if supported then
      versions[#versions + 1] = vname
      suites_by_version[vname] = enumerate_suites(host, port, sni, v)
    end
  end

  local curves12, dhe_bits = {}, nil
  if top_legacy then
    for _, g in ipairs(cnsa.TLS12_PROBE_GROUPS) do
      local sh, _, ske = probe_legacy(host, port, sni, top_legacy, ECDHE_SUITES, {g}, true)
      if sh and in_list(ECDHE_SUITES, sh.suite) and ske and ske:byte(1) == 3 then
        local curve = string.unpack(">I2", ske, 2)
        curves12[curve] = (curve == g) and "supported" or (curves12[curve] or "supported")
        if curve ~= g then curves12[g] = curves12[g] or "ignored" end
      end
    end
    local sh, _, ske = probe_legacy(host, port, sni, top_legacy, DHE_SUITES, false, true)
    if sh and in_list(DHE_SUITES, sh.suite) and ske and #ske >= 2 then
      local plen = string.unpack(">I2", ske, 1)
      dhe_bits = cnsa.int_bits(ske:sub(3, 2 + plen))
    end
  end

  if #versions == 0 then
    return nil -- not TLS, or STARTTLS failed
  end

  -- Certificate chain: TLS 1.3-only servers encrypt it, fall back to Nmap's OpenSSL for the leaf
  local leaf_only = false
  if #chain == 0 then
    leaf_only = true
    local ok, cert = sslcert.getCertificate(host, port)
    local der = ok and cert.pem and pem_to_der(cert.pem)
    if der then
      chain = {der}
    else
      F:info("certificate", "not retrieved",
        "TLS 1.3-only server and Nmap's OpenSSL could not complete a handshake (OpenSSL's default client "
          .. "groups exclude MLKEM1024/SecP384r1MLKEM1024; OpenSSL < 3.5 has no PQC at all); inspect the "
          .. "certificate with: openssl s_client -groups MLKEM1024:SecP384r1MLKEM1024 (OpenSSL >= 3.5)", nil, "low")
    end
  end

  -- Evaluate --------------------------------------------------------------
  local vset = {}
  for _, v in ipairs(versions) do vset[v] = true; F:add("protocol-version", v, cnsa.TLS_VERSIONS[v]) end
  if not vset["TLSv1.3"] then
    if vset["TLSv1.2"] then
      F:info("protocol-version", "TLS 1.3 not supported", "Upgrade/configure for TLS 1.3 where possible [CSA s2]",
        cnsa.NONCOMPLIANT, "medium")
    else
      F:info("protocol-version", "TLS 1.2/1.3 unavailable",
        "Cannot negotiate TLS 1.2 or 1.3; record in mitigation plan [CSA s2]", cnsa.NONCOMPLIANT, "high")
    end
  end

  local by_suite, order = {}, {}
  for _, v in ipairs(versions) do
    for _, code in ipairs(suites_by_version[v] or {}) do
      local n = suite_name(code)
      if not by_suite[n] then by_suite[n] = {}; order[#order + 1] = n end
      table.insert(by_suite[n], v)
    end
  end
  for _, n in ipairs(order) do
    local rules = {}
    for _, v in ipairs(by_suite[n]) do rules[#rules + 1] = cnsa.classify_tls_suite(n, v) end
    F:add("cipher-suite", n, cnsa.worst(rules), "offered in " .. table.concat(by_suite[n], ", "))
  end

  local has_cnsa2_kex = false
  for _, g in ipairs(groups13) do
    local r = cnsa.classify_tls_group(g)
    has_cnsa2_kex = has_cnsa2_kex or r.status == cnsa.CNSA2
    F:add("key-exchange (TLS 1.3)", cnsa.tls_group_name(g), r)
  end
  if pref then
    F:info("key-exchange (TLS 1.3)", "server-preferred group",
      ("%s (%s) is chosen when a client offers every group"):format(cnsa.tls_group_name(pref),
        cnsa.classify_tls_group(pref).status))
  end
  if not has_cnsa2_kex then
    F:info("key-exchange (PQC)", "No ML-KEM-1024 key exchange",
      "Neither MLKEM1024 nor SecP384r1MLKEM1024 accepted; enable PQC settings where available [CSA s2, s5]",
      cnsa.NONCOMPLIANT, "medium")
  end
  for g, s in pairs(curves12) do
    if s == "supported" then
      F:add("key-exchange (TLS <=1.2 ECDHE)", cnsa.tls_group_name(g), cnsa.classify_tls_group(g))
    else
      F:info("key-exchange (TLS <=1.2 ECDHE)", cnsa.tls_group_name(g),
        "server ignored the client's supported_groups (non-compliant TLS behaviour)", nil, "low")
    end
  end
  if dhe_bits then F:add("key-exchange (TLS <=1.2 DHE)", "DH-" .. dhe_bits, cnsa.classify_dh_bits(dhe_bits)) end
  local inventory, cert_lines = evaluate_chain(F, chain, leaf_only)
  for _, e in ipairs(errors) do F:info("probe-error", "probe", e, nil, "low") end

  local extra = stdnse.output_table()
  extra.ip = host.ip
  extra.dns_name = (host.name and host.name ~= "") and host.name or nil -- Nmap's reverse DNS (PTR) result
  extra.sni = sni
  extra.certificates = inventory
  return F:output(extra, cert_lines)
end
