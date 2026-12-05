-- SPDX-License-Identifier: MIT
-- Copyright (c) 2026 kdkir. See the LICENSE file in the repository root.
---
-- Shared library for the cnsa-* NSE scripts: CNSA 2.0 / CNSA 1.0 policy, grading,
-- a minimal X.509 DER parser, and output formatting.
--
-- Sources (keep in sync if guidance changes):
--   [CSA]          NSA CSA "Immediate Actions to Push Toward Post-Quantum", PP-26-4956, Dec 2026
--   [CNSS15-2025]  CNSS Policy 15 (Mar 2025) - CNSA 2.0 (CSA Appendix Table I)
--   [CNSS15-2016]  CNSS Policy 15 (Oct 2016) - CNSA 1.0 (CSA Appendix Table II)
--   [RFC9151] CNSA 1.0 TLS profile   [RFC9206] CNSA 1.0 IPsec profile   [RFC9212] CNSA 1.0 SSH profile
--   [RFC10024] PQ/T hybrid key agreement for TLS 1.3 (cited by CSA s2)
--
-- The scripts register this file in package.preload (NSE only searches nselib/) and then
-- require it. Alternatively, copy it into Nmap's nselib/ directory.

local nmap = require "nmap"
local stdnse = require "stdnse"

local _M = {}

local CNSA2, CNSA1, NONCOMPLIANT, UNKNOWN, INFO = "CNSA2", "CNSA1", "NONCOMPLIANT", "UNKNOWN", "INFO"
_M.CNSA2, _M.CNSA1, _M.NONCOMPLIANT, _M.UNKNOWN, _M.INFO = CNSA2, CNSA1, NONCOMPLIANT, UNKNOWN, INFO

local STATUS_RANK = {CNSA2 = 0, INFO = 0, CNSA1 = 1, UNKNOWN = 2, NONCOMPLIANT = 3}
local SEVERITY_RANK = {info = 0, low = 1, medium = 2, high = 3}
_M.STATUS_RANK, _M.SEVERITY_RANK = STATUS_RANK, SEVERITY_RANK

local function rule(status, severity, note)
  if not severity or severity == "info" then
    severity = (status == NONCOMPLIANT and "medium") or (status == CNSA1 and "low") or "info"
  end
  return {status = status, severity = severity, note = note or ""}
end
_M.rule = rule

local function worst(rules)
  local w
  for _, r in ipairs(rules) do
    if not w or STATUS_RANK[r.status] > STATUS_RANK[w.status] or
      (STATUS_RANK[r.status] == STATUS_RANK[w.status] and SEVERITY_RANK[r.severity] > SEVERITY_RANK[w.severity]) then
      w = r
    end
  end
  return w
end
_M.worst = worst

---------------------------------------------------------------------------
-- TLS  [CSA s2]
---------------------------------------------------------------------------
_M.TLS_VERSION_CODES = {[0x0300] = "SSLv3", [0x0301] = "TLSv1.0", [0x0302] = "TLSv1.1",
                        [0x0303] = "TLSv1.2", [0x0304] = "TLSv1.3"}

_M.TLS_VERSIONS = {
  ["TLSv1.3"] = rule(CNSA2, nil, "TLS 1.3 is required for CNSA 2.0 [CSA s2]"),
  ["TLSv1.2"] = rule(CNSA1, nil, "Acceptable only where TLS 1.3 is not possible; must follow CNSA 1.0 [CSA s2, RFC9151]"),
  ["TLSv1.1"] = rule(NONCOMPLIANT, "high", "Deprecated protocol; record in mitigation plan [CSA s2]"),
  ["TLSv1.0"] = rule(NONCOMPLIANT, "high", "Deprecated protocol; record in mitigation plan [CSA s2]"),
  ["SSLv3"] = rule(NONCOMPLIANT, "high", "Broken protocol"),
}

local TLS12_SUITES = {
  TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 = rule(CNSA1, nil, "RFC 9151; requires P-384 ECDHE and P-384 ECDSA"),
  TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 = rule(CNSA1, nil, "RFC 9151; requires P-384 ECDHE and RSA >= 3072"),
  TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 = rule(CNSA1, nil, "RFC 9151; requires DH >= 3072 and RSA >= 3072"),
  TLS_RSA_WITH_AES_256_GCM_SHA384 = rule(CNSA1, "low", "RSA key transport (SP 800-56B, >= 3072); no forward secrecy"),
}
local WEAK_MARKERS = {"NULL", "EXPORT", "RC4", "_DES_", "DES40", "3DES", "DES_CBC", "MD5", "_anon_", "IDEA", "RC2"}

function _M.classify_tls_suite(name, version)
  if version == "TLSv1.3" then
    if name == "TLS_AES_256_GCM_SHA384" then
      return rule(CNSA2, nil, "AES-256 + SHA-384 [CNSS15-2025]")
    end
    return rule(NONCOMPLIANT, "medium", "CNSA requires AES-256 with SHA-384 (TLS_AES_256_GCM_SHA384 only)")
  end
  if TLS12_SUITES[name] then
    if version ~= "TLSv1.2" then
      return rule(NONCOMPLIANT, "high", "Suite offered over a deprecated protocol version")
    end
    return TLS12_SUITES[name]
  end
  for _, m in ipairs(WEAK_MARKERS) do
    if name:find(m, 1, true) then
      return rule(NONCOMPLIANT, "high", "Broken or export-grade cipher suite")
    end
  end
  if not name:find("AES_256", 1, true) then
    return rule(NONCOMPLIANT, "medium", "CNSA requires AES-256")
  end
  return rule(NONCOMPLIANT, "medium", "Not in RFC 9151 profile (CNSA requires AES-256-GCM with SHA-384)")
end

local OTHER_CURVE = "Curve other than P-384/P-521 [CSA s1]"
-- IANA TLS Supported Groups
_M.TLS_GROUPS = {
  [0x0202] = {"MLKEM1024", rule(CNSA2, nil, "ML-KEM-1024 [CNSS15-2025]")},
  [0x11ED] = {"SecP384r1MLKEM1024", rule(CNSA2, nil, "PQ/T hybrid ML-KEM-1024 + P-384 [RFC10024, CSA s2]")},
  [0x0201] = {"MLKEM768", rule(NONCOMPLIANT, "medium", "PQC, but CNSA 2.0 requires ML-KEM-1024")},
  [0x0200] = {"MLKEM512", rule(NONCOMPLIANT, "medium", "PQC, but CNSA 2.0 requires ML-KEM-1024")},
  [0x11EC] = {"X25519MLKEM768", rule(NONCOMPLIANT, "medium", "PQ hybrid, but ML-KEM-768 and X25519 are not CNSA-approved")},
  [0x11EB] = {"SecP256r1MLKEM768", rule(NONCOMPLIANT, "medium", "PQ hybrid, but ML-KEM-768 and P-256 are not CNSA-approved")},
  [0x0018] = {"secp384r1", rule(CNSA1, nil, "ECDH P-384 [CNSS15-2016]")},
  [0x0019] = {"secp521r1", rule(CNSA1, nil, "ECDH P-521 (CSA s1 lists P-384/P-521 as approved curves)")},
  [0x0101] = {"ffdhe3072", rule(CNSA1, nil, "DH >= 3072 [CNSS15-2016]")},
  [0x0102] = {"ffdhe4096", rule(CNSA1, nil, "DH >= 3072 [CNSS15-2016]")},
  [0x0103] = {"ffdhe6144", rule(CNSA1, nil, "DH >= 3072 [CNSS15-2016]")},
  [0x0104] = {"ffdhe8192", rule(CNSA1, nil, "DH >= 3072 [CNSS15-2016]")},
  [0x0100] = {"ffdhe2048", rule(NONCOMPLIANT, "medium", "DH < 3072 bits")},
  [0x0017] = {"secp256r1", rule(NONCOMPLIANT, "medium", OTHER_CURVE)},
  [0x001D] = {"x25519", rule(NONCOMPLIANT, "medium", OTHER_CURVE)},
  [0x001E] = {"x448", rule(NONCOMPLIANT, "medium", OTHER_CURVE)},
  [0x001A] = {"brainpoolP256r1", rule(NONCOMPLIANT, "medium", OTHER_CURVE)},
  [0x001B] = {"brainpoolP384r1", rule(NONCOMPLIANT, "medium", OTHER_CURVE)},
  [0x001C] = {"brainpoolP512r1", rule(NONCOMPLIANT, "medium", OTHER_CURVE)},
  [0x001F] = {"brainpoolP256r1tls13", rule(NONCOMPLIANT, "medium", OTHER_CURVE)},
  [0x0020] = {"brainpoolP384r1tls13", rule(NONCOMPLIANT, "medium", OTHER_CURVE)},
  [0x0021] = {"brainpoolP512r1tls13", rule(NONCOMPLIANT, "medium", OTHER_CURVE)},
  [0x0016] = {"secp256k1", rule(NONCOMPLIANT, "medium", OTHER_CURVE)},
  [0x0015] = {"secp224r1", rule(NONCOMPLIANT, "high", "Weak curve")},
  [0x0013] = {"secp192r1", rule(NONCOMPLIANT, "high", "Weak curve")},
}
_M.TLS13_PROBE_GROUPS = {0x0202, 0x11ED, 0x11EC, 0x11EB, 0x0201, 0x0200, 0x0018, 0x0019, 0x0017, 0x001D,
                         0x001E, 0x001F, 0x0020, 0x0021, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104}
_M.TLS12_PROBE_GROUPS = {0x0018, 0x0019, 0x0017, 0x001D, 0x001E, 0x001A, 0x001B, 0x001C, 0x0016, 0x0015, 0x0013}

function _M.tls_group_name(code)
  local g = _M.TLS_GROUPS[code]
  return g and g[1] or ("0x%04x"):format(code)
end

function _M.classify_tls_group(code)
  local g = _M.TLS_GROUPS[code]
  return g and g[2] or rule(UNKNOWN, "low", "Unrecognised group codepoint")
end

function _M.classify_dh_bits(bits)
  if bits >= 3072 then return rule(CNSA1, nil, "DH >= 3072 [CNSS15-2016]") end
  if bits >= 2048 then return rule(NONCOMPLIANT, "medium", "DH < 3072 bits") end
  return rule(NONCOMPLIANT, "high", "DH < 2048 bits (deprecated/weak group)")
end

---------------------------------------------------------------------------
-- Certificates / signatures  [CSA s1, s3, s4]
---------------------------------------------------------------------------
local MLDSA = {["2.16.840.1.101.3.4.3.17"] = "ML-DSA-44", ["2.16.840.1.101.3.4.3.18"] = "ML-DSA-65",
               ["2.16.840.1.101.3.4.3.19"] = "ML-DSA-87"}
local SLHDSA_PREFIX = "2.16.840.1.101.3.4.3."
local SIG_ALGS = {
  ["1.2.840.113549.1.1.2"] = {"md2WithRSAEncryption", "rsa", "md2"},
  ["1.2.840.113549.1.1.4"] = {"md5WithRSAEncryption", "rsa", "md5"},
  ["1.2.840.113549.1.1.5"] = {"sha1WithRSAEncryption", "rsa", "sha1"},
  ["1.2.840.113549.1.1.14"] = {"sha224WithRSAEncryption", "rsa", "sha224"},
  ["1.2.840.113549.1.1.11"] = {"sha256WithRSAEncryption", "rsa", "sha256"},
  ["1.2.840.113549.1.1.12"] = {"sha384WithRSAEncryption", "rsa", "sha384"},
  ["1.2.840.113549.1.1.13"] = {"sha512WithRSAEncryption", "rsa", "sha512"},
  ["1.2.840.113549.1.1.10"] = {"RSASSA-PSS", "rsa", nil},
  ["1.2.840.10045.4.1"] = {"ecdsa-with-SHA1", "ecdsa", "sha1"},
  ["1.2.840.10045.4.3.1"] = {"ecdsa-with-SHA224", "ecdsa", "sha224"},
  ["1.2.840.10045.4.3.2"] = {"ecdsa-with-SHA256", "ecdsa", "sha256"},
  ["1.2.840.10045.4.3.3"] = {"ecdsa-with-SHA384", "ecdsa", "sha384"},
  ["1.2.840.10045.4.3.4"] = {"ecdsa-with-SHA512", "ecdsa", "sha512"},
  ["1.2.840.10040.4.3"] = {"dsa-with-SHA1", "dsa", "sha1"},
  ["2.16.840.1.101.3.4.3.1"] = {"dsa-with-SHA224", "dsa", "sha224"},
  ["2.16.840.1.101.3.4.3.2"] = {"dsa-with-SHA256", "dsa", "sha256"},
  ["2.16.840.1.101.3.4.3.9"] = {"ecdsa-with-SHA3-224", "ecdsa", "sha3-224"},
  ["2.16.840.1.101.3.4.3.10"] = {"ecdsa-with-SHA3-256", "ecdsa", "sha3-256"},
  ["2.16.840.1.101.3.4.3.11"] = {"ecdsa-with-SHA3-384", "ecdsa", "sha3-384"},
  ["2.16.840.1.101.3.4.3.12"] = {"ecdsa-with-SHA3-512", "ecdsa", "sha3-512"},
  ["2.16.840.1.101.3.4.3.13"] = {"rsa-with-SHA3-224", "rsa", "sha3-224"},
  ["2.16.840.1.101.3.4.3.14"] = {"rsa-with-SHA3-256", "rsa", "sha3-256"},
  ["2.16.840.1.101.3.4.3.15"] = {"rsa-with-SHA3-384", "rsa", "sha3-384"},
  ["2.16.840.1.101.3.4.3.16"] = {"rsa-with-SHA3-512", "rsa", "sha3-512"},
  ["1.3.101.112"] = {"Ed25519", "eddsa", nil},
  ["1.3.101.113"] = {"Ed448", "eddsa", nil},
}
local HASH_OIDS = {["1.3.14.3.2.26"] = "sha1", ["2.16.840.1.101.3.4.2.4"] = "sha224",
                   ["2.16.840.1.101.3.4.2.1"] = "sha256", ["2.16.840.1.101.3.4.2.2"] = "sha384",
                   ["2.16.840.1.101.3.4.2.3"] = "sha512"}
local KEY_ALGS = {
  ["1.2.840.113549.1.1.1"] = "rsa", ["1.2.840.113549.1.1.10"] = "rsa-pss", ["1.2.840.10045.2.1"] = "ec",
  ["1.2.840.10040.4.1"] = "dsa", ["1.3.101.112"] = "ed25519", ["1.3.101.113"] = "ed448",
  ["1.3.101.110"] = "x25519", ["1.3.101.111"] = "x448",
  ["2.16.840.1.101.3.4.4.1"] = "ml-kem-512", ["2.16.840.1.101.3.4.4.2"] = "ml-kem-768",
  ["2.16.840.1.101.3.4.4.3"] = "ml-kem-1024",
}
local CURVES = {
  ["1.2.840.10045.3.1.7"] = "P-256", ["1.3.132.0.34"] = "P-384", ["1.3.132.0.35"] = "P-521",
  ["1.3.132.0.33"] = "P-224", ["1.2.840.10045.3.1.1"] = "P-192", ["1.3.132.0.10"] = "secp256k1",
  ["1.3.36.3.3.2.8.1.1.7"] = "brainpoolP256r1", ["1.3.36.3.3.2.8.1.1.11"] = "brainpoolP384r1",
  ["1.3.36.3.3.2.8.1.1.13"] = "brainpoolP512r1",
}
local CURVE_BITS = {["P-256"] = 256, ["P-384"] = 384, ["P-521"] = 521, ["P-224"] = 224, ["P-192"] = 192}

function _M.classify_cert_key(alg, bits, curve, is_root)
  if alg == "ML-DSA-87" then return rule(CNSA2, nil, "ML-DSA-87 [CNSS15-2025]") end
  if alg == "ML-DSA-44" or alg == "ML-DSA-65" then return rule(NONCOMPLIANT, "medium", "CNSA 2.0 requires ML-DSA-87") end
  if alg == "slh-dsa" then return rule(NONCOMPLIANT, "medium", "SLH-DSA is not in CNSA 2.0") end
  if alg == "rsa" or alg == "rsa-pss" then
    if not bits then return rule(UNKNOWN, "low", "RSA key size unknown") end
    if bits >= 3072 then return rule(CNSA1, nil, ("RSA-%d (>= 3072) [CNSS15-2016]"):format(bits)) end
    if bits >= 2048 then
      local note = ("RSA-%d < 3072"):format(bits)
      if is_root then note = note .. "; CSA s3 fn3 allows 2K roots only for specific legacy support" end
      return rule(NONCOMPLIANT, "medium", note)
    end
    return rule(NONCOMPLIANT, "high", ("RSA-%d is cryptographically weak"):format(bits))
  end
  if alg == "ec" then
    if curve == "P-384" or curve == "P-521" then
      if is_root and curve == "P-521" then
        return rule(CNSA1, nil, "P-521 root (CSA s3 names RSA 3K or P-384 as root base size)")
      end
      return rule(CNSA1, nil, ("ECDSA %s [CNSS15-2016, CSA s1]"):format(curve))
    end
    return rule(NONCOMPLIANT, (curve == "P-192" or curve == "P-224") and "high" or "medium",
      ("ECDSA curve %s is not P-384/P-521 [CSA s1]"):format(curve or "unknown"))
  end
  if alg == "dsa" then return rule(NONCOMPLIANT, "high", "DSA is not approved [CSA s1]") end
  if alg == "ed25519" or alg == "ed448" then return rule(NONCOMPLIANT, "medium", "EdDSA is not approved [CSA s1]") end
  return rule(UNKNOWN, "low", "Unrecognised key algorithm " .. tostring(alg))
end

function _M.classify_cert_sig(name, family, hash)
  if name == "ML-DSA-87" then return rule(CNSA2, nil, "ML-DSA-87 [CNSS15-2025]") end
  if name == "ML-DSA-44" or name == "ML-DSA-65" then return rule(NONCOMPLIANT, "medium", "CNSA 2.0 requires ML-DSA-87") end
  if family == "slh-dsa" then return rule(NONCOMPLIANT, "medium", "SLH-DSA is not in CNSA 2.0") end
  if family == "eddsa" then return rule(NONCOMPLIANT, "medium", "EdDSA is not approved [CSA s1]") end
  if family == "dsa" then return rule(NONCOMPLIANT, "high", "DSA is not approved [CSA s1]") end
  if hash == "md2" or hash == "md5" or hash == "sha1" then
    return rule(NONCOMPLIANT, "high", hash:upper() .. " signatures are broken")
  end
  if hash == "sha384" or hash == "sha512" then return rule(CNSA1, nil, name .. " [CNSS15-2016]") end
  if hash and hash:match("^sha3") then
    return rule(NONCOMPLIANT, "medium", "SHA-3 allowed only for internal hardware integrity [CNSS15-2025]")
  end
  if hash == "sha224" or hash == "sha256" then
    return rule(NONCOMPLIANT, "medium", hash:upper() .. " < SHA-384 required by CNSA")
  end
  return rule(UNKNOWN, "low", "Unrecognised signature algorithm " .. tostring(name))
end

---------------------------------------------------------------------------
-- Minimal DER / X.509 parser
---------------------------------------------------------------------------
local function tlv(d, pos)
  local tag, len = d:byte(pos), d:byte(pos + 1)
  if not len then error("truncated TLV") end
  pos = pos + 2
  if len >= 0x80 then
    local n = len & 0x7F
    if n == 0 or n > 4 then error("bad length") end
    len = 0
    for i = 0, n - 1 do len = (len << 8) | d:byte(pos + i) end
    pos = pos + n
  end
  if pos + len - 1 > #d then error("truncated value") end
  return tag, pos, pos + len - 1 -- value spans [s, e]
end

local function kids(d, s, e)
  local out, pos = {}, s
  while pos <= e do
    local tag, vs, ve = tlv(d, pos)
    out[#out + 1] = {tag, vs, ve}
    pos = ve + 1
  end
  return out
end

local function oid(d, s, e)
  if e < s then return "" end
  local first = d:byte(s)
  local a = math.min(first // 40, 2)
  local parts, val = {a, first - 40 * a}, 0
  for i = s + 1, e do
    local b = d:byte(i)
    val = (val << 7) | (b & 0x7F)
    if b & 0x80 == 0 then parts[#parts + 1] = val; val = 0 end
  end
  return table.concat(parts, ".")
end

local function int_bits(d, s, e)
  while s <= e and d:byte(s) == 0 do s = s + 1 end
  if s > e then return 0 end
  local b, n = d:byte(s), 0
  while b > 0 do n = n + 1; b = b >> 1 end
  return (e - s) * 8 + n
end
_M.int_bits = function(str) return int_bits(str, 1, #str) end

local DN_NAMES = {["2.5.4.3"] = "CN", ["2.5.4.10"] = "O", ["2.5.4.11"] = "OU", ["2.5.4.6"] = "C",
                  ["2.5.4.7"] = "L", ["2.5.4.8"] = "ST", ["2.5.4.5"] = "serialNumber", ["2.5.4.12"] = "title",
                  ["2.5.4.97"] = "organizationIdentifier", ["1.2.840.113549.1.9.1"] = "emailAddress",
                  ["0.9.2342.19200300.100.1.25"] = "DC", ["0.9.2342.19200300.100.1.1"] = "UID"}

-- Decode a DirectoryString to printable text (control bytes replaced so output stays valid XML)
local function dstring(d, tag, s, e)
  local raw = d:sub(s, e)
  if tag == 0x1E then -- BMPString (UTF-16BE): keep the BMP's ASCII range, mark the rest
    local out = {}
    for i = 1, #raw - 1, 2 do
      local hi, lo = raw:byte(i, i + 1)
      out[#out + 1] = (hi == 0 and lo >= 0x20 and lo < 0x7F) and string.char(lo) or "?"
    end
    raw = table.concat(out)
  end
  return (raw:gsub("[%z\1-\31\127]", "?"))
end

-- Returns the distinguished name as "C=US, O=Example, CN=host" (encoded order) and its CN
local function dn_of(d, s, e)
  local parts, cn = {}, nil
  for _, rdn in ipairs(kids(d, s, e)) do
    for _, atv in ipairs(kids(d, rdn[2], rdn[3])) do
      local kv = kids(d, atv[2], atv[3])
      if #kv >= 2 then
        local o = oid(d, kv[1][2], kv[1][3])
        local val = dstring(d, kv[2][1], kv[2][2], kv[2][3])
        parts[#parts + 1] = (DN_NAMES[o] or o) .. "=" .. val:gsub(",", "\\,")
        if o == "2.5.4.3" then cn = val end
      end
    end
  end
  return table.concat(parts, ", "), cn
end

local function hex(str) return (str:gsub(".", function(ch) return ("%02X"):format(ch:byte()) end)) end

-- X.509 v3 extensions we report: basicConstraints, subjectAltName, subject/authority key identifiers
local function parse_extensions(d, s, e, c)
  local _, ss, se = tlv(d, s) -- [3] EXPLICIT -> SEQUENCE OF Extension
  for _, ext in ipairs(kids(d, ss, se)) do
    local f = kids(d, ext[2], ext[3])
    local id = oid(d, f[1][2], f[1][3])
    local val = f[#f] -- extnValue OCTET STRING (critical flag, if present, sits between)
    local vs, ve = val[2], val[3]
    if id == "2.5.29.19" then -- basicConstraints
      c.is_ca = false
      local _, bs, be = tlv(d, vs)
      for _, k in ipairs(kids(d, bs, be)) do
        if k[1] == 0x01 then c.is_ca = d:byte(k[2]) ~= 0 end
      end
    elseif id == "2.5.29.17" then -- subjectAltName
      local names = {}
      local _, ns, ne = tlv(d, vs)
      for _, g in ipairs(kids(d, ns, ne)) do
        local v = d:sub(g[2], g[3])
        if g[1] == 0x82 then names[#names + 1] = "DNS:" .. dstring(d, 0x16, g[2], g[3])
        elseif g[1] == 0x87 and #v == 4 then names[#names + 1] = "IP:" .. table.concat({v:byte(1, 4)}, ".")
        elseif g[1] == 0x87 then names[#names + 1] = "IP:" .. hex(v)
        elseif g[1] == 0x81 then names[#names + 1] = "email:" .. dstring(d, 0x16, g[2], g[3])
        elseif g[1] == 0x86 then names[#names + 1] = "URI:" .. dstring(d, 0x16, g[2], g[3]) end
      end
      c.san = table.concat(names, ", ")
    elseif id == "2.5.29.14" then -- subjectKeyIdentifier
      local _, ks, ke = tlv(d, vs)
      c.ski = hex(d:sub(ks, ke))
    elseif id == "2.5.29.35" then -- authorityKeyIdentifier
      local _, as, ae = tlv(d, vs)
      for _, k in ipairs(kids(d, as, ae)) do
        if k[1] == 0x80 then c.aki = hex(d:sub(k[2], k[3])) end
      end
    end
  end
end

local function sha256(der)
  local ok, openssl = pcall(require, "openssl")
  if ok and openssl and openssl.digest then
    local dok, digest = pcall(openssl.digest, "sha256", der)
    if dok and digest then return hex(digest) end
  end
  return nil
end

local function time_of(d, t)
  local s = d:sub(t[2], t[3])
  if t[1] == 0x17 then
    local yy = tonumber(s:sub(1, 2))
    s = ((yy and yy >= 50) and "19" or "20") .. s
  end
  return ("%s-%s-%s"):format(s:sub(1, 4), s:sub(5, 6), s:sub(7, 8))
end

function _M.parse_certificate(der)
  local _, cs, ce = tlv(der, 1)
  local cert = kids(der, cs, ce)
  local tbs = kids(der, cert[1][2], cert[1][3])
  local i = (tbs[1][1] == 0xA0) and 4 or 3 -- skip version, serial, inner sig alg
  local serial = tbs[i - 2]
  local issuer, validity, subject, spki = tbs[i], tbs[i + 1], tbs[i + 2], tbs[i + 3]
  local v = kids(der, validity[2], validity[3])
  local spk = kids(der, spki[2], spki[3])
  local alg = kids(der, spk[1][2], spk[1][3])
  local key_oid = oid(der, alg[1][2], alg[1][3])

  local c = {
    self_issued = der:sub(subject[2], subject[3]) == der:sub(issuer[2], issuer[3]),
    not_before = time_of(der, v[1]),
    not_after = time_of(der, v[2]),
    serial = hex((der:sub(serial[2], serial[3]):gsub("^%z+(.)", "%1"))),
    sha256 = sha256(der),
  }
  c.subject, c.subject_cn = dn_of(der, subject[2], subject[3])
  c.issuer, c.issuer_cn = dn_of(der, issuer[2], issuer[3])
  for j = i + 4, #tbs do
    if tbs[j][1] == 0xA3 then
      local ok = pcall(parse_extensions, der, tbs[j][2], tbs[j][3], c)
      if not ok then c.extensions_error = true end
    end
  end
  c.key_alg = KEY_ALGS[key_oid]
  if MLDSA[key_oid] then
    c.key_alg = MLDSA[key_oid]
  elseif not c.key_alg and key_oid:sub(1, #SLHDSA_PREFIX) == SLHDSA_PREFIX then
    c.key_alg = "slh-dsa"
  elseif c.key_alg == "rsa" or c.key_alg == "rsa-pss" then
    local bs = der:sub(spk[2][2] + 1, spk[2][3]) -- skip unused-bits byte
    local _, ss, se = tlv(bs, 1)
    local n = kids(bs, ss, se)[1]
    c.key_bits = int_bits(bs, n[2], n[3])
  elseif c.key_alg == "ec" and alg[2] and alg[2][1] == 0x06 then
    local coid = oid(der, alg[2][2], alg[2][3])
    c.curve = CURVES[coid] or coid
    c.key_bits = CURVE_BITS[c.curve]
  elseif c.key_alg == "dsa" and alg[2] and alg[2][1] == 0x30 then
    local p = kids(der, alg[2][2], alg[2][3])[1]
    c.key_bits = int_bits(der, p[2], p[3])
  elseif not c.key_alg then
    c.key_alg = key_oid
  end

  local salg = kids(der, cert[2][2], cert[2][3])
  local sig_oid = oid(der, salg[1][2], salg[1][3])
  if MLDSA[sig_oid] then
    c.sig_alg, c.sig_family = MLDSA[sig_oid], "ml-dsa"
  elseif SIG_ALGS[sig_oid] then
    c.sig_alg, c.sig_family, c.sig_hash = table.unpack(SIG_ALGS[sig_oid])
  elseif sig_oid:sub(1, #SLHDSA_PREFIX) == SLHDSA_PREFIX then
    c.sig_alg, c.sig_family = "SLH-DSA(" .. sig_oid .. ")", "slh-dsa"
  else
    c.sig_alg, c.sig_family = sig_oid, "unknown"
  end
  if c.sig_alg == "RSASSA-PSS" then
    c.sig_hash = "sha1" -- RFC 4055 default
    if salg[2] and salg[2][1] == 0x30 then
      for _, k in ipairs(kids(der, salg[2][2], salg[2][3])) do
        if k[1] == 0xA0 then
          local _, hs, he = tlv(der, k[2])
          local h = kids(der, hs, he)[1]
          local hoid = oid(der, h[2], h[3])
          c.sig_hash = HASH_OIDS[hoid] or hoid
        end
      end
    end
    c.sig_alg = "RSASSA-PSS-" .. c.sig_hash:upper()
  end
  return c
end

---------------------------------------------------------------------------
-- SSH  [RFC9212]
---------------------------------------------------------------------------
function _M.classify_ssh_kex(name)
  local n = name:lower()
  if n:find("mlkem1024", 1, true) and (n:find("nistp384", 1, true) or n:find("nistp521", 1, true) or n:match("^mlkem1024%-")) then
    return rule(CNSA2, nil, "ML-KEM-1024 based key exchange (verify name against vendor docs)")
  end
  if n:find("mlkem", 1, true) or n:find("sntrup", 1, true) then
    return rule(NONCOMPLIANT, "medium", "PQ/hybrid kex, but not ML-KEM-1024 (+P-384) as CNSA 2.0 requires")
  end
  if n == "ecdh-sha2-nistp384" or n == "ecdh-sha2-nistp521" then
    return rule(CNSA1, nil, "ECDH P-384/P-521 [RFC9212, CSA s1]")
  end
  if n:match("^diffie%-hellman%-group1[5678]%-sha512$") then
    return rule(CNSA1, nil, "DH >= 3072 with SHA-512 [RFC9212]")
  end
  if n == "diffie-hellman-group1-sha1" or n == "diffie-hellman-group14-sha1" or n == "diffie-hellman-group-exchange-sha1" then
    return rule(NONCOMPLIANT, "high", "SHA-1 and/or weak DH group")
  end
  if n:match("^curve25519") or n:match("^curve448") then return rule(NONCOMPLIANT, "medium", OTHER_CURVE) end
  if n:match("^diffie%-hellman%-group%-exchange") then
    return rule(NONCOMPLIANT, "medium", "Negotiated DH group size unbounded; SHA-256 < SHA-384")
  end
  return rule(NONCOMPLIANT, "medium", "Not in RFC 9212 CNSA profile")
end

function _M.classify_ssh_hostkey_alg(name)
  local n = name:lower():gsub("%-cert%-v01@openssh%.com$", "")
  if n:find("mldsa87", 1, true) or n:find("mldsa-87", 1, true) or n:find("ml-dsa-87", 1, true) then
    return rule(CNSA2, nil, "ML-DSA-87 host key (verify name against vendor docs)")
  end
  if n:find("mldsa", 1, true) or n:find("ml-dsa", 1, true) then return rule(NONCOMPLIANT, "medium", "CNSA 2.0 requires ML-DSA-87") end
  if n == "ecdsa-sha2-nistp384" or n == "ecdsa-sha2-nistp521" then return rule(CNSA1, nil, "ECDSA P-384/P-521 [RFC9212, CSA s1]") end
  if n == "rsa-sha2-512" then return rule(CNSA1, nil, "RSA/SHA-512; key must be >= 3072 bits [RFC9212]") end
  if n == "ssh-dss" then return rule(NONCOMPLIANT, "high", "DSA is not approved [CSA s1]") end
  if n == "ssh-rsa" then return rule(NONCOMPLIANT, "high", "RSA with SHA-1 signatures") end
  if n:find("ed25519", 1, true) or n:find("ed448", 1, true) then return rule(NONCOMPLIANT, "medium", "EdDSA is not approved [CSA s1]") end
  return rule(NONCOMPLIANT, "medium", "Not in RFC 9212 CNSA profile")
end

function _M.classify_ssh_cipher(name)
  local n = name:lower()
  if n == "aes256-gcm@openssh.com" or n == "aead_aes_256_gcm" then return rule(CNSA2, nil, "AES-256-GCM [RFC9212, CNSS15-2025]") end
  if n:match("^aes256%-") then return rule(NONCOMPLIANT, "low", "AES-256 but not GCM; RFC 9212 allows AES-256-GCM only") end
  for _, w in ipairs({"3des", "arcfour", "blowfish", "cast128"}) do
    if n:find(w, 1, true) then return rule(NONCOMPLIANT, "high", "Broken or obsolete cipher") end
  end
  if n == "none" then return rule(NONCOMPLIANT, "high", "No encryption") end
  return rule(NONCOMPLIANT, "medium", "CNSA requires AES-256")
end

function _M.classify_ssh_mac(name)
  local n = name:lower()
  if n:match("^hmac%-sha2%-512") or n:match("^hmac%-sha2%-384") then return rule(CNSA2, nil, "SHA-384/512 based MAC") end
  if n:find("md5", 1, true) or n:match("^hmac%-sha1") or n:find("ripemd", 1, true) or n == "none" then
    return rule(NONCOMPLIANT, "high", "Broken or obsolete MAC")
  end
  return rule(NONCOMPLIANT, "low", "MAC weaker than SHA-384 (unused with AES-GCM, but still offered)")
end

function _M.classify_ssh_hostkey(key_type, bits)
  local t = (key_type or ""):lower()
  if t:find("rsa", 1, true) then return _M.classify_cert_key("rsa", bits) end
  if t:find("nistp384", 1, true) then return _M.classify_cert_key("ec", nil, "P-384") end
  if t:find("nistp521", 1, true) then return _M.classify_cert_key("ec", nil, "P-521") end
  if t:find("nistp256", 1, true) then return _M.classify_cert_key("ec", nil, "P-256") end
  if t:find("dss", 1, true) then return _M.classify_cert_key("dsa") end
  if t:find("ed25519", 1, true) then return _M.classify_cert_key("ed25519") end
  return _M.classify_ssh_hostkey_alg(t)
end

---------------------------------------------------------------------------
-- IKEv2  [RFC9206; CSA s2 names IKE groups 22-24 as deprecated]
---------------------------------------------------------------------------
_M.IKE_GROUPS = {
  [1] = {"modp768", rule(NONCOMPLIANT, "high", "Weak MODP group")},
  [2] = {"modp1024", rule(NONCOMPLIANT, "high", "Weak MODP group")},
  [5] = {"modp1536", rule(NONCOMPLIANT, "high", "Weak MODP group")},
  [14] = {"modp2048", rule(NONCOMPLIANT, "medium", "DH < 3072 bits")},
  [15] = {"modp3072", rule(CNSA1, nil, "DH >= 3072 [RFC9206]")},
  [16] = {"modp4096", rule(CNSA1, nil, "DH >= 3072 [RFC9206]")},
  [17] = {"modp6144", rule(CNSA1, nil, "DH >= 3072")},
  [18] = {"modp8192", rule(CNSA1, nil, "DH >= 3072")},
  [19] = {"ecp256", rule(NONCOMPLIANT, "medium", OTHER_CURVE)},
  [20] = {"ecp384", rule(CNSA1, nil, "ECDH P-384 [RFC9206]")},
  [21] = {"ecp521", rule(CNSA1, nil, "ECDH P-521 [CSA s1]")},
  [22] = {"modp1024s160", rule(NONCOMPLIANT, "high", "Deprecated DH group 22 [CSA s2]")},
  [23] = {"modp2048s224", rule(NONCOMPLIANT, "high", "Deprecated DH group 23 [CSA s2]")},
  [24] = {"modp2048s256", rule(NONCOMPLIANT, "high", "Deprecated DH group 24 [CSA s2]")},
  [25] = {"ecp192", rule(NONCOMPLIANT, "high", "Weak curve")},
  [26] = {"ecp224", rule(NONCOMPLIANT, "high", "Weak curve")},
  [27] = {"brainpoolP224r1", rule(NONCOMPLIANT, "high", "Weak curve")},
  [28] = {"brainpoolP256r1", rule(NONCOMPLIANT, "medium", OTHER_CURVE)},
  [29] = {"brainpoolP384r1", rule(NONCOMPLIANT, "medium", OTHER_CURVE)},
  [30] = {"brainpoolP512r1", rule(NONCOMPLIANT, "medium", OTHER_CURVE)},
  [31] = {"curve25519", rule(NONCOMPLIANT, "medium", OTHER_CURVE)},
  [32] = {"curve448", rule(NONCOMPLIANT, "medium", OTHER_CURVE)},
  [35] = {"ml-kem-512", rule(NONCOMPLIANT, "medium", "CNSA 2.0 requires ML-KEM-1024")},
  [36] = {"ml-kem-768", rule(NONCOMPLIANT, "medium", "CNSA 2.0 requires ML-KEM-1024")},
  [37] = {"ml-kem-1024", rule(CNSA2, nil, "ML-KEM-1024 as additional key exchange (RFC 9370) [CNSS15-2025]")},
}
_M.IKE_PROBE_GROUPS = {20, 21, 15, 16, 17, 18, 14, 19, 31, 32, 28, 29, 30, 22, 23, 24, 5, 2, 1, 25, 26}
-- {transform id, key length}
_M.IKE_ENCR = {
  {20, 256, "AES-GCM-16-256", rule(CNSA1, nil, "AES-256-GCM [RFC9206]"), aead = true},
  {20, 128, "AES-GCM-16-128", rule(NONCOMPLIANT, "medium", "CNSA requires AES-256"), aead = true},
  {28, nil, "CHACHA20-POLY1305", rule(NONCOMPLIANT, "medium", "CNSA requires AES-256"), aead = true},
  {12, 256, "AES-CBC-256", rule(CNSA1, nil, "AES-256-CBC with SHA-384 integrity [RFC9206]")},
  {12, 128, "AES-CBC-128", rule(NONCOMPLIANT, "medium", "CNSA requires AES-256")},
  {3, nil, "3DES", rule(NONCOMPLIANT, "high", "Obsolete cipher")},
}
_M.IKE_PRF = {
  {7, "PRF_HMAC_SHA2_512", rule(CNSA1, nil, "SHA-512")},
  {6, "PRF_HMAC_SHA2_384", rule(CNSA1, nil, "SHA-384 [RFC9206]")},
  {5, "PRF_HMAC_SHA2_256", rule(NONCOMPLIANT, "medium", "SHA-256 < SHA-384")},
  {2, "PRF_HMAC_SHA1", rule(NONCOMPLIANT, "high", "SHA-1")},
  {1, "PRF_HMAC_MD5", rule(NONCOMPLIANT, "high", "MD5")},
}
_M.IKE_INTEG = {
  {14, "AUTH_HMAC_SHA2_512_256", rule(CNSA1, nil, "SHA-512")},
  {13, "AUTH_HMAC_SHA2_384_192", rule(CNSA1, nil, "SHA-384 [RFC9206]")},
  {12, "AUTH_HMAC_SHA2_256_128", rule(NONCOMPLIANT, "medium", "SHA-256 < SHA-384")},
  {2, "AUTH_HMAC_SHA1_96", rule(NONCOMPLIANT, "high", "SHA-1")},
  {1, "AUTH_HMAC_MD5_96", rule(NONCOMPLIANT, "high", "MD5")},
}

function _M.ike_group_name(g)
  local e = _M.IKE_GROUPS[g]
  return e and e[1] or ("group" .. g)
end

function _M.classify_ike_group(g)
  local e = _M.IKE_GROUPS[g]
  return e and e[2] or rule(UNKNOWN, "low", "Unrecognised IKE group")
end

---------------------------------------------------------------------------
-- Findings and output
---------------------------------------------------------------------------
local Findings = {}
Findings.__index = Findings

function _M.new_findings()
  return setmetatable({list = {}}, Findings)
end

function Findings:add(category, item, r, extra)
  local note = r.note
  if extra and extra ~= "" then note = (note ~= "" and (note .. "; ") or "") .. extra end
  self.list[#self.list + 1] = {category = category, item = tostring(item), status = r.status,
                               severity = r.severity, note = note}
end

function Findings:info(category, item, note, status, severity)
  self:add(category, item, {status = status or INFO, severity = severity or "info", note = note})
end

function Findings:summary()
  local counts, wstatus, wsev, pqc, anykex = {}, nil, "info", false, false
  for _, f in ipairs(self.list) do
    if f.status ~= INFO then
      counts[f.status] = (counts[f.status] or 0) + 1
      if not wstatus or STATUS_RANK[f.status] > STATUS_RANK[wstatus] then wstatus = f.status end
      if f.status ~= CNSA2 and SEVERITY_RANK[f.severity] > SEVERITY_RANK[wsev] then wsev = f.severity end
    end
    if f.category:match("^key%-exchange") then
      anykex = true
      if f.status == CNSA2 then pqc = true end
    end
  end
  local overall = ({CNSA2 = "CNSA 2.0", CNSA1 = "CNSA 1.0 (interim)", NONCOMPLIANT = "NON-COMPLIANT",
                    UNKNOWN = "REVIEW"})[wstatus or ""] or "NO DATA"
  return {overall = overall, pqc_kex = pqc and "yes" or (anykex and "no" or "n/a"), max_severity = wsev,
          noncompliant = counts.NONCOMPLIANT or 0, cnsa1 = counts.CNSA1 or 0, cnsa2 = counts.CNSA2 or 0}
end

function Findings:sorted()
  local l = {}
  for i, f in ipairs(self.list) do l[i] = f end
  table.sort(l, function(a, b)
    if STATUS_RANK[a.status] ~= STATUS_RANK[b.status] then return STATUS_RANK[a.status] > STATUS_RANK[b.status] end
    if SEVERITY_RANK[a.severity] ~= SEVERITY_RANK[b.severity] then return SEVERITY_RANK[a.severity] > SEVERITY_RANK[b.severity] end
    if a.category ~= b.category then return a.category < b.category end
    return a.item < b.item
  end)
  return l
end

local LABEL = {CNSA2 = "CNSA2", CNSA1 = "CNSA1", NONCOMPLIANT = "FAIL", UNKNOWN = "REVIEW", INFO = "INFO"}

--- Build (structured output table, human-readable string) for an NSE action return.
--- extra: additional keys for the structured output (key order preserved if it is an output_table).
--- extra_lines: additional human-readable lines appended after the findings.
function Findings:output(extra, extra_lines)
  local s = self:summary()
  local sorted = self:sorted()
  local out = stdnse.output_table()
  out.summary = s
  out.findings = sorted
  if extra then for k, v in pairs(extra) do out[k] = v end end

  local lines = {("overall: %s | PQC key exchange: %s | max severity: %s | non-compliant items: %d"):format(
    s.overall, s.pqc_kex, s.max_severity, s.noncompliant)}
  for _, f in ipairs(sorted) do
    if f.status ~= INFO or nmap.verbosity() > 0 then
      local sev = (f.status == NONCOMPLIANT or f.status == CNSA1 or f.status == UNKNOWN) and ("/" .. f.severity) or ""
      local line = ("[%s%s] %s: %s"):format(LABEL[f.status], sev, f.category, f.item)
      if nmap.verbosity() > 0 and f.note ~= "" then line = line .. " - " .. f.note end
      lines[#lines + 1] = line
    end
  end
  for _, l in ipairs(extra_lines or {}) do lines[#lines + 1] = l end
  return out, "\n  " .. table.concat(lines, "\n  ")
end

return _M
