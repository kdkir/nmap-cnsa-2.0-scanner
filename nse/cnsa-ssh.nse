-- SPDX-License-Identifier: MIT
-- Copyright (c) 2026 kdkir. See the LICENSE file in the repository root.
local nmap = require "nmap"
local shortport = require "shortport"
local ssh2 = require "ssh2"
local stdnse = require "stdnse"
local stringaux = require "stringaux"

description = [[
Grades an SSH server's key exchange, host key, cipher and MAC algorithms against NSA CNSA 2.0 /
CNSA 1.0 (RFC 9212) and the NSA CSA "Immediate Actions to Push Toward Post-Quantum" (Dec 2026).
Host key sizes are fetched for RSA/DSA/ECDSA/Ed25519 keys where Nmap's SSH library can do so.
]]

---
-- @usage
-- nmap -sV -p 22 --script ./nse/cnsa-ssh.nse <target>
--
-- @output
-- 22/tcp open  ssh
-- | cnsa-ssh:
-- |   overall: NON-COMPLIANT | PQC key exchange: no | max severity: high | non-compliant items: 14
-- |   [FAIL/high] mac: hmac-sha1
-- |   [FAIL/medium] key-exchange: No ML-KEM-1024 key exchange
-- |_  [CNSA1/low] key-exchange: ecdh-sha2-nistp384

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

portrule = shortport.ssh

-- Signalling pseudo-algorithms, not real key exchange methods (OpenSSH ext-info / strict-kex, Dropbear kexguess2)
local PSEUDO = {"^ext%-info%-", "^kex%-strict%-", "^kexguess2@matt%.ucc%.asn%.au$"}
-- server host key algorithm -> key type ssh2.fetch_host_key understands
local FETCHABLE = {["ssh-rsa"] = "ssh-rsa", ["rsa-sha2-256"] = "ssh-rsa", ["rsa-sha2-512"] = "ssh-rsa",
                   ["ssh-dss"] = "ssh-dss", ["ecdsa-sha2-nistp256"] = "ecdsa-sha2-nistp256",
                   ["ecdsa-sha2-nistp384"] = "ecdsa-sha2-nistp384", ["ecdsa-sha2-nistp521"] = "ecdsa-sha2-nistp521",
                   ["ssh-ed25519"] = "ssh-ed25519"}

local function kexinit(host, port)
  local sock = nmap.new_socket()
  sock:set_timeout(8000)
  if not sock:connect(host, port) then return nil end
  if not sock:send("SSH-2.0-Nmap_CNSA_Scan\r\n") or not sock:receive_buf("\r?\n", false) then
    sock:close(); return nil
  end
  local ssh = ssh2.transport
  if not sock:send(ssh.build(ssh.kex_init())) then sock:close(); return nil end
  local status, response = ssh.receive_packet(sock)
  sock:close()
  if not status then return nil end
  local parsed = ssh.parse_kex_init(ssh.payload(response))
  local function list(k) local v = parsed[k] or ""; return #v > 0 and stringaux.strsplit(",", v) or {} end
  local function merged(a, b)
    local out, seen = {}, {}
    for _, l in ipairs({list(a), list(b)}) do
      for _, x in ipairs(l) do if not seen[x] then seen[x] = true; out[#out + 1] = x end end
    end
    return out
  end
  return {
    kex = list("kex_algorithms"),
    hostkey_algs = list("server_host_key_algorithms"),
    ciphers = merged("encryption_algorithms_client_to_server", "encryption_algorithms_server_to_client"),
    macs = merged("mac_algorithms_client_to_server", "mac_algorithms_server_to_client"),
  }
end

local function is_pseudo(name)
  for _, p in ipairs(PSEUDO) do if name:match(p) then return true end end
  return false
end

action = function(host, port)
  local algs = kexinit(host, port)
  if not algs then return nil end
  local F = cnsa.new_findings()

  local cnsa2_kex = false
  for _, k in ipairs(algs.kex) do
    if not is_pseudo(k) then
      local r = cnsa.classify_ssh_kex(k)
      cnsa2_kex = cnsa2_kex or r.status == cnsa.CNSA2
      F:add("key-exchange", k, r)
    end
  end
  if not cnsa2_kex then
    F:info("key-exchange", "No ML-KEM-1024 key exchange",
      "No CNSA 2.0 key exchange offered; update/upgrade to enable PQC [CSA s5]", cnsa.NONCOMPLIANT, "medium")
  end
  for _, k in ipairs(algs.hostkey_algs) do F:add("host-key-algorithm", k, cnsa.classify_ssh_hostkey_alg(k)) end
  for _, k in ipairs(algs.ciphers) do F:add("cipher", k, cnsa.classify_ssh_cipher(k)) end
  for _, k in ipairs(algs.macs) do F:add("mac", k, cnsa.classify_ssh_mac(k)) end

  -- Host key sizes (Nmap's fetch uses classic DH kex; CNSA-hardened servers may refuse it)
  local fetched = {}
  for _, alg in ipairs(algs.hostkey_algs) do
    local ktype = FETCHABLE[alg:gsub("%-cert%-v01@openssh%.com$", "")]
    if ktype and not fetched[ktype] then
      fetched[ktype] = true
      local ok, key = pcall(ssh2.fetch_host_key, host, port, ktype)
      if ok and key and key.bits then
        local bits = tonumber(key.bits)
        F:add("host-key", ("%s (%d bits)"):format(ktype, bits), cnsa.classify_ssh_hostkey(ktype, bits))
      else
        F:info("host-key", ktype, "Key size not retrievable with Nmap's SSH library (server refused its "
          .. "key exchange); grade from host-key-algorithm only", nil, "low")
      end
    end
  end

  return F:output()
end
