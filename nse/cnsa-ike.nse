-- SPDX-License-Identifier: MIT
-- Copyright (c) 2026 kdkir. See the LICENSE file in the repository root.
local nmap = require "nmap"
local rand = require "rand"
local stdnse = require "stdnse"

description = [[
Enumerates an IKEv2 responder's key exchange groups, encryption, PRF and integrity transforms, and
ML-KEM-1024 support (RFC 9370 additional key exchange), and grades them against NSA CNSA 2.0 /
CNSA 1.0 (RFC 9206) and the NSA CSA "Immediate Actions to Push Toward Post-Quantum" (Dec 2026).

No key exchange is completed. RFC 7296 s1.2 requires a responder that selects a proposal whose DH
group differs from the initiator's KE payload to answer INVALID_KE_PAYLOAD naming the selected group.
The script proposes one candidate at a time with a deliberately mismatching KE payload:
INVALID_KE_PAYLOAD = acceptable, NO_PROPOSAL_CHOSEN = not acceptable.

Runs as a host rule (it sends its own UDP datagrams), so no UDP port scan (-sU) is needed.
]]

---
-- @usage
-- nmap -sn --script ./nse/cnsa-ike.nse <targets>
-- nmap -sn --script ./nse/cnsa-ike.nse --script-args cnsa-ike.ports=500,4500 <targets>
--
-- @args cnsa-ike.ports   Comma-separated UDP ports to probe (default 500; 4500 uses the non-ESP marker)
-- @args cnsa-ike.timeout Per-datagram timeout in seconds (default 2)
--
-- @output
-- Host script results:
-- | cnsa-ike:
-- |   500/udp:
-- |     overall: NON-COMPLIANT | PQC key exchange: no | max severity: high | non-compliant items: 6
-- |     [FAIL/high] key-exchange: modp1024s160
-- |_    [CNSA1/low] key-exchange: ecp384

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

hostrule = function(host) return true end

local SA, KE, NONCE, NOTIFY = 33, 34, 40, 41
local N_NO_PROPOSAL, N_INVALID_KE, N_COOKIE = 14, 17, 16390
local T_ENCR, T_PRF, T_INTEG, T_DH, T_ADDKE1 = 1, 2, 3, 4, 6
local ADDKE_CONTROL = 1025 -- private-use ID: detects responders that ignore ADDKE transforms

local AEAD, CBC, PRFS, INTEGS = {}, {}, {}, {}
for _, e in ipairs(cnsa.IKE_ENCR) do table.insert(e.aead and AEAD or CBC, e) end
for _, p in ipairs(cnsa.IKE_PRF) do PRFS[#PRFS + 1] = p[1] end
for _, i in ipairs(cnsa.IKE_INTEG) do INTEGS[#INTEGS + 1] = i[1] end

local function transform(ttype, tid, keylen, last)
  local attrs = keylen and ("\x80\x0e" .. string.pack(">I2", keylen)) or ""
  return string.pack(">BBI2BBI2", last and 0 or 3, 0, 8 + #attrs, ttype, 0, tid) .. attrs
end

local function proposal(num, ts, last)
  local parts = {}
  for i, t in ipairs(ts) do parts[i] = transform(t[1], t[2], t[3], i == #ts) end
  local body = table.concat(parts)
  return string.pack(">BBI2BBBB", last and 0 or 2, 0, 8 + #body, num, 1, 0, #ts) .. body
end

-- o.aead / o.cbc: lists of IKE_ENCR entries (false = omit), o.prf / o.integ: id lists, o.addke: id
local function proposal_set(groups, o)
  o = o or {}
  local aead = (o.aead == nil) and AEAD or o.aead
  local cbc = (o.cbc == nil) and CBC or o.cbc
  local prf, integ = o.prf or PRFS, o.integ or INTEGS
  local props = {}
  local function common(ts)
    for _, p in ipairs(prf) do ts[#ts + 1] = {T_PRF, p} end
    return ts
  end
  local function tail(ts)
    for _, g in ipairs(groups) do ts[#ts + 1] = {T_DH, g} end
    if o.addke then ts[#ts + 1] = {T_ADDKE1, o.addke} end
    return ts
  end
  if aead and #aead > 0 then
    local ts = {}
    for _, e in ipairs(aead) do ts[#ts + 1] = {T_ENCR, e[1], e[2]} end
    props[#props + 1] = tail(common(ts))
  end
  if cbc and #cbc > 0 and #integ > 0 then
    local ts = {}
    for _, e in ipairs(cbc) do ts[#ts + 1] = {T_ENCR, e[1], e[2]} end
    common(ts)
    for _, i in ipairs(integ) do ts[#ts + 1] = {T_INTEG, i} end
    props[#props + 1] = tail(ts)
  end
  local out = {}
  for n, p in ipairs(props) do out[n] = proposal(n, p, n == #props) end
  return table.concat(out)
end

local function build_sa_init(sa, ke_group, cookie)
  local chain = {}
  if cookie then chain[#chain + 1] = {NOTIFY, string.pack(">BBI2", 0, 0, N_COOKIE) .. cookie} end
  chain[#chain + 1] = {SA, sa}
  chain[#chain + 1] = {KE, string.pack(">I2I2", ke_group, 0) .. rand.random_string(ke_group == 2 and 128 or 256)}
  chain[#chain + 1] = {NONCE, rand.random_string(32)}
  local parts = {}
  for i, p in ipairs(chain) do
    local nxt = chain[i + 1] and chain[i + 1][1] or 0
    parts[i] = string.pack(">BBI2", nxt, 0, 4 + #p[2]) .. p[2]
  end
  local payloads = table.concat(parts)
  local spi = rand.random_string(8)
  return spi .. string.rep("\0", 8) .. string.pack(">BBBBI4I4", chain[1][1], 0x20, 34, 0x08, 0, 28 + #payloads) .. payloads, spi
end

local function parse_response(d)
  if #d < 28 then return nil end
  local nxt, ver = d:byte(17), d:byte(18)
  if ver >> 4 ~= 2 then return {ikev1 = true, notifies = {}, payloads = {}} end
  local notifies, payloads, p = {}, {}, 29
  while nxt ~= 0 and p + 3 <= #d do
    local cur = nxt
    local plen
    nxt, _, plen = string.unpack(">BBI2", d, p)
    payloads[cur] = true
    if cur == NOTIFY and plen >= 8 then
      local spi_size = d:byte(p + 5)
      local ntype = string.unpack(">I2", d, p + 6)
      notifies[ntype] = d:sub(p + 8 + spi_size, p + plen - 1)
    end
    if plen < 4 then break end
    p = p + plen
  end
  return {ikev1 = false, notifies = notifies, payloads = payloads}
end

local Prober = {}
Prober.__index = Prober

function Prober:send(pkt, spi)
  local prefix = (self.port == 4500) and "\0\0\0\0" or ""
  local s = nmap.new_socket("udp")
  s:set_timeout(self.timeout)
  local ok = s:connect(self.host, self.port, "udp")
  if not ok then s:close(); return nil end
  for _ = 0, 2 do
    s:send(prefix .. pkt)
    while true do
      local st, data = s:receive()
      if not st then break end
      if prefix ~= "" and data:sub(1, 4) == prefix then data = data:sub(5) end
      if data:sub(1, 8) == spi then s:close(); return data end
    end
  end
  s:close()
  return nil
end

-- returns "accepted", group | "rejected" | "ikev1" | "noresponse" | "error", detail
function Prober:offer(sa, ke_group)
  local cookie
  for _ = 1, 2 do
    local pkt, spi = build_sa_init(sa, ke_group, cookie)
    local resp = self:send(pkt, spi)
    if not resp then return "noresponse" end
    local r = parse_response(resp)
    if not r then return "error", "short packet" end
    if r.ikev1 then return "ikev1" end
    if r.notifies[N_COOKIE] and not cookie then
      cookie = r.notifies[N_COOKIE]
    elseif r.notifies[N_INVALID_KE] then
      local g = r.notifies[N_INVALID_KE]
      return "accepted", (#g >= 2) and string.unpack(">I2", g) or nil
    elseif r.notifies[N_NO_PROPOSAL] then
      return "rejected"
    elseif r.payloads[SA] then
      return "accepted"
    else
      return "error", "unexpected response"
    end
  end
  return "error", "cookie loop"
end

-- Propose `groups` with a KE payload for a group that is guaranteed not to be among them
function Prober:groups(groups, o)
  local ke, gs = 2, groups
  for _, g in ipairs(groups) do if g == 2 then ke = 14 end end
  if ke == 14 then
    gs = {}
    for _, g in ipairs(groups) do if g ~= 14 then gs[#gs + 1] = g end end
  end
  return self:offer(proposal_set(gs, o), ke)
end

local function probe(host, port, timeout)
  local p = setmetatable({host = host, port = port, timeout = timeout}, Prober)
  local res = {groups = {}, encr = {}, prf = {}, integ = {}}
  local all = {}
  for _, g in ipairs(cnsa.IKE_PROBE_GROUPS) do if g ~= 2 then all[#all + 1] = g end end
  local st, sel = p:offer(proposal_set(all), 2)
  if st == "rejected" then
    st, sel = p:offer(proposal_set({2}), 14)
    all = {2}
  end
  if st == "noresponse" then return nil end
  if st == "ikev1" then res.ikev1_only = true; return res end
  if st ~= "accepted" then res.error = "baseline: " .. st .. (sel and (" " .. sel) or ""); return res end
  res.preferred = sel

  local usable = {}
  for _, g in ipairs(cnsa.IKE_PROBE_GROUPS) do
    res.groups[g] = p:groups({g})
    if res.groups[g] == "accepted" then usable[#usable + 1] = g end
  end
  if #usable == 0 then usable = all end
  for i, e in ipairs(cnsa.IKE_ENCR) do
    res.encr[i] = e.aead and p:groups(usable, {aead = {e}, cbc = false}) or p:groups(usable, {aead = false, cbc = {e}})
  end
  for i, pr in ipairs(cnsa.IKE_PRF) do res.prf[i] = p:groups(usable, {prf = {pr[1]}}) end
  for i, ig in ipairs(cnsa.IKE_INTEG) do res.integ[i] = p:groups(usable, {aead = false, integ = {ig[1]}}) end
  local mlkem = p:groups(usable, {addke = 37})
  local control = p:groups(usable, {addke = ADDKE_CONTROL})
  res.mlkem = (mlkem == "accepted" and control == "accepted") and "inconclusive" or mlkem
  return res
end

local function evaluate(res)
  local F = cnsa.new_findings()
  if res.ikev1_only then
    F:info("protocol-version", "IKEv1 only", "CNSA profiles require IKEv2 [RFC9206]; record in mitigation plan [CSA s6]",
      cnsa.NONCOMPLIANT, "high")
    return F
  end
  F:info("protocol-version", "IKEv2", "IKEv2 responder")
  if res.error then F:info("probe-error", "probe", res.error, nil, "low"); return F end
  for _, g in ipairs(cnsa.IKE_PROBE_GROUPS) do
    if res.groups[g] == "accepted" then F:add("key-exchange", cnsa.ike_group_name(g), cnsa.classify_ike_group(g)) end
  end
  if res.preferred then
    F:info("key-exchange", "responder-preferred group",
      ("%s (%s)"):format(cnsa.ike_group_name(res.preferred), cnsa.classify_ike_group(res.preferred).status))
  end
  for i, e in ipairs(cnsa.IKE_ENCR) do if res.encr[i] == "accepted" then F:add("encryption", e[3], e[4]) end end
  for i, pr in ipairs(cnsa.IKE_PRF) do if res.prf[i] == "accepted" then F:add("prf", pr[2], pr[3]) end end
  for i, ig in ipairs(cnsa.IKE_INTEG) do if res.integ[i] == "accepted" then F:add("integrity", ig[2], ig[3]) end end
  if res.mlkem == "accepted" then
    F:add("key-exchange", "ADDKE ML-KEM-1024", cnsa.classify_ike_group(37))
  elseif res.mlkem == "inconclusive" then
    F:info("key-exchange", "ADDKE ML-KEM-1024", "Inconclusive: responder ignores additional key exchange transforms",
      nil, "low")
  else
    F:info("key-exchange", "No ML-KEM-1024 key exchange",
      "RFC 9370 ADDKE with ML-KEM-1024 not accepted; enable PQC where available [CSA s5]", cnsa.NONCOMPLIANT, "medium")
  end
  return F
end

action = function(host)
  local timeout = (tonumber(stdnse.get_script_args(SCRIPT_NAME .. ".timeout")) or 2) * 1000
  local ports = stdnse.get_script_args(SCRIPT_NAME .. ".ports") or "500"
  local out, text = stdnse.output_table(), {}
  for p in tostring(ports):gmatch("%d+") do
    local port = tonumber(p)
    local res = probe(host, port, timeout)
    if res then
      local o, t = evaluate(res):output({port = port, transport = "udp"})
      out[port .. "/udp"] = o
      text[#text + 1] = ("%d/udp:%s"):format(port, t:gsub("\n  ", "\n    "))
    end
  end
  if #text == 0 then return nil end
  return out, "\n  " .. table.concat(text, "\n  ")
end
