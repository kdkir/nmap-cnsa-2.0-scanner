-- SPDX-License-Identifier: MIT
-- Copyright (c) 2026 kdkir. See the LICENSE file in the repository root.
local base64 = require "base64"
local stdnse = require "stdnse"

description = [[Test helper: parses PEM certificates with the cnsa library and reports the fields and grades.]]
author = "cnsa_scan"
license = "MIT -- see the LICENSE file in the repository root"
categories = {"safe"}

-- Usage: nmap -sn -Pn 127.0.0.1 --script tests/cnsa-selftest.nse --script-args "files=a.pem;b.pem"

local dir = SCRIPT_PATH:match("^(.*[/\\])") or "./"
if not package.loaded.cnsa and not package.preload.cnsa then
  package.preload.cnsa = assert(loadfile(dir .. "../nse/cnsa.lua"))
end
local cnsa = require "cnsa"

hostrule = function() return true end

action = function()
  local out = stdnse.output_table()
  for path in (stdnse.get_script_args("files") or ""):gmatch("[^;]+") do
    local f = assert(io.open(path, "rb"))
    local pem = f:read("a")
    f:close()
    local b64 = pem:match("%-%-%-%-%-BEGIN CERTIFICATE%-%-%-%-%-(.-)%-%-%-%-%-END CERTIFICATE%-%-%-%-%-")
    local ok, c = pcall(cnsa.parse_certificate, base64.dec((b64:gsub("%s", ""))))
    local name = path:match("([^/\\]+)$")
    if ok then
      local r = stdnse.output_table()
      r.key_alg, r.key_bits, r.curve = c.key_alg, c.key_bits, c.curve
      r.sig_alg, r.sig_hash, r.self_issued, r.subject_cn = c.sig_alg, c.sig_hash, tostring(c.self_issued), c.subject_cn
      r.key_status = cnsa.classify_cert_key(c.key_alg, c.key_bits, c.curve, c.self_issued).status
      r.sig_status = cnsa.classify_cert_sig(c.sig_alg, c.sig_family, c.sig_hash).status
      out[name] = r
    else
      out[name] = {error = tostring(c)}
    end
  end
  return out
end
