-- SPDX-License-Identifier: GPL-2.0-or-later
-- Copyright (C) 2026 6A24 Technologies
-- mailboat_mcp.lua -- validate a Model Context Protocol (MCP) message and
-- extract its routing fields. Pure Lua: no HAProxy calls.
--
-- MCP over Streamable HTTP sends ONE JSON-RPC 2.0 message per POST to a
-- single endpoint. Checked against the MCP specification revisions
-- 2025-06-18 and 2026-07-28 (2026-11-26):
--
--   * the body is a single JSON-RPC message, never a batch (a top-level
--     array is refused);
--   * a REQUEST has "method" and an "id" that is a string or an integer
--     (never null); a NOTIFICATION has "method" and no "id"; a RESPONSE has
--     an "id" and exactly one of "result" or "error", and no "method";
--   * tools/call and prompts/get name their target in params.name, and
--     resources/read in params.uri.
--
-- Revision 2026-07-28 also has clients MIRROR the method and that name in
-- the Mcp-Method and Mcp-Name headers. A header that disagrees with the body
-- is exactly the kind of ambiguity a router must not resolve by picking one
-- reading, so a mismatch is refused. Routing always uses the validated body.
--
-- Usage:
--   local mm = require("mailboat_mcp")
--   local msg, err, code = mm.validate(decoded_json, { method = hdr, name = hdr })
--   -- on failure, code is the JSON-RPC error code to answer with

local json = require("mailboat_json")

local M = {}

-- JSON-RPC 2.0 error codes.
M.PARSE_ERROR = -32700
M.INVALID_REQUEST = -32600

-- Methods whose target is named in params, and the field that names it.
M.TARGET_FIELD = {
  ["tools/call"] = "name",
  ["prompts/get"] = "name",
  ["resources/read"] = "uri",
}

local function valid_id(id)
  return type(id) == "string" or math.type(id) == "integer"
end

-- Validate a decoded MCP message. opts.method / opts.name are the values of
-- the Mcp-Method / Mcp-Name request headers, if present.
-- Returns msg, or nil, err, code. msg = { kind, method, name, id }.
function M.validate(value, opts)
  opts = opts or {}
  local k = json.kind(value)
  if k == "array" then
    return nil, "batches are not allowed: send one JSON-RPC message per request", M.INVALID_REQUEST
  end
  if k ~= "object" then return nil, "message must be a JSON object", M.INVALID_REQUEST end
  if value.jsonrpc ~= "2.0" then return nil, "jsonrpc must be \"2.0\"", M.INVALID_REQUEST end

  local msg = { id = value.id }
  local has_id = value.id ~= nil

  if value.method ~= nil then
    if type(value.method) ~= "string" or value.method == "" then
      return nil, "method must be a non-empty string", M.INVALID_REQUEST
    end
    if value.result ~= nil or value.error ~= nil then
      return nil, "a request or notification must not carry result or error", M.INVALID_REQUEST
    end
    msg.method = value.method
    if has_id then
      if not valid_id(value.id) then
        return nil, "id must be a string or an integer", M.INVALID_REQUEST
      end
      msg.kind = "request"
    else
      msg.kind = "notification"
    end
    if value.params ~= nil then
      local pk = json.kind(value.params)
      if pk ~= "object" and pk ~= "array" then
        return nil, "params must be an object or an array", M.INVALID_REQUEST
      end
    end
    local field = M.TARGET_FIELD[msg.method]
    if field then
      local params = value.params
      local target = json.kind(params) == "object" and params[field] or nil
      if type(target) ~= "string" or target == "" then
        return nil, msg.method .. " needs params." .. field .. " as a non-empty string", M.INVALID_REQUEST
      end
      msg.name = target
    end
  else
    if not has_id then return nil, "message has neither method nor id", M.INVALID_REQUEST end
    if not valid_id(value.id) then
      return nil, "id must be a string or an integer", M.INVALID_REQUEST
    end
    if (value.result ~= nil) == (value.error ~= nil) then
      return nil, "a response must carry exactly one of result or error", M.INVALID_REQUEST
    end
    msg.kind = "response"
  end

  -- Mirror headers (2026-07-28) must agree with the body, never override it.
  if opts.method ~= nil and opts.method ~= msg.method then
    return nil, "Mcp-Method header does not match the body", M.INVALID_REQUEST
  end
  if opts.name ~= nil and opts.name ~= msg.name then
    return nil, "Mcp-Name header does not match the body", M.INVALID_REQUEST
  end
  return msg
end

-- A JSON-RPC error response. id is echoed when it could be read, else null.
function M.error_body(id, code, message, json_string)
  local id_text = "null"
  if type(id) == "string" then id_text = json_string(id)
  elseif math.type(id) == "integer" then id_text = tostring(id) end
  return string.format('{"jsonrpc":"2.0","id":%s,"error":{"code":%d,"message":%s}}',
    id_text, code, json_string(message))
end

return M
