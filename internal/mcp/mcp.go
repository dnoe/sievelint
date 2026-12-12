package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/dnoe/sievelint/pkg/filter"
	"github.com/dnoe/sievelint/pkg/jsonpath"
	"github.com/dnoe/sievelint/pkg/sig"
)

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Serve runs a stdio JSON-RPC MCP server exposing offline SieveHook developer tools.
func Serve(in io.Reader, out io.Writer, version string) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req rpcReq
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResp{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32700, Message: "parse error"}})
			continue
		}
		trimmedID := bytes.TrimSpace(req.ID)
		if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
			respID := json.RawMessage("null")
			if isValidRPCID(trimmedID) {
				respID = trimmedID
			}
			_ = enc.Encode(rpcResp{JSONRPC: "2.0", ID: respID, Error: &rpcError{Code: -32600, Message: "invalid request"}})
			continue
		}
		if len(trimmedID) == 0 {
			continue
		}
		if bytes.Equal(trimmedID, []byte("null")) || !isValidRPCID(trimmedID) {
			_ = enc.Encode(rpcResp{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32600, Message: "invalid request"}})
			continue
		}
		resp := handle(req, version)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

func handle(req rpcReq, version string) rpcResp {
	switch req.Method {
	case "ping":
		return rpcResp{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  json.RawMessage("{}"),
		}
	case "initialize":
		return rpcResp{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "sievelint", "version": version},
			},
		}
	case "tools/list":
		return rpcResp{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": []map[string]any{
					{
						"name":        "lint_rules",
						"description": "Validate SieveHook filter AST rules JSON and mode (filter_out or allow_only) offline.",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"rules": map[string]any{"type": []string{"string", "array"}, "description": "JSON array (or stringified JSON array) of filter rules."},
								"mode":  map[string]any{"type": "string", "description": "Filter mode: filter_out (default) or allow_only."},
							},
							"required": []string{"rules"},
						},
					},
					{
						"name":        "eval_filter",
						"description": "Evaluate a JSON webhook payload against SieveHook filter AST rules with exact fixed-point decimal math and full per-rule trace.",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"rules":        map[string]any{"type": []string{"string", "array"}, "description": "JSON array (or stringified JSON array) of filter rules."},
								"mode":         map[string]any{"type": "string", "description": "Filter mode: filter_out (default) or allow_only."},
								"payload":      map[string]any{"type": "string", "description": "Webhook JSON payload."},
								"headers":      map[string]any{"type": "object", "description": "Optional HTTP headers map."},
								"gcs_metadata": map[string]any{"type": "object", "description": "Optional GCS object metadata (size, content_type, crc32c, md5, hash)."},
							},
							"required": []string{"rules", "payload"},
						},
					},
					{
						"name":        "dedupe_test",
						"description": "Evaluate a SieveHook JSONPath deduplication expression (e.g. $.po_number+$.vendor_id) against a JSON webhook payload.",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"expr":    map[string]any{"type": "string"},
								"payload": map[string]any{"type": "string"},
							},
							"required": []string{"expr", "payload"},
						},
					},
					{
						"name":        "verify_signature",
						"description": "Verify an inbound or outbound webhook HMAC-SHA256 signature (sievehook, hmac_hook, hmac_stripe, hmac_github, hmac_shopify).",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"preset":      map[string]any{"type": "string"},
								"secret":      map[string]any{"type": "string"},
								"signature":   map[string]any{"type": "string"},
								"payload":     map[string]any{"type": "string"},
								"max_age_sec": map[string]any{"type": "integer", "description": "Max signature age in seconds (default 300; set 0 to disable age check)."},
							},
							"required": []string{"secret", "signature", "payload"},
						},
					},
					{
						"name":        "sign_webhook",
						"description": "Generate an HMAC-SHA256 signature header for testing SieveHook forwarding or webhook receivers.",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"preset":  map[string]any{"type": "string"},
								"secret":  map[string]any{"type": "string"},
								"payload": map[string]any{"type": "string"},
							},
							"required": []string{"secret", "payload"},
						},
					},
				},
			},
		}
	case "tools/call":
		var call struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &call); err != nil {
			return rpcResp{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
		}
		var args map[string]any
		if len(bytes.TrimSpace(call.Arguments)) > 0 {
			dec := json.NewDecoder(bytes.NewReader(call.Arguments))
			dec.UseNumber()
			if err := dec.Decode(&args); err != nil {
				return rpcResp{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid tool arguments"}}
			}
		}
		return callTool(req.ID, call.Name, args)
	default:
		return rpcResp{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found"}}
	}
}

func callTool(id json.RawMessage, name string, args map[string]any) rpcResp {
	str := func(k string) string {
		if v, ok := args[k].(string); ok {
			return v
		}
		return ""
	}
	reply := func(v any, isErr bool) rpcResp {
		b, _ := json.MarshalIndent(v, "", "  ")
		return rpcResp{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": string(b)}},
				"isError": isErr,
			},
		}
	}

	switch name {
	case "lint_rules":
		mode, err := filter.NormalizeMode(str("mode"))
		if err != nil {
			return reply(map[string]any{"valid": false, "error": err.Error()}, true)
		}
		rulesRaw, err := extractRulesRaw(args["rules"])
		if err != nil {
			return reply(map[string]any{"valid": false, "error": err.Error()}, true)
		}
		rules, err := filter.DecodeRulesJSON(rulesRaw)
		if err != nil {
			return reply(map[string]any{"valid": false, "error": err.Error()}, true)
		}
		if len(rules) == 0 {
			return reply(map[string]any{"valid": false, "error": "at least one rule is required"}, true)
		}
		prog, err := filter.Compile(mode, rules)
		if err != nil {
			return reply(map[string]any{"valid": false, "error": err.Error()}, true)
		}
		return reply(map[string]any{
			"valid":             true,
			"mode":              prog.Mode(),
			"rule_count":        len(rules),
			"uses_gcs_metadata": prog.UsesGCSMetadata(),
		}, false)

	case "eval_filter":
		mode, err := filter.NormalizeMode(str("mode"))
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		rulesRaw, err := extractRulesRaw(args["rules"])
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		rules, err := filter.DecodeRulesJSON(rulesRaw)
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		if len(rules) == 0 {
			return reply(map[string]any{"error": "at least one rule is required"}, true)
		}
		prog, err := filter.Compile(mode, rules)
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		payloadBytes, err := extractPayloadBytes(args["payload"])
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		doc, err := jsonpath.DecodeStrict(payloadBytes)
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		hdrs := http.Header{}
		if rawHdrs, ok := args["headers"].(map[string]any); ok {
			for k, v := range rawHdrs {
				if sv, ok := v.(string); ok {
					hdrs.Add(textproto.CanonicalMIMEHeaderKey(k), sv)
				}
			}
		}
		ct := hdrs.Get("Content-Type")
		var gcsMeta *filter.GCSMetadata
		if rawGCS, ok := args["gcs_metadata"].(map[string]any); ok {
			gm := &filter.GCSMetadata{}
			if rawSize, exists := rawGCS["size"]; exists && rawSize != nil {
				n, err := parseNonNegInt64OrStringArg(rawSize)
				if err != nil {
					return reply(map[string]any{"error": "invalid gcs_metadata.size: " + err.Error()}, true)
				}
				gm.Size = n
			}
			if v, ok := rawGCS["content_type"].(string); ok {
				gm.ContentType = v
			}
			if v, ok := rawGCS["crc32c"].(string); ok {
				gm.CRC32C = v
			}
			if v, ok := rawGCS["md5"].(string); ok {
				gm.MD5 = v
			}
			if v, ok := rawGCS["hash"].(string); ok {
				gm.Hash = v
			}
			gcsMeta = gm
		}
		res := prog.Evaluate(filter.EvalInput{
			Doc:          doc,
			Headers:      hdrs,
			PayloadBytes: int64(len(payloadBytes)),
			ContentType:  ct,
			GCSMeta:      gcsMeta,
			Trace:        true,
		})
		return reply(res, false)

	case "dedupe_test":
		key, err := jsonpath.Extract(str("expr"), []byte(str("payload")))
		if err != nil {
			return reply(map[string]any{"matched": false, "error": err.Error()}, true)
		}
		return reply(map[string]any{
			"matched":    true,
			"key":        key,
			"header_key": jsonpath.SanitizeHeaderDedupeKey(key),
			"hash":       jsonpath.HashKey(key),
		}, false)

	case "verify_signature":
		maxAge := 300 * time.Second
		if rawMaxAge, exists := args["max_age_sec"]; exists && rawMaxAge != nil {
			secs, err := parseNonNegInt64Arg(rawMaxAge)
			if err != nil {
				return reply(map[string]any{"valid": false, "error": "invalid max_age_sec: " + err.Error()}, true)
			}
			maxAge = time.Duration(secs) * time.Second
		}
		err := sig.VerifyHeader(str("preset"), str("secret"), str("signature"), []byte(str("payload")), time.Now(), maxAge)
		if err != nil {
			return reply(map[string]any{"valid": false, "error": err.Error()}, true)
		}
		return reply(map[string]any{"valid": true}, false)

	case "sign_webhook":
		hdr, val, err := sig.SignHeader(str("preset"), str("secret"), time.Now().Unix(), []byte(str("payload")))
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		return reply(map[string]any{"header": hdr, "value": val}, false)

	default:
		return rpcResp{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: -32602, Message: "unknown tool"}}
	}
}

func extractRulesRaw(v any) ([]byte, error) {
	switch x := v.(type) {
	case nil:
		return nil, fmt.Errorf("rules is required")
	case string:
		if strings.TrimSpace(x) == "" {
			return nil, fmt.Errorf("rules is required")
		}
		return []byte(x), nil
	case []any, map[string]any:
		raw, err := json.Marshal(x)
		if err != nil {
			return nil, fmt.Errorf("encode rules: %w", err)
		}
		return raw, nil
	default:
		return nil, fmt.Errorf("rules must be a JSON array or stringified JSON array")
	}
}

func extractPayloadBytes(v any) ([]byte, error) {
	switch x := v.(type) {
	case nil:
		return nil, fmt.Errorf("payload is required")
	case string:
		if strings.TrimSpace(x) == "" {
			return nil, fmt.Errorf("payload is required")
		}
		return []byte(x), nil
	case map[string]any, []any:
		raw, err := json.Marshal(x)
		if err != nil {
			return nil, fmt.Errorf("encode payload: %w", err)
		}
		return raw, nil
	default:
		return nil, fmt.Errorf("payload must be a JSON string or object")
	}
}

func parseNonNegInt64OrStringArg(v any) (int64, error) {
	if s, ok := v.(string); ok {
		n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("must be a non-negative integer")
		}
		return n, nil
	}
	return parseNonNegInt64Arg(v)
}

func isValidRPCID(raw []byte) bool {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return false
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	if _, ok := tok.(json.Number); !ok {
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		return false
	}
	return true
}

func parseNonNegInt64Arg(v any) (int64, error) {
	switch x := v.(type) {
	case json.Number:
		n, err := x.Int64()
		if err != nil || n < 0 {
			return 0, fmt.Errorf("must be a non-negative integer")
		}
		return n, nil
	case int:
		if x < 0 {
			return 0, fmt.Errorf("must be a non-negative integer")
		}
		return int64(x), nil
	case int64:
		if x < 0 {
			return 0, fmt.Errorf("must be a non-negative integer")
		}
		return x, nil
	default:
		return 0, fmt.Errorf("must be a non-negative integer")
	}
}
