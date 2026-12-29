package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"sort"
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

const maxMCPLineBytes = 4 * 1024 * 1024

func readBoundedLine(br *bufio.Reader, limit int) ([]byte, bool, error) {
	var buf []byte
	tooLong := false
	for {
		chunk, err := br.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			if len(buf)+len(chunk) > limit {
				tooLong = true
				buf = nil
			} else if !tooLong {
				buf = append(buf, chunk...)
			}
			continue
		}
		if err != nil {
			if err == io.EOF {
				if tooLong {
					return nil, true, nil
				}
				if len(buf) == 0 && len(chunk) == 0 {
					return nil, false, io.EOF
				}
				if len(buf)+len(chunk) > limit {
					return nil, true, nil
				}
				return append(buf, chunk...), false, nil
			}
			return nil, false, err
		}
		if tooLong || len(buf)+len(chunk) > limit {
			return nil, true, nil
		}
		return append(buf, chunk...), false, nil
	}
}

// Serve runs a stdio JSON-RPC MCP server exposing offline SieveHook developer tools.
func Serve(in io.Reader, out io.Writer, version string) error {
	br := bufio.NewReaderSize(in, 64*1024)
	enc := json.NewEncoder(out)
	for {
		rawLine, tooLong, err := readBoundedLine(br, maxMCPLineBytes)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if tooLong {
			_ = enc.Encode(rpcResp{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32600, Message: "request exceeds maximum line size"}})
			continue
		}
		line := strings.TrimSpace(string(rawLine))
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
								"payload":      map[string]any{"type": []string{"string", "object", "array"}, "description": "Webhook JSON payload (stringified JSON or native JSON object/array)."},
								"headers":      map[string]any{"type": "object", "description": "Optional HTTP headers map (string or string array values)."},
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
								"expr":     map[string]any{"type": "string"},
								"payload":  map[string]any{"type": []string{"string", "object", "array"}, "description": "Webhook JSON payload (stringified JSON or native JSON object/array)."},
								"gcs_hash": map[string]any{"type": "string", "description": "Optional GCS content hash to append via collision-free composite encoding."},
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
		var args map[string]json.RawMessage
		if len(bytes.TrimSpace(call.Arguments)) > 0 {
			if err := json.Unmarshal(call.Arguments, &args); err != nil {
				return rpcResp{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid tool arguments"}}
			}
		}
		return callTool(req.ID, call.Name, args)
	default:
		return rpcResp{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found"}}
	}
}

const maxVerifySignatureAgeSec int64 = 365 * 86400

func callTool(id json.RawMessage, name string, args map[string]json.RawMessage) rpcResp {
	str := func(k string) string {
		raw, ok := args[k]
		if !ok {
			return ""
		}
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			return s
		}
		return ""
	}
	reqStr := func(k string) (string, error) {
		raw, ok := args[k]
		if !ok {
			return "", fmt.Errorf("%s is required and must be a string", k)
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '"' {
			return "", fmt.Errorf("%s must be a string", k)
		}
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", fmt.Errorf("%s must be a string", k)
		}
		return s, nil
	}
	optStr := func(k string) (string, error) {
		raw, ok := args[k]
		if !ok {
			return "", nil
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			return "", nil
		}
		if trimmed[0] != '"' {
			return "", fmt.Errorf("%s must be a string", k)
		}
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", fmt.Errorf("%s must be a string", k)
		}
		return s, nil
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
		hdrs, err := parseHeadersArg(args["headers"])
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		ct := hdrs.Get("Content-Type")
		gcsMeta, err := parseGCSMetadataArg(args["gcs_metadata"])
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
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
		payloadBytes, err := extractPayloadBytes(args["payload"])
		if err != nil {
			return reply(map[string]any{"matched": false, "error": err.Error()}, true)
		}
		key, err := jsonpath.Extract(str("expr"), payloadBytes)
		if err != nil {
			return reply(map[string]any{"matched": false, "error": err.Error()}, true)
		}
		if gcsHash := strings.TrimSpace(str("gcs_hash")); gcsHash != "" {
			key = jsonpath.AppendComposite(key, gcsHash)
		}
		return reply(map[string]any{
			"matched":    true,
			"key":        key,
			"header_key": jsonpath.SanitizeHeaderDedupeKey(key),
			"hash":       jsonpath.HashKey(key),
		}, false)

	case "verify_signature":
		preset, err := optStr("preset")
		if err != nil {
			return reply(map[string]any{"valid": false, "error": err.Error()}, true)
		}
		secret, err := reqStr("secret")
		if err != nil {
			return reply(map[string]any{"valid": false, "error": err.Error()}, true)
		}
		signature, err := reqStr("signature")
		if err != nil {
			return reply(map[string]any{"valid": false, "error": err.Error()}, true)
		}
		payload, err := reqStr("payload")
		if err != nil {
			return reply(map[string]any{"valid": false, "error": err.Error()}, true)
		}
		maxAge := 300 * time.Second
		if rawMaxAge, exists := args["max_age_sec"]; exists && len(bytes.TrimSpace(rawMaxAge)) > 0 && !bytes.Equal(bytes.TrimSpace(rawMaxAge), []byte("null")) {
			secs, err := parseNonNegInt64Raw(rawMaxAge)
			if err != nil {
				return reply(map[string]any{"valid": false, "error": "invalid max_age_sec: " + err.Error()}, true)
			}
			if secs > maxVerifySignatureAgeSec {
				return reply(map[string]any{"valid": false, "error": "invalid max_age_sec: exceeds maximum 31536000 seconds"}, true)
			}
			maxAge = time.Duration(secs) * time.Second
		}
		if err := sig.VerifyHeader(preset, secret, signature, []byte(payload), time.Now(), maxAge); err != nil {
			return reply(map[string]any{"valid": false, "error": err.Error()}, true)
		}
		return reply(map[string]any{"valid": true}, false)

	case "sign_webhook":
		preset, err := optStr("preset")
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		secret, err := reqStr("secret")
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		if strings.TrimSpace(secret) == "" {
			return reply(map[string]any{"error": "webhook secret is required"}, true)
		}
		payload, err := reqStr("payload")
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		hdr, val, err := sig.SignHeader(preset, secret, time.Now().Unix(), []byte(payload))
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		return reply(map[string]any{"header": hdr, "value": val}, false)

	default:
		return rpcResp{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: -32602, Message: "unknown tool"}}
	}
}

func extractRulesRaw(raw json.RawMessage) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, fmt.Errorf("rules is required")
	}
	switch trimmed[0] {
	case '"':
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return nil, fmt.Errorf("rules must be a JSON array or stringified JSON array")
		}
		if strings.TrimSpace(s) == "" {
			return nil, fmt.Errorf("rules is required")
		}
		return []byte(s), nil
	case '[', '{':
		return trimmed, nil
	default:
		return nil, fmt.Errorf("rules must be a JSON array or stringified JSON array")
	}
}

func extractPayloadBytes(raw json.RawMessage) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, fmt.Errorf("payload is required")
	}
	switch trimmed[0] {
	case '"':
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return nil, fmt.Errorf("payload must be a JSON string, object, or array")
		}
		if strings.TrimSpace(s) == "" {
			return nil, fmt.Errorf("payload is required")
		}
		return []byte(s), nil
	case '{', '[':
		return trimmed, nil
	default:
		return nil, fmt.Errorf("payload must be a JSON string, object, or array")
	}
}

func parseHeadersArg(raw json.RawMessage) (http.Header, error) {
	hdrs := http.Header{}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return hdrs, nil
	}
	var rawHdrs map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawHdrs); err != nil {
		return nil, fmt.Errorf("headers must be an object mapping header names to string or string array values")
	}
	keys := make([]string, 0, len(rawHdrs))
	for k := range rawHdrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		canon := textproto.CanonicalMIMEHeaderKey(k)
		vt := bytes.TrimSpace(rawHdrs[k])
		if len(vt) == 0 || bytes.Equal(vt, []byte("null")) {
			return nil, fmt.Errorf("invalid header value for %q: must be string or string array", k)
		}
		switch vt[0] {
		case '"':
			var sv string
			if err := json.Unmarshal(vt, &sv); err != nil {
				return nil, fmt.Errorf("invalid header value for %q: %w", k, err)
			}
			hdrs.Add(canon, sv)
		case '[':
			var arr []json.RawMessage
			if err := json.Unmarshal(vt, &arr); err != nil {
				return nil, fmt.Errorf("invalid header array for %q: %w", k, err)
			}
			for _, elem := range arr {
				et := bytes.TrimSpace(elem)
				if len(et) == 0 || et[0] != '"' {
					return nil, fmt.Errorf("invalid header value in array for %q: elements must be strings", k)
				}
				var sv string
				if err := json.Unmarshal(et, &sv); err != nil {
					return nil, fmt.Errorf("invalid header value in array for %q: %w", k, err)
				}
				hdrs.Add(canon, sv)
			}
		default:
			return nil, fmt.Errorf("invalid header value for %q: must be string or string array", k)
		}
	}
	return hdrs, nil
}

func parseGCSMetadataArg(raw json.RawMessage) (*filter.GCSMetadata, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	decoded, err := jsonpath.DecodeStrict(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid gcs_metadata: %w", err)
	}
	rawGCS, ok := decoded.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("gcs_metadata must be an object")
	}
	if len(rawGCS) == 0 {
		return nil, nil
	}
	gm := &filter.GCSMetadata{Size: -1}
	hasAny := false
	if rawSize, exists := rawGCS["size"]; exists && rawSize != nil {
		n, err := parseNonNegInt64OrStringArg(rawSize)
		if err != nil {
			return nil, fmt.Errorf("invalid gcs_metadata.size: %w", err)
		}
		gm.Size = n
		hasAny = true
	}
	readStr := func(field string) (string, error) {
		val, exists := rawGCS[field]
		if !exists || val == nil {
			return "", nil
		}
		s, ok := val.(string)
		if !ok {
			return "", fmt.Errorf("invalid gcs_metadata.%s: must be a string", field)
		}
		return s, nil
	}
	if v, err := readStr("content_type"); err != nil {
		return nil, err
	} else if v != "" {
		gm.ContentType = v
		hasAny = true
	}
	if v, err := readStr("crc32c"); err != nil {
		return nil, err
	} else if v != "" {
		gm.CRC32C = v
		hasAny = true
	}
	if v, err := readStr("md5"); err != nil {
		return nil, err
	} else if v != "" {
		gm.MD5 = v
		hasAny = true
	}
	if v, err := readStr("hash"); err != nil {
		return nil, err
	} else if v != "" {
		gm.Hash = v
		hasAny = true
	}
	if !hasAny {
		return nil, nil
	}
	return gm, nil
}

func parseNonNegInt64Raw(raw json.RawMessage) (int64, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return 0, fmt.Errorf("must be a non-negative integer")
	}
	return parseNonNegInt64Arg(v)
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
