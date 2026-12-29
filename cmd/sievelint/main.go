package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/dnoe/sievelint/internal/mcp"
	"github.com/dnoe/sievelint/pkg/filter"
	"github.com/dnoe/sievelint/pkg/jsonpath"
	"github.com/dnoe/sievelint/pkg/sig"
)

var (
	version = "0.2.1"
	commit  = "dev"
)

type headerFlags []string

func (h *headerFlags) String() string { return strings.Join(*h, ", ") }
func (h *headerFlags) Set(v string) error {
	*h = append(*h, v)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, in io.Reader, out, errOut io.Writer) int {
	if len(args) == 0 {
		printUsage(errOut)
		return 2
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(out, "sievelint %s (%s)\n", version, commit)
		return 0
	case "help", "--help", "-h":
		printUsage(out)
		return 0
	case "lint":
		return runLint(args[1:], in, out, errOut)
	case "eval":
		return runEval(args[1:], in, out, errOut)
	case "dedupe-test":
		return runDedupeTest(args[1:], in, out, errOut)
	case "verify":
		return runVerify(args[1:], in, out, errOut)
	case "sign":
		return runSign(args[1:], in, out, errOut)
	case "mcp":
		if err := mcp.Serve(in, out, version); err != nil {
			fmt.Fprintf(errOut, "mcp error: %v\n", err)
			return 1
		}
		return 0
	default:
		fmt.Fprintf(errOut, "unknown command %q\n", args[0])
		printUsage(errOut)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `sievelint — offline webhook filter AST linter, exact-decimal evaluator & MCP server for SieveHook

Usage:
  sievelint lint        --rules <file|-> [--mode filter_out|allow_only] [--json]
  sievelint eval        --rules <file|-> [--mode filter_out|allow_only] [--input <file|->] [--batch] [--header Key:Value ...] [--trace] [--json]
  sievelint dedupe-test --expr '$.po_number+$.vendor_id' [--gcs-hash <hash>] [--input <file|->] [--json]
  sievelint verify      --preset <sievehook|hmac_hook|hmac_stripe|hmac_github|hmac_shopify> [--secret <s> | --secret-file <f> | SIEVEHOOK_SECRET] --sig <hdr> [--max-age 5m] [--input <file|->]
  sievelint sign        --preset <sievehook|hmac_hook|hmac_stripe|hmac_github|hmac_shopify> [--secret <s> | --secret-file <f> | SIEVEHOOK_SECRET] [--ts <unix>] [--input <file|->]
  sievelint mcp         Run offline JSON-RPC MCP server on stdio
  sievelint version     Print version
`)
}

const maxInputBytes = 4 << 20

func readInput(path string, in io.Reader) ([]byte, error) {
	var r io.Reader
	if path == "" || path == "-" {
		r = in
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxInputBytes {
		return nil, fmt.Errorf("input exceeds maximum allowed %d bytes", maxInputBytes)
	}
	return b, nil
}

func resolveSecret(flagVal, secretFile string) (string, error) {
	if p := strings.TrimSpace(secretFile); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return "", fmt.Errorf("read secret file: %w", err)
		}
		s := strings.TrimSpace(string(b))
		if s == "" {
			return "", fmt.Errorf("secret file %q is empty", p)
		}
		return s, nil
	}
	if s := strings.TrimSpace(flagVal); s != "" {
		return s, nil
	}
	if s := strings.TrimSpace(os.Getenv("SIEVEHOOK_SECRET")); s != "" {
		return s, nil
	}
	return "", fmt.Errorf("secret is required (--secret, --secret-file, or SIEVEHOOK_SECRET)")
}

func emitJSONError(out io.Writer, extra map[string]any, msg string) {
	payload := map[string]any{"error": msg}
	for k, v := range extra {
		payload[k] = v
	}
	_ = json.NewEncoder(out).Encode(payload)
}

func runLint(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("lint", flag.ContinueOnError)
	fs.SetOutput(errOut)
	rulesPath := fs.String("rules", "", "Path to JSON rules file (or - for stdin)")
	mode := fs.String("mode", filter.ModeFilterOut, "Filter mode: filter_out or allow_only")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(code int, msg string) int {
		if *asJSON {
			emitJSONError(out, map[string]any{"valid": false}, msg)
		} else {
			fmt.Fprintln(errOut, msg)
		}
		return code
	}
	if fs.NArg() > 0 {
		return fail(2, fmt.Sprintf("unexpected positional arguments: %v (pass a single file via --rules <file>)", fs.Args()))
	}
	if strings.TrimSpace(*rulesPath) == "" {
		return fail(2, "--rules is required")
	}
	raw, err := readInput(*rulesPath, in)
	if err != nil {
		return fail(1, fmt.Sprintf("read rules failed: %v", err))
	}
	normMode, err := filter.NormalizeMode(*mode)
	if err != nil {
		return fail(1, fmt.Sprintf("invalid rules: %v", err))
	}
	rules, err := filter.DecodeRulesJSON(raw)
	if err != nil {
		return fail(1, fmt.Sprintf("invalid rules: %v", err))
	}
	prog, err := filter.Compile(normMode, rules)
	if err != nil {
		return fail(1, fmt.Sprintf("invalid rules: %v", err))
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"valid":             true,
			"mode":              prog.Mode(),
			"rule_count":        len(rules),
			"uses_gcs_metadata": prog.UsesGCSMetadata(),
		})
	} else {
		fmt.Fprintf(out, "valid mode=%s rules=%d uses_gcs_metadata=%t\n", prog.Mode(), len(rules), prog.UsesGCSMetadata())
	}
	return 0
}

func runEval(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	fs.SetOutput(errOut)
	rulesPath := fs.String("rules", "", "Path to JSON rules file (or - for stdin when --input is a file)")
	mode := fs.String("mode", filter.ModeFilterOut, "Filter mode: filter_out or allow_only")
	inputPath := fs.String("input", "-", "Path to JSON payload or NDJSON file (or - for stdin)")
	batch := fs.Bool("batch", false, "Evaluate input line-by-line (NDJSON)")
	trace := fs.Bool("trace", false, "Include per-rule match trace")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	gcsSize := fs.Int64("gcs-size", -1, "Simulated $gcs.size bytes (-1 disables $gcs.size)")
	gcsCT := fs.String("gcs-content-type", "", "Simulated $gcs.content_type")
	gcsCRC32C := fs.String("gcs-crc32c", "", "Simulated $gcs.crc32c")
	gcsMD5 := fs.String("gcs-md5", "", "Simulated $gcs.md5")
	gcsHash := fs.String("gcs-hash", "", "Simulated $gcs.hash")
	var hdrs headerFlags
	fs.Var(&hdrs, "header", "HTTP header Key:Value (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(code int, msg string) int {
		if *asJSON {
			emitJSONError(out, nil, msg)
		} else {
			fmt.Fprintln(errOut, msg)
		}
		return code
	}
	if fs.NArg() > 0 {
		return fail(2, fmt.Sprintf("unexpected positional arguments: %v (use --input <file> for payload)", fs.Args()))
	}
	if strings.TrimSpace(*rulesPath) == "" {
		return fail(2, "--rules is required")
	}
	if strings.TrimSpace(*rulesPath) == "-" && (strings.TrimSpace(*inputPath) == "" || strings.TrimSpace(*inputPath) == "-") {
		return fail(2, "cannot read both --rules and --input from stdin ('-')")
	}
	rulesRaw, err := readInput(*rulesPath, in)
	if err != nil {
		return fail(1, fmt.Sprintf("read rules failed: %v", err))
	}
	prog, err := filter.CompileRulesJSON(*mode, rulesRaw)
	if err != nil {
		return fail(1, fmt.Sprintf("compile rules failed: %v", err))
	}
	httpHdrs := http.Header{}
	for _, h := range hdrs {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) != 2 {
			return fail(2, fmt.Sprintf("invalid --header %q (expected Key:Value)", h))
		}
		httpHdrs.Add(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
	}
	ct := httpHdrs.Get("Content-Type")
	var gcsMeta *filter.GCSMetadata
	if *gcsSize >= 0 || *gcsCT != "" || *gcsCRC32C != "" || *gcsMD5 != "" || *gcsHash != "" {
		gcsMeta = &filter.GCSMetadata{
			Size:        *gcsSize,
			ContentType: *gcsCT,
			CRC32C:      *gcsCRC32C,
			MD5:         *gcsMD5,
			Hash:        *gcsHash,
		}
	}

	if !*batch {
		rawInput, err := readInput(*inputPath, in)
		if err != nil {
			return fail(1, fmt.Sprintf("read input failed: %v", err))
		}
		doc, err := jsonpath.DecodeStrict(rawInput)
		if err != nil {
			return fail(1, fmt.Sprintf("invalid JSON payload: %v", err))
		}
		res := prog.Evaluate(filter.EvalInput{
			Doc:          doc,
			Headers:      httpHdrs,
			PayloadBytes: int64(len(rawInput)),
			ContentType:  ct,
			GCSMeta:      gcsMeta,
			Trace:        *trace,
		})
		if *asJSON {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			_ = enc.Encode(res)
		} else {
			printEvalResult(out, 0, res, false)
		}
		return 0
	}

	batchReader := in
	if *inputPath != "" && *inputPath != "-" {
		f, err := os.Open(*inputPath)
		if err != nil {
			return fail(1, fmt.Sprintf("read input failed: %v", err))
		}
		defer f.Close()
		batchReader = f
	}

	var results []filter.EvalResult
	forwarded := 0
	dropped := 0
	lineNum := 0
	sc := bufio.NewScanner(batchReader)
	sc.Buffer(make([]byte, 0, 64*1024), maxInputBytes)
	for sc.Scan() {
		lineNum++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		doc, err := jsonpath.DecodeStrict(line)
		if err != nil {
			return fail(1, fmt.Sprintf("line %d invalid JSON: %v", lineNum, err))
		}
		res := prog.Evaluate(filter.EvalInput{
			Doc:          doc,
			Headers:      httpHdrs,
			PayloadBytes: int64(len(line)),
			ContentType:  ct,
			GCSMeta:      gcsMeta,
			Trace:        *trace,
		})
		if res.Action == filter.ActionForward {
			forwarded++
		} else {
			dropped++
		}
		if *asJSON {
			results = append(results, res)
		} else {
			printEvalResult(out, lineNum, res, true)
		}
	}
	if err := sc.Err(); err != nil {
		return fail(1, fmt.Sprintf("scan batch input: %v", err))
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"mode":      prog.Mode(),
			"total":     forwarded + dropped,
			"forwarded": forwarded,
			"dropped":   dropped,
			"results":   results,
		})
	} else {
		fmt.Fprintf(out, "summary total=%d forwarded=%d dropped=%d\n", forwarded+dropped, forwarded, dropped)
	}
	return 0
}

func printEvalResult(w io.Writer, lineNum int, res filter.EvalResult, withLine bool) {
	prefix := ""
	if withLine {
		prefix = fmt.Sprintf("line=%d ", lineNum)
	}
	if res.MatchedRuleID != "" {
		fmt.Fprintf(w, "%saction=%s matched_rule_id=%s matched_rule=%q\n", prefix, res.Action, res.MatchedRuleID, res.MatchedRuleName)
	} else {
		fmt.Fprintf(w, "%saction=%s\n", prefix, res.Action)
	}
	for _, tr := range res.Trace {
		fmt.Fprintf(w, "  trace id=%s name=%q enabled=%t matched=%t\n", tr.RuleID, tr.RuleName, tr.Enabled, tr.Matched)
	}
}

func runDedupeTest(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("dedupe-test", flag.ContinueOnError)
	fs.SetOutput(errOut)
	expr := fs.String("expr", "", "JSONPath expression (e.g. $.po_number+$.vendor_id)")
	gcsHash := fs.String("gcs-hash", "", "Optional GCS content hash to append via collision-free composite encoding")
	inputPath := fs.String("input", "-", "Path to JSON payload (or - for stdin)")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(code int, msg string) int {
		if *asJSON {
			emitJSONError(out, map[string]any{"matched": false}, msg)
		} else {
			fmt.Fprintln(errOut, msg)
		}
		return code
	}
	if fs.NArg() > 0 {
		return fail(2, fmt.Sprintf("unexpected positional arguments: %v (use --input <file> for payload)", fs.Args()))
	}
	if strings.TrimSpace(*expr) == "" {
		return fail(2, "--expr is required")
	}
	raw, err := readInput(*inputPath, in)
	if err != nil {
		return fail(1, fmt.Sprintf("read input failed: %v", err))
	}
	key, err := jsonpath.Extract(*expr, raw)
	if err != nil {
		return fail(1, fmt.Sprintf("extract failed: %v", err))
	}
	if h := strings.TrimSpace(*gcsHash); h != "" {
		key = jsonpath.AppendComposite(key, h)
	}
	headerKey := jsonpath.SanitizeHeaderDedupeKey(key)
	hash := jsonpath.HashKey(key)
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"matched":    true,
			"key":        key,
			"header_key": headerKey,
			"hash":       hash,
		})
	} else {
		fmt.Fprintf(out, "key=%s\nheader_key=%s\nsha256=%s\n", key, headerKey, hash)
	}
	return 0
}

func runVerify(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(errOut)
	preset := fs.String("preset", sig.PresetSieveHook, "Signature preset: sievehook|hmac_hook|hmac_stripe|hmac_github|hmac_shopify|hmac_linear|hmac_slack|hmac_svix|hmac_twilio")
	secretFlag := fs.String("secret", "", "Webhook HMAC secret")
	secretFile := fs.String("secret-file", "", "Path to file containing webhook HMAC secret")
	sigHeader := fs.String("sig", "", "Signature header value")
	maxAge := fs.Duration("max-age", 300*time.Second, "Max timestamp age (0 disables age check)")
	inputPath := fs.String("input", "-", "Path to raw payload body (or - for stdin)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(errOut, "unexpected positional arguments: %v (use --input <file> for payload)\n", fs.Args())
		return 2
	}
	secret, err := resolveSecret(*secretFlag, *secretFile)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	if strings.TrimSpace(*sigHeader) == "" {
		fmt.Fprintln(errOut, "--sig is required")
		return 2
	}
	body, err := readInput(*inputPath, in)
	if err != nil {
		fmt.Fprintf(errOut, "read input failed: %v\n", err)
		return 1
	}
	if err := sig.VerifyHeader(*preset, secret, *sigHeader, body, time.Now(), *maxAge); err != nil {
		fmt.Fprintf(errOut, "verification failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(out, "verified preset=%s bytes=%d\n", *preset, len(body))
	return 0
}

func runSign(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(errOut)
	preset := fs.String("preset", sig.PresetSieveHook, "Signature preset: sievehook|hmac_hook|hmac_stripe|hmac_github|hmac_shopify|hmac_linear|hmac_slack|hmac_svix|hmac_twilio")
	secretFlag := fs.String("secret", "", "Webhook HMAC secret")
	secretFile := fs.String("secret-file", "", "Path to file containing webhook HMAC secret")
	ts := fs.Int64("ts", 0, "Unix timestamp override (0 = now)")
	inputPath := fs.String("input", "-", "Path to raw payload body (or - for stdin)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(errOut, "unexpected positional arguments: %v (use --input <file> for payload)\n", fs.Args())
		return 2
	}
	if *ts < 0 {
		fmt.Fprintln(errOut, "--ts must be >= 0 (0 = now)")
		return 2
	}
	secret, err := resolveSecret(*secretFlag, *secretFile)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	body, err := readInput(*inputPath, in)
	if err != nil {
		fmt.Fprintf(errOut, "read input failed: %v\n", err)
		return 1
	}
	nowUnix := *ts
	if nowUnix == 0 {
		nowUnix = time.Now().Unix()
	}
	hdr, val, err := sig.SignHeader(*preset, secret, nowUnix, body)
	if err != nil {
		fmt.Fprintf(errOut, "sign failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(out, "%s: %s\n", hdr, val)
	return 0
}
