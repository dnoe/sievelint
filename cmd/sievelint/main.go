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
	version = "0.1.0"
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
  sievelint eval        --rules <file> [--mode filter_out|allow_only] [--input <file|->] [--batch] [--header Key:Value ...] [--trace] [--json]
  sievelint dedupe-test --expr '$.po_number+$.vendor_id' [--input <file|->] [--json]
  sievelint verify      --preset <sievehook|hmac_hook|hmac_stripe|hmac_github|hmac_shopify> --secret <s> --sig <hdr> [--max-age 5m] [--input <file|->]
  sievelint sign        --preset <sievehook|hmac_hook|hmac_stripe|hmac_github|hmac_shopify> --secret <s> [--ts <unix>] [--input <file|->]
  sievelint mcp         Run offline JSON-RPC MCP server on stdio
  sievelint version     Print version
`)
}

func readInput(path string, in io.Reader) ([]byte, error) {
	if path == "" || path == "-" {
		return io.ReadAll(io.LimitReader(in, 4<<20))
	}
	return os.ReadFile(path)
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
	if strings.TrimSpace(*rulesPath) == "" {
		fmt.Fprintln(errOut, "--rules is required")
		return 2
	}
	raw, err := readInput(*rulesPath, in)
	if err != nil {
		fmt.Fprintf(errOut, "read rules failed: %v\n", err)
		return 1
	}
	normMode, err := filter.NormalizeMode(*mode)
	if err != nil {
		if *asJSON {
			_ = json.NewEncoder(out).Encode(map[string]any{"valid": false, "error": err.Error()})
		} else {
			fmt.Fprintf(errOut, "invalid rules: %v\n", err)
		}
		return 1
	}
	rules, err := filter.DecodeRulesJSON(raw)
	if err != nil {
		if *asJSON {
			_ = json.NewEncoder(out).Encode(map[string]any{"valid": false, "error": err.Error()})
		} else {
			fmt.Fprintf(errOut, "invalid rules: %v\n", err)
		}
		return 1
	}
	prog, err := filter.Compile(normMode, rules)
	if err != nil {
		if *asJSON {
			_ = json.NewEncoder(out).Encode(map[string]any{"valid": false, "error": err.Error()})
		} else {
			fmt.Fprintf(errOut, "invalid rules: %v\n", err)
		}
		return 1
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
	rulesPath := fs.String("rules", "", "Path to JSON rules file")
	mode := fs.String("mode", filter.ModeFilterOut, "Filter mode: filter_out or allow_only")
	inputPath := fs.String("input", "-", "Path to JSON payload or NDJSON file (or - for stdin)")
	batch := fs.Bool("batch", false, "Evaluate input line-by-line (NDJSON)")
	trace := fs.Bool("trace", false, "Include per-rule match trace")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	gcsSize := fs.Int64("gcs-size", -1, "Simulated $gcs.size bytes (-1 disables GCS metadata unless other gcs flags are set)")
	gcsCT := fs.String("gcs-content-type", "", "Simulated $gcs.content_type")
	gcsCRC32C := fs.String("gcs-crc32c", "", "Simulated $gcs.crc32c")
	gcsMD5 := fs.String("gcs-md5", "", "Simulated $gcs.md5")
	gcsHash := fs.String("gcs-hash", "", "Simulated $gcs.hash")
	var hdrs headerFlags
	fs.Var(&hdrs, "header", "HTTP header Key:Value (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*rulesPath) == "" {
		fmt.Fprintln(errOut, "--rules is required")
		return 2
	}
	rulesRaw, err := os.ReadFile(*rulesPath)
	if err != nil {
		fmt.Fprintf(errOut, "read rules failed: %v\n", err)
		return 1
	}
	prog, err := filter.CompileRulesJSON(*mode, rulesRaw)
	if err != nil {
		fmt.Fprintf(errOut, "compile rules failed: %v\n", err)
		return 1
	}
	httpHdrs := http.Header{}
	for _, h := range hdrs {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) != 2 {
			fmt.Fprintf(errOut, "invalid --header %q (expected Key:Value)\n", h)
			return 2
		}
		httpHdrs.Add(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
	}
	ct := httpHdrs.Get("Content-Type")
	if ct == "" {
		ct = "application/json"
	}
	var gcsMeta *filter.GCSMetadata
	if *gcsSize >= 0 || *gcsCT != "" || *gcsCRC32C != "" || *gcsMD5 != "" || *gcsHash != "" {
		sz := *gcsSize
		if sz < 0 {
			sz = 0
		}
		gcsMeta = &filter.GCSMetadata{
			Size:        sz,
			ContentType: *gcsCT,
			CRC32C:      *gcsCRC32C,
			MD5:         *gcsMD5,
			Hash:        *gcsHash,
		}
	}

	rawInput, err := readInput(*inputPath, in)
	if err != nil {
		fmt.Fprintf(errOut, "read input failed: %v\n", err)
		return 1
	}

	if !*batch {
		doc, err := jsonpath.DecodeStrict(rawInput)
		if err != nil {
			fmt.Fprintf(errOut, "invalid JSON payload: %v\n", err)
			return 1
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

	var results []filter.EvalResult
	forwarded := 0
	dropped := 0
	lineNum := 0
	sc := bufio.NewScanner(bytes.NewReader(rawInput))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		lineNum++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		doc, err := jsonpath.DecodeStrict(line)
		if err != nil {
			fmt.Fprintf(errOut, "line %d invalid JSON: %v\n", lineNum, err)
			return 1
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
		fmt.Fprintf(errOut, "scan batch input: %v\n", err)
		return 1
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
	inputPath := fs.String("input", "-", "Path to JSON payload (or - for stdin)")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*expr) == "" {
		fmt.Fprintln(errOut, "--expr is required")
		return 2
	}
	raw, err := readInput(*inputPath, in)
	if err != nil {
		fmt.Fprintf(errOut, "read input failed: %v\n", err)
		return 1
	}
	key, err := jsonpath.Extract(*expr, raw)
	if err != nil {
		if *asJSON {
			_ = json.NewEncoder(out).Encode(map[string]any{"matched": false, "error": err.Error()})
		} else {
			fmt.Fprintf(errOut, "extract failed: %v\n", err)
		}
		return 1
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
	preset := fs.String("preset", sig.PresetSieveHook, "Signature preset: sievehook|hmac_hook|hmac_stripe|hmac_github|hmac_shopify")
	secret := fs.String("secret", "", "Webhook HMAC secret")
	sigHeader := fs.String("sig", "", "Signature header value")
	maxAge := fs.Duration("max-age", 0, "Max timestamp age (0 disables age check)")
	inputPath := fs.String("input", "-", "Path to raw payload body (or - for stdin)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*secret) == "" || strings.TrimSpace(*sigHeader) == "" {
		fmt.Fprintln(errOut, "--secret and --sig are required")
		return 2
	}
	body, err := readInput(*inputPath, in)
	if err != nil {
		fmt.Fprintf(errOut, "read input failed: %v\n", err)
		return 1
	}
	if err := sig.VerifyHeader(*preset, *secret, *sigHeader, body, time.Now(), *maxAge); err != nil {
		fmt.Fprintf(errOut, "verification failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(out, "verified preset=%s bytes=%d\n", *preset, len(body))
	return 0
}

func runSign(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(errOut)
	preset := fs.String("preset", sig.PresetSieveHook, "Signature preset: sievehook|hmac_hook|hmac_stripe|hmac_github|hmac_shopify")
	secret := fs.String("secret", "", "Webhook HMAC secret")
	ts := fs.Int64("ts", 0, "Unix timestamp override (0 = now)")
	inputPath := fs.String("input", "-", "Path to raw payload body (or - for stdin)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*secret) == "" {
		fmt.Fprintln(errOut, "--secret is required")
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
	hdr, val, err := sig.SignHeader(*preset, *secret, nowUnix, body)
	if err != nil {
		fmt.Fprintf(errOut, "sign failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(out, "%s: %s\n", hdr, val)
	return 0
}
