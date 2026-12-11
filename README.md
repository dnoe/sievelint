# sievelint

Zero-dependency, zero-float (`big.Rat`) MIT-licensed Go library, CLI, and stdio MCP server for testing **SieveHook** webhook filter AST rules, exact fixed-point decimal predicates, JSONPath deduplication keys, and HMAC-SHA256 signatures offline.

Companion open-source CLI to [https://sievehook.dev](https://sievehook.dev).

## Installation

### Homebrew (macOS / Linux)

```bash
brew install dnoe/tap/sievelint
```

### Go Install

```bash
go install github.com/dnoe/sievelint/cmd/sievelint@latest
```

## CLI Usage

### 1. Validate filter rules (`lint`)

Validate rule AST depth, RE2 regexes, exact decimal syntax, and `filter_out` / `allow_only` mode before pushing routes to the SieveHook API:

```bash
sievelint lint --rules rules.json --mode filter_out
```

### 2. Dry-run & trace webhook payloads (`eval`)

Test single payloads or batch NDJSON webhook logs with exact `*big.Rat` fixed-point decimal comparisons (never `float64`) and simulated HTTP headers or `$gcs.*` metadata:

```bash
cat webhook.json | sievelint eval --rules rules.json --mode filter_out --trace
cat sample-logs.ndjson | sievelint eval --rules rules.json --batch --gcs-size 4096 --json
```

### 3. Test composite JSONPath deduplication (`dedupe-test`)

```bash
echo '{"po_number":"PO-42","vendor_id":"ACME"}' | \
  sievelint dedupe-test --expr '$.po_number+$.vendor_id' --json
```

### 4. Sign & verify webhook HMAC headers (`sign` / `verify`)

Supports `sievehook` (`X-SieveHook-Signature`), `hmac_hook`, `hmac_stripe`, `hmac_github`, and `hmac_shopify`:

```bash
sievelint sign --preset sievehook --secret whsec_demo < webhook.json
sievelint verify --preset sievehook --secret whsec_demo --sig "t=...,v1=..." < webhook.json
```

### 5. Offline MCP Server (`mcp`)

Run `sievelint mcp` over stdio to expose `lint_rules`, `eval_filter`, `dedupe_test`, `verify_signature`, and `sign_webhook` to AI coding assistants:

```json
{
  "mcpServers": {
    "sievelint": {
      "command": "sievelint",
      "args": ["mcp"]
    }
  }
}
```

## Go Library Usage

Import `github.com/dnoe/sievelint/pkg/filter` and `github.com/dnoe/sievelint/pkg/jsonpath` directly in unit tests or webhook consumers with zero external dependencies and zero `float32`/`float64` arithmetic.

## License

MIT — see [LICENSE](LICENSE).
