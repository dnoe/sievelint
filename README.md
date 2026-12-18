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

Always decode webhook payloads with `jsonpath.DecodeStrict` (which uses `json.Decoder.UseNumber()`, enforces depth limits, and rejects duplicate keys) rather than `json.Unmarshal`, which produces `float64` numbers that `Program.Evaluate` will not match:

```go
prog, err := filter.CompileRulesJSON(filter.ModeFilterOut, rulesJSON)
if err != nil {
    return err
}
doc, err := jsonpath.DecodeStrict(payloadBytes)
if err != nil {
    return err
}
res := prog.Evaluate(filter.EvalInput{
    Doc:          doc,
    PayloadBytes: int64(len(payloadBytes)),
    Trace:        true,
})
```

## GitHub Action (Offline CI/CD)

Lint SieveHook filter rule ASTs, RE2 regexes, and exact decimal predicates directly in pull requests — **100% offline** in the GitHub runner using a SHA-256 verified static binary (no API keys, no network egress, zero rule or payload data leaves your runner).

```yaml
name: Lint SieveHook Rules
on: [pull_request]

jobs:
  sievelint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Lint webhook filter rules
        uses: dnoe/sievelint@v0
        with:
          files: "webhooks/rules/*.json"
          mode: filter_out
```

Failed files emit inline GitHub PR `::error file=...::` annotations and a Markdown status table in the Job Summary (`GITHUB_STEP_SUMMARY`).

| Input | Default | Description |
| --- | --- | --- |
| `files` | *(required)* | Newline- or space-separated file paths, directories, or glob patterns of JSON rule files. |
| `mode` | `filter_out` | Filter mode: `filter_out` or `allow_only`. |
| `extra-args` | `""` | Additional CLI flags passed to `sievelint lint`. |
| `version` | `latest` | Release tag (e.g. `v0.1.1`), `latest`, or `source`. |

**Outputs:** `checked` (number of files linted) and `failed` (number of failing files).

## Offline CLI & Action vs. Hosted Production API

| Capability | `sievelint` (MIT CLI / Action / MCP, `$0`) | [`sievehook.dev`](https://sievehook.dev) Hosted Production API |
| --- | --- | --- |
| Best for | Offline rule AST linting, local `eval` / `dedupe-test`, HMAC signing/verification, and PR CI gates | Managed production webhook filtering, noise suppression, and composite deduplication at the edge |
| Execution | 100% local / in-runner static binary (zero egress) | Managed edge ingress with HMAC verification, live `$gcs.*` metadata enrichment, and exact-decimal AST evaluation |
| Observability & Control | Local stdout / JSON / GitHub Job Summary | Live drop/forward audit logs, rule match metrics, and zero-downtime route updates |

## Composable Webhook Pipeline & Related Tools

`sievelint` / [`sievehook.dev`](https://sievehook.dev) is designed to compose cleanly with companion webhook pipeline mix-ins:

- **Transform & Fan-Out:** [`maphook.dev`](https://maphook.dev) / [`maplint`](https://github.com/dnoe/maplint) — zero-float schema mapping, `1 → N` envelope splitting, crosswalk lookups, and multi-format rendering.
- **Durable Delivery & Replay:** [`spoolhook.dev`](https://spoolhook.dev) / `spoolctl` — durable webhook queuing, exponential backoff, and dead-letter replay.

Part of the [`isomerica.net`](https://isomerica.net) suite of deterministic protocol & document parsers:

- **Supply Chain & EDI:** [`x12hook.dev`](https://x12hook.dev) · [`edifacthook.dev`](https://edifacthook.dev) · [`cxmlhook.dev`](https://cxmlhook.dev) · [`cargohook.dev`](https://cargohook.dev) · [`as2hook.dev`](https://as2hook.dev)
- **Treasury, Legal & E-Invoicing:** [`record88.dev`](https://record88.dev) · [`ledeshook.dev`](https://ledeshook.dev) · [`zughook.dev`](https://zughook.dev)
- **Project Controls & EV Charging:** [`xerhook.dev`](https://xerhook.dev) · [`ocpphook.dev`](https://ocpphook.dev)

## License

MIT — see [LICENSE](LICENSE).
