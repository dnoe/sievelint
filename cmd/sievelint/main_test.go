package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLintAndEvalCLI(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.json")
	rules := `[
		{"id":"drop-zero","name":"Drop $0 orders","match":{"path":"$.amount","op":"eq","value":0.00}},
		{"id":"drop-small-gcs","name":"Drop tiny GCS blobs","match":{"path":"$gcs.size","op":"lt","value":100}}
	]`
	if err := os.WriteFile(rulesPath, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	code := run([]string{"lint", "--rules", rulesPath, "--mode", "filter_out", "--json"}, nil, &out, &errOut)
	if code != 0 {
		t.Fatalf("lint failed code=%d err=%s", code, errOut.String())
	}
	var lintResp map[string]any
	if err := json.Unmarshal(out.Bytes(), &lintResp); err != nil {
		t.Fatal(err)
	}
	if lintResp["valid"] != true || lintResp["uses_gcs_metadata"] != true {
		t.Fatalf("unexpected lint output: %+v", lintResp)
	}

	// Evaluate exact decimal $0.000 against "0.00"
	out.Reset()
	errOut.Reset()
	code = run([]string{"eval", "--rules", rulesPath, "--trace", "--json"}, strings.NewReader(`{"amount":0.000}`), &out, &errOut)
	if code != 0 {
		t.Fatalf("eval failed code=%d err=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"action": "drop"`) || !strings.Contains(out.String(), `"drop-zero"`) {
		t.Fatalf("expected drop-zero match, got %s", out.String())
	}

	// Evaluate simulated GCS metadata
	out.Reset()
	errOut.Reset()
	code = run([]string{"eval", "--rules", rulesPath, "--gcs-size", "42", "--json"}, strings.NewReader(`{"amount":"19.99"}`), &out, &errOut)
	if code != 0 {
		t.Fatalf("eval gcs failed code=%d err=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"drop-small-gcs"`) {
		t.Fatalf("expected drop-small-gcs match, got %s", out.String())
	}

	// Batch NDJSON eval
	out.Reset()
	errOut.Reset()
	ndjson := "{\"amount\":0.00}\n{\"amount\":49.95}\n"
	code = run([]string{"eval", "--rules", rulesPath, "--batch", "--gcs-size", "1024", "--json"}, strings.NewReader(ndjson), &out, &errOut)
	if code != 0 {
		t.Fatalf("batch eval failed code=%d err=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"dropped": 1`) || !strings.Contains(out.String(), `"forwarded": 1`) {
		t.Fatalf("expected 1 dropped / 1 forwarded, got %s", out.String())
	}
}

func TestDedupeSignVerifyVersion(t *testing.T) {
	var out, errOut bytes.Buffer

	if code := run([]string{"--version"}, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "sievelint 0.1.2") {
		t.Fatalf("version failed code=%d out=%s", code, out.String())
	}

	// Absent Content-Type must not fabricate "application/json".
	dir := dirSafe(t)
	ctRules := filepath.Join(dir, "ct.json")
	if err := os.WriteFile(ctRules, []byte(`[{"id":"missing-ct","match":{"path":"$meta.content_type","op":"missing"}}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"eval", "--rules", ctRules, "--json"}, strings.NewReader(`{"ok":true}`), &out, &errOut); code != 0 || !strings.Contains(out.String(), `"action": "drop"`) {
		t.Fatalf("expected missing $meta.content_type to drop when Content-Type absent, code=%d out=%s err=%s", code, out.String(), errOut.String())
	}

	out.Reset()
	if code := run([]string{"dedupe-test", "--expr", "$.po+$.vendor", "--json"}, strings.NewReader(`{"po":"PO100","vendor":"ACME"}`), &out, &errOut); code != 0 {
		t.Fatalf("dedupe-test failed code=%d err=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"header_key": "PO100:ACME"`) {
		t.Fatalf("unexpected dedupe-test output: %s", out.String())
	}

	out.Reset()
	payload := `{"event":"order.created"}`
	if code := run([]string{"sign", "--preset", "sievehook", "--secret", "s3cr3t", "--ts", "1700000000"}, strings.NewReader(payload), &out, &errOut); code != 0 {
		t.Fatalf("sign failed code=%d err=%s", code, errOut.String())
	}
	hdrLine := strings.TrimSpace(out.String())
	sigVal := strings.TrimSpace(strings.TrimPrefix(hdrLine, "X-SieveHook-Signature:"))

	out.Reset()
	if code := run([]string{"verify", "--preset", "sievehook", "--secret", "s3cr3t", "--sig", sigVal}, strings.NewReader(payload), &out, &errOut); code == 0 {
		t.Fatalf("expected verify with default 300s max-age to reject stale signature, got code=0")
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"verify", "--preset", "sievehook", "--secret", "s3cr3t", "--sig", sigVal, "--max-age", "0"}, strings.NewReader(payload), &out, &errOut); code != 0 {
		t.Fatalf("verify with --max-age 0 failed code=%d err=%s", code, errOut.String())
	}

	// Fresh signature + --secret-file + SIEVEHOOK_SECRET
	secFile := filepath.Join(dirSafe(t), "secret.txt")
	if err := os.WriteFile(secFile, []byte("s3cr3t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	freshTS := fmt.Sprintf("%d", time.Now().Unix())
	if code := run([]string{"sign", "--preset", "sievehook", "--secret-file", secFile, "--ts", freshTS}, strings.NewReader(payload), &out, &errOut); code != 0 {
		t.Fatalf("sign --secret-file failed code=%d err=%s", code, errOut.String())
	}
	freshSig := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out.String()), "X-SieveHook-Signature:"))
	t.Setenv("SIEVEHOOK_SECRET", "s3cr3t")
	out.Reset()
	errOut.Reset()
	if code := run([]string{"verify", "--preset", "sievehook", "--sig", freshSig}, strings.NewReader(payload), &out, &errOut); code != 0 {
		t.Fatalf("verify via SIEVEHOOK_SECRET failed code=%d err=%s", code, errOut.String())
	}

	// Over 4 MiB stdin must fail instead of silently truncating.
	out.Reset()
	errOut.Reset()
	oversized := strings.Repeat("a", maxInputBytes+10)
	if code := run([]string{"sign", "--preset", "sievehook", "--secret", "s3cr3t"}, strings.NewReader(oversized), &out, &errOut); code == 0 {
		t.Fatalf("expected oversized stdin sign to fail instead of truncating")
	}
}

func dirSafe(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}
