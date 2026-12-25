package jsonpath

import (
	"errors"
	"strings"
	"testing"
)

func TestExtractCompositeAndHash(t *testing.T) {
	payload := []byte(`{"po_number":"PO-42","vendor_id":"ACME","lines":[{"sku":"A1"}]}`)
	key, err := Extract("$.po_number+$.vendor_id+$.lines[0].sku", payload)
	if err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if headerKey := SanitizeHeaderDedupeKey(key); headerKey != "PO-42:ACME:A1" {
		t.Fatalf("SanitizeHeaderDedupeKey = %q, want PO-42:ACME:A1", headerKey)
	}
	h := HashKey(key)
	if len(h) != 64 {
		t.Fatalf("expected 64-char sha256 hex, got %d (%q)", len(h), h)
	}
}

func TestValidateAndErrors(t *testing.T) {
	if err := Validate("$.data.object.id"); err != nil {
		t.Fatalf("unexpected Validate error: %v", err)
	}
	if err := Validate("data.object.id"); err == nil {
		t.Fatal("expected Validate error for missing $.")
	}
	_, err := Extract("$.missing", []byte(`{"other":1}`))
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	deep := strings.Repeat("[", 40) + "1" + strings.Repeat("]", 40)
	if _, err := DecodeStrict([]byte(deep)); err == nil {
		t.Fatal("expected max depth error")
	}
}

func TestCompositeDelimiterCollisionResistance(t *testing.T) {
	k1, err := Extract("$.a+$.b", []byte("{\"a\":\"x\\u001fy\",\"b\":\"z\"}"))
	if err != nil {
		t.Fatal(err)
	}
	k2, err := Extract("$.a+$.b", []byte("{\"a\":\"x\",\"b\":\"y\\u001fz\"}"))
	if err != nil {
		t.Fatal(err)
	}
	if HashKey(k1) == HashKey(k2) {
		t.Fatalf("expected distinct composite hashes for 0x1f-containing inputs, both=%s", HashKey(k1))
	}

	c1, err := Extract("$.a+$.b", []byte(`{"a":"x:y","b":"z"}`))
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Extract("$.a+$.b", []byte(`{"a":"x","b":"y:z"}`))
	if err != nil {
		t.Fatal(err)
	}
	h1 := SanitizeHeaderDedupeKey(c1)
	h2 := SanitizeHeaderDedupeKey(c2)
	if h1 == h2 {
		t.Fatalf("expected distinct header keys for colon inputs, both=%q", h1)
	}
	if h1 != "x%3Ay:z" || h2 != "x:y%3Az" {
		t.Fatalf("unexpected escaped composite headers: h1=%q h2=%q", h1, h2)
	}
	if single, err := Extract("$.id", []byte(`{"id":"urn:uuid:123"}`)); err != nil || SanitizeHeaderDedupeKey(single) != "urn:uuid:123" {
		t.Fatalf("expected single-term key preserved, got %q err=%v", single, err)
	}
}

func TestHashBodyLexerCompositeAndDuplicateKeys(t *testing.T) {
	body := []byte(`{"id":"1"}`)
	hb := HashBody(body)
	if len(hb) != 64 || hb == HashKey(string(body)) {
		t.Fatalf("expected domain-separated 64-char HashBody, got %q vs HashKey %q", hb, HashKey(string(body)))
	}

	// Composite splitter keeps '+' inside quotes/brackets intact while splitting top-level '+'.
	doc, err := DecodeStrict([]byte(`{"a+b":"val1","a]b":"val2","c'd":"val3","arr":["x","y"]}`))
	if err != nil {
		t.Fatalf("DecodeStrict: %v", err)
	}
	cc, err := CompileComposite(`$['a+b'] + $['a]b']`)
	if err != nil {
		t.Fatalf("CompileComposite failed: %v", err)
	}
	got, err := cc.ExtractDoc(doc)
	if err != nil {
		t.Fatalf("CompiledComposite.ExtractDoc failed: %v", err)
	}
	if hk := SanitizeHeaderDedupeKey(got); hk != "val1:val2" {
		t.Fatalf("expected val1:val2, got %q", hk)
	}

	// Escaped quote inside bracket key.
	if val, err := Extract(`$['c\'d']`, []byte(`{"c'd":"val3"}`)); err != nil || val != "val3" {
		t.Fatalf("expected escaped quote key val3, got %q err=%v", val, err)
	}
	// Array index parses cleanly.
	if val, err := Extract(`$.arr[ 1 ]`, []byte(`{"arr":["x","y"]}`)); err != nil || val != "y" {
		t.Fatalf("expected array index y, got %q err=%v", val, err)
	}

	// Invalid bracket expressions (including RFC 9535 unions) must fail to compile.
	for _, bad := range []string{
		`$['a','b']`,
		`$["a","b"]`,
		`$[0,1]`,
		`$[-1]`,
		`$[+0]`,
		`$[*]`,
		`$['unclosed]`,
	} {
		if err := Validate(bad); err == nil {
			t.Fatalf("expected Validate error for %s", bad)
		}
		if _, err := CompileSingle(bad, false); err == nil {
			t.Fatalf("expected CompileSingle error for %s", bad)
		}
	}

	// Duplicate JSON object keys rejected at top-level and nested objects.
	for _, dupJSON := range []string{
		`{"a":1,"a":2}`,
		`{"nested":{"k":"v1","k":"v2"}}`,
	} {
		if _, err := DecodeStrict([]byte(dupJSON)); err == nil || !strings.Contains(err.Error(), "duplicate JSON object key") {
			t.Fatalf("expected duplicate JSON object key error for %s, got %v", dupJSON, err)
		}
	}
}

func TestAppendCompositeAndNIT1022(t *testing.T) {
	// AppendComposite combines single and existing composite keys collision-free.
	single := AppendComposite("PO-42", "abc123")
	if hk := SanitizeHeaderDedupeKey(single); hk != "PO-42:abc123" {
		t.Fatalf("AppendComposite single header_key = %q, want PO-42:abc123", hk)
	}
	base, err := Extract("$.a+$.b", []byte(`{"a":"x","b":"y"}`))
	if err != nil {
		t.Fatal(err)
	}
	extended := AppendComposite(base, "hash99")
	if hk := SanitizeHeaderDedupeKey(extended); hk != "x:y:hash99" {
		t.Fatalf("AppendComposite composite header_key = %q, want x:y:hash99", hk)
	}
	// Oversized composite falls back to sha256: prefix.
	big := AppendComposite(strings.Repeat("a", MaxValueLen), "extra")
	if !strings.HasPrefix(big, "sha256:") || len(big) != len("sha256:")+64 {
		t.Fatalf("expected sha256: fallback for oversized composite, got %q", big)
	}

	// Dot-notation rejects wildcards, composite '+', spaces, quotes, brackets, parens, operators.
	for _, bad := range []string{
		`$.*`,
		`$.items.*.price`,
		`$.data .id`,
		`$.items].id`,
		`$.items.length()`,
		`$.user's + $.id`,
		`$.0`,
	} {
		if err := Validate(bad); err == nil {
			t.Fatalf("expected Validate error for %q", bad)
		}
	}
	if _, err := CompileSingle(`$.tenant+$.event_id`, false); err == nil {
		t.Fatal("expected CompileSingle error for composite '+' in dot-notation")
	}

	// Valid hyphenated dot-notation remains accepted.
	if val, err := Extract(`$.event-id`, []byte(`{"event-id":"evt_1"}`)); err != nil || val != "evt_1" {
		t.Fatalf("expected hyphenated dot field evt_1, got %q err=%v", val, err)
	}

	// UTF-16 surrogate pair decoding matches DecodeStrict's non-BMP UTF-8 key.
	emojiPayload := []byte("{\"😀\":\"grin\"}")
	if val, err := Extract(`$["\ud83d\ude00"]`, emojiPayload); err != nil || val != "grin" {
		t.Fatalf("expected surrogate pair key match grin, got %q err=%v", val, err)
	}

	// Unpaired surrogates and invalid escapes must be rejected.
	for _, badEsc := range []string{
		`$["\ud800"]`,
		`$["\ude00"]`,
		`$["\ud83d\u0041"]`,
		`$["\x"]`,
		`$['a' + 'b']`,
		`$['unclosed`,
	} {
		if err := Validate(badEsc); err == nil {
			t.Fatalf("expected Validate error for %q", badEsc)
		}
	}
}

func TestSingleKeyCompositeDomainSeparation(t *testing.T) {
	singleSpoof, err := Extract("$.id", []byte("{\"id\":\"\\u001f1:x1:y\"}"))
	if err != nil {
		t.Fatalf("Extract single spoof failed: %v", err)
	}
	comp, err := Extract("$.a+$.b", []byte(`{"a":"x","b":"y"}`))
	if err != nil {
		t.Fatalf("Extract composite failed: %v", err)
	}
	if singleSpoof == comp {
		t.Fatalf("expected single key starting with \\x1f to be domain-separated from composite, both=%q", singleSpoof)
	}
	if HashKey(singleSpoof) == HashKey(comp) {
		t.Fatalf("expected distinct hashes for spoofed single key vs composite, both=%s", HashKey(singleSpoof))
	}
	if !strings.HasPrefix(singleSpoof, singleEscapePrefix) {
		t.Fatalf("expected singleEscapePrefix on spoofed single key, got %q", singleSpoof)
	}
	if _, ok := decodeLengthPrefixedComposite(singleSpoof); ok {
		t.Fatalf("decodeLengthPrefixedComposite must return false for escaped single key %q", singleSpoof)
	}

	// Normal non-\x1f single keys remain unaltered.
	normal, err := Extract("$.id", []byte(`{"id":"urn:uuid:123"}`))
	if err != nil {
		t.Fatalf("Extract normal failed: %v", err)
	}
	if normal != "urn:uuid:123" || EscapeSingleKey(normal) != "urn:uuid:123" {
		t.Fatalf("expected normal single key unaltered, got %q", normal)
	}

	// AppendComposite unwraps singleEscapePrefix before encoding [rawBase, extra].
	appendedSingle := AppendComposite(singleSpoof, "extra")
	expectedAppended := encodeCompositeValues([]string{"\x1f1:x1:y", "extra"})
	if appendedSingle != expectedAppended {
		t.Fatalf("AppendComposite(singleSpoof, extra) = %q, want %q", appendedSingle, expectedAppended)
	}
	if hk := SanitizeHeaderDedupeKey(appendedSingle); hk != "1%3Ax1%3Ay:extra" {
		t.Fatalf("SanitizeHeaderDedupeKey(appendedSingle) = %q, want %q", hk, "1%3Ax1%3Ay:extra")
	}

	// SanitizeHeaderDedupeKey unwraps singleEscapePrefix and strips control chars without splitting on \x1f.
	if hk := SanitizeHeaderDedupeKey(singleSpoof); hk != "1:x1:y" {
		t.Fatalf("SanitizeHeaderDedupeKey(singleSpoof) = %q, want %q", hk, "1:x1:y")
	}
	withMidCtrl := EscapeSingleKey("\x1fa\x1fb")
	if hk := SanitizeHeaderDedupeKey(withMidCtrl); hk != "ab" {
		t.Fatalf("SanitizeHeaderDedupeKey(withMidCtrl) = %q, want %q (must not split on \\x1f)", hk, "ab")
	}
}
