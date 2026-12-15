package jsonpath

import (
	"testing"
)

func FuzzJSONPathExtract(f *testing.F) {
	f.Add("$.id", `{"id":"evt_123","amount":"19.99"}`)
	f.Add("$.tenant+$.event_id", `{"tenant":"t1","event_id":42}`)
	f.Add("$['a.b'][0].c", `{"a.b":[{"c":true}]}`)
	f.Add("$", `{"ok":1}`)
	f.Add("$.a.b.c.d", `{}`)

	f.Fuzz(func(t *testing.T, expr string, rawPayload string) {
		if len(expr) > 1024 || len(rawPayload) > 32*1024 {
			return
		}
		vErr := Validate(expr)
		cc, ccErr := CompileComposite(expr)
		if (vErr == nil) != (ccErr == nil) {
			t.Fatalf("Validate vs CompileComposite mismatch for %q: %v vs %v", expr, vErr, ccErr)
		}
		_, _ = CompileSingle(expr, true)

		sanitized := SanitizeHeaderDedupeKey(rawPayload)
		for i := 0; i < len(sanitized); i++ {
			if sanitized[i] < 0x20 || sanitized[i] == 0x7f {
				t.Fatalf("SanitizeHeaderDedupeKey left control byte %#x in %q", sanitized[i], sanitized)
			}
		}

		doc, derr := DecodeStrict([]byte(rawPayload))
		if derr != nil {
			return
		}
		if ccErr == nil {
			k1, err1 := Extract(expr, []byte(rawPayload))
			k2, err2 := cc.ExtractDoc(doc)
			if (err1 == nil) != (err2 == nil) || k1 != k2 {
				t.Fatalf("Extract vs CompiledComposite.ExtractDoc mismatch for %q: (%q,%v) vs (%q,%v)", expr, k1, err1, k2, err2)
			}
			_ = HashKey(k1)
		}
		_ = HashBody([]byte(rawPayload))
	})
}
