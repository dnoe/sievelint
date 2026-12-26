package sig

import (
	"net/http"
	"testing"
	"time"
)

func TestSignAndVerifyPresets(t *testing.T) {
	now := time.Unix(1700000000, 0)
	body := []byte(`{"type":"invoice.paid","amount":"19.99"}`)
	secret := "whsec_test_123"

	for _, preset := range []string{PresetSieveHook, PresetHook, PresetStripe, PresetGitHub, PresetShopify} {
		hdrName, sigVal, err := SignHeader(preset, secret, now.Unix(), body)
		if err != nil {
			t.Fatalf("SignHeader(%s): %v", preset, err)
		}
		if err := VerifyHeader(preset, secret, sigVal, body, now.Add(30*time.Second), 5*time.Minute); err != nil {
			t.Fatalf("VerifyHeader(%s): %v", preset, err)
		}
		h := http.Header{}
		h.Set(hdrName, sigVal)
		if err := VerifyRequest(preset, secret, h, body, now.Add(30*time.Second), 5*time.Minute); err != nil {
			t.Fatalf("VerifyRequest(%s): %v", preset, err)
		}
		if err := VerifyHeader(preset, secret, sigVal, []byte(`{"tampered":true}`), now, 5*time.Minute); err == nil {
			t.Fatalf("VerifyHeader(%s) expected tamper failure", preset)
		}
	}

	// Expired timestamp
	_, expiredSig, err := SignHeader(PresetSieveHook, secret, now.Unix()-600, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyHeader(PresetSieveHook, secret, expiredSig, body, now, 5*time.Minute); err == nil {
		t.Fatal("expected expired signature error")
	}

	// SignHeader rejects empty secret across all presets and non-positive timestamps for timestamped presets.
	for _, preset := range []string{PresetSieveHook, PresetHook, PresetStripe, PresetGitHub, PresetShopify} {
		if _, _, err := SignHeader(preset, "", now.Unix(), body); err == nil {
			t.Fatalf("expected SignHeader(%s) to reject empty secret", preset)
		}
	}
	for _, preset := range []string{PresetSieveHook, PresetHook, PresetStripe} {
		for _, badTS := range []int64{0, -1, -9223372036854775808} {
			if _, _, err := SignHeader(preset, secret, badTS, body); err == nil {
				t.Fatalf("expected SignHeader(%s) to reject non-positive ts=%d", preset, badTS)
			}
			badSig := SignTimestamped(secret, badTS, body)
			if err := VerifyHeader(preset, secret, badSig, body, now, 0); err == nil {
				t.Fatalf("expected VerifyHeader(%s) to reject non-positive ts=%d", preset, badTS)
			}
		}
	}

	// Deterministic header selection across sorted x-*hook-signature headers and cross-header parity.
	_, validSig, _ := SignHeader(PresetSieveHook, secret, now.Unix(), body)
	_, badHookSig, _ := SignHeader(PresetSieveHook, "wrong_secret", now.Unix(), body)

	for i := 0; i < 20; i++ {
		h := http.Header{}
		h.Set("X-Zzz-Hook-Signature", validSig)
		h.Set("X-Aaa-Hook-Signature", badHookSig)
		if err := VerifyRequest(PresetHook, secret, h, body, now, 5*time.Minute); err == nil {
			t.Fatalf("iter %d: expected deterministic failure picking sorted X-Aaa-Hook-Signature", i)
		}

		h2 := http.Header{}
		h2.Set("X-Aaa-Hook-Signature", validSig)
		h2.Set("X-Zzz-Hook-Signature", badHookSig)
		if err := VerifyRequest(PresetSieveHook, secret, h2, body, now, 5*time.Minute); err != nil {
			t.Fatalf("iter %d: expected deterministic pass picking sorted X-Aaa-Hook-Signature: %v", i, err)
		}
	}

	// PresetSieveHook accepts X-Hook-Signature and PresetHook accepts X-SieveHook-Signature.
	if err := VerifyRequest(PresetSieveHook, secret, http.Header{"X-Hook-Signature": []string{validSig}}, body, now, 5*time.Minute); err != nil {
		t.Fatalf("PresetSieveHook should accept X-Hook-Signature: %v", err)
	}
	if err := VerifyRequest(PresetHook, secret, http.Header{"X-Sievehook-Signature": []string{validSig}}, body, now, 5*time.Minute); err != nil {
		t.Fatalf("PresetHook should accept X-SieveHook-Signature: %v", err)
	}

	// Negative maxAge, duplicate t=, and >16 v1= tokens must be rejected.
	if err := VerifyTimestamped(secret, validSig, body, now, -5*time.Minute); err == nil {
		t.Fatal("expected negative maxAge to fail")
	}
	dupT := "t=1700000000," + validSig
	if err := VerifyTimestamped(secret, dupT, body, now, 5*time.Minute); err == nil {
		t.Fatal("expected duplicate t= to fail")
	}
	hdr17 := "t=1700000000"
	for range 17 {
		hdr17 += ",v1=0000000000000000000000000000000000000000000000000000000000000000"
	}
	if err := VerifyTimestamped(secret, hdr17, body, now, 5*time.Minute); err == nil {
		t.Fatal("expected >16 v1= tokens to fail")
	}
}
