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

	// Non-positive timestamps (0 or negative) must fail closed even when maxAge == 0.
	for _, badTS := range []int64{0, -1, -9223372036854775808} {
		_, badSig, err := SignHeader(PresetSieveHook, secret, badTS, body)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyHeader(PresetSieveHook, secret, badSig, body, now, 0); err == nil {
			t.Fatalf("expected VerifyHeader to reject non-positive ts=%d", badTS)
		}
	}
}
