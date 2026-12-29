package sig

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestNewSignaturePresetsParity(t *testing.T) {
	now := time.Unix(1700000000, 0)
	body := []byte(`{"event":"test.ok"}`)

	// 1. hmac_linear
	linHdr, linVal, err := SignHeader(PresetLinear, "lin_sec", now.Unix(), body)
	if err != nil || linHdr != "Linear-Signature" {
		t.Fatalf("SignHeader linear failed: hdr=%q err=%v", linHdr, err)
	}
	if err := VerifyHeader(PresetLinear, "lin_sec", linVal, body, now, 0); err != nil {
		t.Fatalf("VerifyHeader linear failed: %v", err)
	}
	if err := VerifyRequest(PresetLinear, "lin_sec", http.Header{"Linear-Signature": {linVal}}, body, now, 0); err != nil {
		t.Fatalf("VerifyRequest linear failed: %v", err)
	}
	if err := VerifyHeader(PresetLinear, "lin_sec", "deadbeef", body, now, 0); err == nil {
		t.Fatal("expected bad linear sig rejected")
	}

	// 2. hmac_slack
	slVal, err := SignSlack("sl_sec", now.Unix(), body)
	if err != nil {
		t.Fatalf("SignSlack: %v", err)
	}
	slH := http.Header{
		"X-Slack-Request-Timestamp": {strconv.FormatInt(now.Unix(), 10)},
		"X-Slack-Signature":         {slVal},
	}
	if err := VerifyRequest(PresetSlack, "sl_sec", slH, body, now, 5*time.Minute); err != nil {
		t.Fatalf("VerifyRequest slack failed: %v", err)
	}
	if err := VerifyRequest(PresetSlack, "sl_sec", slH, body, now.Add(10*time.Minute), 5*time.Minute); err == nil {
		t.Fatal("expected stale slack sig rejected")
	}
	if err := VerifyHeader(PresetSlack, "sl_sec", slVal, body, now, 5*time.Minute); err == nil {
		t.Fatal("expected VerifyHeader slack to require VerifyRequest")
	}

	// 3. hmac_svix (with whsec_ base64 secret + webhook-* headers)
	rawKey := []byte("0123456789abcdef0123456789abcdef")
	whsec := "whsec_" + base64.StdEncoding.EncodeToString(rawKey)
	svSig, err := SignSvix(whsec, "msg_123", now.Unix(), body)
	if err != nil {
		t.Fatalf("SignSvix: %v", err)
	}
	svH := http.Header{}
	svH.Set("svix-id", "msg_123")
	svH.Set("svix-timestamp", strconv.FormatInt(now.Unix(), 10))
	svH.Set("svix-signature", "v1,invalid "+svSig)
	if err := VerifyRequest(PresetSvix, whsec, svH, body, now, 5*time.Minute); err != nil {
		t.Fatalf("VerifyRequest svix failed: %v", err)
	}
	whH := http.Header{}
	whH.Set("webhook-id", "msg_123")
	whH.Set("webhook-timestamp", strconv.FormatInt(now.Unix(), 10))
	whH.Set("webhook-signature", svSig)
	if err := VerifyRequest(PresetSvix, whsec, whH, body, now, 5*time.Minute); err != nil {
		t.Fatalf("VerifyRequest standard-webhooks svix failed: %v", err)
	}
	if err := VerifyRequest(PresetSvix, whsec, svH, body, now.Add(10*time.Minute), 5*time.Minute); err == nil {
		t.Fatal("expected stale svix sig rejected")
	}

	// 4. hmac_twilio (form-encoded + JSON with bodySHA256)
	formBody := []byte("To=%2B1666&From=%2B1555&Tag=b&Tag=a")
	formURL := "https://api.sievehook.dev/v1/in/rte_tw"
	twFormSig, err := SignTwilio("tw_sec", formURL, "application/x-www-form-urlencoded", formBody)
	if err != nil {
		t.Fatalf("SignTwilio form: %v", err)
	}
	if err := VerifyRequestWithURL(PresetTwilio, "tw_sec", formURL, http.Header{
		"Content-Type":       {"application/x-www-form-urlencoded"},
		"X-Twilio-Signature": {twFormSig},
	}, formBody, now, 0); err != nil {
		t.Fatalf("VerifyRequestWithURL twilio form failed: %v", err)
	}

	sum := sha256.Sum256(body)
	jsonURL := "https://api.sievehook.dev/v1/in/rte_tw?bodySHA256=" + hex.EncodeToString(sum[:])
	twJSONSig, err := SignTwilio("tw_sec", jsonURL, "application/json", body)
	if err != nil {
		t.Fatalf("SignTwilio json: %v", err)
	}
	if err := VerifyRequestWithURL(PresetTwilio, "tw_sec", jsonURL, http.Header{
		"Content-Type":       {"application/json"},
		"X-Twilio-Signature": {twJSONSig},
	}, body, now, 0); err != nil {
		t.Fatalf("VerifyRequestWithURL twilio json failed: %v", err)
	}
	if err := VerifyRequestWithURL(PresetTwilio, "tw_sec", "https://api.sievehook.dev/v1/in/rte_tw?bodySHA256="+hex.EncodeToString(make([]byte, 32)), http.Header{
		"Content-Type":       {"application/json"},
		"X-Twilio-Signature": {twJSONSig},
	}, body, now, 0); err == nil {
		t.Fatal("expected mismatched bodySHA256 rejected")
	}
}
