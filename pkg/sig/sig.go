package sig

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	PresetSieveHook = "sievehook"
	PresetHook      = "hmac_hook"
	PresetStripe    = "hmac_stripe"
	PresetGitHub    = "hmac_github"
	PresetShopify   = "hmac_shopify"
	PresetTwilio    = "hmac_twilio"
	PresetSlack     = "hmac_slack"
	PresetLinear    = "hmac_linear"
	PresetSvix      = "hmac_svix"
)

var ErrInvalidSignature = errors.New("webhook signature verification failed")

// SignTimestamped formats `t=<unix>,v1=<hex>` using HMAC-SHA256("<ts>." + body).
func SignTimestamped(secret string, tsUnix int64, body []byte) string {
	ts := strconv.FormatInt(tsUnix, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return fmt.Sprintf("t=%s,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))
}

// SignSlack formats Slack's `v0=<hex>` header value for HMAC-SHA256("v0:<ts>:" + body).
func SignSlack(secret string, tsUnix int64, body []byte) (string, error) {
	if secret == "" {
		return "", errors.New("webhook secret is required")
	}
	if tsUnix <= 0 {
		return "", errors.New("timestamp must be positive unix seconds")
	}
	ts := strconv.FormatInt(tsUnix, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:"))
	mac.Write([]byte(ts))
	mac.Write([]byte(":"))
	mac.Write(body)
	return "v0=" + hex.EncodeToString(mac.Sum(nil)), nil
}

// SignSvix formats Svix / Standard Webhooks `v1,<base64>` signature value.
// Secrets prefixed with "whsec_" are base64-decoded before HMAC-SHA256.
func SignSvix(secret, msgID string, tsUnix int64, body []byte) (string, error) {
	if secret == "" {
		return "", errors.New("webhook secret is required")
	}
	if strings.TrimSpace(msgID) == "" {
		return "", errors.New("svix message ID is required")
	}
	if tsUnix <= 0 {
		return "", errors.New("timestamp must be positive unix seconds")
	}
	rawKey, err := decodeSvixSecret(secret)
	if err != nil {
		return "", err
	}
	ts := strconv.FormatInt(tsUnix, 10)
	mac := hmac.New(sha256.New, rawKey)
	mac.Write([]byte(msgID))
	mac.Write([]byte("."))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}

// SignTwilio computes Twilio's base64 HMAC-SHA1 X-Twilio-Signature header value.
func SignTwilio(secret, reqURL, contentType string, body []byte) (string, error) {
	if secret == "" || strings.TrimSpace(reqURL) == "" {
		return "", errors.New("secret and request URL are required for Twilio signing")
	}
	payload, err := buildTwilioPayload(reqURL, contentType, body)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha1.New, []byte(secret))
	mac.Write([]byte(payload))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}

// VerifyTimestamped verifies `t=<ts>,v1=<hex>` within maxAge tolerance (if maxAge > 0).
func VerifyTimestamped(secret, header string, body []byte, now time.Time, maxAge time.Duration) error {
	if maxAge < 0 {
		return fmt.Errorf("%w: maxAge must be >= 0", ErrInvalidSignature)
	}
	trimmed := strings.TrimSpace(header)
	if secret == "" || trimmed == "" || len(trimmed) > 4096 {
		return ErrInvalidSignature
	}
	var tsStr string
	var seenTS bool
	var sigs []string
	var v1Seen int
	for _, part := range strings.Split(trimmed, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "t":
			if seenTS || tsStr != "" {
				return ErrInvalidSignature
			}
			seenTS = true
			tsStr = strings.TrimSpace(kv[1])
		case "v1":
			if v1Seen >= 16 {
				return ErrInvalidSignature
			}
			v1Seen++
			sigs = append(sigs, strings.TrimSpace(kv[1]))
		}
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || ts <= 0 || len(sigs) == 0 {
		return ErrInvalidSignature
	}
	if maxAge > 0 {
		diff := now.Unix() - ts
		if diff < 0 {
			diff = -diff
		}
		if diff > int64(maxAge/time.Second) {
			return fmt.Errorf("%w: timestamp outside tolerance", ErrInvalidSignature)
		}
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsStr))
	mac.Write([]byte("."))
	mac.Write(body)
	expected := mac.Sum(nil)
	for _, s := range sigs {
		got, err := hex.DecodeString(s)
		if err == nil && len(got) == sha256.Size && subtle.ConstantTimeCompare(got, expected) == 1 {
			return nil
		}
	}
	return ErrInvalidSignature
}

// SignHeader builds the outbound signature header name and value for a given preset.
func SignHeader(preset, secret string, tsUnix int64, body []byte) (string, string, error) {
	if secret == "" {
		return "", "", errors.New("webhook secret is required")
	}
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "", PresetSieveHook:
		if tsUnix <= 0 {
			return "", "", errors.New("timestamp must be positive unix seconds")
		}
		return "X-SieveHook-Signature", SignTimestamped(secret, tsUnix, body), nil
	case "hook", PresetHook:
		if tsUnix <= 0 {
			return "", "", errors.New("timestamp must be positive unix seconds")
		}
		return "X-Hook-Signature", SignTimestamped(secret, tsUnix, body), nil
	case "stripe", PresetStripe:
		if tsUnix <= 0 {
			return "", "", errors.New("timestamp must be positive unix seconds")
		}
		return "Stripe-Signature", SignTimestamped(secret, tsUnix, body), nil
	case "github", PresetGitHub:
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		return "X-Hub-Signature-256", "sha256=" + hex.EncodeToString(mac.Sum(nil)), nil
	case "shopify", PresetShopify:
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		return "X-Shopify-Hmac-Sha256", base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
	case "linear", PresetLinear:
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		return "Linear-Signature", hex.EncodeToString(mac.Sum(nil)), nil
	case "slack", PresetSlack:
		val, err := SignSlack(secret, tsUnix, body)
		if err != nil {
			return "", "", err
		}
		return "X-Slack-Signature", val, nil
	case "svix", PresetSvix:
		return "", "", errors.New("hmac_svix requires message ID header; use SignSvix")
	case "twilio", PresetTwilio:
		return "", "", errors.New("hmac_twilio requires request URL and content type; use SignTwilio")
	default:
		return "", "", fmt.Errorf("unknown signature preset %q", preset)
	}
}

// VerifyHeader checks a signature string directly for a given preset.
func VerifyHeader(preset, secret, header string, body []byte, now time.Time, maxAge time.Duration) error {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "", PresetSieveHook, "hook", PresetHook, "stripe", PresetStripe:
		return VerifyTimestamped(secret, header, body, now, maxAge)
	case "github", PresetGitHub:
		if secret == "" {
			return ErrInvalidSignature
		}
		trimmed := strings.TrimSpace(header)
		if !strings.HasPrefix(trimmed, "sha256=") {
			return ErrInvalidSignature
		}
		got, err := hex.DecodeString(strings.TrimPrefix(trimmed, "sha256="))
		if err != nil {
			return ErrInvalidSignature
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		if subtle.ConstantTimeCompare(got, mac.Sum(nil)) == 1 {
			return nil
		}
		return ErrInvalidSignature
	case "shopify", PresetShopify:
		if secret == "" {
			return ErrInvalidSignature
		}
		got, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header))
		if err != nil {
			return ErrInvalidSignature
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		if subtle.ConstantTimeCompare(got, mac.Sum(nil)) == 1 {
			return nil
		}
		return ErrInvalidSignature
	case "linear", PresetLinear:
		if secret == "" {
			return ErrInvalidSignature
		}
		got, err := hex.DecodeString(strings.TrimSpace(header))
		if err != nil || len(got) == 0 {
			return ErrInvalidSignature
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		if subtle.ConstantTimeCompare(got, mac.Sum(nil)) == 1 {
			return nil
		}
		return ErrInvalidSignature
	case "slack", PresetSlack:
		return fmt.Errorf("%w: hmac_slack requires X-Slack-Request-Timestamp header; use VerifyRequest", ErrInvalidSignature)
	case "svix", PresetSvix:
		return fmt.Errorf("%w: hmac_svix requires svix-id/svix-timestamp headers; use VerifyRequest", ErrInvalidSignature)
	case "twilio", PresetTwilio:
		return fmt.Errorf("%w: hmac_twilio requires request URL; use VerifyRequestWithURL", ErrInvalidSignature)
	default:
		return fmt.Errorf("unknown signature preset %q", preset)
	}
}

// VerifyRequest extracts the appropriate header(s) for preset and verifies the request body.
func VerifyRequest(preset, secret string, h http.Header, body []byte, now time.Time, maxAge time.Duration) error {
	return VerifyRequestWithURL(preset, secret, "", h, body, now, maxAge)
}

// VerifyRequestWithURL verifies a webhook request including URL-bound schemes such as Twilio.
func VerifyRequestWithURL(preset, secret, reqURL string, h http.Header, body []byte, now time.Time, maxAge time.Duration) error {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "", PresetSieveHook, "hook", PresetHook:
		return VerifyTimestamped(secret, extractHookSignatureHeader(h), body, now, maxAge)
	case "stripe", PresetStripe:
		return VerifyTimestamped(secret, h.Get("Stripe-Signature"), body, now, maxAge)
	case "github", PresetGitHub:
		return VerifyHeader(PresetGitHub, secret, h.Get("X-Hub-Signature-256"), body, now, maxAge)
	case "shopify", PresetShopify:
		return VerifyHeader(PresetShopify, secret, h.Get("X-Shopify-Hmac-Sha256"), body, now, maxAge)
	case "linear", PresetLinear:
		return VerifyHeader(PresetLinear, secret, h.Get("Linear-Signature"), body, now, maxAge)
	case "slack", PresetSlack:
		return verifySlack(secret, h, body, now, maxAge)
	case "svix", PresetSvix:
		return verifySvix(secret, h, body, now, maxAge)
	case "twilio", PresetTwilio:
		return verifyTwilio(secret, reqURL, h, body)
	default:
		return fmt.Errorf("unknown signature preset %q", preset)
	}
}

func decodeSvixSecret(secret string) ([]byte, error) {
	if strings.HasPrefix(secret, "whsec_") {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
		if err != nil || len(decoded) == 0 {
			return nil, ErrInvalidSignature
		}
		return decoded, nil
	}
	return []byte(secret), nil
}

func buildTwilioPayload(reqURL, contentType string, body []byte) (string, error) {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	var payload strings.Builder
	payload.WriteString(reqURL)
	if strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		vals, err := url.ParseQuery(string(body))
		if err != nil {
			return "", ErrInvalidSignature
		}
		keys := make([]string, 0, len(vals))
		for k := range vals {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			sort.Strings(vals[k])
			for _, v := range vals[k] {
				payload.WriteString(k)
				payload.WriteString(v)
			}
		}
	} else {
		u, err := url.Parse(reqURL)
		if err != nil {
			return "", ErrInvalidSignature
		}
		wantHash := strings.TrimSpace(u.Query().Get("bodySHA256"))
		if wantHash == "" {
			return "", ErrInvalidSignature
		}
		sum := sha256.Sum256(body)
		ha := sha256.Sum256([]byte(strings.ToLower(wantHash)))
		hb := sha256.Sum256([]byte(hex.EncodeToString(sum[:])))
		if subtle.ConstantTimeCompare(ha[:], hb[:]) != 1 {
			return "", ErrInvalidSignature
		}
	}
	return payload.String(), nil
}

func verifyTwilio(secret, reqURL string, h http.Header, body []byte) error {
	if secret == "" || strings.TrimSpace(reqURL) == "" {
		return ErrInvalidSignature
	}
	sigHdr := strings.TrimSpace(h.Get("X-Twilio-Signature"))
	if sigHdr == "" {
		return ErrInvalidSignature
	}
	got, err := base64.StdEncoding.DecodeString(sigHdr)
	if err != nil || len(got) == 0 {
		return ErrInvalidSignature
	}
	payload, err := buildTwilioPayload(reqURL, h.Get("Content-Type"), body)
	if err != nil {
		return ErrInvalidSignature
	}
	mac := hmac.New(sha1.New, []byte(secret))
	mac.Write([]byte(payload))
	if subtle.ConstantTimeCompare(got, mac.Sum(nil)) == 1 {
		return nil
	}
	return ErrInvalidSignature
}

func verifySlack(secret string, h http.Header, body []byte, now time.Time, maxAge time.Duration) error {
	if secret == "" || maxAge < 0 {
		return ErrInvalidSignature
	}
	tsStr := strings.TrimSpace(h.Get("X-Slack-Request-Timestamp"))
	sigHdr := strings.TrimSpace(h.Get("X-Slack-Signature"))
	if tsStr == "" || !strings.HasPrefix(sigHdr, "v0=") {
		return ErrInvalidSignature
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || ts <= 0 {
		return ErrInvalidSignature
	}
	if maxAge > 0 {
		diff := now.Unix() - ts
		if diff < 0 {
			diff = -diff
		}
		if diff > int64(maxAge/time.Second) {
			return fmt.Errorf("%w: timestamp outside tolerance", ErrInvalidSignature)
		}
	}
	got, err := hex.DecodeString(strings.TrimPrefix(sigHdr, "v0="))
	if err != nil || len(got) == 0 {
		return ErrInvalidSignature
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:"))
	mac.Write([]byte(tsStr))
	mac.Write([]byte(":"))
	mac.Write(body)
	if subtle.ConstantTimeCompare(got, mac.Sum(nil)) == 1 {
		return nil
	}
	return ErrInvalidSignature
}

func verifySvix(secret string, h http.Header, body []byte, now time.Time, maxAge time.Duration) error {
	if secret == "" || maxAge < 0 {
		return ErrInvalidSignature
	}
	svixID := strings.TrimSpace(h.Get("svix-id"))
	svixTS := strings.TrimSpace(h.Get("svix-timestamp"))
	svixSig := strings.TrimSpace(h.Get("svix-signature"))
	whID := strings.TrimSpace(h.Get("webhook-id"))
	whTS := strings.TrimSpace(h.Get("webhook-timestamp"))
	whSig := strings.TrimSpace(h.Get("webhook-signature"))
	var msgID, tsStr, sigHdr string
	switch {
	case svixID != "" && svixTS != "" && svixSig != "":
		msgID, tsStr, sigHdr = svixID, svixTS, svixSig
	case whID != "" && whTS != "" && whSig != "":
		msgID, tsStr, sigHdr = whID, whTS, whSig
	default:
		return ErrInvalidSignature
	}
	if len(sigHdr) > 4096 {
		return ErrInvalidSignature
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || ts <= 0 {
		return ErrInvalidSignature
	}
	if maxAge > 0 {
		diff := now.Unix() - ts
		if diff < 0 {
			diff = -diff
		}
		if diff > int64(maxAge/time.Second) {
			return fmt.Errorf("%w: timestamp outside tolerance", ErrInvalidSignature)
		}
	}
	rawKey, err := decodeSvixSecret(secret)
	if err != nil {
		return ErrInvalidSignature
	}
	mac := hmac.New(sha256.New, rawKey)
	mac.Write([]byte(msgID))
	mac.Write([]byte("."))
	mac.Write([]byte(tsStr))
	mac.Write([]byte("."))
	mac.Write(body)
	expected := mac.Sum(nil)
	parts := strings.Fields(sigHdr)
	if len(parts) > 16 {
		return ErrInvalidSignature
	}
	for _, part := range parts {
		if !strings.HasPrefix(part, "v1,") {
			continue
		}
		got, derr := base64.StdEncoding.DecodeString(strings.TrimPrefix(part, "v1,"))
		if derr == nil && len(got) == sha256.Size && subtle.ConstantTimeCompare(got, expected) == 1 {
			return nil
		}
	}
	return ErrInvalidSignature
}

func extractHookSignatureHeader(h http.Header) string {
	if h == nil {
		return ""
	}
	if sigVal := h.Get("X-Hook-Signature"); sigVal != "" {
		return sigVal
	}
	if sigVal := h.Get("X-SieveHook-Signature"); sigVal != "" {
		return sigVal
	}
	var keys []string
	for k, vals := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-") && strings.HasSuffix(lk, "hook-signature") && len(vals) > 0 && vals[0] != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		return h[keys[0]][0]
	}
	return ""
}
