package jwt

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/adaptortest"
	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

const (
	// Vector from jwt.io: HS256 with secret "your-256-bit-secret".
	knownToken   = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	knownPayload = `{"sub":"1234567890","name":"John Doe","iat":1516239022}`
)

func knownKey() []byte { return []byte("your-256-bit-secret") }

func newBuffer(t *testing.T, material []byte) *secret.Buffer {
	t.Helper()
	buf, err := secret.NewBuffer(append([]byte(nil), material...))
	if err != nil {
		t.Skipf("locked memory unavailable: %v", err)
	}
	return buf
}

func sign(t *testing.T, key, in []byte) []byte {
	t.Helper()
	buf := newBuffer(t, key)
	defer func() { _ = buf.Destroy() }()
	out, err := (SignOp{}).Run(context.Background(), buf, in)
	if err != nil {
		t.Fatalf("SignOp.Run: %v", err)
	}
	return out
}

func verify(t *testing.T, key, token []byte) []byte {
	t.Helper()
	buf := newBuffer(t, key)
	defer func() { _ = buf.Destroy() }()
	out, err := (VerifyOp{}).Run(context.Background(), buf, token)
	if err != nil {
		t.Fatalf("VerifyOp.Run: %v", err)
	}
	return out
}

func requireInvalid(t *testing.T, result []byte) {
	t.Helper()
	var parsed struct {
		Valid  bool   `json:"valid"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(result, &parsed); err != nil {
		t.Fatalf("invalid result is not JSON: %q: %v", result, err)
	}
	if parsed.Valid {
		t.Fatalf("result = %s, want valid:false", result)
	}
	if parsed.Reason == "" {
		t.Fatalf("result = %s, want a non-empty reason", result)
	}
}

func TestConformanceSign(t *testing.T) {
	adaptortest.ConformanceOp(t, SignOp{}, []byte("sample-secret-material"))
}

func TestConformanceVerify(t *testing.T) {
	adaptortest.ConformanceOp(t, VerifyOp{}, []byte("sample-secret-material"))
}

func TestNames(t *testing.T) {
	if got := (SignOp{}).Name(); got != "jwt-hs256" {
		t.Fatalf("SignOp.Name = %q", got)
	}
	if got := (VerifyOp{}).Name(); got != "jwt-hs256-verify" {
		t.Fatalf("VerifyOp.Name = %q", got)
	}
}

func TestOpAdaptorDeclaration(t *testing.T) {
	var _ secret.OpAdaptor = SignOp{}
	var _ secret.OpAdaptor = VerifyOp{}

	wantSpec := secret.SecretSpec{EntropyBits: hmacKeyBits, Format: secret.SecretFormatRaw}
	wantRef := secret.Ref{Key: DefaultRefKey}
	wantLifecycle := secret.LifecyclePolicy{MaxKeep: 2, TTL: 24 * time.Hour, GraceTTL: time.Hour}
	for _, tc := range []struct {
		name string
		op   secret.OpAdaptor
	}{
		{name: "sign", op: SignOp{}},
		{name: "verify", op: VerifyOp{}},
	} {
		if got := tc.op.Ref(); got != wantRef {
			t.Fatalf("%s.Ref = %+v, want %+v", tc.name, got, wantRef)
		}
		if got := tc.op.SecretSpec(); got != wantSpec {
			t.Fatalf("%s.SecretSpec = %+v, want %+v", tc.name, got, wantSpec)
		}
		if got := tc.op.Lifecycle(); got != wantLifecycle {
			t.Fatalf("%s.Lifecycle = %+v, want %+v", tc.name, got, wantLifecycle)
		}
	}

	// Mirror the upstream fail-closed validation so malformed declarations are
	// caught here even before RegisterOp rejects them.
	spec := (SignOp{}).SecretSpec()
	if spec.EntropyBits <= 0 || spec.EntropyBits%8 != 0 {
		t.Fatalf("EntropyBits = %d, want a positive multiple of 8", spec.EntropyBits)
	}
	switch spec.Format {
	case secret.SecretFormatRaw, secret.SecretFormatHex, secret.SecretFormatBase64URL:
	default:
		t.Fatalf("Format = %q, want a known secret.SecretFormat", spec.Format)
	}
	if ref := (SignOp{}).Ref(); ref.Key == "" {
		t.Fatal("Ref().Key must be non-empty")
	}
	lc := (SignOp{}).Lifecycle()
	if lc.MaxKeep < 1 || lc.TTL < 0 || lc.GraceTTL < 0 || (lc.MaxKeep > 1 && lc.GraceTTL == 0) {
		t.Fatalf("Lifecycle = %+v, want a valid policy", lc)
	}
}

func TestSignKnownVector(t *testing.T) {
	token := sign(t, knownKey(), []byte(knownPayload))
	if string(token) != knownToken {
		t.Fatalf("token = %s, want %s", token, knownToken)
	}
	if bytes.Contains(token, knownKey()) {
		t.Fatal("signed token contains raw HMAC key bytes")
	}
}

func TestVerifyKnownVector(t *testing.T) {
	got := verify(t, knownKey(), []byte(knownToken))
	if string(got) != knownPayload {
		t.Fatalf("payload = %s, want %s", got, knownPayload)
	}
	if bytes.Contains(got, knownKey()) {
		t.Fatal("verified payload contains raw HMAC key bytes")
	}
}

func TestSignWrapsNonJSONInput(t *testing.T) {
	in := []byte("adaptortest-op-input")
	token := sign(t, knownKey(), in)
	parts := bytes.Split(token, []byte("."))
	if len(parts) != 3 {
		t.Fatalf("token has %d segments, want 3", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(string(parts[1]))
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	want := `{"data":"` + base64.RawURLEncoding.EncodeToString(in) + `"}`
	if string(payload) != want {
		t.Fatalf("payload = %s, want %s", payload, want)
	}
	if bytes.Contains(token, knownKey()) {
		t.Fatal("signed token contains raw HMAC key bytes")
	}

	got := verify(t, knownKey(), token)
	if string(got) != want {
		t.Fatalf("verified payload = %s, want %s", got, want)
	}
}

func TestVerifyRejectsInvalidTokens(t *testing.T) {
	valid := []byte(knownToken)

	wrongKey := verify(t, []byte("wrong-secret"), valid)
	requireInvalid(t, wrongKey)
	if bytes.Contains(wrongKey, []byte("wrong-secret")) {
		t.Fatal("invalid result contains key material")
	}

	tampered := append([]byte(nil), valid...)
	tampered[len(tampered)-1] ^= 'A' ^ 'B'
	requireInvalid(t, verify(t, knownKey(), tampered))

	for _, token := range [][]byte{
		nil,
		[]byte("not-a-jwt"),
		[]byte("a.b"),
		[]byte("a.b.c.d"),
		[]byte(".b.c"),
		[]byte("a..c"),
		[]byte("a.b."),
		[]byte("!!!.???.###"),
	} {
		requireInvalid(t, verify(t, knownKey(), token))
	}

	// alg:none / algorithm confusion must never verify.
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	noneToken := noneHeader + "." + base64.RawURLEncoding.EncodeToString([]byte(knownPayload)) + "."
	requireInvalid(t, verify(t, knownKey(), []byte(noneToken)))

	hs512Header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS512","typ":"JWT"}`))
	hs512Token := hs512Header + "." + base64.RawURLEncoding.EncodeToString([]byte(knownPayload)) + ".AAAA"
	requireInvalid(t, verify(t, knownKey(), []byte(hs512Token)))
}

func TestDestroyedBufferFailsClosed(t *testing.T) {
	buf := newBuffer(t, knownKey())
	if err := buf.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if out, err := (SignOp{}).Run(context.Background(), buf, []byte(knownPayload)); !errors.Is(err, secret.ErrBufferDestroyed) || out != nil {
		t.Fatalf("SignOp destroyed = (%q, %v), want nil + ErrBufferDestroyed", out, err)
	}
	if out, err := (VerifyOp{}).Run(context.Background(), buf, []byte("not-a-jwt")); !errors.Is(err, secret.ErrBufferDestroyed) || out != nil {
		t.Fatalf("VerifyOp destroyed = (%q, %v), want nil + ErrBufferDestroyed", out, err)
	}
	if out, err := (SignOp{}).Run(context.Background(), nil, []byte(knownPayload)); !errors.Is(err, secret.ErrBufferDestroyed) || out != nil {
		t.Fatalf("SignOp nil = (%q, %v), want nil + ErrBufferDestroyed", out, err)
	}
	if out, err := (VerifyOp{}).Run(context.Background(), nil, []byte(knownToken)); !errors.Is(err, secret.ErrBufferDestroyed) || out != nil {
		t.Fatalf("VerifyOp nil = (%q, %v), want nil + ErrBufferDestroyed", out, err)
	}
}

func TestEmptyKeyFailsClosed(t *testing.T) {
	buf := newBuffer(t, nil)
	defer func() { _ = buf.Destroy() }()
	if out, err := (SignOp{}).Run(context.Background(), buf, []byte(knownPayload)); !errors.Is(err, ErrEmptyKey) || out != nil {
		t.Fatalf("SignOp empty key = (%q, %v), want nil + ErrEmptyKey", out, err)
	}
	if out, err := (VerifyOp{}).Run(context.Background(), buf, []byte(knownToken)); !errors.Is(err, ErrEmptyKey) || out != nil {
		t.Fatalf("VerifyOp empty key = (%q, %v), want nil + ErrEmptyKey", out, err)
	}
}

func TestContextCanceled(t *testing.T) {
	buf := newBuffer(t, knownKey())
	defer func() { _ = buf.Destroy() }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if out, err := (SignOp{}).Run(ctx, buf, []byte(knownPayload)); !errors.Is(err, context.Canceled) || out != nil {
		t.Fatalf("SignOp canceled = (%q, %v)", out, err)
	}
	if out, err := (VerifyOp{}).Run(ctx, buf, []byte(knownToken)); !errors.Is(err, context.Canceled) || out != nil {
		t.Fatalf("VerifyOp canceled = (%q, %v)", out, err)
	}
}

func TestGraceDualRefPattern(t *testing.T) {
	oldKey := []byte("old-hmac-key-version-1")
	newKey := []byte("new-hmac-key-version-2")
	oldToken := sign(t, oldKey, []byte(`{"sub":"legacy-client"}`))

	// During the transition window the caller retries with the old ref when
	// the newest key does not verify the token.
	requireInvalid(t, verify(t, newKey, oldToken))
	got := verify(t, oldKey, oldToken)
	if string(got) != `{"sub":"legacy-client"}` {
		t.Fatalf("old-key verification payload = %s", got)
	}

	newToken := sign(t, newKey, []byte(`{"sub":"new-client"}`))
	requireInvalid(t, verify(t, oldKey, newToken))
	got = verify(t, newKey, newToken)
	if string(got) != `{"sub":"new-client"}` {
		t.Fatalf("new-key verification payload = %s", got)
	}
}

func TestConcurrentSignVerify(t *testing.T) {
	const workers = 8
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			key := []byte("concurrent-key")
			payload := []byte(`{"worker":` + string(rune('0'+i)) + `}`)
			token := sign(t, key, payload)
			got := verify(t, key, token)
			if !bytes.Equal(got, payload) {
				t.Errorf("worker %d payload = %s, want %s", i, got, payload)
			}
		}(i)
	}
	wg.Wait()
}

func verifyWith(t *testing.T, op VerifyOp, key, token []byte) []byte {
	t.Helper()
	buf := newBuffer(t, key)
	defer func() { _ = buf.Destroy() }()
	out, err := op.Run(context.Background(), buf, token)
	if err != nil {
		t.Fatalf("VerifyOp.Run: %v", err)
	}
	return out
}

func requireValid(t *testing.T, result, wantPayload []byte) {
	t.Helper()
	if !bytes.Equal(result, wantPayload) {
		t.Fatalf("payload = %s, want %s", result, wantPayload)
	}
}

func TestVerifyValidatesTemporalClaims(t *testing.T) {
	fixedNow := func() time.Time { return time.Unix(1000, 0) }
	key := knownKey()

	cases := []struct {
		name    string
		payload string
		op      VerifyOp
		valid   bool
	}{
		{name: "exp future", payload: `{"sub":"a","exp":1001}`, op: VerifyOp{Now: fixedNow}, valid: true},
		{name: "exp at now", payload: `{"sub":"a","exp":1000}`, op: VerifyOp{Now: fixedNow}, valid: false},
		{name: "exp expired with leeway", payload: `{"sub":"a","exp":998}`, op: VerifyOp{Now: fixedNow, Leeway: 5 * time.Second}, valid: true},
		{name: "exp invalid type", payload: `{"sub":"a","exp":"tomorrow"}`, op: VerifyOp{Now: fixedNow}, valid: false},
		{name: "nbf future", payload: `{"sub":"a","nbf":1001}`, op: VerifyOp{Now: fixedNow}, valid: false},
		{name: "nbf past", payload: `{"sub":"a","nbf":999}`, op: VerifyOp{Now: fixedNow}, valid: true},
		{name: "nbf future within leeway", payload: `{"sub":"a","nbf":1004}`, op: VerifyOp{Now: fixedNow, Leeway: 5 * time.Second}, valid: true},
		{name: "nbf invalid type", payload: `{"sub":"a","nbf":true}`, op: VerifyOp{Now: fixedNow}, valid: false},
		{name: "require exp missing", payload: `{"sub":"a"}`, op: VerifyOp{Now: fixedNow, RequireExp: true}, valid: false},
		{name: "require exp present", payload: `{"sub":"a","exp":1001}`, op: VerifyOp{Now: fixedNow, RequireExp: true}, valid: true},
		{name: "issuer match", payload: `{"sub":"a","iss":"issuer-a"}`, op: VerifyOp{ExpectedIssuer: "issuer-a"}, valid: true},
		{name: "issuer mismatch", payload: `{"sub":"a","iss":"issuer-b"}`, op: VerifyOp{ExpectedIssuer: "issuer-a"}, valid: false},
		{name: "issuer missing", payload: `{"sub":"a"}`, op: VerifyOp{ExpectedIssuer: "issuer-a"}, valid: false},
		{name: "audience string match", payload: `{"sub":"a","aud":"api"}`, op: VerifyOp{ExpectedAudience: "api"}, valid: true},
		{name: "audience array match", payload: `{"sub":"a","aud":["web","api"]}`, op: VerifyOp{ExpectedAudience: "api"}, valid: true},
		{name: "audience mismatch", payload: `{"sub":"a","aud":["web"]}`, op: VerifyOp{ExpectedAudience: "api"}, valid: false},
		{name: "audience invalid type", payload: `{"sub":"a","aud":42}`, op: VerifyOp{ExpectedAudience: "api"}, valid: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := sign(t, key, []byte(tc.payload))
			got := verifyWith(t, tc.op, key, token)
			if tc.valid {
				requireValid(t, got, []byte(tc.payload))
				return
			}
			requireInvalid(t, got)
		})
	}
}

func TestVerifyRejectsNonObjectPayload(t *testing.T) {
	payload := []byte(`["not","an","object"]`)
	header := base64.RawURLEncoding.EncodeToString(jwtHeader)
	body := base64.RawURLEncoding.EncodeToString(payload)
	signingInput := header + "." + body
	mac := hmac.New(sha256.New, knownKey())
	_, _ = mac.Write([]byte(signingInput))
	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	requireInvalid(t, verifyWith(t, VerifyOp{}, knownKey(), []byte(token)))
}
