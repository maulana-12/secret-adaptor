// Package jwt implements module adaptors for signing and verifying JWT
// tokens with HMAC-SHA256 (HS256).
//
// The HMAC key is plaintext secret material: it is read only inside
// secret.Buffer.Reveal and never copied out of the locked buffer. The ops
// return finished tokens or verified JSON payloads, never raw key bytes.
package jwt

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// Registry names and exclusive Ref owned by the JWT module adaptors.
const (
	SignOpName   = "jwt-hs256"
	VerifyOpName = "jwt-hs256-verify"

	// DefaultRefKey is the logical Ref.Key shared by the signer and verifier:
	// both consume the same HMAC key material. Because each Hub accepts only
	// one module adaptor per Ref, a process that serves both directions should
	// run them as separate Hubs (or register only the op it needs).
	DefaultRefKey = "jwt-hs256/hmac-key"
)

// ErrEmptyKey is returned when the plaintext HMAC key is empty. An empty key
// would make every token trivially forgeable, so it fails closed.
var ErrEmptyKey = errors.New("jwt: empty hmac key")

// hmacKeyBits is the entropy the HS256 ops require from rotated secrets: a
// 256-bit key matches the SHA-256 output size, as recommended for HMAC.
const hmacKeyBits = 256

var jwtHeader = []byte(`{"alg":"HS256","typ":"JWT"}`)

// SignOp signs JSON claims (or arbitrary bytes wrapped as {"data": ...}) into
// a compact HS256 JWT. The zero value is ready to use.
type SignOp struct{}

// Name implements secret.OpAdaptor.
func (SignOp) Name() string { return SignOpName }

// Ref implements secret.OpAdaptor: the signer exclusively owns the HMAC key
// secret Ref.
func (SignOp) Ref() secret.Ref { return secret.Ref{Key: DefaultRefKey} }

// SecretSpec implements secret.OpAdaptor: rotations performed for this op via
// hub.RotateFor generate a 256-bit raw secret that is consumed directly as
// HMAC key material. The declaration is metadata only — the Hub still
// generates, locks, seals, and stores the material, and validates the spec
// fail-closed at RegisterOp.
func (SignOp) SecretSpec() secret.SecretSpec {
	return secret.SecretSpec{EntropyBits: hmacKeyBits, Format: secret.SecretFormatRaw}
}

// Lifecycle implements secret.OpAdaptor: keep the latest two HMAC key
// versions, rotate after 24 hours via hub.RotateNotify, and retire old
// versions after a one-hour grace window.
func (SignOp) Lifecycle() secret.LifecyclePolicy {
	return secret.LifecyclePolicy{MaxKeep: 2, TTL: 24 * time.Hour, GraceTTL: time.Hour}
}

// Run implements secret.OpAdaptor.
//
// If in is a valid JSON object it is used verbatim as the payload; otherwise
// it is wrapped as {"data":"<base64url(in)>"} so any input is accepted. The
// HMAC key is read only through plain.Reveal.
func (op SignOp) Run(ctx context.Context, plain *secret.Buffer, in []byte) ([]byte, error) {
	if plain == nil || plain.IsDestroyed() {
		return nil, secret.ErrBufferDestroyed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	payload := claimsPayload(in)
	header := base64.RawURLEncoding.EncodeToString(jwtHeader)
	body := base64.RawURLEncoding.EncodeToString(payload)
	signingInput := make([]byte, 0, len(header)+1+len(body))
	signingInput = append(signingInput, header...)
	signingInput = append(signingInput, '.')
	signingInput = append(signingInput, body...)

	signature, err := signHMAC(ctx, plain, signingInput)
	if err != nil {
		return nil, err
	}
	token := make([]byte, 0, len(signingInput)+1+base64.RawURLEncoding.EncodedLen(len(signature)))
	token = append(token, signingInput...)
	token = append(token, '.')
	token = append(token, base64.RawURLEncoding.EncodeToString(signature)...)
	return token, nil
}

// VerifyOp verifies an HS256 JWT and returns its JSON payload. Invalid tokens
// produce {"valid":false,"reason":"..."} with a nil error; only fail-closed
// conditions (destroyed buffer, empty key, context cancellation) are errors.
//
// The zero value validates the standard temporal claims exp and nbf when they
// are present, using the current time and no leeway. Optional fields add
// clock-skew tolerance and expected issuer/audience checks. The token payload
// must be a JSON object.
type VerifyOp struct {
	// Leeway tolerates clock skew when checking exp and nbf. Negative values
	// are treated as zero.
	Leeway time.Duration
	// ExpectedIssuer, when non-empty, requires the iss claim to match exactly.
	ExpectedIssuer string
	// ExpectedAudience, when non-empty, requires the aud claim (string or
	// array of strings) to contain this value.
	ExpectedAudience string
	// RequireExp rejects tokens that omit the exp claim when true.
	RequireExp bool
	// Now overrides the clock used for exp/nbf validation. Nil means time.Now;
	// it is primarily useful for deterministic tests.
	Now func() time.Time
}

// Name implements secret.OpAdaptor.
func (VerifyOp) Name() string { return VerifyOpName }

// Ref implements secret.OpAdaptor: the verifier exclusively owns the same
// logical HMAC key secret Ref as SignOp.
func (VerifyOp) Ref() secret.Ref { return secret.Ref{Key: DefaultRefKey} }

// SecretSpec implements secret.OpAdaptor with the same declaration as
// SignOp: both ops consume the same HMAC key, so rotations resolved against
// either yield a 256-bit raw key.
func (VerifyOp) SecretSpec() secret.SecretSpec {
	return secret.SecretSpec{EntropyBits: hmacKeyBits, Format: secret.SecretFormatRaw}
}

// Lifecycle implements secret.OpAdaptor with the same lifecycle policy as
// SignOp.
func (VerifyOp) Lifecycle() secret.LifecyclePolicy {
	return secret.LifecyclePolicy{MaxKeep: 2, TTL: 24 * time.Hour, GraceTTL: time.Hour}
}

// Run implements secret.OpAdaptor.
func (op VerifyOp) Run(ctx context.Context, plain *secret.Buffer, in []byte) ([]byte, error) {
	if plain == nil || plain.IsDestroyed() {
		return nil, secret.ErrBufferDestroyed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	headerSeg, payloadSeg, signatureSeg, ok := splitToken(in)
	if !ok {
		return invalidResult("malformed token"), nil
	}
	headerJSON, ok := decodeSegment(headerSeg)
	if !ok {
		return invalidResult("malformed token"), nil
	}
	payload, ok := decodeSegment(payloadSeg)
	if !ok {
		return invalidResult("malformed token"), nil
	}
	providedSignature, ok := decodeSegment(signatureSeg)
	if !ok || len(providedSignature) != sha256.Size {
		return invalidResult("malformed token"), nil
	}

	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil || header.Alg != "HS256" || (header.Typ != "" && header.Typ != "JWT") {
		return invalidResult("unsupported algorithm"), nil
	}

	signingInput := in[:len(headerSeg)+1+len(payloadSeg)]
	valid, err := verifyHMAC(ctx, plain, signingInput, providedSignature)
	if err != nil {
		return nil, err
	}
	if !valid {
		return invalidResult("invalid signature"), nil
	}
	if !json.Valid(payload) {
		return invalidResult("payload is not valid JSON"), nil
	}
	if reason := op.validateClaims(payload); reason != "" {
		return invalidResult(reason), nil
	}
	return append([]byte(nil), payload...), nil
}

func (op VerifyOp) validateClaims(payload []byte) string {
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(payload, &claims); err != nil || claims == nil {
		return "payload is not a JSON object"
	}

	now := time.Now()
	if op.Now != nil {
		now = op.Now()
	}
	nowSeconds := float64(now.UnixNano()) / 1e9
	leeway := op.Leeway.Seconds()
	if leeway < 0 {
		leeway = 0
	}

	if raw, ok := claims["exp"]; ok {
		exp, ok := numericClaim(raw)
		if !ok {
			return "invalid exp claim"
		}
		if nowSeconds >= exp+leeway {
			return "token expired"
		}
	} else if op.RequireExp {
		return "missing exp claim"
	}

	if raw, ok := claims["nbf"]; ok {
		nbf, ok := numericClaim(raw)
		if !ok {
			return "invalid nbf claim"
		}
		if nowSeconds+leeway < nbf {
			return "token not yet valid"
		}
	}

	if op.ExpectedIssuer != "" {
		iss, ok := stringClaim(claims["iss"])
		if !ok || iss != op.ExpectedIssuer {
			return "issuer mismatch"
		}
	}
	if op.ExpectedAudience != "" {
		aud, ok := audienceClaim(claims["aud"])
		if !ok || !containsString(aud, op.ExpectedAudience) {
			return "audience mismatch"
		}
	}
	return ""
}

func numericClaim(raw json.RawMessage) (float64, bool) {
	var value interface{}
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(raw)))
	dec.UseNumber()
	if err := dec.Decode(&value); err != nil {
		return 0, false
	}
	n, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func stringClaim(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

func audienceClaim(raw json.RawMessage) ([]string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false
	}
	switch trimmed[0] {
	case '"':
		s, ok := stringClaim(trimmed)
		if !ok {
			return nil, false
		}
		return []string{s}, true
	case '[':
		var values []string
		if err := json.Unmarshal(trimmed, &values); err != nil {
			return nil, false
		}
		return values, true
	default:
		return nil, false
	}
}

func containsString(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func claimsPayload(in []byte) []byte {
	trimmed := bytes.TrimSpace(in)
	if len(trimmed) > 0 && trimmed[0] == '{' && json.Valid(trimmed) {
		return trimmed
	}
	wrapped, err := json.Marshal(struct {
		Data string `json:"data"`
	}{Data: base64.RawURLEncoding.EncodeToString(in)})
	if err != nil {
		// Marshaling a base64 string cannot fail; keep a valid JSON fallback
		// rather than returning raw caller input.
		return []byte(`{"data":""}`)
	}
	return wrapped
}

func signHMAC(ctx context.Context, plain *secret.Buffer, signingInput []byte) ([]byte, error) {
	var signature []byte
	err := plain.Reveal(func(raw []byte) error {
		if len(raw) == 0 {
			return ErrEmptyKey
		}
		mac := hmac.New(sha256.New, raw)
		_, _ = mac.Write(signingInput)
		signature = mac.Sum(nil)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return signature, nil
}

func verifyHMAC(ctx context.Context, plain *secret.Buffer, signingInput, providedSignature []byte) (bool, error) {
	valid := false
	err := plain.Reveal(func(raw []byte) error {
		if len(raw) == 0 {
			return ErrEmptyKey
		}
		mac := hmac.New(sha256.New, raw)
		_, _ = mac.Write(signingInput)
		valid = hmac.Equal(mac.Sum(nil), providedSignature)
		return nil
	})
	if err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return valid, nil
}

// splitToken splits header.payload.signature without converting the token to
// a string. The token is caller input, not secret material.
func splitToken(token []byte) (header, payload, signature []byte, ok bool) {
	first := bytes.IndexByte(token, '.')
	if first <= 0 {
		return nil, nil, nil, false
	}
	rest := token[first+1:]
	second := bytes.IndexByte(rest, '.')
	if second <= 0 || second == len(rest)-1 {
		return nil, nil, nil, false
	}
	if bytes.IndexByte(rest[second+1:], '.') >= 0 {
		return nil, nil, nil, false
	}
	return token[:first], rest[:second], rest[second+1:], true
}

// decodeSegment decodes an unpadded base64url JWT segment without converting
// the token bytes to a string.
func decodeSegment(segment []byte) ([]byte, bool) {
	decoded := make([]byte, base64.RawURLEncoding.DecodedLen(len(segment)))
	n, err := base64.RawURLEncoding.Decode(decoded, segment)
	if err != nil {
		return nil, false
	}
	return decoded[:n], true
}

func invalidResult(reason string) []byte {
	result, err := json.Marshal(struct {
		Valid  bool   `json:"valid"`
		Reason string `json:"reason,omitempty"`
	}{Valid: false, Reason: reason})
	if err != nil {
		return []byte(`{"valid":false}`)
	}
	return result
}
