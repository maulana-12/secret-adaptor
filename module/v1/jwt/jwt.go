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

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// Registry names used by Hub.Execute.
const (
	SignOpName   = "jwt-hs256"
	VerifyOpName = "jwt-hs256-verify"
)

// ErrEmptyKey is returned when the plaintext HMAC key is empty. An empty key
// would make every token trivially forgeable, so it fails closed.
var ErrEmptyKey = errors.New("jwt: empty hmac key")

var jwtHeader = []byte(`{"alg":"HS256","typ":"JWT"}`)

// SignOp signs JSON claims (or arbitrary bytes wrapped as {"data": ...}) into
// a compact HS256 JWT. The zero value is ready to use.
type SignOp struct{}

// Name implements secret.OpAdaptor.
func (SignOp) Name() string { return SignOpName }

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
type VerifyOp struct{}

// Name implements secret.OpAdaptor.
func (VerifyOp) Name() string { return VerifyOpName }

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
	return append([]byte(nil), payload...), nil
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
