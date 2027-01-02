package opencloud

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"time"
)

// prover returns a function that signs, with the key of an account, who asks
// (client), whom (issuer), from when until when, and a number that is used once.
// The form is a JSON Web Token with ES256 (RFC 7519, 7518 and 7523).
func prover(key, client, issuer string) (func(now time.Time) (string, error), error) {
	block, rest := pem.Decode([]byte(key))
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || strings.TrimSpace(string(rest)) != "" || !strings.HasPrefix(key, "-----BEGIN ") {
		return nil, ErrUnavailable
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, ErrUnavailable
	}
	k, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || k.Curve != elliptic.P256() {
		return nil, ErrUnavailable
	}
	public, err := k.PublicKey.ECDH()
	if err != nil {
		return nil, ErrUnavailable
	}
	b64 := base64.RawURLEncoding.EncodeToString
	point := public.Bytes() // 4, then 32 bytes each for x and y.
	// The name of the key is the digest of its public half (RFC 7638).
	name := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + b64(point[1:33]) + `","y":"` + b64(point[33:]) + `"}`))
	head := b64([]byte(`{"alg":"ES256","typ":"JWT","kid":"` + b64(name[:]) + `"}`))
	return func(now time.Time) (string, error) {
		once := make([]byte, 24)
		if _, err := rand.Read(once); err != nil {
			return "", ErrUnavailable
		}
		says, err := json.Marshal(map[string]any{"iss": client, "sub": client, "aud": issuer, "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(proofLife).Unix(), "jti": b64(once)})
		if err != nil {
			return "", ErrUnavailable
		}
		text := head + "." + b64(says)
		digest := sha256.Sum256([]byte(text))
		r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
		if err != nil {
			return "", ErrUnavailable
		}
		raw := make([]byte, 64)
		r.FillBytes(raw[:32])
		s.FillBytes(raw[32:])
		return text + "." + b64(raw), nil
	}, nil
}
