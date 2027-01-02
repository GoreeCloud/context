package opencloud

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func asPEM(t *testing.T, kind string, key any) string {
	t.Helper()
	raw, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: raw}))
}

func newKey(t *testing.T, c elliptic.Curve) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, e := ecdsa.GenerateKey(c, rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return k, asPEM(t, "PRIVATE KEY", k)
}

// open checks a proof the way a provider does, and returns what it says.
func openProof(k *ecdsa.PublicKey, proof string) (head, says map[string]any, e error) {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return nil, nil, errors.New("not three parts")
	}
	var raw [3][]byte
	for i, p := range parts {
		if raw[i], e = base64.RawURLEncoding.DecodeString(p); e != nil {
			return nil, nil, e
		}
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(raw[2]) != 64 || !ecdsa.Verify(k, digest[:], new(big.Int).SetBytes(raw[2][:32]), new(big.Int).SetBytes(raw[2][32:])) {
		return nil, nil, errors.New("wrong signature")
	}
	return head, says, errors.Join(json.Unmarshal(raw[0], &head), json.Unmarshal(raw[1], &says))
}

func TestSignInWithAKey(t *testing.T) {
	k, key := newKey(t, elliptic.P256())
	now := time.Unix(1_800_000_000, 0)
	var used []string
	var problem error
	var issuer string
	id := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		form, e := url.ParseQuery(string(body))
		if _, _, basic := r.BasicAuth(); e != nil || basic || r.URL.RawQuery != "" || len(form) != 5 || form.Get("grant_type") != "client_credentials" || form.Get("scope") != "openid" || form.Get("client_id") != "context-reader" || form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
			problem = fmt.Errorf("wrong request: %v", form)
		}
		if strings.Contains(string(body)+fmt.Sprint(r.Header), "PRIVATE") {
			problem = errors.New("the key was sent")
		}
		head, says, e := openProof(&k.PublicKey, form.Get("client_assertion"))
		if e != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if head["alg"] != "ES256" || head["typ"] != "JWT" || len(head) != 3 || says["iss"] != "context-reader" || says["sub"] != "context-reader" || says["aud"] != issuer || says["iat"] != float64(now.Unix()) || says["nbf"] != float64(now.Unix()) || says["exp"] != float64(now.Unix()+55) || len(says) != 7 {
			problem = fmt.Errorf("wrong proof: %v %v", head, says)
		}
		used = append(used, says["jti"].(string))
		fmt.Fprintf(w, `{"access_token":%q,"expires_in":300,"token_type":"Bearer"}`, tokenName(len(used)))
	}))
	defer id.Close()
	issuer = id.URL + "/realms/x"
	s, _ := start(t, func(w http.ResponseWriter, r *http.Request) { good(w, "synthetic") })
	c := config(s)
	c.RootCAs.AddCert(id.Certificate())
	c.Username, c.Token = "", ""
	with := func(change func(*SignIn)) (*Backend, error) {
		x := SignIn{TokenURL: issuer + "/token", ClientID: "context-reader", Key: key, Issuer: issuer}
		if change != nil {
			change(&x)
		}
		c := c
		c.SignIn = &x
		return New(c)
	}
	b, e := with(nil)
	if e != nil {
		t.Fatal(e)
	}
	b.tokens.now = func() time.Time { return now }
	for range 2 {
		if e = read(b); e != nil || problem != nil {
			t.Fatal(e, problem)
		}
		now = now.Add(time.Hour)
	}
	if len(used) != 2 || used[0] == used[1] || len(used[0]) != 32 {
		t.Fatalf("a proof was used twice, or is too short: %q", used)
	}
	if text := fmt.Sprintf("%v %+v %#v", b, b.tokens, *b.tokens); strings.Contains(text, "PRIVATE") || strings.Contains(text, k.D.String()) {
		t.Fatal("the key can be printed")
	}
	// Another key is refused by the provider.
	_, other := newKey(t, elliptic.P256())
	if b, e = with(func(x *SignIn) { x.Key = other }); e != nil {
		t.Fatal(e)
	}
	if e = read(b); !errors.Is(e, ErrSignIn) {
		t.Fatal("another key:", e)
	}
	_, longer := newKey(t, elliptic.P384())
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	n := len(s.requests)
	for name, change := range map[string]func(*SignIn){
		"key and secret":    func(x *SignIn) { x.Secret = programSecret },
		"no issuer":         func(x *SignIn) { x.Issuer = "" },
		"issuer elsewhere":  func(x *SignIn) { x.Issuer = "https://elsewhere.test/realms/x" },
		"not encrypted":     func(x *SignIn) { x.Issuer = strings.Replace(issuer, "https", "http", 1) },
		"secret and issuer": func(x *SignIn) { x.Key, x.Secret = "", programSecret },
		"another curve":     func(x *SignIn) { x.Key = longer },
		"RSA":               func(x *SignIn) { x.Key = asPEM(t, "PRIVATE KEY", rsaKey) },
		"Ed25519":           func(x *SignIn) { x.Key = asPEM(t, "PRIVATE KEY", edKey) },
		"another kind":      func(x *SignIn) { x.Key = asPEM(t, "EC PRIVATE KEY", k) },
		"two keys":          func(x *SignIn) { x.Key = key + other },
		"text before it":    func(x *SignIn) { x.Key = "x\n" + key },
		"with a header":     func(x *SignIn) { x.Key = strings.Replace(key, "-----\n", "-----\nProc-Type: 4,ENCRYPTED\n\n", 1) },
		"damaged":           func(x *SignIn) { x.Key = strings.Replace(key, "MI", "AA", 1) },
		"not a key":         func(x *SignIn) { x.Key = "-----BEGIN PRIVATE KEY-----\n" },
	} {
		if _, e := with(change); !errors.Is(e, ErrUnavailable) || len(s.requests) != n {
			t.Errorf("%s: %v", name, e)
		}
	}
}

// A signature is two numbers of 32 bytes each. About one in 128 begins with a
// zero, which must stay.
func TestEverySignatureIsWhole(t *testing.T) {
	k, key := newKey(t, elliptic.P256())
	prove, e := prover(key, "a", "https://id.example.test")
	if e != nil {
		t.Fatal(e)
	}
	for range 4000 {
		proof, e := prove(time.Unix(1, 0))
		if e != nil {
			t.Fatal(e)
		}
		if _, _, e = openProof(&k.PublicKey, proof); e != nil {
			t.Fatal(e)
		}
	}
}

// A provider finds a key by its name, the digest of its public half (RFC 7638).
func TestNameOfAKey(t *testing.T) {
	// The numbers must keep their leading zeros. One key in 128 has one.
	for range 300 {
		k, key := newKey(t, elliptic.P256())
		prove, e := prover(key, "a", "https://id.example.test")
		if e != nil {
			t.Fatal(e)
		}
		proof, e := prove(time.Unix(1, 0))
		if e != nil {
			t.Fatal(e)
		}
		number := func(n *big.Int) string { return base64.RawURLEncoding.EncodeToString(n.FillBytes(make([]byte, 32))) }
		public, _ := json.Marshal(map[string]string{"kty": "EC", "y": number(k.Y), "crv": "P-256", "x": number(k.X)}) // Sorted by name.
		digest := sha256.Sum256(public)
		head, _, e := openProof(&k.PublicKey, proof)
		if e != nil || head["kid"] != base64.RawURLEncoding.EncodeToString(digest[:]) {
			t.Fatal(e, head)
		}
	}
}
