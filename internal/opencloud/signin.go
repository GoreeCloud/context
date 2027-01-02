package opencloud

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SignIn is an account for programs at an OpenID Connect identity provider.
// It is exchanged for a token that lasts minutes (RFC 6749, 4.4). Set either
// Secret, which goes to TokenURL only, or Key and Issuer. A key never leaves
// this machine: it signs who asks, whom, once, and for a minute (RFC 7523). The
// token goes to the configured server only. It is kept in memory and never
// written down.
type SignIn struct {
	TokenURL string // Exactly https://host/path. No query.
	ClientID string
	Secret   string
	Key      string // A P-256 key as PEM, PKCS #8.
	Issuer   string // The name of the provider, on the same host as TokenURL.
}

const (
	// Drive asks the identity provider who a token belongs to. The provider
	// answers only when the token was requested with this scope.
	signInForm     = "grant_type=client_credentials&scope=openid"
	maxTokenAnswer = 64 * 1024
	maxTokenLife   = time.Hour
	proofLife      = 55 * time.Second
)

// tokens hands out the present token, and asks for a new one shortly before
// it ends. One caller asks at a time.
type tokens struct {
	client *http.Client
	url    string
	// form is what is sent. A closure keeps the credential out of formatted or
	// logged values. authorize is nil with a key.
	form      func() (string, error)
	authorize func(*http.Request)
	now       func() time.Time
	turn      chan struct{} // Holds one value while nobody uses the fields below.
	token     func() string // Nil without a token. A closure keeps it out of logs.
	until     time.Time
}

func plain(s string, min, max int, extra string) bool {
	if len(s) < min || len(s) > max {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(extra, r)) {
			return false
		}
	}
	return true
}

func newTokens(s SignIn, client *http.Client, now func() time.Time) (*tokens, error) {
	u, err := url.Parse(s.TokenURL)
	if err != nil || u.Hostname() == "" || len(u.Path) < 2 || s.TokenURL != "https://"+u.Host+u.EscapedPath() || !plain(s.ClientID, 1, 128, "._-") {
		return nil, ErrUnavailable
	}
	t := &tokens{client: client, url: s.TokenURL, now: now, turn: make(chan struct{}, 1)}
	switch {
	case s.Key != "" && s.Secret == "":
		at, ok := address(s.Issuer, true)
		if !ok || at.Host != u.Host {
			return nil, ErrUnavailable
		}
		prove, err := prover(s.Key, s.ClientID, s.Issuer)
		if err != nil {
			return nil, ErrUnavailable
		}
		client := s.ClientID
		t.form = func() (string, error) {
			proof, err := prove(t.now())
			return signInForm + "&" + url.Values{"client_id": {client}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {proof}}.Encode(), err
		}
	case s.Key == "" && s.Issuer == "" && len(s.Secret) >= 32 && credentialOK(s.Secret, false):
		id, secret := s.ClientID, url.QueryEscape(s.Secret)
		t.authorize = func(r *http.Request) { r.SetBasicAuth(id, secret) }
		t.form = func() (string, error) { return signInForm, nil }
	default:
		return nil, ErrUnavailable
	}
	t.turn <- struct{}{}
	return t, nil
}

// get returns a token. A caller whose token was refused names it, so that it is
// not handed out again. fresh reports that the token was issued for this call.
func (t *tokens) get(ctx context.Context, refused string) (token string, fresh bool, err error) {
	select {
	case <-ctx.Done():
		return "", false, ErrUnavailable
	case <-t.turn:
	}
	defer func() { t.turn <- struct{}{} }()
	if t.token != nil && t.token() != refused && t.now().Before(t.until) {
		return t.token(), false, nil
	}
	t.token = nil
	asked := t.now()
	token, life, err := t.ask(ctx)
	if err != nil {
		return "", false, err
	}
	// Stop using it a little early: the last tenth, and at most 30 seconds.
	t.token, t.until = func() string { return token }, asked.Add(life-min(life/10, 30*time.Second))
	return token, true, nil
}

func (t *tokens) ask(ctx context.Context) (string, time.Duration, error) {
	fail := func() (string, time.Duration, error) { return "", 0, ErrUnavailable }
	form, err := t.form()
	if err != nil {
		return fail()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.url, strings.NewReader(form))
	if err != nil {
		return fail()
	}
	if t.authorize != nil {
		t.authorize(req)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "gc-context")
	resp, err := t.client.Do(req)
	if err != nil {
		return fail()
	}
	defer resp.Body.Close()
	// RFC 6749, 5.2: a refusal is 400 or 401.
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", 0, ErrSignIn
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenAnswer+1))
	if err != nil || resp.StatusCode != http.StatusOK || len(raw) > maxTokenAnswer {
		return fail()
	}
	// The provider may add fields. A refresh token would outlive the access
	// token, and an account for programs has no use for one.
	var a struct {
		Token   string          `json:"access_token"`
		Type    string          `json:"token_type"`
		Seconds int64           `json:"expires_in"`
		Refresh json.RawMessage `json:"refresh_token"`
	}
	if json.Unmarshal(raw, &a) != nil || !strings.EqualFold(a.Type, "bearer") || a.Refresh != nil || !plain(a.Token, 16, 16384, "._~+/=-") || a.Seconds < 1 || a.Seconds > int64(maxTokenLife/time.Second) {
		return fail()
	}
	return a.Token, time.Duration(a.Seconds) * time.Second, nil
}
