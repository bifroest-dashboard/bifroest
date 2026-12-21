// SPDX-License-Identifier: AGPL-3.0-only

package app

// OIDC login against any standards-compliant IdP (code flow + PKCE S256, RS256/ES256 ID tokens),
// encrypted session cookies and CSRF tokens. Stdlib only. Author: Capri

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookie = "__Host-bifroest"
	authCookie    = "__Host-bifroest-auth"
	sessionIdle   = 12 * time.Hour
	authFlowTTL   = 5 * time.Minute
	clockSkew     = 60 * time.Second
	jwksMaxAge    = 24 * time.Hour   // a JWKS older than this is never used
	jwksRetry     = 30 * time.Second // minimum gap between JWKS fetches
)

var b64 = base64.RawURLEncoding

// ---------- sealed cookies (AES-256-GCM, key derived per purpose) ----------

type Sealer struct{ aead cipher.AEAD }

func deriveKey(master []byte, purpose string) []byte {
	m := hmac.New(sha256.New, master)
	m.Write([]byte("bifroest/" + purpose))
	return m.Sum(nil)
}

func NewSealer(master []byte, purpose string) (*Sealer, error) {
	if len(master) < 32 {
		return nil, errors.New("session key too short")
	}
	blk, err := aes.NewCipher(deriveKey(master, purpose))
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: g}, nil
}

func (s *Sealer) Seal(v any, aad string) (string, error) {
	pt, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return b64.EncodeToString(s.aead.Seal(nonce, nonce, pt, []byte(aad))), nil
}

func (s *Sealer) Open(val, aad string, v any) error {
	raw, err := b64.DecodeString(val)
	if err != nil || len(raw) < s.aead.NonceSize()+s.aead.Overhead() {
		return errors.New("bad cookie")
	}
	pt, err := s.aead.Open(nil, raw[:s.aead.NonceSize()], raw[s.aead.NonceSize():], []byte(aad))
	if err != nil {
		return errors.New("bad cookie")
	}
	return json.Unmarshal(pt, v)
}

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b64.EncodeToString(b)
}

// loadKey reads an existing secrets/session_key (os.ErrNotExist if there is none).
func loadKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k := []byte(strings.TrimSpace(string(b)))
	if len(k) < 32 {
		return nil, errors.New("session key too short")
	}
	return k, nil
}

// LoadOrCreateKey reads secrets/session_key (creates 64 random bytes, 0600, on first start).
func LoadOrCreateKey(path string) ([]byte, error) {
	k, err := loadKey(path)
	if !errors.Is(err, os.ErrNotExist) {
		return k, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	k = []byte(randToken(48))
	if err := acceptCommitted(atomicWrite(path, k, 0o600), nil); err != nil {
		return nil, err
	}
	return k, nil
}

// ---------- OIDC provider ----------

type discovery struct {
	Issuer      string   `json:"issuer"`
	AuthURL     string   `json:"authorization_endpoint"`
	TokenURL    string   `json:"token_endpoint"`
	UserinfoURL string   `json:"userinfo_endpoint"`
	JWKSURL     string   `json:"jwks_uri"`
	PKCE        []string `json:"code_challenge_methods_supported"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type Provider struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	client       *http.Client
	now          func() time.Time

	mu        sync.Mutex
	disc      *discovery
	discAt    time.Time
	keys      map[string]crypto.PublicKey
	keysAt    time.Time
	keysTried time.Time
}

func NewProvider(issuer, clientID, secret string, client *http.Client) *Provider {
	if client == nil {
		d := &net.Dialer{Timeout: 5 * time.Second}
		client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			Proxy: nil, DialContext: d.DialContext, TLSHandshakeTimeout: 5 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second, MaxIdleConns: 4, IdleConnTimeout: 90 * time.Second}}
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Provider{Issuer: issuer, ClientID: clientID, ClientSecret: secret, client: client, now: time.Now}
}

func (p *Provider) getJSON(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("GET %s: http %d", u, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

func sameOrigin(a, b string) bool {
	ua, e1 := url.Parse(a)
	ub, e2 := url.Parse(b)
	return e1 == nil && e2 == nil && ua.Scheme == "https" && ua.Scheme == ub.Scheme && strings.EqualFold(ua.Host, ub.Host)
}

func (p *Provider) Discovery(ctx context.Context) (*discovery, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.disc != nil && p.now().Sub(p.discAt) < time.Hour {
		return p.disc, nil
	}
	var d discovery
	// only the discovery URL is built from the issuer without its trailing slash (OIDC Discovery 1.0 §4);
	// the issuer itself must match the document's "issuer" exactly
	if err := p.getJSON(ctx, strings.TrimRight(p.Issuer, "/")+"/.well-known/openid-configuration", &d); err != nil {
		return nil, err
	}
	if d.Issuer != p.Issuer {
		return nil, errors.New("discovery issuer mismatch")
	}
	for _, u := range []string{d.AuthURL, d.TokenURL, d.JWKSURL} {
		if !sameOrigin(u, p.Issuer) {
			return nil, errors.New("discovery endpoint outside issuer origin")
		}
	}
	if d.UserinfoURL != "" && !sameOrigin(d.UserinfoURL, p.Issuer) {
		d.UserinfoURL = ""
	}
	p.disc, p.discAt = &d, p.now()
	return p.disc, nil
}

func parseRSA(k jwk) (*rsa.PublicKey, error) {
	if k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
		return nil, errors.New("unsupported key")
	}
	nb, err := b64.DecodeString(strings.TrimRight(k.N, "="))
	if err != nil {
		return nil, err
	}
	eb, err := b64.DecodeString(strings.TrimRight(k.E, "="))
	if err != nil || len(eb) == 0 || len(eb) > 4 {
		return nil, errors.New("bad exponent")
	}
	e := 0
	for _, x := range eb {
		e = e<<8 | int(x)
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}
	if pub.N.BitLen() < 2048 || e < 3 || e%2 == 0 {
		return nil, errors.New("weak key")
	}
	return pub, nil
}

// parseEC accepts only P-256 keys for ES256; the point is validated on the curve.
func parseEC(k jwk) (*ecdsa.PublicKey, error) {
	if k.Kty != "EC" || k.Crv != "P-256" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "ES256") {
		return nil, errors.New("unsupported key")
	}
	x, err1 := b64.DecodeString(strings.TrimRight(k.X, "="))
	y, err2 := b64.DecodeString(strings.TrimRight(k.Y, "="))
	if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
		return nil, errors.New("bad ec point")
	}
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
}

func parseJWK(k jwk) (crypto.PublicKey, error) {
	if k.Kty == "EC" {
		return parseEC(k)
	}
	return parseRSA(k)
}

func (p *Provider) key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	d, err := p.Discovery(ctx)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	fresh := p.keys != nil && p.now().Sub(p.keysAt) < jwksMaxAge
	if k, ok := p.keys[kid]; ok && fresh {
		return k, nil
	}
	if p.now().Sub(p.keysTried) < jwksRetry && p.keys != nil {
		// refetch backoff: only a key set within its max age may still answer (fail closed otherwise)
		if k, ok := p.keys[kid]; ok && fresh {
			return k, nil
		}
		if !fresh {
			return nil, errors.New("signing keys expired")
		}
		return nil, errors.New("unknown signing key")
	}
	p.keysTried = p.now()
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := p.getJSON(ctx, d.JWKSURL, &set); err != nil {
		return nil, err
	}
	keys := map[string]crypto.PublicKey{}
	for _, k := range set.Keys {
		if pub, err := parseJWK(k); err == nil {
			keys[k.Kid] = pub
		}
	}
	p.keys, p.keysAt = keys, p.now()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, errors.New("unknown signing key")
}

type Claims struct {
	Iss   string          `json:"iss"`
	Sub   string          `json:"sub"`
	Aud   json.RawMessage `json:"aud"`
	Azp   string          `json:"azp"`
	Exp   float64         `json:"exp"`
	Iat   float64         `json:"iat"`
	Nonce string          `json:"nonce"`
	// Raw holds every claim, so groups/username/name claims are configurable.
	Raw map[string]json.RawMessage `json:"-"`
}

func audiences(raw json.RawMessage) []string {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		return many
	}
	return nil
}

func groupList(raw json.RawMessage) ([]string, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, false
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		return many, true
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return strings.Fields(strings.ReplaceAll(one, ",", " ")), true
	}
	return nil, false
}

// VerifyIDToken checks signature (RS256 or ES256 only), iss, aud/azp, exp, iat and nonce.
func (p *Provider) VerifyIDToken(ctx context.Context, token, nonce string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(token) > 16<<10 {
		return nil, errors.New("malformed token")
	}
	hb, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("malformed header")
	}
	var hdr struct {
		Alg  string `json:"alg"`
		Kid  string `json:"kid"`
		Crit any    `json:"crit"`
	}
	if json.Unmarshal(hb, &hdr) != nil || (hdr.Alg != "RS256" && hdr.Alg != "ES256") || hdr.Crit != nil {
		return nil, errors.New("unsupported token algorithm")
	}
	pub, err := p.key(ctx, hdr.Kid)
	if err != nil {
		return nil, err
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("malformed signature")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	// the key type must match the header algorithm (no RSA/EC confusion)
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if hdr.Alg != "RS256" || rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig) != nil {
			return nil, errors.New("bad signature")
		}
	case *ecdsa.PublicKey:
		if hdr.Alg != "ES256" || len(sig) != 64 ||
			!ecdsa.Verify(k, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return nil, errors.New("bad signature")
		}
	default:
		return nil, errors.New("bad signature")
	}
	pb, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("malformed payload")
	}
	var c Claims
	if err := json.Unmarshal(pb, &c); err != nil || json.Unmarshal(pb, &c.Raw) != nil {
		return nil, errors.New("malformed claims")
	}
	if c.Iss != p.Issuer { // exact: the discovery document's issuer equals the configured one
		return nil, errors.New("issuer mismatch")
	}
	aud := audiences(c.Aud)
	okAud := false
	for _, a := range aud {
		if a == p.ClientID {
			okAud = true
		}
	}
	if !okAud || (len(aud) > 1 && c.Azp != p.ClientID) || (c.Azp != "" && c.Azp != p.ClientID) {
		return nil, errors.New("audience mismatch")
	}
	now := p.now()
	if c.Exp == 0 || now.After(time.Unix(int64(c.Exp), 0).Add(clockSkew)) {
		return nil, errors.New("token expired")
	}
	if c.Iat == 0 {
		return nil, errors.New("missing iat")
	}
	if time.Unix(int64(c.Iat), 0).After(now.Add(clockSkew)) {
		return nil, errors.New("token issued in the future")
	}
	if nonce == "" || subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1 {
		return nil, errors.New("nonce mismatch")
	}
	if c.Sub == "" {
		return nil, errors.New("missing sub")
	}
	if !validSub(c.Sub) {
		return nil, errors.New("invalid sub")
	}
	return &c, nil
}

// validSub: OIDC Core §2 limits sub to 255 ASCII characters; Bifröst accepts printable ones without spaces
// (anything else would also bloat or garble the cookie).
func validSub(s string) bool {
	if len(s) > 255 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func pkceChallenge(verifier string) string {
	s := sha256.Sum256([]byte(verifier))
	return b64.EncodeToString(s[:])
}

// Exchange redeems the code (client_secret_basic + PKCE) and returns id_token and access_token.
func (p *Provider) Exchange(ctx context.Context, code, redirectURI, verifier string) (string, string, error) {
	d, err := p.Discovery(ctx)
	if err != nil {
		return "", "", err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(url.QueryEscape(p.ClientID), url.QueryEscape(p.ClientSecret))
	resp, err := p.client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", "", fmt.Errorf("token endpoint http %d", resp.StatusCode)
	}
	var tr struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tr); err != nil {
		return "", "", errors.New("token response json")
	}
	if tr.IDToken == "" {
		return "", "", errors.New("no id_token")
	}
	return tr.IDToken, tr.AccessToken, nil
}

// Userinfo is only used to fill groups/preferred_username when the ID token lacks them.
func (p *Provider) Userinfo(ctx context.Context, access string) (map[string]json.RawMessage, error) {
	d, err := p.Discovery(ctx)
	if err != nil || d.UserinfoURL == "" || access == "" {
		return nil, errors.New("no userinfo")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.UserinfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+access)
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("userinfo http %d", resp.StatusCode)
	}
	var m map[string]json.RawMessage
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

// ---------- sessions, CSRF ----------

// Session is the sealed session cookie. UID selects the user's data; Gen and Inc must equal the user's current
// session generation and profile incarnation (an admin "end sessions" bumps the generation, deleting a user
// ends its incarnation). Admin is evaluated at login and holds until the
// session ends (session.max_age bounds it).
type Session struct {
	UID string `json:"i"`
	Gen int64  `json:"g"`
	// Inc is the profile incarnation (see Profile.Incarnation); IdP binds the session to the OIDC issuer and
	// client it was issued for (idpBinding), so a configuration change ends all existing sessions.
	Inc     string `json:"v"`
	IdP     string `json:"p"`
	Sub     string `json:"s"`
	User    string `json:"u"`
	Name    string `json:"n,omitempty"`
	Admin   bool   `json:"a,omitempty"`
	Login   int64  `json:"l"`
	Exp     int64  `json:"e"`
	Renewed int64  `json:"r"`
	CSRF    string `json:"c"`
	// Groups are the user's IdP groups at login (bounded, see fitSessionGroups); they decide which status
	// monitors the user sees.
	Groups []string `json:"gr,omitempty"`
}

type authFlow struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Redirect string `json:"r"`
	Exp      int64  `json:"e"`
}

func (s *Session) displayName() string {
	if s.Name != "" {
		return s.Name
	}
	return s.User
}

// idpBinding identifies the OIDC configuration a session was issued under (issuer exactly as configured +
// client id). Sessions from another issuer or client are rejected.
func idpBinding(issuer, clientID string) string {
	h := sha256.Sum256([]byte("bifroest-idp\x00" + issuer + "\x00" + clientID))
	return b64.EncodeToString(h[:12])
}

// rawClaimString returns a string claim exactly as sent (no trimming); used for identifiers like sub.
func rawClaimString(raw json.RawMessage) string {
	var v string
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil {
		return ""
	}
	return v
}

func claimString(raw json.RawMessage) string {
	var v string
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

func CSRFToken(s *Session) string {
	m := hmac.New(sha256.New, []byte(s.CSRF))
	m.Write([]byte("bifroest-csrf-v1"))
	return b64.EncodeToString(m.Sum(nil))
}

func CheckCSRF(s *Session, token string) bool {
	return token != "" && subtle.ConstantTimeCompare([]byte(CSRFToken(s)), []byte(token)) == 1
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
