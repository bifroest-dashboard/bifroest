// SPDX-License-Identifier: AGPL-3.0-only

package app

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tinyPNG(w, h int) []byte {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, color.RGBA{255, 0, 0, 255})
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.Bytes()
}

func TestSniffIcon(t *testing.T) {
	if ext, err := SniffIcon(tinyPNG(8, 8)); err != nil || ext != "png" {
		t.Fatalf("png: %v %v", ext, err)
	}
	if _, err := SniffIcon(tinyPNG(1100, 10)); err == nil {
		t.Error("oversized dimensions accepted")
	}
	// polyglot: PNG magic followed by HTML/JS
	poly := append([]byte("\x89PNG\r\n\x1a\n"), []byte("<script>alert(1)</script><html>")...)
	if _, err := SniffIcon(poly); err == nil {
		t.Error("polyglot accepted")
	}
	// truncated real PNG decodes header but fails full decode
	p := tinyPNG(64, 64)
	if _, err := SniffIcon(p[:len(p)-20]); err == nil {
		t.Error("truncated png accepted")
	}
	if _, err := SniffIcon([]byte("GIF89a garbage")); err == nil {
		t.Error("broken gif accepted")
	}
	if _, err := SniffIcon(bytes.Repeat([]byte{1}, maxIconBytes+1)); err == nil {
		t.Error("too large accepted")
	}
	if _, err := SniffIcon([]byte("<html><body>hi</body></html>")); err == nil {
		t.Error("html accepted as svg")
	}
}

func TestSeedWebPIcons(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("seed", "import", "icons", "*.webp"))
	if len(files) == 0 {
		t.Skip("no seed icons")
	}
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if ext, err := SniffIcon(b); err != nil || ext != "webp" {
			t.Errorf("%s: %v %v", f, ext, err)
		}
	}
	b, _ := os.ReadFile(files[0])
	if _, err := SniffIcon(append(b, 'x', 'y')); err == nil {
		t.Error("webp with trailing data accepted")
	}
}

func TestCheckSVG(t *testing.T) {
	ok := []string{
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><defs><linearGradient id="g"/></defs><rect fill="url(#g)" width="10" height="10"/><use href="#g"/></svg>`,
		`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><style>.a{fill:red}</style></svg>`,
	}
	for _, s := range ok {
		if err := CheckSVG([]byte(s)); err != nil {
			t.Errorf("clean svg rejected: %v", err)
		}
	}
	bad := []string{
		`<svg><script>alert(1)</script></svg>`,
		`<svg onload="alert(1)"/>`,
		`<svg><rect ONCLICK="x"/></svg>`,
		`<svg><foreignObject><div/></foreignObject></svg>`,
		`<svg><image href="https://evil.example/x.png"/></svg>`,
		`<svg xmlns:xlink="http://www.w3.org/1999/xlink"><use xlink:href="http://evil/x.svg#a"/></svg>`,
		`<svg><a href="javascript:alert(1)"><rect/></a></svg>`,
		`<svg><rect style="fill:url(https://evil/x)"/></svg>`,
		`<svg><style>@import url(https://evil/x.css);</style></svg>`,
		`<!DOCTYPE svg [<!ENTITY x "y">]><svg>&x;</svg>`,
		`<html><svg/></html>`,
		`<svg><rect></svg>`,
	}
	for _, s := range bad {
		if err := CheckSVG([]byte(s)); err == nil {
			t.Errorf("dangerous svg accepted: %s", s)
		}
	}
}

func TestPublicIP(t *testing.T) {
	for _, s := range []string{"10.0.0.1", "127.0.0.1", "::1", "::ffff:127.0.0.1", "169.254.169.254", "192.168.1.1",
		"172.20.0.5", "100.64.1.1", "0.0.0.0", "fd00::1", "fe80::1", "224.0.0.1", "64:ff9b::a00:1"} {
		if PublicIP(netip.MustParseAddr(s)) {
			t.Errorf("%s considered public", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "140.82.112.3", "2606:4700::1111"} {
		if !PublicIP(netip.MustParseAddr(s)) {
			t.Errorf("%s considered private", s)
		}
	}
	if ssrfControl("tcp4", "127.0.0.1:443", nil) == nil || ssrfControl("tcp4", "1.1.1.1:8443", nil) == nil {
		t.Error("dial control too permissive")
	}
	if ssrfControl("tcp4", "1.1.1.1:443", nil) != nil || ssrfControl("tcp6", "[2606:4700::1111]:443", nil) != nil {
		t.Error("dial control blocks public 443")
	}
}

func TestFetchIconBlocksPrivate(t *testing.T) {
	c := NewSafeClient()
	for _, u := range []string{"https://127.0.0.1/x.png", "https://10.0.0.1/x.png", "https://[::1]/x.png", "http://example.com/x.png",
		"https://example.com:8443/x.png", "https://user:pw@example.com/x.png", "file:///etc/passwd"} {
		if _, err := FetchIcon(context.Background(), c, u); err == nil {
			t.Errorf("%s fetched", u)
		}
	}
	// hostname resolving to loopback is caught at dial time
	if _, err := FetchIcon(context.Background(), c, "https://localhost/x.png"); err == nil {
		t.Error("localhost fetched")
	}
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFetchIconRedirectToPrivateBlocked(t *testing.T) {
	c := NewSafeClient()
	c.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "icons.example" {
			return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"https://10.1.2.3/admin.png"}},
				Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
		}
		t.Fatalf("redirect followed to %s", r.URL)
		return nil, nil
	})
	if _, err := FetchIcon(context.Background(), c, "https://icons.example/a.png"); err == nil {
		t.Fatal("redirect to private address followed")
	}
	n := 0
	c.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		n++
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"https://icons.example/next"}},
			Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})
	if _, err := FetchIcon(context.Background(), c, "https://icons.example/a.png"); err == nil || n > 4 {
		t.Fatalf("redirect loop: err=%v hops=%d", err, n)
	}
}

func TestIconDirConfinement(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("x"), 0o600)
	d, err := OpenIconDir(filepath.Join(dir, "icons"))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"../secret.txt", "..%2fsecret.png", "/etc/passwd", "a/../../secret.png"} {
		if _, err := d.Read(n); err == nil {
			t.Errorf("%s readable", n)
		}
		if err := d.Write(n, []byte("x")); err == nil {
			t.Errorf("%s writable", n)
		}
	}
	os.Symlink(filepath.Join(dir, "secret.txt"), filepath.Join(dir, "icons", "link.png"))
	if _, err := d.Read("link.png"); err == nil {
		t.Error("symlink escape readable")
	}
	p := tinyPNG(4, 4)
	name := IconName("Vault Warden", "png", p)
	if !iconRe.MatchString(name) || !strings.HasPrefix(name, "vault-warden-") {
		t.Fatalf("icon name %s", name)
	}
	if err := d.Write(name, p); err != nil {
		t.Fatal(err)
	}
	if b, err := d.Read(name); err != nil || !bytes.Equal(b, p) {
		t.Fatal("roundtrip")
	}
}
