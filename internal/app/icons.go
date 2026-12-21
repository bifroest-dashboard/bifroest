// SPDX-License-Identifier: AGPL-3.0-only

package app

// Icon handling: upload validation (magic bytes, raster decode, SVG filter) and
// SSRF-safe fetch by URL / dashboard-icons slug. Author: Capri

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	maxIconBytes = 512 << 10
	maxIconDim   = 1024
)

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// SniffIcon returns the file extension for the detected type or an error.
func SniffIcon(b []byte) (string, error) {
	if len(b) == 0 || len(b) > maxIconBytes {
		return "", errors.New("icon size out of range")
	}
	switch {
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")):
		return "png", checkRaster(b, png.Decode)
	case bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff}):
		return "jpg", checkRaster(b, jpeg.Decode)
	case bytes.HasPrefix(b, []byte("GIF87a")) || bytes.HasPrefix(b, []byte("GIF89a")):
		return "gif", checkRaster(b, gif.Decode)
	case len(b) >= 30 && bytes.Equal(b[0:4], []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP")):
		return "webp", checkWebP(b)
	}
	if err := CheckSVG(b); err != nil {
		return "", err
	}
	return "svg", nil
}

func checkRaster(b []byte, decode func(io.Reader) (image.Image, error)) error {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("image header: %w", err)
	}
	if cfg.Width < 1 || cfg.Height < 1 || cfg.Width > maxIconDim || cfg.Height > maxIconDim {
		return errors.New("image dimensions out of range")
	}
	if _, err := decode(bytes.NewReader(b)); err != nil {
		return fmt.Errorf("image decode: %w", err)
	}
	return nil
}

// checkWebP validates the RIFF container and reads the canvas size (no webp decoder in stdlib).
func checkWebP(b []byte) error {
	size := binary.LittleEndian.Uint32(b[4:8])
	if int(size)+8 != len(b) {
		return errors.New("webp: riff size mismatch")
	}
	var w, h int
	off := 12
	for off+8 <= len(b) {
		fourcc := string(b[off : off+4])
		n := int(binary.LittleEndian.Uint32(b[off+4 : off+8]))
		body := off + 8
		if n < 0 || body+n > len(b) {
			return errors.New("webp: chunk overflow")
		}
		c := b[body : body+n]
		switch fourcc {
		case "VP8X":
			if n < 10 {
				return errors.New("webp: short VP8X")
			}
			w = 1 + (int(c[4]) | int(c[5])<<8 | int(c[6])<<16)
			h = 1 + (int(c[7]) | int(c[8])<<8 | int(c[9])<<16)
		case "VP8 ":
			if n < 10 || !bytes.Equal(c[3:6], []byte{0x9d, 0x01, 0x2a}) {
				return errors.New("webp: bad VP8 frame")
			}
			if w == 0 {
				w = int(binary.LittleEndian.Uint16(c[6:8]) & 0x3fff)
				h = int(binary.LittleEndian.Uint16(c[8:10]) & 0x3fff)
			}
		case "VP8L":
			if n < 5 || c[0] != 0x2f {
				return errors.New("webp: bad VP8L frame")
			}
			if w == 0 {
				bits := binary.LittleEndian.Uint32(c[1:5])
				w = int(bits&0x3fff) + 1
				h = int((bits>>14)&0x3fff) + 1
			}
		}
		off = body + n + n%2
	}
	if off != len(b) && off != len(b)+1 {
		return errors.New("webp: trailing data")
	}
	if w < 1 || h < 1 || w > maxIconDim || h > maxIconDim {
		return errors.New("webp: dimensions out of range")
	}
	return nil
}

var forbiddenSVG = map[string]bool{"script": true, "foreignobject": true, "iframe": true, "embed": true,
	"object": true, "audio": true, "video": true, "handler": true, "listener": true, "animate": false}

// CheckSVG rejects scripts, event handlers, foreignObject, external references and DTDs.
func CheckSVG(b []byte) error {
	if len(b) > maxIconBytes {
		return errors.New("svg too large")
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = true
	root := true
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.New("not a valid svg/xml file")
		}
		switch t := tok.(type) {
		case xml.Directive:
			return errors.New("svg: DTD/entities not allowed")
		case xml.ProcInst:
			if t.Target != "xml" {
				return errors.New("svg: processing instruction not allowed")
			}
		case xml.StartElement:
			name := strings.ToLower(t.Name.Local)
			if root {
				if name != "svg" {
					return errors.New("not an svg")
				}
				root = false
			}
			if forbiddenSVG[name] {
				return fmt.Errorf("svg: <%s> not allowed", name)
			}
			for _, a := range t.Attr {
				an := strings.ToLower(a.Name.Local)
				v := strings.ToLower(strings.TrimSpace(a.Value))
				if strings.HasPrefix(an, "on") {
					return errors.New("svg: event handler attribute not allowed")
				}
				if (an == "href" || an == "src") && !strings.HasPrefix(v, "#") {
					return errors.New("svg: external reference not allowed")
				}
				if strings.Contains(v, "javascript:") || (strings.Contains(v, "url(") && !onlyLocalURLs(v)) {
					return errors.New("svg: external url not allowed")
				}
			}
		case xml.CharData:
			v := strings.ToLower(string(t))
			if strings.Contains(v, "@import") || (strings.Contains(v, "url(") && !onlyLocalURLs(v)) || strings.Contains(v, "javascript:") {
				return errors.New("svg: external css reference not allowed")
			}
		}
	}
	if root {
		return errors.New("not an svg")
	}
	return nil
}

func onlyLocalURLs(v string) bool {
	for {
		i := strings.Index(v, "url(")
		if i < 0 {
			return true
		}
		rest := strings.TrimLeft(v[i+4:], " '\"")
		if !strings.HasPrefix(rest, "#") {
			return false
		}
		v = rest
	}
}

func IconName(base, ext string, data []byte) string {
	h := sha256.Sum256(data)
	return slugify(base) + "-" + hex.EncodeToString(h[:4]) + "." + ext
}

// ---------- SSRF-safe fetch ----------

var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48",
		"100::/64", "2001::/32", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func PublicIP(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func ssrfControl(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return errors.New("blocked address")
	}
	if !PublicIP(ap.Addr()) || ap.Port() != 443 {
		return fmt.Errorf("blocked destination %s", ap.Addr())
	}
	return nil
}

func checkFetchURL(u *url.URL) error {
	if u.Scheme != "https" || u.User != nil || u.Host == "" || (u.Port() != "" && u.Port() != "443") {
		return errors.New("only https URLs on port 443")
	}
	if ip, err := netip.ParseAddr(strings.Trim(u.Hostname(), "[]")); err == nil && !PublicIP(ip) {
		return errors.New("blocked destination")
	}
	return nil
}

func NewSafeClient() *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, Control: ssrfControl}
	tr := &http.Transport{Proxy: nil, DialContext: d.DialContext, TLSHandshakeTimeout: 5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second, MaxIdleConns: 0, DisableKeepAlives: true}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 3 {
				return errors.New("too many redirects")
			}
			return checkFetchURL(req.URL)
		}}
}

func FetchIcon(ctx context.Context, client *http.Client, raw string) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > maxURL {
		return nil, errors.New("invalid url")
	}
	if err := checkFetchURL(u); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "bifroest-icon-fetch")
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("fetch failed: " + safeErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("fetch failed: http %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxIconBytes+1))
	if err != nil {
		return nil, errors.New("fetch failed while reading")
	}
	if len(b) > maxIconBytes {
		return nil, errors.New("icon larger than 512 KB")
	}
	return b, nil
}

func safeErr(err error) string {
	s := err.Error()
	if strings.Contains(s, "blocked destination") || strings.Contains(s, "only https") {
		return "blocked destination"
	}
	if strings.Contains(s, "too many redirects") {
		return "too many redirects"
	}
	return "network error"
}

func iconContentType(name string) string {
	switch {
	case strings.HasSuffix(name, ".png"):
		return "image/png"
	case strings.HasSuffix(name, ".jpg"):
		return "image/jpeg"
	case strings.HasSuffix(name, ".gif"):
		return "image/gif"
	case strings.HasSuffix(name, ".webp"):
		return "image/webp"
	case strings.HasSuffix(name, ".svg"):
		return "image/svg+xml"
	}
	return "application/octet-stream"
}

// IconDir confines all icon access to one directory via os.Root. The root is opened per operation, so a
// user directory that is moved to the trash meanwhile is never written through a stale handle.
type IconDir struct{ path string }

func OpenIconDir(path string) (*IconDir, error) {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, err
	}
	return &IconDir{path: path}, nil
}

func (d *IconDir) root() (*os.Root, error) { return os.OpenRoot(d.path) }

func (d *IconDir) Read(name string) ([]byte, error) {
	if !iconRe.MatchString(name) {
		return nil, os.ErrNotExist
	}
	r, err := d.root()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	f, err := r.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxIconBytes { // not an icon we serve: treated as missing
		return nil, os.ErrNotExist
	}
	return io.ReadAll(io.LimitReader(f, maxIconBytes))
}

// Has reports whether a valid icon with that name exists. Only a missing file (or directory) means false;
// any other error is returned, so callers never take an unreadable icon for an absent one.
func (d *IconDir) Has(name string) (bool, error) {
	if !iconRe.MatchString(name) {
		return false, nil
	}
	r, err := d.root()
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer r.Close()
	st, err := r.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return st.Mode().IsRegular(), nil
}

func (d *IconDir) Write(name string, data []byte) error {
	if !iconRe.MatchString(name) {
		return errors.New("invalid icon name")
	}
	r, err := d.root()
	if err != nil {
		return err
	}
	defer r.Close()
	if _, err := r.Lstat(name); err == nil {
		return nil // content-addressed: same name, same bytes
	} else if !errors.Is(err, os.ErrNotExist) {
		return notCommitted(name, err)
	}
	tmp := "." + name + ".tmp-" + randToken(6)
	f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if !done { // any failure (write, sync, rename) removes the temp file
			r.Remove(tmp)
		}
	}()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if testHookIconRename != nil {
		if err := testHookIconRename(); err != nil {
			return err
		}
	}
	if err := r.Rename(tmp, name); err != nil {
		return notCommitted(name, err)
	}
	done = true
	// committed: the icon is visible. Make the rename durable before callers reference it (links.json is
	// fsynced too); a failing sync is reported as committed-but-not-durable, never as "not written".
	err = nil
	if testHookPostRename != nil {
		err = testHookPostRename(filepath.Join(d.path, name))
	}
	if err == nil {
		var dir *os.File
		if dir, err = r.Open("."); err == nil {
			err = dir.Sync()
			dir.Close()
		}
	}
	if err != nil {
		return &commitError{path: "icon " + name, committed: true, err: err}
	}
	return nil
}

// Remove deletes one icon (used to roll back icons of a failed import).
func (d *IconDir) Remove(name string) error {
	if !iconRe.MatchString(name) {
		return errors.New("invalid icon name")
	}
	r, err := d.root()
	if err != nil {
		return err
	}
	defer r.Close()
	if err := r.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// testHookIconRename: tests simulate a failing rename of a written icon.
var testHookIconRename func() error

// List returns the names of all valid icon files.
func (d *IconDir) List() ([]string, error) {
	r, err := d.root()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	f, err := r.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ents, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.Type().IsRegular() && iconRe.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// Usage is the total size of all files in the directory (counted against limits.icons_mb).
func (d *IconDir) Usage() (int64, error) {
	r, err := d.root()
	if err != nil {
		return 0, err
	}
	defer r.Close()
	f, err := r.Open(".")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	ents, err := f.ReadDir(-1)
	if err != nil {
		return 0, err
	}
	var n int64
	for _, e := range ents {
		info, err := e.Info()
		if errors.Is(err, os.ErrNotExist) { // removed meanwhile
			continue
		}
		if err != nil {
			return 0, err
		}
		if info.Mode().IsRegular() {
			n += info.Size()
		}
	}
	return n, nil
}
