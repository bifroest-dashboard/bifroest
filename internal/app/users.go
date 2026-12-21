// SPDX-License-Identifier: AGPL-3.0-only

package app

// Per-user data: identity, profile, lazy-loaded user cache, first-login provisioning and trash. Author: Capri
//
// Layout under the data dir:
//
//	users/<uid>/profile.json   username, display name, created, last login, last admin flag, session generation
//	users/<uid>/links.json     dashboard (+ backups/), icons/, ui.json, themes.json
//	trash/<uid>-<unix>/        deleted users, purged after trashKeep
//
// Every request resolves its user strictly from the sealed session's UID; nothing takes a user id from the
// client except the admin endpoints, which are gated on the session's admin flag.

import (
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	userCacheSize = 256
	trashKeep     = 30 * 24 * time.Hour
)

var (
	uidRe      = regexp.MustCompile(`^[0-9a-f]{32}$`)
	trashRe    = regexp.MustCompile(`^([0-9a-f]{32})-(\d{1,19})$`)
	ErrNoUser  = errors.New("unknown user")
	errIconCap = errors.New("icon quota exceeded")
)

// UserID derives the stable user id from issuer and subject (never from the username, which can change).
func UserID(issuer, sub string) string {
	h := sha256.Sum256([]byte(strings.TrimRight(issuer, "/") + "\x00" + sub))
	return hex.EncodeToString(h[:])[:32]
}

type Profile struct {
	Username   string    `json:"username"`
	Name       string    `json:"name"`
	Created    time.Time `json:"created"`
	LastLogin  time.Time `json:"last_login,omitzero"`
	LastAdmin  bool      `json:"last_admin"`
	SessionGen int64     `json:"session_gen"`
	// Incarnation is random per created profile. Sessions carry it, so a cookie of a deleted user can never
	// become valid again for a re-created profile with the same uid (whose generation starts at 1 again).
	Incarnation string `json:"incarnation,omitempty"`
}

var incarnationRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// newIncarnation returns 16 random bytes as hex.
func newIncarnation() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// User is one loaded user. Store, Icons and UI only ever touch users/<uid>/.
type User struct {
	UID    string
	dir    string
	Store  *Store
	Icons  *IconDir
	UI     *UIStore
	Themes *ThemeStore
	lock   *sync.Mutex // per-uid meta lock shared with the manager (profile writes, icon quota)

	pmu  sync.RWMutex
	prof Profile
}

func (u *User) Profile() Profile {
	u.pmu.RLock()
	defer u.pmu.RUnlock()
	return u.prof
}

func (u *User) setProfile(p Profile) {
	u.pmu.Lock()
	u.prof = p
	u.pmu.Unlock()
}

// StoreIcon writes a validated icon if the user's quota allows it (serialized per user).
func (u *User) StoreIcon(name string, data []byte, quota int64) error {
	u.lock.Lock()
	defer u.lock.Unlock()
	_, err := u.storeIconLocked(name, data, quota)
	return err
}

// storeIconLocked writes the icon unless it exists (caller holds u.lock); created reports a new file. The icon
// must be durable before anything may reference it: if the write's directory sync failed, the sync is tried
// once more and a second failure is reported (created stays true: the file is visible), so the caller never
// publishes a reference to it. An icon that already exists may be one whose earlier write was not durable, so
// the directory is synced before it is reported as stored, too.
func (u *User) storeIconLocked(name string, data []byte, quota int64) (created bool, err error) {
	if ok, err := u.Icons.Has(name); err != nil {
		return false, err
	} else if ok {
		return false, syncIconDir(u.Icons)
	}
	used, err := u.Icons.Usage()
	if err != nil {
		return false, err
	}
	if quota > 0 && used+int64(len(data)) > quota {
		return false, errIconCap
	}
	err = u.Icons.Write(name, data)
	if errors.Is(err, errCommittedNotDurable) {
		u.Store.logf("icons: %v; syncing again", err)
		return true, syncIconDir(u.Icons)
	}
	return err == nil, err
}

// Users is the concurrency-safe user manager: LRU cache of loaded users, per-uid locks, provisioning.
type Users struct {
	base     string // data dir
	lim      Limits
	logf     func(string, ...any)
	now      func() time.Time
	template func(dst *IconDir) (*Config, error) // copies template icons into dst; nil config = no template

	mu    sync.Mutex
	cache map[string]*list.Element
	lru   *list.List
	max   int
	locks map[string]*userLocks
}

// userLocks live for the process lifetime (one small entry per user), so a user object that was evicted
// and loaded again still serializes with the old one. meta guards provisioning, profile and icon quota;
// store serializes links.json writers. They are never nested in the order store -> meta.
type userLocks struct {
	meta, store sync.Mutex
}

func NewUsers(dataDir string, lim Limits, logf func(string, ...any)) *Users {
	return &Users{base: dataDir, lim: lim, logf: logf, now: time.Now,
		template: func(*IconDir) (*Config, error) { return nil, nil },
		cache:    map[string]*list.Element{}, lru: list.New(), max: userCacheSize, locks: map[string]*userLocks{}}
}

func (m *Users) usersDir() string          { return filepath.Join(m.base, "users") }
func (m *Users) trashDir() string          { return filepath.Join(m.base, "trash") }
func (m *Users) userDir(uid string) string { return filepath.Join(m.usersDir(), uid) }

func (m *Users) locksFor(uid string) *userLocks {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.locks[uid]
	if !ok {
		l = &userLocks{}
		m.locks[uid] = l
	}
	return l
}

// lockFor returns the per-uid meta lock.
func (m *Users) lockFor(uid string) *sync.Mutex { return &m.locksFor(uid).meta }

func readProfile(dir string) (Profile, error) {
	var p Profile
	b, err := os.ReadFile(filepath.Join(dir, "profile.json"))
	if err != nil {
		return p, err
	}
	if len(b) > 64<<10 || json.Unmarshal(b, &p) != nil || p.SessionGen < 1 || (p.Incarnation != "" && !incarnationRe.MatchString(p.Incarnation)) {
		return p, errors.New("profile.json unreadable")
	}
	return p, nil
}

// writeProfile writes profile.json; a committed-but-not-durable write counts as written (logged).
func writeProfile(dir string, p Profile, logf func(string, ...any)) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return acceptCommitted(atomicWrite(filepath.Join(dir, "profile.json"), append(b, '\n'), 0o600), logf)
}

func (m *Users) userLogf(uid string) func(string, ...any) {
	return func(f string, args ...any) { m.logf("user "+uid[:8]+": "+f, args...) }
}

// open loads an existing user directory (no provisioning).
func (m *Users) open(uid string) (*User, error) {
	dir := m.userDir(uid)
	st, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) || (err == nil && !st.IsDir()) {
		return nil, ErrNoUser
	}
	if err != nil {
		return nil, err
	}
	p, err := readProfile(dir)
	if err != nil {
		return nil, fmt.Errorf("user %s: %w", uid[:8], err)
	}
	logf := m.userLogf(uid)
	locks := m.locksFor(uid)
	s := NewStore(dir, logf)
	s.mu, s.lim = &locks.store, m.lim
	if _, err := s.Load(); err != nil {
		return nil, fmt.Errorf("user %s links: %w", uid[:8], err)
	}
	icons, err := OpenIconDir(filepath.Join(dir, "icons"))
	if err != nil {
		return nil, err
	}
	return &User{UID: uid, dir: dir, Store: s, Icons: icons, UI: NewUIStore(dir, logf), Themes: NewThemeStore(dir, logf), lock: &locks.meta, prof: p}, nil
}

// Get returns a loaded user (from cache or disk). Unknown or invalid ids give ErrNoUser.
func (m *Users) Get(uid string) (*User, error) {
	if !uidRe.MatchString(uid) {
		return nil, ErrNoUser
	}
	m.mu.Lock()
	if el, ok := m.cache[uid]; ok {
		m.lru.MoveToFront(el)
		u := el.Value.(*User)
		m.mu.Unlock()
		return u, nil
	}
	m.mu.Unlock()
	l := m.lockFor(uid)
	l.Lock()
	defer l.Unlock()
	return m.loadLocked(uid)
}

// loadLocked loads uid into the cache; the caller holds the per-uid lock, so a user is loaded only once.
func (m *Users) loadLocked(uid string) (*User, error) {
	m.mu.Lock()
	if el, ok := m.cache[uid]; ok {
		m.lru.MoveToFront(el)
		m.mu.Unlock()
		return el.Value.(*User), nil
	}
	m.mu.Unlock()
	u, err := m.open(uid)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cache[uid] = m.lru.PushFront(u)
	for m.lru.Len() > m.max {
		old := m.lru.Back()
		m.lru.Remove(old)
		delete(m.cache, old.Value.(*User).UID)
	}
	return u, nil
}

func (m *Users) evict(uid string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if el, ok := m.cache[uid]; ok {
		m.lru.Remove(el)
		delete(m.cache, uid)
	}
}

// Loaded lists the cached users (hot reload only touches these).
func (m *Users) Loaded() []*User {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*User, 0, m.lru.Len())
	for el := m.lru.Front(); el != nil; el = el.Next() {
		out = append(out, el.Value.(*User))
	}
	return out
}

func (m *Users) ReloadLoaded() {
	for _, u := range m.Loaded() {
		u.Store.Reload()
	}
}

// Login provisions the user on first login (from the admin template, else the default dashboard) and
// records the login in profile.json. It returns the loaded user; its profile carries the session generation.
func (m *Users) Login(uid, username, name string, admin bool) (*User, error) {
	if !uidRe.MatchString(uid) {
		return nil, ErrNoUser
	}
	l := m.lockFor(uid)
	l.Lock()
	defer l.Unlock()
	dir := m.userDir(uid)
	now := m.now().UTC().Truncate(time.Second)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if err := m.provisionLocked(uid, Profile{Username: username, Name: name, Created: now, SessionGen: 1, Incarnation: newIncarnation()}); err != nil {
			return nil, err
		}
		m.logf("users: created %s (%q)", uid, username)
	} else if err != nil {
		return nil, err
	}
	p, err := readProfile(dir)
	if err != nil {
		return nil, fmt.Errorf("user %s: %w", uid[:8], err)
	}
	p.Username, p.Name, p.LastLogin, p.LastAdmin = username, name, now, admin
	if p.Incarnation == "" { // profile from before incarnations: its sessions were never bound, start fresh
		p.Incarnation = newIncarnation()
	}
	if err := writeProfile(dir, p, m.logf); err != nil {
		return nil, err
	}
	u, err := m.loadLocked(uid)
	if err != nil {
		return nil, err
	}
	u.setProfile(p)
	return u, nil
}

// provisionLocked builds the user directory under a temporary name and renames it into place, so a
// half-created user is never visible (crash or concurrent first logins).
func (m *Users) provisionLocked(uid string, p Profile) error {
	if err := os.MkdirAll(m.usersDir(), 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(m.usersDir(), ".new-"+uid+"-")
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(tmp)
		}
	}()
	if err := os.Chmod(tmp, 0o700); err != nil {
		return err
	}
	dst, err := OpenIconDir(filepath.Join(tmp, "icons"))
	if err != nil {
		return err
	}
	cfg, err := m.template(dst)
	if err != nil {
		return fmt.Errorf("template: %w", err)
	}
	if cfg == nil {
		cfg = DefaultConfig()
	}
	for k := range cfg.Links { // a template icon that vanished meanwhile becomes a letter icon
		if cfg.Links[k].Icon == nil {
			continue
		}
		if ok, err := dst.Has(*cfg.Links[k].Icon); err != nil {
			return err
		} else if !ok {
			cfg.Links[k].Icon = nil
		}
	}
	data, err := encodeConfig(cfg)
	if err != nil {
		return err
	}
	if err := acceptCommitted(atomicWrite(filepath.Join(tmp, "links.json"), data, 0o600), m.logf); err != nil {
		return err
	}
	if err := writeProfile(tmp, p, m.logf); err != nil {
		return err
	}
	// the icons links.json references and the staging dir itself must be durable before the commit
	if err := syncIconDir(dst); err != nil {
		return err
	}
	if err := syncDir(tmp); err != nil {
		return err
	}
	// commit point: the user is visible from here on, a failing directory sync only means "not durable"
	err = commitRename(tmp, m.userDir(uid))
	if errors.Is(err, errNotCommitted) {
		return err
	}
	ok = true
	return acceptCommitted(err, m.logf)
}

func referencedIcons(c *Config) map[string]bool {
	out := map[string]bool{}
	for _, l := range c.Links {
		if l.Icon != nil {
			out[*l.Icon] = true
		}
	}
	return out
}

// copyIcons copies the named icons (all if names is nil); missing ones are skipped, contents re-sniffed.
func copyIcons(src, dst *IconDir, names map[string]bool) error {
	list, err := src.List()
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, n := range list {
		if names != nil && !names[n] {
			continue
		}
		b, err := src.Read(n)
		if errors.Is(err, fs.ErrNotExist) { // removed meanwhile
			continue
		}
		if err != nil {
			return fmt.Errorf("icon %s: %w", n, err)
		}
		if _, err := SniffIcon(b); err != nil {
			continue
		}
		// destinations are staging directories synced as a whole before they are committed
		if err := dst.Write(n, b); err != nil && !errors.Is(err, errCommittedNotDurable) {
			return err
		}
	}
	return nil
}

// UpdateProfile applies fn to the on-disk profile (read-modify-write under the per-uid lock).
func (m *Users) UpdateProfile(uid string, fn func(*Profile)) (Profile, error) {
	if !uidRe.MatchString(uid) {
		return Profile{}, ErrNoUser
	}
	l := m.lockFor(uid)
	l.Lock()
	defer l.Unlock()
	dir := m.userDir(uid)
	if err := isUserDir(dir); err != nil {
		return Profile{}, err
	}
	p, err := readProfile(dir)
	if err != nil {
		return p, err
	}
	fn(&p)
	if err := writeProfile(dir, p, m.logf); err != nil {
		return p, err
	}
	m.mu.Lock()
	if el, ok := m.cache[uid]; ok {
		el.Value.(*User).setProfile(p)
	}
	m.mu.Unlock()
	return p, nil
}

// EndSessions bumps the session generation: every existing cookie of that user stops working at once.
func (m *Users) EndSessions(uid string) error {
	_, err := m.UpdateProfile(uid, func(p *Profile) { p.SessionGen++ })
	return err
}

// Delete moves users/<uid> to trash/<uid>-<unix>/ (purged after 30 days).
func (m *Users) Delete(uid string) (string, error) {
	if !uidRe.MatchString(uid) {
		return "", ErrNoUser
	}
	l := m.lockFor(uid)
	l.Lock()
	defer l.Unlock()
	dir := m.userDir(uid)
	if err := isUserDir(dir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(m.trashDir(), 0o700); err != nil {
		return "", err
	}
	ts := m.now().Unix()
	name := ""
	for i := 0; ; i++ {
		if i == 1000 {
			return "", errors.New("trash: no free name")
		}
		cand := uid + "-" + strconv.FormatInt(ts+int64(i), 10)
		_, err := os.Lstat(filepath.Join(m.trashDir(), cand))
		if errors.Is(err, os.ErrNotExist) {
			name = cand
			break
		}
		if err != nil {
			return "", err
		}
	}
	m.evict(uid)
	if err := os.Rename(dir, filepath.Join(m.trashDir(), name)); err != nil {
		return "", err
	}
	// committed: the user is gone from users/ (a failing sync is logged, the move stands)
	acceptCommitted(syncDirAfterCommit(m.usersDir(), dir), m.logf)
	acceptCommitted(syncDirAfterCommit(m.trashDir(), filepath.Join(m.trashDir(), name)), m.logf)
	return name, nil
}

// isUserDir: nil for an existing user directory, ErrNoUser if there is none, any other error as is.
func isUserDir(dir string) error {
	st, err := os.Lstat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return ErrNoUser
	case err != nil:
		return err
	case !st.IsDir():
		return ErrNoUser
	}
	return nil
}

// PurgeTrash removes trash entries older than trashKeep (by the timestamp in their name).
func (m *Users) PurgeTrash() (int, error) {
	ents, err := os.ReadDir(m.trashDir())
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n := 0
	cut := m.now().Add(-trashKeep).Unix()
	for _, e := range ents {
		mm := trashRe.FindStringSubmatch(e.Name())
		if mm == nil || !e.IsDir() {
			continue
		}
		ts, err := strconv.ParseInt(mm[2], 10, 64)
		if err != nil || ts > cut {
			continue
		}
		if err := os.RemoveAll(filepath.Join(m.trashDir(), e.Name())); err != nil {
			return n, err
		}
		m.logf("users: purged trash %s", e.Name())
		n++
	}
	return n, nil
}

// UserInfo is one row of the admin user list.
type UserInfo struct {
	UID       string    `json:"uid"`
	Username  string    `json:"username"`
	Name      string    `json:"name"`
	Created   time.Time `json:"created"`
	LastLogin time.Time `json:"last_login,omitzero"`
	Admin     bool      `json:"admin"`
	Links     int       `json:"links"`
	IconBytes int64     `json:"icon_bytes"`
	Self      bool      `json:"self,omitempty"`
}

// List scans users/ on disk (not only the cache), sorted by username.
func (m *Users) List() ([]UserInfo, error) {
	ents, err := os.ReadDir(m.usersDir())
	if errors.Is(err, os.ErrNotExist) {
		return []UserInfo{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []UserInfo{}
	for _, e := range ents {
		if !e.IsDir() || !uidRe.MatchString(e.Name()) {
			continue
		}
		dir := m.userDir(e.Name())
		p, err := readProfile(dir)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				m.logf("users: %s skipped in the user list: %v", e.Name(), err)
			}
			continue
		}
		ui := UserInfo{UID: e.Name(), Username: p.Username, Name: p.Name, Created: p.Created, LastLogin: p.LastLogin, Admin: p.LastAdmin}
		b, err := os.ReadFile(filepath.Join(dir, "links.json"))
		switch {
		case errors.Is(err, os.ErrNotExist): // created with the default dashboard at the first load
		case err != nil:
			m.logf("users: links of %s unreadable: %v", e.Name(), err)
		default:
			if c, err := ParseConfig(b); err != nil {
				m.logf("users: links of %s invalid: %v", e.Name(), err)
			} else {
				ui.Links = len(c.Links)
			}
		}
		if ui.IconBytes, err = (&IconDir{path: filepath.Join(dir, "icons")}).Usage(); err != nil && !errors.Is(err, os.ErrNotExist) {
			m.logf("users: icon usage of %s: %v", e.Name(), err)
		}
		out = append(out, ui)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Username != out[j].Username {
			return out[i].Username < out[j].Username
		}
		return out[i].UID < out[j].UID
	})
	return out, nil
}
