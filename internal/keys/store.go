package keys

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/efefdev/kapand/internal/model"
)

const maxClientFileSize = 64 << 10

const maxNameLen = 64

// Client is one registered client key and what it may do.
type Client struct {
	Name      string
	PublicKey PublicKey
	Allow     []model.PortSpec // ports this key may open; never empty
	MaxGrant  time.Duration    // 0 = no per-client cap
}

func (c Client) clone() Client {
	c.Allow = slices.Clone(c.Allow)
	return c
}

// Store is the set of registered clients, immutable after LoadDir. A nil *Store behaves as an empty store.
type Store struct {
	byKey   map[PublicKey]Client
	clients []Client
}

// Lookup returns the client registered with public key p.
func (s *Store) Lookup(p PublicKey) (Client, bool) {
	if s == nil {
		return Client{}, false
	}
	c, ok := s.byKey[p]
	if !ok {
		return Client{}, false
	}
	return c.clone(), true
}

// Clients returns every client, sorted by name.
func (s *Store) Clients() []Client {
	if s == nil {
		return nil
	}
	out := make([]Client, len(s.clients))
	for i, c := range s.clients {
		out[i] = c.clone()
	}
	return out
}

// Len returns the number of clients.
func (s *Store) Len() int {
	if s == nil {
		return 0
	}
	return len(s.clients)
}

// duration mirrors config.Duration to avoid importing the config package.
type duration time.Duration

func (d *duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	*d = duration(v)
	return nil
}

type clientFile struct {
	Name      string           `toml:"name"`
	PublicKey string           `toml:"public_key"`
	Allow     []model.PortSpec `toml:"allow"`
	MaxGrant  duration         `toml:"max_grant"`
}

// LoadDir reads every *.toml file directly inside dir, in name order. A missing directory is an error,
// and any bad file fails the whole load so a reload keeps the previous store.
func LoadDir(dir string) (*Store, error) {
	if err := checkKeyPath(dir, true); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	s := &Store{byKey: make(map[PublicKey]Client)}
	byName := make(map[string]string)
	byKey := make(map[PublicKey]string)
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".toml") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		fi, err := os.Lstat(path)
		if err != nil {
			return nil, fmt.Errorf("keys: %w", err)
		}
		if fi.IsDir() {
			continue
		}
		c, err := loadClientFile(path)
		if err != nil {
			return nil, err
		}
		if prev, dup := byName[c.Name]; dup {
			return nil, fmt.Errorf("keys: %s: client name %q is already used by %s", path, c.Name, prev)
		}
		if prev, dup := byKey[c.PublicKey]; dup {
			return nil, fmt.Errorf("keys: %s: public key is already registered by %s", path, prev)
		}
		byName[c.Name] = path
		byKey[c.PublicKey] = path
		s.byKey[c.PublicKey] = c
		s.clients = append(s.clients, c)
	}
	slices.SortFunc(s.clients, func(a, b Client) int { return strings.Compare(a.Name, b.Name) })
	return s, nil
}

// checkKeyPath rejects symlinks, files others can modify, and files owned by anyone but root or this process's user,
// any of which would let someone else enrol a key.
func checkKeyPath(path string, dir bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("keys: %s is a symbolic link; put the real file there", path)
	case dir && !fi.IsDir():
		return fmt.Errorf("keys: %s is not a directory", path)
	case !dir && !fi.Mode().IsRegular():
		return fmt.Errorf("keys: %s is not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("keys: %s has mode %04o, which lets group or others modify it; run: chmod go-w %s", path, perm, path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("keys: %s is owned by uid %d; it must be owned by root; run: chown root %s", path, st.Uid, path)
	}
	return nil
}

func loadClientFile(path string) (Client, error) {
	if err := checkKeyPath(path, false); err != nil {
		return Client{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return Client{}, fmt.Errorf("keys: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxClientFileSize+1))
	if err != nil {
		return Client{}, fmt.Errorf("keys: reading %s: %w", path, err)
	}
	if len(b) > maxClientFileSize {
		return Client{}, fmt.Errorf("keys: %s: file is larger than %d bytes", path, maxClientFileSize)
	}
	c, err := parseClient(b, strings.TrimSuffix(filepath.Base(path), ".toml"))
	if err != nil {
		return Client{}, fmt.Errorf("keys: %s: %w", path, err)
	}
	return c, nil
}

func parseClient(b []byte, defaultName string) (Client, error) {
	var cf clientFile
	md, err := toml.Decode(string(b), &cf)
	if err != nil {
		return Client{}, err
	}
	if und := md.Undecoded(); len(und) > 0 {
		names := make([]string, len(und))
		for i, k := range und {
			names[i] = k.String()
		}
		return Client{}, fmt.Errorf("unknown keys: %s", strings.Join(names, ", "))
	}
	name := cf.Name
	if !md.IsDefined("name") {
		name = defaultName
	}
	if err := validName(name); err != nil {
		return Client{}, err
	}
	if !md.IsDefined("public_key") {
		return Client{}, errors.New("public_key is missing")
	}
	pub, err := ParsePublicKey(cf.PublicKey)
	if err != nil {
		return Client{}, err
	}
	if len(cf.Allow) == 0 {
		return Client{}, errors.New("allow must list at least one port")
	}
	seen := make(map[model.PortSpec]bool, len(cf.Allow))
	for _, p := range cf.Allow {
		if seen[p] {
			return Client{}, fmt.Errorf("allow lists %s twice", p)
		}
		seen[p] = true
	}
	if cf.MaxGrant < 0 {
		return Client{}, errors.New("max_grant must not be negative")
	}
	return Client{
		Name:      name,
		PublicKey: pub,
		Allow:     slices.Clone(cf.Allow),
		MaxGrant:  time.Duration(cf.MaxGrant),
	}, nil
}

// validName restricts names to characters safe for log lines and notifications.
func validName(name string) error {
	if name == "" {
		return errors.New("client name is empty")
	}
	if len(name) > maxNameLen {
		return fmt.Errorf("client name is longer than %d characters", maxNameLen)
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.', r == '@':
		default:
			return fmt.Errorf("client name %q may only contain letters, digits, '-', '_', '.' and '@'", name)
		}
	}
	return nil
}
