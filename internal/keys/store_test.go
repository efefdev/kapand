package keys

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/efefdev/kapand/internal/model"
)

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLoadDir(t *testing.T) {
	k1, k2 := mustGenerate(t).Public(), mustGenerate(t).Public()
	dir := writeFiles(t, map[string]string{
		"laptop.toml": `
name = "laptop"
public_key = "` + k1.String() + `"
allow = ["tcp/22", "udp/51820"]
max_grant = "10m"
`,
		"phone.toml": `
public_key = "` + k2.String() + `"
allow = ["tcp/22"]
`,
		"README":         "not a client file",
		"old.toml.bak":   "ignored",
		"zzz.toml.dpkg~": "ignored",
	})
	if err := os.Mkdir(filepath.Join(dir, "sub.toml"), 0o755); err != nil {
		t.Fatal(err)
	}

	s, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Len() != 2 {
		t.Fatalf("Len = %d, want 2", s.Len())
	}
	cs := s.Clients()
	if cs[0].Name != "laptop" || cs[1].Name != "phone" {
		t.Fatalf("names = %q, %q", cs[0].Name, cs[1].Name)
	}
	c, ok := s.Lookup(k1)
	if !ok {
		t.Fatal("laptop not found")
	}
	want := []model.PortSpec{{Proto: model.TCP, Port: 22}, {Proto: model.UDP, Port: 51820}}
	if len(c.Allow) != 2 || c.Allow[0] != want[0] || c.Allow[1] != want[1] {
		t.Fatalf("Allow = %v", c.Allow)
	}
	if c.MaxGrant != 10*time.Minute {
		t.Fatalf("MaxGrant = %v", c.MaxGrant)
	}
	p, ok := s.Lookup(k2)
	if !ok || p.Name != "phone" || p.MaxGrant != 0 {
		t.Fatalf("phone = %+v, %v", p, ok)
	}
	if _, ok := s.Lookup(mustGenerate(t).Public()); ok {
		t.Fatal("unknown key found")
	}

	c.Allow[0] = model.PortSpec{Proto: model.TCP, Port: 1}
	cs[0].Allow[0] = model.PortSpec{Proto: model.TCP, Port: 1}
	again, _ := s.Lookup(k1)
	if again.Allow[0] != want[0] {
		t.Fatal("store was mutated through a returned slice")
	}
}

func TestLoadDirEmptyAndMissing(t *testing.T) {
	s, err := LoadDir(writeFiles(t, nil))
	if err != nil || s.Len() != 0 || len(s.Clients()) != 0 {
		t.Fatalf("empty dir: %v, %d", err, s.Len())
	}
	if _, err := LoadDir(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing dir accepted")
	}
	var nilStore *Store
	if nilStore.Len() != 0 || nilStore.Clients() != nil {
		t.Fatal("nil store not empty")
	}
	if _, ok := nilStore.Lookup(PublicKey{1}); ok {
		t.Fatal("nil store found a key")
	}
}

func TestLoadDirRejects(t *testing.T) {
	k1, k2 := mustGenerate(t).Public().String(), mustGenerate(t).Public().String()
	file := func(body string) string { return body + "\n" }
	tests := []struct {
		name    string
		files   map[string]string
		badFile string
		wantSub string
	}{
		{"unknown key", map[string]string{"a.toml": file(`public_key = "` + k1 + `"
allow = ["tcp/22"]
alow = ["tcp/23"]`)}, "a.toml", "unknown keys: alow"},
		{"unknown table", map[string]string{"a.toml": file(`public_key = "` + k1 + `"
allow = ["tcp/22"]
[extra]
x = 1`)}, "a.toml", "unknown keys"},
		{"missing public key", map[string]string{"a.toml": `allow = ["tcp/22"]`}, "a.toml", "public_key is missing"},
		{"bad public key", map[string]string{"a.toml": `public_key = "abc"
allow = ["tcp/22"]`}, "a.toml", "public key"},
		{"zero public key", map[string]string{"a.toml": `public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
allow = ["tcp/22"]`}, "a.toml", "low-order"},
		{"low-order public key", map[string]string{"a.toml": `public_key = "` + lowOrderKey(t, lowOrderPoints[2]).String() + `"
allow = ["tcp/22"]`}, "a.toml", "low-order"},
		{"empty allow", map[string]string{"a.toml": `public_key = "` + k1 + `"
allow = []`}, "a.toml", "allow"},
		{"missing allow", map[string]string{"a.toml": `public_key = "` + k1 + `"`}, "a.toml", "allow"},
		{"bad port", map[string]string{"a.toml": `public_key = "` + k1 + `"
allow = ["tcp/0"]`}, "a.toml", "port"},
		{"bad proto", map[string]string{"a.toml": `public_key = "` + k1 + `"
allow = ["icmp/1"]`}, "a.toml", "protocol"},
		{"duplicate allow", map[string]string{"a.toml": `public_key = "` + k1 + `"
allow = ["tcp/22", "22"]`}, "a.toml", "twice"},
		{"bad max_grant", map[string]string{"a.toml": `public_key = "` + k1 + `"
allow = ["tcp/22"]
max_grant = "soon"`}, "a.toml", "max_grant"},
		{"negative max_grant", map[string]string{"a.toml": `public_key = "` + k1 + `"
allow = ["tcp/22"]
max_grant = "-1m"`}, "a.toml", "negative"},
		{"invalid toml", map[string]string{"a.toml": `public_key = `}, "a.toml", ""},
		{"duplicate key", map[string]string{
			"a.toml": `public_key = "` + k1 + `"
allow = ["tcp/22"]`,
			"b.toml": `public_key = "` + k1 + `"
allow = ["tcp/22"]`,
		}, "b.toml", "a.toml"},
		{"duplicate name", map[string]string{
			"a.toml": `name = "same"
public_key = "` + k1 + `"
allow = ["tcp/22"]`,
			"b.toml": `name = "same"
public_key = "` + k2 + `"
allow = ["tcp/22"]`,
		}, "b.toml", "already used"},
		{"name collides with default", map[string]string{
			"a.toml": `name = "b"
public_key = "` + k1 + `"
allow = ["tcp/22"]`,
			"b.toml": `public_key = "` + k2 + `"
allow = ["tcp/22"]`,
		}, "b.toml", "already used"},
		{"empty name", map[string]string{"a.toml": `name = ""
public_key = "` + k1 + `"
allow = ["tcp/22"]`}, "a.toml", "empty"},
		{"name with newline", map[string]string{"a.toml": `name = "evil\nline"
public_key = "` + k1 + `"
allow = ["tcp/22"]`}, "a.toml", "may only contain"},
		{"file name with space", map[string]string{"my laptop.toml": `public_key = "` + k1 + `"
allow = ["tcp/22"]`}, "my laptop.toml", "may only contain"},
		{"long name", map[string]string{"a.toml": `name = "` + strings.Repeat("x", 65) + `"
public_key = "` + k1 + `"
allow = ["tcp/22"]`}, "a.toml", "longer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := LoadDir(writeFiles(t, tt.files))
			if err == nil {
				t.Fatal("LoadDir succeeded")
			}
			if !strings.Contains(err.Error(), tt.badFile) {
				t.Errorf("error %q does not name %s", err, tt.badFile)
			}
			if !strings.Contains(err.Error(), tt.wantSub) {
				t.Errorf("error %q does not contain %q", err, tt.wantSub)
			}
		})
	}
}

func TestLoadDirRejectsWritableByOthers(t *testing.T) {
	k := mustGenerate(t).Public().String()
	body := `public_key = "` + k + `"
allow = ["tcp/22"]`

	t.Run("file", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"a.toml": body})
		if err := os.Chmod(filepath.Join(dir, "a.toml"), 0o664); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "a.toml") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("dir", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"a.toml": body})
		if err := os.Chmod(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "modify") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestLoadDirRejectsSymlinksAndForeignOwners(t *testing.T) {
	k := mustGenerate(t).Public().String()
	body := `public_key = "` + k + `"
allow = ["tcp/22"]`

	t.Run("file symlink", func(t *testing.T) {
		src := writeFiles(t, map[string]string{"real.conf": body})
		dir := writeFiles(t, nil)
		if err := os.Symlink(filepath.Join(src, "real.conf"), filepath.Join(dir, "a.toml")); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("dir symlink", func(t *testing.T) {
		real := writeFiles(t, map[string]string{"a.toml": body})
		link := filepath.Join(t.TempDir(), "keys.d")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDir(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("foreign owner", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("needs root to give a file away")
		}
		for _, target := range []string{"a.toml", "."} {
			dir := writeFiles(t, map[string]string{"a.toml": body})
			if err := os.Chown(filepath.Join(dir, target), 12345, 0); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "owned by uid 12345") {
				t.Fatalf("%s: err = %v", target, err)
			}
		}
	})
}
