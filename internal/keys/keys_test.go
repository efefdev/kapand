package keys

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustGenerate(t testing.TB) PrivateKey {
	t.Helper()
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var lowOrderPoints = []string{
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0100000000000000000000000000000000000000000000000000000000000000",
	"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
	"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
}

func lowOrderKey(t testing.TB, h string) PublicKey {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != KeySize {
		t.Fatalf("bad test vector %q", h)
	}
	return PublicKey(b)
}

func TestGenerateClampedAndDistinct(t *testing.T) {
	a, b := mustGenerate(t), mustGenerate(t)
	if a == b {
		t.Fatal("two generated keys are equal")
	}
	if a[0]&7 != 0 || a[31]&128 != 0 || a[31]&64 == 0 {
		t.Fatalf("key not clamped: %x...%x", a[0], a[31])
	}
	if err := a.Public().Validate(); err != nil {
		t.Fatalf("generated public key invalid: %v", err)
	}
}

func TestPublicKnownAnswer(t *testing.T) {
	priv, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	want := "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
	if got := hex.EncodeToString(func() []byte { p := PrivateKey(priv).Public(); return p[:] }()); got != want {
		t.Fatalf("Public() = %s, want %s", got, want)
	}
}

func TestTextRoundTrip(t *testing.T) {
	priv := mustGenerate(t)
	pub := priv.Public()

	gotPriv, err := ParsePrivateKey(priv.Encode())
	if err != nil || gotPriv != priv {
		t.Fatalf("private round trip: %v", err)
	}
	if len(pub.String()) != 44 {
		t.Fatalf("public key text is %d chars", len(pub.String()))
	}
	gotPub, err := ParsePublicKey(pub.String())
	if err != nil || gotPub != pub {
		t.Fatalf("public round trip: %v", err)
	}

	var viaText PublicKey
	txt, _ := pub.MarshalText()
	if err := viaText.UnmarshalText(txt); err != nil || viaText != pub {
		t.Fatalf("MarshalText round trip: %v", err)
	}
	js, err := json.Marshal(struct{ K PublicKey }{pub})
	if err != nil || !strings.Contains(string(js), pub.String()) {
		t.Fatalf("json: %s %v", js, err)
	}
}

func TestPrivateKeyNeverPrinted(t *testing.T) {
	priv := mustGenerate(t)
	enc := priv.Encode()
	hexed := hex.EncodeToString(priv[:])
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%X", "%d", "%q"} {
		out := fmt.Sprintf(verb, priv)
		if strings.Contains(out, enc) || strings.Contains(strings.ToLower(out), hexed) || strings.Contains(out, fmt.Sprint(priv[0], " ", priv[1])) {
			t.Errorf("%s leaked the key: %s", verb, out)
		}
	}
	if _, err := json.Marshal(struct{ K PrivateKey }{priv}); err == nil {
		t.Error("json.Marshal of a private key succeeded")
	}
}

func TestParseRejects(t *testing.T) {
	valid := mustGenerate(t).Public().String()
	nonCanonical := []byte(valid)
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	nonCanonical[42] = alphabet[strings.IndexByte(alphabet, nonCanonical[42])|1]

	tests := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"short", valid[:43]},
		{"long", valid + "A"},
		{"not base64", strings.Repeat("!", 44)},
		{"url alphabet", strings.Repeat("-", 43) + "="},
		{"non-canonical padding bits", string(nonCanonical)},
		{"leading space", " " + valid[1:]},
		{"33 bytes", base64.StdEncoding.EncodeToString(make([]byte, 33))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParsePublicKey(tt.in); err == nil {
				t.Errorf("ParsePublicKey(%q) succeeded", tt.in)
			}
			if _, err := ParsePrivateKey(tt.in); err == nil {
				t.Errorf("ParsePrivateKey(%q) succeeded", tt.in)
			}
		})
	}
	if _, err := ParsePrivateKey(base64.StdEncoding.EncodeToString(make([]byte, 32))); err == nil {
		t.Error("all-zero private key accepted")
	}
}

func TestLowOrderPublicKeysRejected(t *testing.T) {
	for _, h := range lowOrderPoints {
		t.Run(h[:8], func(t *testing.T) {
			p := lowOrderKey(t, h)
			if err := p.Validate(); err == nil {
				t.Fatal("Validate accepted a low-order point")
			}
			if _, err := ParsePublicKey(p.String()); err == nil {
				t.Fatal("ParsePublicKey accepted a low-order point")
			}
		})
	}
}

func TestSaveLoadPrivateKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.key")
	k := mustGenerate(t)
	if err := SavePrivateKey(path, k); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %04o, want 0600", fi.Mode().Perm())
	}
	got, err := LoadPrivateKey(path)
	if err != nil || got != k {
		t.Fatalf("LoadPrivateKey: %v", err)
	}

	before, _ := os.ReadFile(path)
	err = SavePrivateKey(path, mustGenerate(t))
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second SavePrivateKey: err = %v, want ErrExist", err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("existing key file was modified")
	}
}

func TestLoadPrivateKeyRejects(t *testing.T) {
	k := mustGenerate(t)
	tests := []struct {
		name    string
		content string
		mode    fs.FileMode
		wantSub string
	}{
		{"group readable", k.Encode(), 0o640, "group or others"},
		{"world readable", k.Encode(), 0o604, "group or others"},
		{"group writable", k.Encode(), 0o620, "group or others"},
		{"other executable", k.Encode(), 0o601, "group or others"},
		{"garbage", "not a key", 0o600, "base64"},
		{"empty", "", 0o600, "characters"},
		{"too large", strings.Repeat("A", 5000), 0o600, "too large"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "k")
			if err := os.WriteFile(path, []byte(tt.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tt.mode); err != nil {
				t.Fatal(err)
			}
			_, err := LoadPrivateKey(path)
			if err == nil || !strings.Contains(err.Error(), tt.wantSub) {
				t.Fatalf("err = %v, want containing %q", err, tt.wantSub)
			}
			if strings.Contains(fmt.Sprint(err), k.Encode()) {
				t.Fatal("error message contains the key")
			}
		})
	}

	t.Run("trailing newline and spaces accepted", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "k")
		if err := os.WriteFile(path, []byte("  "+k.Encode()+"\n\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := LoadPrivateKey(path); err != nil || got != k {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("missing", func(t *testing.T) {
		if _, err := LoadPrivateKey(filepath.Join(t.TempDir(), "nope")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("directory", func(t *testing.T) {
		dir := t.TempDir()
		os.Chmod(dir, 0o700)
		if _, err := LoadPrivateKey(dir); err == nil {
			t.Fatal("loaded a directory")
		}
	})
}
