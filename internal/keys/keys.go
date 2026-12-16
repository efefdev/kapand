// Package keys holds kapand's X25519 key types and the server-side registry
// of client keys loaded from keys.d.
package keys

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// KeySize is the length of a raw X25519 key.
const KeySize = 32

const encodedLen = 44

const maxKeyFileSize = 4096

// PrivateKey is an X25519 private scalar. It has no revealing String or text marshalling; use Encode to write it out.
type PrivateKey [KeySize]byte

// PublicKey is an X25519 public key (a Curve25519 u-coordinate).
type PublicKey [KeySize]byte

// Generate returns a new clamped private key from crypto/rand.
func Generate() (PrivateKey, error) {
	var k PrivateKey
	if _, err := io.ReadFull(rand.Reader, k[:]); err != nil {
		return PrivateKey{}, fmt.Errorf("keys: reading random bytes: %w", err)
	}
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
	return k, nil
}

// Public derives the public key.
func (k PrivateKey) Public() PublicKey {
	priv, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		// Cannot fail: the array type fixes the length.
		panic("keys: X25519 private key rejected: " + err.Error())
	}
	var p PublicKey
	copy(p[:], priv.PublicKey().Bytes())
	return p
}

// IsZero reports whether k is all zero bytes, i.e. unset.
func (k PrivateKey) IsZero() bool {
	var zero PrivateKey
	return subtle.ConstantTimeCompare(k[:], zero[:]) == 1
}

// Encode returns the key in standard base64. Handle the result as a secret.
func (k PrivateKey) Encode() string { return base64.StdEncoding.EncodeToString(k[:]) }

// String redacts the key so it cannot leak into logs or error messages.
func (k PrivateKey) String() string { return "keys.PrivateKey(redacted)" }

// Format redacts the key for every fmt verb, including %x and %d. fmt cannot call it on an unexported struct field,
// so a struct that holds a PrivateKey by value prints the raw bytes; hold it behind a pointer instead.
func (k PrivateKey) Format(f fmt.State, _ rune) { io.WriteString(f, k.String()) }

// MarshalText refuses, so a private key cannot be serialised by accident.
func (k PrivateKey) MarshalText() ([]byte, error) {
	return nil, errors.New("keys: refusing to marshal a private key; use Encode")
}

// String returns the key in standard base64.
func (p PublicKey) String() string { return base64.StdEncoding.EncodeToString(p[:]) }

// MarshalText implements encoding.TextMarshaler.
func (p PublicKey) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler with the same checks as
// ParsePublicKey.
func (p *PublicKey) UnmarshalText(b []byte) error {
	v, err := ParsePublicKey(string(b))
	if err != nil {
		return err
	}
	*p = v
	return nil
}

// probeScalar is a fixed clamped scalar: multiplying a low-order point by it gives the identity, which crypto/ecdh reports as an error.
var probeScalar = [KeySize]byte{
	0x6b, 0x61, 0x70, 0x61, 0x6e, 0x64, 0x2d, 0x6c, 0x6f, 0x77, 0x2d, 0x6f, 0x72, 0x64, 0x65, 0x72,
	0x2d, 0x70, 0x72, 0x6f, 0x62, 0x65, 0x2d, 0x73, 0x63, 0x61, 0x6c, 0x61, 0x72, 0x2d, 0x76, 0x31,
}

// Validate rejects the all-zero key and other low-order points, whose Diffie-Hellman output is predictable.
func (p PublicKey) Validate() error {
	curve := ecdh.X25519()
	pub, err := curve.NewPublicKey(p[:])
	if err != nil {
		return fmt.Errorf("keys: invalid public key: %w", err)
	}
	priv, err := curve.NewPrivateKey(probeScalar[:])
	if err != nil {
		return fmt.Errorf("keys: invalid probe scalar: %w", err)
	}
	if _, err := priv.ECDH(pub); err != nil {
		return errors.New("keys: public key is a low-order point")
	}
	return nil
}

func decodeKey(s, what string) ([KeySize]byte, error) {
	var k [KeySize]byte
	if len(s) != encodedLen {
		return k, fmt.Errorf("keys: %s must be %d characters of base64, got %d", what, encodedLen, len(s))
	}
	// Strict decoding rejects non-zero padding bits, so each key has one text form.
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return k, fmt.Errorf("keys: %s is not valid base64: %w", what, err)
	}
	if len(b) != KeySize {
		return k, fmt.Errorf("keys: %s decodes to %d bytes, want %d", what, len(b), KeySize)
	}
	copy(k[:], b)
	return k, nil
}

// ParsePublicKey parses a base64 public key and rejects low-order points.
func ParsePublicKey(s string) (PublicKey, error) {
	b, err := decodeKey(s, "public key")
	if err != nil {
		return PublicKey{}, err
	}
	p := PublicKey(b)
	if err := p.Validate(); err != nil {
		return PublicKey{}, err
	}
	return p, nil
}

// ParsePrivateKey parses a base64 private key. The all-zero key is rejected
// because it only ever appears as an uninitialised value.
func ParsePrivateKey(s string) (PrivateKey, error) {
	b, err := decodeKey(s, "private key")
	if err != nil {
		return PrivateKey{}, err
	}
	k := PrivateKey(b)
	if k.IsZero() {
		return PrivateKey{}, errors.New("keys: private key is all zero")
	}
	return k, nil
}

// LoadPrivateKey reads a private key file written by SavePrivateKey. It refuses files accessible to group or others.
func LoadPrivateKey(path string) (PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return PrivateKey{}, fmt.Errorf("keys: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return PrivateKey{}, fmt.Errorf("keys: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return PrivateKey{}, fmt.Errorf("keys: private key %s is not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return PrivateKey{}, fmt.Errorf("keys: private key %s has mode %04o, which lets group or others access it; run: chmod 600 %s", path, perm, path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFileSize+1))
	if err != nil {
		return PrivateKey{}, fmt.Errorf("keys: reading %s: %w", path, err)
	}
	if len(b) > maxKeyFileSize {
		return PrivateKey{}, fmt.Errorf("keys: private key %s is too large to be a key file", path)
	}
	k, err := ParsePrivateKey(strings.TrimSpace(string(b)))
	if err != nil {
		return PrivateKey{}, fmt.Errorf("%w (in %s)", err, path)
	}
	return k, nil
}

// SavePrivateKey writes k to a new file readable only by its owner. It never overwrites an existing file.
func SavePrivateKey(path string, k PrivateKey) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(path)
		}
	}()
	// Explicit chmod keeps the mode independent of the process umask.
	if err = f.Chmod(0o600); err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	if _, err = f.WriteString(k.Encode() + "\n"); err != nil {
		return fmt.Errorf("keys: writing %s: %w", path, err)
	}
	if err = f.Sync(); err != nil {
		return fmt.Errorf("keys: syncing %s: %w", path, err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("keys: closing %s: %w", path, err)
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	defer dir.Close()
	if err = dir.Sync(); err != nil {
		return fmt.Errorf("keys: syncing directory of %s: %w", path, err)
	}
	return nil
}
