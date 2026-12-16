package version

import "testing"

func TestResolve(t *testing.T) {
	module := func(v string) func() string { return func() string { return v } }
	tests := []struct {
		name   string
		linked string
		module string
		want   string
	}{
		{"linked wins", "v1.2.3", "v9.9.9", "v1.2.3"},
		{"module when unlinked", "dev", "v0.3.0", "v0.3.0"},
		{"module when linked empty", "", "v0.3.0", "v0.3.0"},
		{"devel ignored", "dev", "(devel)", "dev"},
		{"no build info", "dev", "", "dev"},
		{"empty linked and no module", "", "", "dev"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resolve(tt.linked, module(tt.module)); got != tt.want {
				t.Fatalf("resolve(%q, %q) = %q, want %q", tt.linked, tt.module, got, tt.want)
			}
		})
	}
}
