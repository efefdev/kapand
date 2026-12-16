// Package version holds the build version, set at link time with
//
//	-ldflags "-X github.com/efefdev/kapand/internal/version.Version=v0.1.0"
//
// Without it, the module version recorded by `go install` is used.
package version

import "runtime/debug"

const unset = "dev"

// Version is the release this binary was built from.
var Version = unset

func init() {
	Version = resolve(Version, moduleVersion)
}

func moduleVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		return info.Main.Version
	}
	return ""
}

func resolve(linked string, module func() string) string {
	if linked != "" && linked != unset {
		return linked
	}
	if v := module(); v != "" && v != "(devel)" {
		return v
	}
	return unset
}
