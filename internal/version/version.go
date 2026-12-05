// Package version holds the build version, set at link time with
//
//	-ldflags "-X github.com/efefdev/kapand/internal/version.Version=v0.1.0"
package version

// Version is the release this binary was built from.
var Version = "dev"
