//go:build linux

// Command kapand is the Single Packet Authorization and tarpit daemon.
// It runs under systemd; see packaging/kapand.service.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/efefdev/kapand/internal/config"
	"github.com/efefdev/kapand/internal/daemon"
	"github.com/efefdev/kapand/internal/version"
)

func main() {
	cfgPath := flag.String("config", config.DefaultPath, "path to the configuration file")
	level := flag.String("log-level", "info", "log level: debug, info, warn or error")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("kapand", version.Version)
		return
	}

	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(*level)); err != nil {
		fmt.Fprintf(os.Stderr, "kapand: invalid -log-level %q\n", *level)
		os.Exit(2)
	}
	// Plain text: journald adds timestamps itself.
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := daemon.Run(ctx, daemon.Options{ConfigPath: *cfgPath, Version: version.Version, Logger: log}); err != nil {
		log.Error("kapand exiting", "err", err)
		os.Exit(1)
	}
}
