package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"mymesh/core"
	"mymesh/hubsvc"
)

func main() {
	listenAddr := flag.String("listen", ":8443", "HTTPS listen address")
	dataDir := flag.String("data", "./hubdata", "directory for hub SQLite DB and hub key")
	flag.Parse()

	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	keyPath := filepath.Join(*dataDir, "hub.key")
	hubID, err := core.LoadIdentityKey(keyPath)
	if err != nil {
		if !os.IsNotExist(err) {
			fmt.Fprintln(os.Stderr, "load hub key:", err)
			os.Exit(1)
		}
		hubID, err = core.GenerateIdentity(core.AlgEd25519)
		if err != nil {
			fmt.Fprintln(os.Stderr, "generate hub key:", err)
			os.Exit(1)
		}
		if err := core.SaveIdentityKey(keyPath, hubID); err != nil {
			fmt.Fprintln(os.Stderr, "save hub key:", err)
			os.Exit(1)
		}
	}

	srv, err := hubsvc.NewServer(filepath.Join(*dataDir, "meshhub.db"), hubID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "init hub:", err)
		os.Exit(1)
	}
	defer srv.Close()

	bound, err := srv.Start(*listenAddr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "start hub:", err)
		os.Exit(1)
	}
	fmt.Printf("meshhub listening on %s\nhub_pin=%s\nfingerprint=%s\n", bound, srv.HubPin(), srv.HubWords())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
}
