package main

import (
	"context"
	"flag"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"gioui.org/app"

	"mymesh/core"
	"mymesh/gui"
	"mymesh/hubsvc"
)

func main() {
	headless := flag.Bool("headless", false, "run embedded hub + agent without GUI window")
	allowShell := flag.Bool("allow-shell", false, "allow incoming remote interactive PTY shell sessions")
	listenAddr := flag.String("listen", ":9443", "QUIC UDP listen address for embedded agent")
	hubAddr := flag.String("hub", "", "hub host:port override")
	flag.Parse()

	home, _ := os.UserHomeDir()
	dataDir := filepath.Join(home, ".mymesh")
	_ = os.MkdirAll(dataDir, 0o700)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// 1. Start embedded Hub in-process if port 8443 is not already listening.
	var hubSrv *hubsvc.Server
	if !tcpOpen("127.0.0.1:8443") {
		hubDir := filepath.Join(dataDir, "hubdata")
		_ = os.MkdirAll(hubDir, 0o700)
		keyPath := filepath.Join(hubDir, "hub.key")
		hubID, err := core.LoadIdentityKey(keyPath)
		if err != nil && os.IsNotExist(err) {
			if gen, gerr := core.GenerateIdentity(core.AlgEd25519); gerr == nil {
				if core.SaveIdentityKey(keyPath, gen) == nil {
					hubID = gen
				}
			}
		}
		if hubID != nil {
			if srv, err := hubsvc.NewServer(filepath.Join(hubDir, "meshhub.db"), hubID); err == nil {
				if _, err := srv.Start(":8443"); err == nil {
					hubSrv = srv
					defer hubSrv.Close()
				} else {
					_ = srv.Close()
				}
			}
		}
	}

	// 2. Start embedded Agent in-process (immediately if enrolled, or right after Create/Join).
	var agentOnce sync.Once
	var stopAgent func()
	startAgent := func() {
		agentOnce.Do(func() {
			if _, err := os.Stat(filepath.Join(dataDir, "manifest.json")); err != nil {
				return
			}
			if stop, err := core.StartEmbeddedAgent(ctx, dataDir, *hubAddr, *listenAddr, *allowShell); err == nil {
				stopAgent = stop
			}
		})
	}
	startAgent()
	defer func() {
		if stopAgent != nil {
			stopAgent()
		}
	}()

	if *headless {
		<-ctx.Done()
		return
	}

	// 3. Run the native Gio Desktop GUI (~30-60 MB RAM, single standalone binary).
	go func() {
		err := gui.Run(dataDir, *hubAddr, func() {
			// Reset once if not yet started so newly created/joined groups start immediately.
			if stopAgent == nil {
				if stop, err := core.StartEmbeddedAgent(ctx, dataDir, *hubAddr, *listenAddr, *allowShell); err == nil {
					stopAgent = stop
				}
			}
		})
		cancel()
		if err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}()
	app.Main()
}

func tcpOpen(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}
