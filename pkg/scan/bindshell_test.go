// Copyright 2026 Praetorian Security, Inc.
// Licensed under the Apache License, Version 2.0.
// See LICENSE for license information.

package scan

import (
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/stretchr/testify/require"
)

// A bind shell announces itself on connect and executes anything it receives.
// The scan must detect it from the pre-read banner and must never write a
// probe from a send-first plugin into the shell.
func TestBindShellScanPipeline(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var (
		mu       sync.Mutex
		received [][]byte // one entry per accepted connection
		handlers sync.WaitGroup
	)
	done := make(chan struct{})
	defer func() {
		listener.Close()
		<-done
		handlers.Wait()
	}()
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			handlers.Add(1)
			go func() {
				defer handlers.Done()
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				io.WriteString(conn, "bash: no job control in this shell\n")
				var got []byte
				defer func() {
					mu.Lock()
					received = append(received, got)
					mu.Unlock()
				}()
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					got = append(got, buf[:n]...)
					if err != nil {
						return
					}
				}
			}()
		}
	}()

	config := Config{ScanDepth: ScanDepthThorough, DefaultTimeout: 500 * time.Millisecond, Misconfigs: true}
	services, err := config.SimpleScanTarget(plugins.Target{Address: netip.MustParseAddrPort(listener.Addr().String())})
	require.NoError(t, err)
	require.Len(t, services, 1)

	var ids []string
	for _, f := range services[0].SecurityFindings {
		ids = append(ids, f.ID)
	}
	require.Contains(t, ids, "malware-backdoor")

	// Wait for every handler to observe EOF, then inspect what each connection
	// received. The scanner's independent TLS-detection dial (DialTLS) opens its
	// own connection and always sends a TLS ClientHello (record type 0x16);
	// that predates the banner pre-read and is not part of this change. Every
	// other (plaintext) connection must have received zero bytes: no send-first
	// plugin may write a probe into the shell.
	listener.Close()
	<-done
	handlers.Wait()
	mu.Lock()
	defer mu.Unlock()
	plaintextConns := 0
	for _, got := range received {
		if len(got) > 0 && got[0] == 0x16 {
			continue
		}
		plaintextConns++
		require.Empty(t, got, "scanner wrote %q into the bind shell", got)
	}
	require.Positive(t, plaintextConns, "expected at least one plaintext connection")
}
