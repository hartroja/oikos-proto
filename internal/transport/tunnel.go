//go:build !js

package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

// ServeLocalTunnel exposes oikosd's Stream 0x02 (DashboardAndSync) on a local TCP address
// such as 127.0.0.1:8080 for Chrome on Android Termux or desktop browsers.
func (c *Client) ServeLocalTunnel(ctx context.Context, listenAddr string, onReady func(addr string)) error {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("transport: listen local tunnel %s: %w", listenAddr, err)
	}
	defer ln.Close()

	if onReady != nil {
		onReady(ln.Addr().String())
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var wg sync.WaitGroup
	for {
		localConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			continue
		}
		wg.Add(1)
		go func(lc net.Conn) {
			defer wg.Done()
			defer lc.Close()
			c.proxyTunnelConn(ctx, lc)
		}(localConn)
	}
}

func (c *Client) proxyTunnelConn(ctx context.Context, localConn net.Conn) {
	remoteConn, err := c.OpenDashboardStream(ctx)
	if err != nil {
		return
	}
	defer remoteConn.Close()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = localConn.Close()
			_ = remoteConn.Close()
		case <-done:
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	// Local TCP -> QUIC Stream 0x02
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remoteConn, localConn)
		if cw, ok := remoteConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	// QUIC Stream 0x02 -> Local TCP
	go func() {
		defer wg.Done()
		_, _ = io.Copy(localConn, remoteConn)
		if tc, ok := localConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	wg.Wait()
	close(done)
}
