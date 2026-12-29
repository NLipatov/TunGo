package client

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	noiselib "github.com/flynn/noise"
	"golang.org/x/net/dns/dnsmessage"

	clientconfig "tungo/internal/config/client"
	serverconfig "tungo/internal/config/server"
	"tungo/internal/config/settings"
	"tungo/internal/protocol"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/noise"
	"tungo/internal/protocol/servicepacket"
	transportaddr "tungo/internal/transport"
	"tungo/internal/transport/fragment"
	transport "tungo/internal/transport/tcp"
	udptransport "tungo/internal/transport/udp"
	transportws "tungo/internal/transport/ws"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

type testPeer struct {
	PublicKey    []byte
	PresharedKey []byte
	Enabled      bool
	ClientID     int
}

type testPeers map[string]testPeer

func newTestAllowedPeers(peers []testPeer) testPeers {
	lookup := make(testPeers, len(peers))
	for _, peer := range peers {
		lookup[string(peer.PublicKey)] = peer
	}
	return lookup
}

// Lookup returns peers as ML-KEM peers, the only kind a new client can be.
func (p testPeers) Lookup(publicKey []byte) (serverconfig.AllowedPeer, bool) {
	peer, found := p[string(publicKey)]
	if !found {
		return serverconfig.AllowedPeer{}, false
	}
	return serverconfig.AllowedPeer{
		MLKEMPublicKey: peer.PublicKey,
		PresharedKey:   peer.PresharedKey,
		Enabled:        peer.Enabled,
		ClientID:       peer.ClientID,
	}, true
}

// testKEMIdentity sets fresh ML-KEM client keys, a PSK and the server ML-KEM
// public key on configuration, and returns a server handshake that accepts them.
func testKEMIdentity(t *testing.T, configuration *clientconfig.Configuration) *noise.Handshake {
	t.Helper()
	serverX25519, err := noiselib.NewCipherSuite(noiselib.DH25519, noiselib.CipherChaChaPoly, noiselib.HashSHA256).GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	serverMLKEM, err := noiselib.MLKEM1024.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	clientMLKEM, err := noiselib.MLKEM1024.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, protocol.PresharedKeyLength)
	if _, err := rand.Read(psk); err != nil {
		t.Fatal(err)
	}
	configuration.ServerMLKEMPublicKey = serverMLKEM.Public
	configuration.ClientMLKEMPublicKey = clientMLKEM.Public
	configuration.ClientMLKEMPrivateKey = clientMLKEM.Private
	configuration.PresharedKey = psk
	cookies, err := noise.NewCookieManager()
	if err != nil {
		t.Fatal(err)
	}
	return noise.NewHandshakeServer(
		serverMLKEM.Public,
		serverMLKEM.Private,
		serverX25519.Public,
		serverX25519.Private,
		newTestAllowedPeers([]testPeer{{PublicKey: clientMLKEM.Public, PresharedKey: psk, Enabled: true, ClientID: 1}}),
		cookies,
		noise.NewLoadMonitor(noise.DefaultLoadThreshold),
		func(w io.Writer) io.Writer { return fragment.NewWriter(w, testFragmentBudget) },
	)
}

// testFragmentBudget fits every test transport: one UDP datagram on any path
// and one frame of the default TCP and WS limits.
var testFragmentBudget = udptransport.FragmentBudget(settings.DefaultMTU)

type remoteAddresser interface{ RemoteAddr() net.Addr }

// serverHandshakeConn reads msg1 through fragment reassembly, as the server's
// TCP registration does, and writes and reports the address through conn.
func serverHandshakeConn(conn net.Conn) noise.ServerTransport {
	return struct {
		noise.MessageReader
		io.Writer
		remoteAddresser
	}{fragment.NewMessageReader(conn), conn, conn}
}

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func mustHost(raw string) settings.Host {
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return settings.Host{Domain: raw}
	}
	if ip.Unmap().Is4() {
		return settings.Host{IPv4: ip.Unmap().String()}
	}
	return settings.Host{IPv6: ip.String()}
}

// connectionTestSettings returns endpoint settings; configuration helpers supply the TUN defaults.
func connectionTestSettings(host string, port int, proto settings.Protocol) settings.Settings {
	return settings.Settings{
		Network: settings.Network{
			Server: mustHost(host),
			Port:   port,
		},
		Protocol:    proto,
		DialTimeout: settings.HumanReadableDuration(200 * time.Millisecond),
	}
}

func testConfigurationWithSettings(selected settings.Settings) clientconfig.Configuration {
	conf := clientTestConfiguration()
	selected.TunName = conf.TCPSettings.TunName
	selected.IPv4Subnet = conf.TCPSettings.IPv4Subnet
	selected.MTU = conf.TCPSettings.MTU
	conf.Protocol = selected.Protocol
	switch selected.Protocol {
	case settings.UDP:
		conf.UDPSettings = selected
	case settings.TCP:
		conf.TCPSettings = selected
	case settings.WS, settings.WSS:
		conf.WSSettings = selected
	}
	return conf
}

func connectionTestClient(t *testing.T, configuration clientconfig.Configuration) *Client {
	t.Helper()
	client := newTestClient(t)
	importClientConfiguration(t, client.configurations, "connection", configuration)
	if err := client.configurations.Activate("connection"); err != nil {
		t.Fatal(err)
	}
	return client
}

func connectionTestHandshake(t *testing.T, s settings.Settings) (clientconfig.Configuration, *noise.Handshake) {
	t.Helper()
	configuration := testConfigurationWithSettings(s)
	server := testKEMIdentity(t, &configuration)
	return configuration, server
}

// The transport stays open for one echo after the handshake. This verifies that
// connect's deferred cancellation does not close an established connection.
func connectionTestEcho(t *testing.T, handshake *noise.Handshake, conn net.Conn) {
	t.Helper()
	if _, err := handshake.ServerSideHandshake(serverHandshakeConn(conn)); err != nil {
		t.Errorf("server handshake: %v", err)
		return
	}
	buf := make([]byte, settings.DefaultEthernetMTU)
	if n, err := conn.Read(buf); err == nil {
		_, _ = conn.Write(buf[:n])
	}
}

func connectionTestWSHandler(t *testing.T, ctx context.Context, handle func(net.Conn)) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = conn.CloseNow() }()
		stop := context.AfterFunc(ctx, func() { _ = conn.CloseNow() })
		defer stop()
		framed, err := transport.NewFramedConn(transportws.NewConn(ctx, conn, nil, nil, settings.DefaultEthernetMTU),
			settings.DefaultEthernetMTU+chacha20.TCPOverhead)
		if err != nil {
			t.Error(err)
			return
		}
		handle(framed)
	}
}

// A single peer is sufficient for these local UDP handshake fixtures.
// Like the server's registration queue, Read assembles datagrams tagged
// fragment.Marker into a whole message and passes others through.
type connectionTestUDPConn struct {
	*net.UDPConn
	peer      *net.UDPAddr
	first     []byte
	assembler fragment.Assembler
}

func (c *connectionTestUDPConn) ReadMessage() ([]byte, error) {
	buf := make([]byte, fragment.MaxFragmentedMessageSize)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (c *connectionTestUDPConn) Read(p []byte) (int, error) {
	for {
		datagram, err := c.readDatagram()
		if err != nil {
			return 0, err
		}
		if len(datagram) == 0 || datagram[0] != fragment.Marker {
			return copy(p, datagram), nil
		}
		msg, done, err := c.assembler.Assemble(datagram[1:])
		if err != nil || !done {
			continue
		}
		return copy(p, msg), nil
	}
}

func (c *connectionTestUDPConn) readDatagram() ([]byte, error) {
	if c.first != nil {
		datagram := c.first
		c.first = nil
		return datagram, nil
	}
	buf := make([]byte, settings.DefaultEthernetMTU+chacha20.UDPOverhead)
	n, peer, err := c.ReadFromUDP(buf)
	if err != nil {
		return nil, err
	}
	c.peer = peer
	return buf[:n], nil
}

func (c *connectionTestUDPConn) RemoteAddr() net.Addr { return c.peer }

func (c *connectionTestUDPConn) Write(p []byte) (int, error) {
	return c.WriteToUDP(p, c.peer)
}

func connectionTestListen(t *testing.T, protocol settings.Protocol, host string, port int, handle func(net.Conn)) int {
	t.Helper()
	endpoint := net.JoinHostPort(host, strconv.Itoa(port))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	if protocol == settings.UDP {
		addr, err := net.ResolveUDPAddr("udp", endpoint)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.ListenUDP("udp", addr)
		if err != nil {
			cancel()
			if host == "::1" {
				t.Skipf("IPv6 loopback unavailable: %v", err)
			}
			t.Fatal(err)
		}
		t.Cleanup(func() { cancel(); _ = conn.Close(); <-done })
		go func() {
			defer close(done)
			buf := make([]byte, settings.DefaultEthernetMTU)
			n, peer, err := conn.ReadFromUDP(buf)
			if err == nil {
				handle(&connectionTestUDPConn{UDPConn: conn, peer: peer, first: buf[:n]})
			}
		}()
		return conn.LocalAddr().(*net.UDPAddr).Port
	}
	listener, err := net.Listen("tcp", endpoint)
	if err != nil {
		cancel()
		if host == "::1" {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if protocol == settings.WS {
		server := httptest.NewUnstartedServer(connectionTestWSHandler(t, ctx, handle))
		_ = server.Listener.Close()
		server.Listener = listener
		server.Start()
		t.Cleanup(func() { cancel(); server.Close() })
		return listener.Addr().(*net.TCPAddr).Port
	}
	t.Cleanup(func() { cancel(); _ = listener.Close(); <-done })
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		framed, err := transport.NewFramedConn(conn, settings.DefaultEthernetMTU+chacha20.TCPOverhead)
		if err != nil {
			t.Error(err)
			return
		}
		handle(framed)
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func connectionTestRoundTrip(t *testing.T, conn net.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v; want ping", buf, err)
	}
}

// ConnectionFactoryMockWSServer spins up a barebones WS echo server at /ws.
func ConnectionFactoryMockWSServer(t *testing.T) (host string, port string, shutdown func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	h, p, _ := strings.Cut(addr, ":")

	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func(c *websocket.Conn, code websocket.StatusCode, reason string) {
			_ = c.Close(code, reason)
		}(c, websocket.StatusNormalClosure, "")
		// simple echo loop
		for {
			typ, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			_ = c.Write(r.Context(), typ, data)
		}
	})
	srv := &http.Server{Handler: mux}

	go func() {
		_ = srv.Serve(ln)
	}()

	return h, p, func() {
		_ = srv.Shutdown(context.Background())
		_ = ln.Close()
	}
}

// ---- tests ----

func TestDialTCP_Success(t *testing.T) {
	t.Parallel()
	// Start a temporary TCP listener
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen tcp: %v", err)
	}
	defer func(ln net.Listener) { _ = ln.Close() }(ln)

	// Accept one connection in the background
	done := make(chan struct{})
	go func() {
		defer close(done)
		if conn, err := ln.Accept(); err == nil {
			_ = conn.Close()
		}
	}()

	ap := netip.MustParseAddrPort(ln.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	adapter, err := dialTCP(ctx, ap.String())
	if err != nil {
		t.Fatalf("dialTCP failed: %v", err)
	}
	if adapter == nil {
		t.Fatalf("adapter must not be nil on success")
	}
	if remote, err := transportaddr.NetipAddrFrom(adapter.RemoteAddr()); err != nil || remote != ap.Addr() {
		t.Fatalf("remote address = %v, %v; want %v", remote, err, ap.Addr())
	}
	_ = adapter.Close()
	<-done
}

func TestDialTCP_Refused(t *testing.T) {
	t.Parallel()
	// Port 1 on localhost is almost always closed -> should return an error quickly.
	ap := netip.MustParseAddrPort("127.0.0.1:1")
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	adapter, err := dialTCP(ctx, ap.String())
	if err == nil {
		_ = adapter.Close()
		t.Fatalf("expected error dialing to closed port")
	}
}

func TestDialUDP_Success_NoServerNeeded(t *testing.T) {
	t.Parallel()
	// UDP "dial" does not require a server to succeed in most cases.
	ap := netip.MustParseAddrPort("127.0.0.1:9") // discard port
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	conn, err := dialUDP(ctx, ap.String())
	if err != nil {
		t.Fatalf("dialUDP failed: %v", err)
	}
	if conn == nil {
		t.Fatalf("conn must not be nil")
	}
	if remote, err := transportaddr.NetipAddrFrom(conn.RemoteAddr()); err != nil || remote != ap.Addr() {
		t.Fatalf("UDP remote address = %v, %v; want %v", remote, err, ap.Addr())
	}
	_ = conn.Close()
}

func TestDialWS_Success(t *testing.T) {
	t.Parallel()
	host, port, shutdown := ConnectionFactoryMockWSServer(t)
	defer shutdown()

	adapter, err := dialWS(context.Background(), context.Background(), "ws", net.JoinHostPort(host, port), "", settings.DefaultEthernetMTU)
	if err != nil {
		t.Fatalf("dialWS failed: %v", err)
	}
	if adapter == nil {
		t.Fatalf("adapter must not be nil")
	}
	if remote, err := transportaddr.NetipAddrFrom(adapter.RemoteAddr()); err != nil || remote.String() != host {
		t.Fatalf("WS remote address = %v, %v; want %s", remote, err, host)
	}
	_ = adapter.Close()
}

func TestDialWS_Success_DomainEndpointHasRemoteAddr(t *testing.T) {
	t.Parallel()
	_, port, shutdown := ConnectionFactoryMockWSServer(t)
	defer shutdown()

	adapter, err := dialWS(context.Background(), context.Background(), "ws", net.JoinHostPort("localhost", port), "", settings.DefaultEthernetMTU)
	if err != nil {
		t.Fatalf("dialWS failed: %v", err)
	}
	if adapter == nil {
		t.Fatalf("adapter must not be nil")
	}
	if remote, err := transportaddr.NetipAddrFrom(adapter.RemoteAddr()); err != nil || !remote.IsLoopback() {
		t.Fatalf("WS domain remote address = %v, %v; want loopback", remote, err)
	}
	_ = adapter.Close()
}

func TestDialWS_Error_NoServer(t *testing.T) {
	t.Parallel()
	// Use a port with no WS server
	adapter, err := dialWS(context.Background(), context.Background(), "ws", net.JoinHostPort("127.0.0.1", "1"), "", settings.DefaultEthernetMTU)
	if err == nil {
		_ = adapter.Close()
		t.Fatalf("expected error when no WS server is listening")
	}
}

func TestDialTLSForWebSocket_ClientHelloHTTP11(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	hellos := make(chan *tls.ClientHelloInfo, 1)
	serverDone := make(chan error, 1)
	go func() {
		raw, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		defer func() { _ = raw.Close() }()
		server := tls.Server(raw, &tls.Config{
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				hellos <- hello
				return nil, errors.New("stop after inspecting ClientHello")
			},
		})
		serverDone <- server.HandshakeContext(ctx)
	}()
	conn, err := dialTLSForWebSocket(ctx, "tcp", listener.Addr().String(), nil, nil, "")
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil {
		t.Fatal("expected the test server to reject the handshake")
	}
	select {
	case serverErr := <-serverDone:
		if serverErr == nil {
			t.Fatal("expected the server handshake to fail")
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for the server handshake")
	}
	select {
	case hello := <-hellos:
		if !slices.Equal(hello.SupportedProtos, []string{"http/1.1"}) {
			t.Errorf("ALPN = %v, want only http/1.1", hello.SupportedProtos)
		}
		for _, extension := range hello.Extensions {
			if extension == 17513 || extension == 17613 {
				t.Errorf("HTTP/1.1 ClientHello advertises ALPS extension %d", extension)
			}
		}
		isGREASE := func(value uint16) bool {
			return value&0x0f0f == 0x0a0a && byte(value>>8) == byte(value)
		}
		if !slices.ContainsFunc(hello.CipherSuites, isGREASE) || !slices.ContainsFunc(hello.Extensions, isGREASE) {
			t.Error("ClientHello lost the browser preset's GREASE")
		}
	default:
		t.Fatal("server did not receive ClientHello")
	}
}

type cfUnitTransport struct {
	net.Conn
	readErr error
	closed  bool
}

func (t *cfUnitTransport) Read([]byte) (int, error) {
	if t.readErr != nil {
		return 0, t.readErr
	}
	return 0, io.EOF
}

func (t *cfUnitTransport) Write(p []byte) (int, error) {
	return len(p), nil
}

func (t *cfUnitTransport) Close() error {
	t.closed = true
	return nil
}

type cfBlockingTransport struct {
	net.Conn
	readStarted chan struct{}
	closed      chan struct{}
	readOnce    sync.Once
	closeOnce   sync.Once
}

func newCFBlockingTransport() *cfBlockingTransport {
	return &cfBlockingTransport{
		readStarted: make(chan struct{}),
		closed:      make(chan struct{}),
	}
}

func (t *cfBlockingTransport) Read([]byte) (int, error) {
	t.readOnce.Do(func() { close(t.readStarted) })
	<-t.closed
	return 0, net.ErrClosed
}

func (*cfBlockingTransport) Write(p []byte) (int, error) {
	return len(p), nil
}

func (t *cfBlockingTransport) Close() error {
	t.closeOnce.Do(func() { close(t.closed) })
	return nil
}

func TestHandshake_ConfigurationErrorClosesAdapter(t *testing.T) {
	client := newTestClient(t)
	tr := &cfUnitTransport{}
	crypto, rekey, err := client.handshake(t.Context(), tr, testFragmentBudget, settings.TCP)
	if err == nil || crypto != nil || rekey != nil {
		t.Fatalf("handshake with no configuration: crypto=%v rekey=%v err=%v", crypto, rekey, err)
	}
	if !tr.closed {
		t.Fatal("configuration error did not close the adapter")
	}
}

func TestHandshake_HandshakeError_ClosesAdapter(t *testing.T) {
	configuration, _ := connectionTestHandshake(t, connectionTestSettings("127.0.0.1", 8080, settings.TCP))
	client := connectionTestClient(t, configuration)
	tr := &cfUnitTransport{readErr: io.ErrUnexpectedEOF}

	_, _, err := client.handshake(
		context.Background(),
		tr,
		testFragmentBudget,
		settings.TCP,
	)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("handshake error = %v, want underlying read error", err)
	}
	if !tr.closed {
		t.Fatal("expected adapter to be closed on handshake error")
	}
}

func TestHandshake_CancelClosesAdapter(t *testing.T) {
	configuration, _ := connectionTestHandshake(t, connectionTestSettings("127.0.0.1", 8080, settings.TCP))
	client := connectionTestClient(t, configuration)
	transport := newCFBlockingTransport()
	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)
	go func() {
		_, _, err := client.handshake(ctx, transport, testFragmentBudget, settings.TCP)
		errCh <- err
	}()

	select {
	case <-transport.readStarted:
	case err := <-errCh:
		t.Fatalf("handshake ended before reading msg2: %v", err)
	case <-time.After(time.Second):
		t.Fatal("handshake did not start reading msg2")
	}
	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context cancellation, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("handshake did not stop after context cancellation")
	}

	select {
	case <-transport.closed:
	default:
		t.Fatal("expected adapter to be closed on context cancellation")
	}
}

func TestDialErrorBranches(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	t.Run("dialTCP error", func(t *testing.T) {
		_, err := dialTCP(ctx, "127.0.0.1:1")
		if err == nil {
			t.Fatal("expected dialTCP error")
		}
	})

	t.Run("dialUDP error", func(t *testing.T) {
		conn, err := dialUDP(ctx, "127.0.0.1:9")
		// Environment-dependent: some sandboxes deny UDP connect, others allow it.
		if err == nil {
			if conn == nil {
				t.Fatal("expected non-nil conn when dialUDP succeeds")
			}
			_ = conn.Close()
		}
	})

	t.Run("dialWS error", func(t *testing.T) {
		_, err := dialWS(ctx, context.Background(), "ws", net.JoinHostPort("127.0.0.1", "1"), "", settings.DefaultEthernetMTU)
		if err == nil {
			t.Fatal("expected dialWS error")
		}
	})
}

func TestHandshake_Success(t *testing.T) {
	configuration, serverHS := connectionTestHandshake(t, connectionTestSettings("127.0.0.1", 8080, settings.TCP))
	client := connectionTestClient(t, configuration)

	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()

	clientAdapter, err := transport.NewFramedConn(clientConn, 8192)
	if err != nil {
		t.Fatalf("client framing adapter failed: %v", err)
	}
	serverAdapter, err := transport.NewFramedConn(serverConn, 8192)
	if err != nil {
		t.Fatalf("server framing adapter failed: %v", err)
	}

	serverErrCh := make(chan error, 1)
	go func() {
		_, serr := serverHS.ServerSideHandshake(serverHandshakeConn(serverAdapter))
		serverErrCh <- serr
	}()

	crypto, coordinator, err := client.handshake(
		context.Background(),
		clientAdapter,
		testFragmentBudget,
		settings.TCP,
	)
	if err != nil {
		t.Fatalf("establishSecuredConnection failed: %v", err)
	}
	if crypto == nil || coordinator == nil {
		t.Fatal("expected non-nil crypto and rekey coordinator")
	}
	if serr := <-serverErrCh; serr != nil {
		t.Fatalf("server handshake failed: %v", serr)
	}
	// The client builds RekeyInitV3 whole before splitting it: an ML-KEM init
	// is larger than one MTU.
	init, ok, err := coordinator.MaybeBuildRekeyInit(
		time.Now().Add(settings.DefaultRekeyInterval+time.Second),
		make([]byte, fragment.MaxFragmentedMessageSize),
	)
	if err != nil || !ok {
		t.Fatalf("build rekey init: ok=%v err=%v", ok, err)
	}
	if kind, _, parsed := servicepacket.Parse(init); !parsed || kind != servicepacket.RekeyInitV3 {
		t.Fatalf("unexpected rekey type: kind=%v parsed=%v", kind, parsed)
	}
}

func connectionTestDNS(t *testing.T, addresses ...string) func() []dnsmessage.Type {
	t.Helper()
	dns, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var queries []dnsmessage.Type
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = dns.Close()
		<-done
	})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, peer, err := dns.ReadFrom(buf)
			if err != nil {
				return
			}
			var request dnsmessage.Message
			if err := request.Unpack(buf[:n]); err != nil || len(request.Questions) != 1 {
				t.Errorf("invalid DNS request: %v", err)
				return
			}
			question := request.Questions[0]
			mu.Lock()
			queries = append(queries, question.Type)
			mu.Unlock()
			response := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID: request.ID, Response: true, RecursionDesired: true, RecursionAvailable: true,
				},
				Questions: request.Questions,
			}
			for _, raw := range addresses {
				addr := netip.MustParseAddr(raw)
				var body dnsmessage.ResourceBody
				switch {
				case question.Type == dnsmessage.TypeA && addr.Is4():
					body = &dnsmessage.AResource{A: addr.As4()}
				case question.Type == dnsmessage.TypeAAAA && addr.Is6():
					body = &dnsmessage.AAAAResource{AAAA: addr.As16()}
				}
				if body != nil {
					response.Answers = append(response.Answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET},
						Body:   body,
					})
				}
			}
			packet, err := response.Pack()
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := dns.WriteTo(packet, peer); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	previousResolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", dns.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = previousResolver })
	return func() []dnsmessage.Type {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(queries)
	}
}

func TestConnect_ConfigurationError(t *testing.T) {
	client := newTestClient(t)
	session, err := client.connect(t.Context())
	conn, crypto, rekey := sessionConn(session), session.crypto, session.rekey
	if err == nil || conn != nil || crypto != nil || rekey != nil {
		t.Fatalf("connect with no configuration: conn=%v crypto=%v rekey=%v err=%v", conn, crypto, rekey, err)
	}
}

func TestConnect_DialErrorsPreserveCause(t *testing.T) {
	proxyTestTransport(t, nil, nil)
	for _, protocol := range []settings.Protocol{settings.TCP, settings.WS, settings.WSS} {
		t.Run(protocol.String(), func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := listener.Addr().(*net.TCPAddr).Port
			_ = listener.Close()
			s := connectionTestSettings("127.0.0.1", port, protocol)
			client := connectionTestClient(t, testConfigurationWithSettings(s))
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			session, err := client.connect(ctx)
			conn, crypto, rekey := sessionConn(session), session.crypto, session.rekey
			var dialErr *net.OpError
			if !errors.As(err, &dialErr) || dialErr.Op != "dial" {
				t.Fatalf("connect error = %v, want underlying dial error", err)
			}
			if conn != nil || crypto != nil || rekey != nil {
				t.Fatal("failed connection returned a transport or session state")
			}
		})
	}
}

func TestConnect_AddressPriority(t *testing.T) {
	proxyTestTransport(t, nil, nil)
	for _, protocol := range []settings.Protocol{settings.TCP, settings.UDP, settings.WS} {
		for _, tc := range []struct {
			name string
			host settings.Host
			dns  []string
			want string
		}{
			{"explicit IPv4 before IPv6", settings.Host{IPv4: "127.0.0.1", IPv6: "::1"}, nil, "127.0.0.1"},
			{"IPv6 only", settings.Host{IPv6: "::1"}, nil, "::1"},
			{"domain IPv4 before IPv6", settings.Host{Domain: "connect.test", IPv6: "::1"}, []string{"127.0.0.1", "::1"}, "127.0.0.1"},
			{"domain IPv6 before explicit IPv4", settings.Host{Domain: "connect.test", IPv4: "127.0.0.1"}, []string{"::1"}, "::1"},
			{"domain IPv4 without AAAA", settings.Host{Domain: "connect.test", IPv6: "::1"}, []string{"127.0.0.1"}, "127.0.0.1"},
			{"explicit IPv4 after DNS failure", settings.Host{Domain: "connect.test", IPv4: "127.0.0.1", IPv6: "::1"}, nil, "127.0.0.1"},
		} {
			// WS leaves family selection to the HTTP dialer, including proxy DNS.
			if protocol == settings.WS && tc.name == "domain IPv4 before IPv6" {
				continue
			}
			t.Run(protocol.String()+"/"+tc.name, func(t *testing.T) {
				queries := connectionTestDNS(t, tc.dns...)
				s := settings.Settings{Network: settings.Network{Server: tc.host}, Protocol: protocol}
				configuration, handshake := connectionTestHandshake(t, s)
				attempts := make(chan string, 2)
				handle := func(host string) func(net.Conn) {
					return func(conn net.Conn) {
						attempts <- host
						if tc.host.Domain != "" && protocol != settings.WS {
							got := queries()
							if !slices.Contains(got, dnsmessage.TypeA) || !slices.Contains(got, dnsmessage.TypeAAAA) {
								t.Errorf("connection started before both DNS families were resolved: %v", got)
							}
						}
						connectionTestEcho(t, handshake, conn)
					}
				}
				port := connectionTestListen(t, protocol, "::1", 0, handle("::1"))
				connectionTestListen(t, protocol, "127.0.0.1", port, handle("127.0.0.1"))
				configuration.TCPSettings.Port = port
				configuration.UDPSettings.Port = port
				configuration.WSSettings.Port = port
				client := connectionTestClient(t, configuration)
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				session, err := client.connect(ctx)
				conn, crypto, rekey := sessionConn(session), session.crypto, session.rekey
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = conn.Close() }()
				if crypto == nil || rekey == nil {
					t.Fatal("successful connection has no crypto or rekey state")
				}
				if got := <-attempts; got != tc.want {
					t.Fatalf("first peer = %s, want %s", got, tc.want)
				}
				if got, err := transportaddr.NetipAddrFrom(conn.RemoteAddr()); err != nil || got.String() != tc.want {
					t.Fatalf("remote address = %v, %v; want %s", got, err, tc.want)
				}
				connectionTestRoundTrip(t, conn)
				if tc.host.Domain == "" && len(queries()) != 0 {
					t.Fatal("explicit addresses triggered a DNS lookup")
				}
			})
		}
	}
}

func TestConnect_TriesAllDomainAddresses(t *testing.T) {
	for _, protocol := range []settings.Protocol{settings.TCP, settings.UDP} {
		t.Run(protocol.String(), func(t *testing.T) {
			// The first address has no listener. The second must still be tried.
			connectionTestDNS(t, "127.0.0.2", "127.0.0.1")
			s := settings.Settings{
				Network:  settings.Network{Server: settings.Host{Domain: "connect.test"}},
				Protocol: protocol,
				// Short, so the unreachable first address does not take the default timeout.
				DialTimeout: settings.HumanReadableDuration(300 * time.Millisecond),
			}
			configuration, handshake := connectionTestHandshake(t, s)
			port := connectionTestListen(t, protocol, "127.0.0.1", 0, func(conn net.Conn) {
				connectionTestEcho(t, handshake, conn)
			})
			configuration.TCPSettings.Port = port
			configuration.UDPSettings.Port = port
			client := connectionTestClient(t, configuration)
			active, err := client.configurations.Active()
			if err != nil {
				t.Fatal(err)
			}
			s, err = active.ActiveSettings()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			resolved, err := client.resolveServerAddresses(ctx, s)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"127.0.0.2", "127.0.0.1"}
			if !slices.Equal(resolved, want) {
				t.Fatalf("DNS candidates = %v, want unreachable address before listener: %v", resolved, want)
			}
			session, err := client.connect(ctx)
			conn := sessionConn(session)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			connectionTestRoundTrip(t, conn)
		})
	}
}

func TestConnect_HandshakeFailureFallsBack(t *testing.T) {
	proxyTestTransport(t, nil, nil)
	for _, protocol := range []settings.Protocol{settings.TCP, settings.UDP, settings.WS} {
		for _, failure := range []string{"invalid response", "timeout"} {
			t.Run(protocol.String()+"/"+failure, func(t *testing.T) {
				s := settings.Settings{
					Network:     settings.Network{Server: settings.Host{IPv4: "127.0.0.1", IPv6: "::1"}},
					Protocol:    protocol,
					DialTimeout: settings.HumanReadableDuration(200 * time.Millisecond),
				}
				if failure == "invalid response" && protocol != settings.WS {
					connectionTestDNS(t, "127.0.0.1", "::1")
					s.Server = settings.Host{Domain: "connect.test"}
				}
				configuration, handshake := connectionTestHandshake(t, s)
				port := connectionTestListen(t, protocol, "::1", 0, func(conn net.Conn) {
					connectionTestEcho(t, handshake, conn)
				})
				started := make(chan struct{})
				closed := make(chan struct{})
				connectionTestListen(t, protocol, "127.0.0.1", port, func(conn net.Conn) {
					// msg1 arrives as fragments; read it as one message.
					reader := fragment.NewMessageReader(conn)
					if _, err := reader.ReadMessage(); err != nil {
						t.Errorf("first handshake request: %v", err)
						return
					}
					close(started)
					if failure == "invalid response" {
						// Not the fragment marker: the client takes it as a whole, invalid msg2.
						if _, err := conn.Write([]byte{0xFF}); err != nil {
							t.Errorf("reject handshake: %v", err)
							return
						}
					}
					if _, err := reader.ReadMessage(); err == nil {
						t.Error("unexpected packet after failed handshake")
					}
					close(closed)
				})
				configuration.TCPSettings.Port = port
				configuration.UDPSettings.Port = port
				configuration.WSSettings.Port = port
				client := connectionTestClient(t, configuration)
				// Both attempts must finish before the old five-second timeout floor.
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				session, err := client.connect(ctx)
				conn := sessionConn(session)
				if err != nil {
					t.Fatalf("fallback after %s: %v", failure, err)
				}
				defer func() { _ = conn.Close() }()
				select {
				case <-started:
				default:
					t.Fatal("skipped the first handshake attempt")
				}
				if got, err := transportaddr.NetipAddrFrom(conn.RemoteAddr()); err != nil || got.String() != "::1" {
					t.Fatalf("fallback address = %v, %v; want ::1", got, err)
				}
				connectionTestRoundTrip(t, conn)
				// UDP has no remote close notification; stream transports do.
				if protocol != settings.UDP {
					select {
					case <-closed:
					case <-ctx.Done():
						t.Fatal("failed transport was not closed")
					}
				}
			})
		}
	}
}

func TestConnect_CancellationDuringHandshake(t *testing.T) {
	proxyTestTransport(t, nil, nil)
	for _, protocol := range []settings.Protocol{settings.TCP, settings.UDP, settings.WS} {
		t.Run(protocol.String(), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			canceled := make(chan struct{})
			port := connectionTestListen(t, protocol, "127.0.0.1", 0, func(conn net.Conn) {
				if _, err := conn.Read(make([]byte, settings.DefaultEthernetMTU)); err != nil {
					t.Errorf("handshake request: %v", err)
					return
				}
				cancel()
				close(canceled)
				// Keep the peer open until the client closes its side or test cleanup runs.
				_, _ = conn.Read(make([]byte, settings.DefaultEthernetMTU))
			})
			s := settings.Settings{Network: settings.Network{Server: settings.Host{IPv4: "127.0.0.1"}, Port: port}, Protocol: protocol}
			configuration, _ := connectionTestHandshake(t, s)
			client := connectionTestClient(t, configuration)
			done := make(chan struct{})
			var connectErr error
			go func() {
				defer close(done)
				session, err := client.connect(ctx)
				conn, crypto, rekey := sessionConn(session), session.crypto, session.rekey
				connectErr = err
				if conn != nil || crypto != nil || rekey != nil {
					t.Error("canceled connect returned session state")
				}
				if conn != nil {
					_ = conn.Close()
				}
			}()
			t.Cleanup(func() { cancel(); <-done })
			select {
			case <-canceled:
			case <-time.After(3 * time.Second):
				t.Fatal("handshake did not start")
			}
			select {
			case <-done:
				if !errors.Is(connectErr, context.Canceled) {
					t.Fatalf("connect error = %v, want cancellation", connectErr)
				}
			case <-time.After(time.Second):
				t.Fatal("connect did not stop after cancellation")
			}
		})
	}
}

func TestConnect_DNSFailureStillTriesExplicitAddress(t *testing.T) {
	for _, protocol := range []settings.Protocol{settings.TCP, settings.UDP} {
		t.Run(protocol.String(), func(t *testing.T) {
			connectionTestDNS(t)
			started := make(chan struct{})
			port := connectionTestListen(t, protocol, "127.0.0.1", 0, func(conn net.Conn) {
				// msg1 arrives as fragments; read it as one message.
				reader := fragment.NewMessageReader(conn)
				if _, err := reader.ReadMessage(); err != nil {
					t.Errorf("handshake request: %v", err)
					return
				}
				close(started)
				_, _ = reader.ReadMessage()
			})
			s := settings.Settings{Network: settings.Network{Server: settings.Host{Domain: "connect.test", IPv4: "127.0.0.1"}, Port: port}, Protocol: protocol}
			configuration, _ := connectionTestHandshake(t, s)
			client := connectionTestClient(t, configuration)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			session, err := client.connect(ctx)
			conn, crypto, rekey := sessionConn(session), session.crypto, session.rekey
			select {
			case <-started:
			default:
				t.Fatal("explicit address handshake did not start after DNS failure")
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("connect error = %v, want handshake timeout", err)
			}
			if conn != nil || crypto != nil || rekey != nil {
				t.Fatal("failed attempts returned session state")
			}
		})
	}
}

// msg1 travels as tagged fragments, but the session must get the plain conn:
// tunnel datagrams go out whole, never through the fragmenting handshake conn.
func TestConnect_UDPSessionDatagramsAreNotFragmented(t *testing.T) {
	s := connectionTestSettings("127.0.0.1", 0, settings.UDP)
	configuration, handshake := connectionTestHandshake(t, s)
	handshakeDatagrams := make(chan int, 1)
	sessionDatagram := make(chan []byte, 1)
	port := connectionTestListen(t, settings.UDP, "127.0.0.1", 0, func(conn net.Conn) {
		udpConn := conn.(*connectionTestUDPConn)
		fragmented := udpConn.first[0] == fragment.Marker
		if _, err := handshake.ServerSideHandshake(udpConn); err != nil {
			t.Errorf("server handshake: %v", err)
			return
		}
		if !fragmented {
			t.Error("msg1 was not sent as tagged fragments")
		}
		handshakeDatagrams <- 1
		buf := make([]byte, settings.DefaultEthernetMTU)
		n, _, err := udpConn.ReadFromUDP(buf) // raw: bypass test assembly
		if err != nil {
			t.Errorf("read session datagram: %v", err)
			return
		}
		sessionDatagram <- buf[:n]
	})
	configuration.UDPSettings.Port = port
	client := connectionTestClient(t, configuration)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	session, err := client.connect(ctx)

	conn := sessionConn(session)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, ok := conn.(*net.UDPConn); !ok {
		t.Fatalf("connect returned %T as the session transport, want the plain *net.UDPConn", conn)
	}
	<-handshakeDatagrams

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-sessionDatagram:
		if string(got) != "ping" {
			t.Fatalf("session datagram = %x, want %x as is", got, "ping")
		}
	case <-ctx.Done():
		t.Fatal("session datagram did not arrive")
	}
}

func TestConnect_DNSFailureWithoutFallback(t *testing.T) {
	for _, protocol := range []settings.Protocol{settings.TCP, settings.UDP} {
		t.Run(protocol.String(), func(t *testing.T) {
			connectionTestDNS(t)
			s := connectionTestSettings("missing.test", 443, protocol)
			client := connectionTestClient(t, testConfigurationWithSettings(s))
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			addresses, err := client.resolveServerAddresses(ctx, s)
			if err == nil || len(addresses) != 0 {
				t.Fatalf("resolveServerAddresses = %v, %v; want no addresses and an error", addresses, err)
			}
			session, err := client.connect(ctx)
			conn, crypto, rekey := sessionConn(session), session.crypto, session.rekey
			if conn != nil {
				defer func() { _ = conn.Close() }()
			}
			if err == nil || conn != nil || crypto != nil || rekey != nil {
				t.Fatalf("DNS failure without fallback: conn=%v crypto=%v rekey=%v err=%v", conn, crypto, rekey, err)
			}
			if ctx.Err() != nil {
				t.Fatalf("connect waited for the context instead of rejecting an empty address list: %v", err)
			}
		})
	}
}

func TestConnect_ContextEndsDuringDNS(t *testing.T) {
	// These tests replace the default resolver; keep them sequential.
	for _, protocol := range []settings.Protocol{settings.TCP, settings.UDP} {
		for _, tc := range []struct {
			name string
			want error
		}{
			{"cancel", context.Canceled},
			{"deadline", context.DeadlineExceeded},
		} {
			t.Run(protocol.String()+"/"+tc.name, func(t *testing.T) {
				previous := net.DefaultResolver
				started := make(chan struct{}, 1)
				net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
					select {
					case started <- struct{}{}:
					default:
					}
					<-ctx.Done()
					return nil, ctx.Err()
				}}
				t.Cleanup(func() { net.DefaultResolver = previous })
				s := connectionTestSettings("connect.test", 443, protocol)
				s.DialTimeout = settings.HumanReadableDuration(2 * time.Second) // The parent context must expire before the lookup.
				client := connectionTestClient(t, testConfigurationWithSettings(s))
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				done := make(chan struct{})
				var connectErr error
				go func() {
					defer close(done)
					session, err := client.connect(ctx)
					conn, crypto, rekey := sessionConn(session), session.crypto, session.rekey
					connectErr = err
					if conn != nil || crypto != nil || rekey != nil {
						t.Error("interrupted DNS lookup returned session state")
					}
					if conn != nil {
						_ = conn.Close()
					}
				}()
				t.Cleanup(func() { cancel(); <-done })
				select {
				case <-started:
				case <-time.After(3 * time.Second):
					t.Fatal("DNS lookup did not start")
				}
				if tc.want == context.Canceled {
					cancel()
				}
				select {
				case <-done:
					if !errors.Is(connectErr, tc.want) {
						t.Fatalf("connect error = %v, want %v", connectErr, tc.want)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("DNS lookup ignored the parent context")
				}
			})
		}
	}
}

func TestCloneDefaultTransport_WhenGlobalDefaultIsCustomRoundTripper(t *testing.T) {
	old := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("not used")
	})
	t.Cleanup(func() {
		http.DefaultTransport = old
	})

	tr := cloneDefaultTransport()
	if tr == nil {
		t.Fatal("expected non-nil transport clone")
	}
}

// sessionConn returns the transport connect chose, or nil if it chose none.
func sessionConn(session connection) net.Conn {
	if session.tcpConn != nil {
		return session.tcpConn
	}
	if session.udpConn != nil {
		return session.udpConn
	}
	return nil
}

func TestConnection_RemoteAddrAndCloseUseActiveTransport(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	rawTCP, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	framed, err := transport.NewFramedConn(rawTCP, transport.FrameBudget(settings.DefaultEthernetMTU))
	if err != nil {
		t.Fatal(err)
	}
	udpConn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 9})
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name string
		conn connection
		want netip.Addr
	}{
		{name: "TCP", conn: connection{tcpConn: framed}, want: netip.MustParseAddr("127.0.0.1")},
		{name: "UDP", conn: connection{udpConn: udpConn}, want: netip.MustParseAddr("127.0.0.2")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.conn.RemoteAddr()
			if err != nil || got != tt.want {
				t.Fatalf("RemoteAddr = %v, %v; want %v", got, err, tt.want)
			}
			if err := tt.conn.Close(); err != nil {
				t.Fatalf("Close = %v", err)
			}
			if _, err := sessionConn(tt.conn).Write([]byte("x")); err == nil {
				t.Fatal("transport still writable after Close")
			}
		})
	}
}

func TestConnection_WithoutTransportFails(t *testing.T) {
	var conn connection
	if _, err := conn.RemoteAddr(); err == nil {
		t.Fatal("RemoteAddr without a transport returned nil error")
	}
	if err := conn.Close(); err == nil {
		t.Fatal("Close without a transport returned nil error")
	}
}
