package ws

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"tungo/internal/config/settings"
	"tungo/internal/transport/tcp"

	"github.com/coder/websocket"
)

// AdapterMockConn is a controllable mock for ws.Conn used by Conn.
type AdapterMockConn struct {
	mu sync.Mutex

	// scripted factories
	writeFunc     func(ctx context.Context, mt websocket.MessageType, data []byte) error
	readerFactory func(ctx context.Context) (websocket.MessageType, io.Reader, error)

	// Close capture
	closeCalls int
	closeErr   error
}

func (m *AdapterMockConn) Write(ctx context.Context, mt websocket.MessageType, data []byte) error {
	m.mu.Lock()
	fn := m.writeFunc
	m.mu.Unlock()
	if fn == nil {
		return errors.New("writeFunc not set")
	}
	return fn(ctx, mt, data)
}

func (m *AdapterMockConn) Reader(ctx context.Context) (websocket.MessageType, io.Reader, error) {
	m.mu.Lock()
	fn := m.readerFactory
	m.mu.Unlock()
	if fn == nil {
		return 0, nil, errors.New("readerFactory not set")
	}
	return fn(ctx)
}

func (m *AdapterMockConn) CloseNow() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closeCalls++
	return m.closeErr
}

// AdapterMockReader returns scripted chunks per Read and optional terminal error.
type AdapterMockReader struct {
	mu sync.Mutex

	chunks   [][]byte // each call returns next chunk; nil chunk means return 0, nil once
	errAtEnd error    // returned after chunks exhausted (if nil -> io.EOF)
}

func (r *AdapterMockReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.chunks) > 0 {
		ch := r.chunks[0]
		r.chunks = r.chunks[1:]
		if ch == nil {
			return 0, nil
		}
		n := copy(p, ch)
		return n, nil
	}
	if r.errAtEnd != nil {
		return 0, r.errAtEnd
	}
	return 0, io.EOF
}

// ---------- Helpers ----------

func newTestConn(ctx context.Context, conn socket, reader io.Reader, lAddr, rAddr net.Addr) *Conn {
	c := newMockConn(ctx, conn, lAddr, rAddr)
	c.reader = reader
	return c
}

// newMockConn wraps a scripted socket. It has no context hook, so Close always
// reaches the socket.
func newMockConn(ctx context.Context, conn socket, lAddr, rAddr net.Addr) *Conn {
	return &Conn{
		ctx:   ctx,
		conn:  conn,
		lAddr: lAddr,
		rAddr: rAddr,
		mtu:   settings.DefaultEthernetMTU,
		stop:  func() bool { return true },
	}
}

// maxMessagePayload is the largest WebSocket message newMockConn writes.
var maxMessagePayload = tcp.FrameBudget(settings.DefaultEthernetMTU)

func mustNoDeadline(t *testing.T, ctx context.Context) {
	t.Helper()
	if _, ok := ctx.Deadline(); ok {
		t.Fatalf("expected context without deadline, but got one")
	}
}

// ---------- Tests: Write ----------

func TestConn_Write_ZeroLen(t *testing.T) {
	a := newMockConn(context.Background(), &AdapterMockConn{}, nil, nil)
	n, err := a.Write(nil)
	if n != 0 || err != nil {
		t.Fatalf("expected (0,nil), got (%d,%v)", n, err)
	}
}

func TestConn_Write_AllAtOnce_NoDeadline(t *testing.T) {
	var messages [][]byte
	conn := &AdapterMockConn{
		writeFunc: func(ctx context.Context, mt websocket.MessageType, data []byte) error {
			if mt != websocket.MessageBinary {
				t.Fatalf("expected MessageBinary")
			}
			mustNoDeadline(t, ctx)
			messages = append(messages, bytes.Clone(data))
			return nil
		},
	}
	a := newMockConn(context.Background(), conn, nil, nil)

	data := []byte("hello world")
	n, err := a.Write(data)
	if err != nil || n != len(data) {
		t.Fatalf("write: got (%d,%v), want (%d,nil)", n, err, len(data))
	}
	if len(messages) != 1 || !bytes.Equal(messages[0], data) {
		t.Fatalf("unexpected messages: %#v", messages)
	}
}

func TestConn_Write_PartialThenError(t *testing.T) {
	errBoom := errors.New("boom")
	calls := 0
	conn := &AdapterMockConn{
		writeFunc: func(ctx context.Context, mt websocket.MessageType, data []byte) error {
			calls++
			if calls == 2 {
				return errBoom
			}
			return nil
		},
	}
	a := newMockConn(context.Background(), conn, nil, nil)

	data := make([]byte, 2*maxMessagePayload)
	n, err := a.Write(data)
	if n != maxMessagePayload {
		t.Fatalf("expected one complete message, got %d bytes", n)
	}
	if !errors.Is(err, errBoom) {
		t.Fatalf("expected write error, got %v", err)
	}
}

func TestConn_Write_MapWriteErr_CloseErrorToNetErrClosed(t *testing.T) {
	closeErr := fmt.Errorf("failed to write: %w", websocket.CloseError{Code: websocket.StatusNormalClosure})
	conn := &AdapterMockConn{
		writeFunc: func(ctx context.Context, mt websocket.MessageType, data []byte) error {
			return closeErr
		},
	}
	a := newMockConn(context.Background(), conn, nil, nil)

	n, err := a.Write([]byte("abcd"))
	if n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected (0, net.ErrClosed), got (%d, %v)", n, err)
	}
}

// ---------- Tests: Read ----------

func TestConn_Read_ZeroLen(t *testing.T) {
	a := newMockConn(context.Background(), &AdapterMockConn{}, nil, nil)
	n, err := a.Read(nil)
	if n != 0 || err != nil {
		t.Fatalf("expected (0,nil), got (%d,%v)", n, err)
	}
}

func TestConn_Read_FromExistingReader_Success(t *testing.T) {
	r := &AdapterMockReader{chunks: [][]byte{[]byte("abc")}}
	a := newTestConn(context.Background(), &AdapterMockConn{}, r, nil, nil)
	buf := make([]byte, 8)
	n, err := a.Read(buf)
	if err != nil || string(buf[:n]) != "abc" {
		t.Fatalf("got (%d,%v,%q)", n, err, string(buf[:n]))
	}
}

func TestConn_Read_FromExistingReader_ZeroNil_NoProgress(t *testing.T) {
	r := &AdapterMockReader{chunks: [][]byte{nil}}
	a := newTestConn(context.Background(), &AdapterMockConn{}, r, nil, nil)
	_, err := a.Read(make([]byte, 8))
	if !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("expected io.ErrNoProgress, got %v", err)
	}
}

func TestConn_Read_FromExistingReader_SomeThenEOF_SuppressesEOF(t *testing.T) {
	// Use bytes.Reader behavior: read returns (n>0, io.EOF) at the end.
	br := bytes.NewReader([]byte("hi"))
	a := newTestConn(context.Background(), &AdapterMockConn{}, br, nil, nil)
	buf := make([]byte, 8)
	n, err := a.Read(buf)
	if err != nil || string(buf[:n]) != "hi" {
		t.Fatalf("expected 'hi', err=nil; got (%d,%v,%q)", n, err, string(buf[:n]))
	}
}

func TestConn_Read_FromExistingReader_ErrorMapped(t *testing.T) {
	r := &AdapterMockReader{chunks: [][]byte{[]byte("a")}, errAtEnd: context.DeadlineExceeded}
	a := newTestConn(context.Background(), &AdapterMockConn{}, r, nil, nil)
	buf := make([]byte, 8)
	n, err := a.Read(buf)
	if n != 1 || err != nil {
		t.Fatalf("expected (n=1, err=nil), got (%d, %v)", n, err)
	}
	// After first call, second Read hits errAtEnd through adapter path:
	n, err = a.Read(buf)
	if n != 0 {
		t.Fatalf("expected n=0 on second read, got %d", n)
	}
	type errTimeout interface {
		Timeout() bool
		Error() string
	}
	errTO, ok := errors.AsType[errTimeout](err)
	if !ok {
		t.Fatalf("expected a timeout error; got %v", err)
	}
	if !errTO.Timeout() {
		t.Fatalf("expected timeout net.Error, got %v", err)
	}
}

func TestConn_Read_ReaderFactoryError_MappedVariants(t *testing.T) {
	// Test mapping of CloseError -> io.EOF
	conn1 := &AdapterMockConn{
		readerFactory: func(ctx context.Context) (websocket.MessageType, io.Reader, error) {
			return 0, nil, websocket.CloseError{Code: websocket.StatusNormalClosure}
		},
	}
	a1 := newMockConn(context.Background(), conn1, nil, nil)
	n, err := a1.Read(make([]byte, 8))
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected (0, io.EOF), got (%d, %v)", n, err)
	}

	// Abnormal closure -> io.ErrUnexpectedEOF
	conn2 := &AdapterMockConn{
		readerFactory: func(ctx context.Context) (websocket.MessageType, io.Reader, error) {
			return 0, nil, websocket.CloseError{Code: websocket.StatusAbnormalClosure}
		},
	}
	a2 := newMockConn(context.Background(), conn2, nil, nil)
	n, err = a2.Read(make([]byte, 8))
	if n != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected (0, io.ErrUnexpectedEOF), got (%d, %v)", n, err)
	}

	// DeadlineExceeded -> timeout net.Error
	conn3 := &AdapterMockConn{
		readerFactory: func(ctx context.Context) (websocket.MessageType, io.Reader, error) {
			return 0, nil, context.DeadlineExceeded
		},
	}
	a3 := newMockConn(context.Background(), conn3, nil, nil)
	_, err = a3.Read(make([]byte, 8))
	var ne interface{ Timeout() bool }
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected timeout net.Error, got %v", err)
	}
}

func TestConn_Read_NonBinaryFramesAreDrained_ThenBinaryRead(t *testing.T) {
	drained := false
	conn := &AdapterMockConn{
		readerFactory: func(ctx context.Context) (websocket.MessageType, io.Reader, error) {
			// On first call return text frame, second call return binary frame.
			if !drained {
				// text frame with some payload to drain
				drained = true
				return websocket.MessageText, bytes.NewReader([]byte("ignore me")), nil
			}
			// binary frame
			return websocket.MessageBinary, bytes.NewReader([]byte("abc")), nil
		},
	}
	a := newMockConn(context.Background(), conn, nil, nil)
	buf := make([]byte, 8)
	n, err := a.Read(buf)
	if err != nil || string(buf[:n]) != "abc" {
		t.Fatalf("expected 'abc', got (%d,%v,%q)", n, err, string(buf[:n]))
	}
}

// ---------- Tests: Close & addresses ----------

// Close after cancellation still goes to CloseNow, which waits for the close
// the cancellation started, and reports the already-closed socket as success.
func TestConn_CloseAfterCancellationWaitsForClose(t *testing.T) {
	conn := &AdapterMockConn{closeErr: fmt.Errorf("wrapped: %w", net.ErrClosed)}
	a := newMockConn(context.Background(), conn, nil, nil)
	a.stop = func() bool { return false } // the cancellation hook has already fired

	if err := a.Close(); err != nil {
		t.Fatalf("Close after cancellation = %v, want nil", err)
	}
	if conn.closeCalls != 1 {
		t.Fatalf("CloseNow calls = %d, want 1: Close must wait on the socket, not return early", conn.closeCalls)
	}
}

func TestConn_LocalAddr_DefaultAndCustom(t *testing.T) {
	a := newMockConn(context.Background(), &AdapterMockConn{}, nil, nil)
	if _, ok := a.LocalAddr().(*net.TCPAddr); !ok {
		t.Fatalf("expected default *net.TCPAddr")
	}
	custom := &net.TCPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 42}
	a.lAddr = custom
	if a.LocalAddr() != custom {
		t.Fatalf("expected custom local addr")
	}
}

func TestConn_RemoteAddr_DefaultAndCustom(t *testing.T) {
	a := newMockConn(context.Background(), &AdapterMockConn{}, nil, nil)
	if _, ok := a.RemoteAddr().(*net.TCPAddr); !ok {
		t.Fatalf("expected default *net.TCPAddr")
	}
	custom := &net.TCPAddr{IP: net.IPv4(5, 6, 7, 8), Port: 43}
	a.rAddr = custom
	if a.RemoteAddr() != custom {
		t.Fatalf("expected custom remote addr")
	}
}

// ---------- Tests: map*Err & errTimeout ----------

func TestConn_mapReadErr_Variants(t *testing.T) {
	a := newMockConn(context.Background(), &AdapterMockConn{}, nil, nil)

	if got := a.mapReadErr(nil); got != nil {
		t.Fatalf("nil -> %v", got)
	}
	if !errors.Is(a.mapReadErr(websocket.CloseError{Code: websocket.StatusNormalClosure}), io.EOF) {
		t.Fatalf("NormalClosure must map to EOF")
	}
	if !errors.Is(a.mapReadErr(websocket.CloseError{Code: websocket.StatusGoingAway}), io.EOF) {
		t.Fatalf("GoingAway must map to EOF")
	}
	if !errors.Is(a.mapReadErr(websocket.CloseError{Code: websocket.StatusAbnormalClosure}), io.ErrUnexpectedEOF) {
		t.Fatalf("AbnormalClosure must map to UnexpectedEOF")
	}
	if !errors.Is(a.mapReadErr(websocket.CloseError{Code: websocket.StatusNoStatusRcvd}), io.ErrUnexpectedEOF) {
		t.Fatalf("NoStatusRcvd must map to UnexpectedEOF")
	}
	err := a.mapReadErr(context.DeadlineExceeded)
	var ne interface{ Timeout() bool }
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("DeadlineExceeded must map to net.Error Timeout")
	}
	other := errors.New("x")
	if !errors.Is(other, a.mapReadErr(other)) {
		t.Fatalf("other errors must remain unchanged")
	}
}

func TestConn_mapWriteErr_Variants(t *testing.T) {
	a := newMockConn(context.Background(), &AdapterMockConn{}, nil, nil)

	if got := a.mapWriteErr(nil); got != nil {
		t.Fatalf("nil -> %v", got)
	}
	if !errors.Is(a.mapWriteErr(websocket.CloseError{Code: websocket.StatusNormalClosure}), net.ErrClosed) {
		t.Fatalf("CloseError must map to net.ErrClosed")
	}
	err := a.mapWriteErr(context.DeadlineExceeded)
	var ne interface{ Timeout() bool }
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("DeadlineExceeded must map to net.Error Timeout")
	}
	other := errors.New("y")
	if !errors.Is(other, a.mapWriteErr(other)) {
		t.Fatalf("other errors must remain unchanged")
	}
}

// ---------- Extra tests to reach 100% ----------

func TestConn_Write_Timeout(t *testing.T) {
	conn := &AdapterMockConn{
		writeFunc: func(ctx context.Context, mt websocket.MessageType, data []byte) error {
			return context.DeadlineExceeded
		},
	}
	a := newMockConn(context.Background(), conn, nil, nil)

	n, err := a.Write([]byte("x"))
	if n != 0 {
		t.Fatalf("expected n=0, got %d", n)
	}
	var ne interface{ Timeout() bool }
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected timeout net.Error, got %v", err)
	}
}

func TestConn_Write_OtherError(t *testing.T) {
	want := errors.New("boom")
	conn := &AdapterMockConn{
		writeFunc: func(ctx context.Context, mt websocket.MessageType, data []byte) error {
			return want
		},
	}
	a := newMockConn(context.Background(), conn, nil, nil)
	n, err := a.Write([]byte("x"))
	if n != 0 || !errors.Is(err, want) {
		t.Fatalf("expected (0, boom), got (%d, %v)", n, err)
	}
}

func TestConn_Read_NoDeadlineOnFrameCtx(t *testing.T) {
	// No read deadline set -> frame ctx must not have a deadline.
	captured := make(chan context.Context, 1)
	conn := &AdapterMockConn{
		readerFactory: func(ctx context.Context) (websocket.MessageType, io.Reader, error) {
			captured <- ctx
			return 0, nil, context.DeadlineExceeded
		},
	}
	a := newMockConn(context.Background(), conn, nil, nil)
	_, _ = a.Read(make([]byte, 1))
	select {
	case ctx := <-captured:
		mustNoDeadline(t, ctx)
	default:
		t.Fatalf("readerFactory wasn't invoked")
	}
}

func TestConn_Read_ExistingReader_EOFZero_ThenNextBinaryFrame(t *testing.T) {
	// Existing reader returns (0, EOF) -> must NOT bubble up; adapter fetches next frame.
	conn := &AdapterMockConn{
		readerFactory: func(ctx context.Context) (websocket.MessageType, io.Reader, error) {
			return websocket.MessageBinary, bytes.NewReader([]byte("ok")), nil
		},
	}
	// Start with a reader that immediately returns EOF with n==0.
	a := newTestConn(context.Background(), conn, bytes.NewReader(nil), nil, nil)
	buf := make([]byte, 4)
	n, err := a.Read(buf)
	if err != nil || string(buf[:n]) != "ok" {
		t.Fatalf("expected 'ok' after EOF boundary, got (%d,%v,%q)", n, err, string(buf[:n]))
	}
}

func TestConn_Close_PropagatesUnderlyingError(t *testing.T) {
	want := errors.New("close-fail")
	conn := &AdapterMockConn{closeErr: want}
	a := newMockConn(context.Background(), conn, nil, nil)
	if err := a.Close(); !errors.Is(err, want) {
		t.Fatalf("expected %v, got %v", want, err)
	}
	if conn.closeCalls != 1 {
		t.Fatalf("expected single Close call, got %d", conn.closeCalls)
	}
}

func TestConn_mapReadErr_OtherCloseCode_BubblesAsIs(t *testing.T) {
	a := newMockConn(context.Background(), &AdapterMockConn{}, nil, nil)
	orig := websocket.CloseError{Code: websocket.StatusPolicyViolation}
	got := a.mapReadErr(orig)
	// Must return the same error instance (not wrapped/mapped).
	if !errors.Is(got, orig) {
		t.Fatalf("expected same error, got %T", got)
	}
}

// ---------- Tests: NewConn over a real WebSocket ----------

// wsPair returns both ends of a real WebSocket connection.
func wsPair(t *testing.T) (server, client *websocket.Conn) {
	t.Helper()
	accepted := make(chan *websocket.Conn, 1)
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Errorf("accept: %v", err)
			return
		}
		accepted <- conn
		<-done
	}))
	t.Cleanup(func() {
		close(done)
		srv.Close()
	})
	client, _, err := websocket.Dial(t.Context(), "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.CloseNow() })
	server = <-accepted
	t.Cleanup(func() { _ = server.CloseNow() })
	return server, client
}

// readServerClose reads on the server end until the client's close frame arrives.
func readServerClose(t *testing.T, server *websocket.Conn) <-chan error {
	t.Helper()
	result := make(chan error, 1)
	go func() {
		_, _, err := server.Read(t.Context())
		result <- err
	}()
	return result
}

func waitErr(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("timed out")
		return nil
	}
}

func TestNewConn_ReadKeepsMessageStateAcrossReads(t *testing.T) {
	server, client := wsPair(t)
	c := NewConn(context.Background(), client, nil, nil, settings.DefaultEthernetMTU)
	first := bytes.Repeat([]byte{'a'}, 3000)
	second := []byte("second")
	for _, msg := range [][]byte{first, second} {
		if err := server.Write(t.Context(), websocket.MessageBinary, msg); err != nil {
			t.Fatal(err)
		}
	}

	want := append(bytes.Clone(first), second...)
	got := make([]byte, 0, len(want))
	buf := make([]byte, 1000) // smaller than the first message
	for len(got) < len(want) {
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("Read after %d bytes: %v", len(got), err)
		}
		got = append(got, buf[:n]...)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("stream mismatch: got %d bytes", len(got))
	}
}

func TestNewConn_ContextCancellationClosesConnection(t *testing.T) {
	server, client := wsPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	c := NewConn(ctx, client, nil, nil, settings.DefaultEthernetMTU)
	serverClosed := readServerClose(t, server)
	readErr := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 16))
		readErr <- err
	}()

	cancel()

	if err := waitErr(t, serverClosed); !errors.Is(err, io.EOF) {
		t.Fatalf("server Read error = %v, want the connection closed (EOF)", err)
	}
	if err := waitErr(t, readErr); err == nil {
		t.Fatal("blocked Read returned nil error after cancellation")
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close after cancellation = %v, want nil", err)
	}
}

func TestNewConn_CloseIsIdempotentAndDetachesContext(t *testing.T) {
	server, client := wsPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := NewConn(ctx, client, nil, nil, settings.DefaultEthernetMTU)
	serverClosed := readServerClose(t, server)

	if err := c.Close(); err != nil {
		t.Fatalf("first Close = %v", err)
	}
	if err := waitErr(t, serverClosed); !errors.Is(err, io.EOF) {
		t.Fatalf("server Read error = %v, want the connection closed (EOF)", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close = %v, want nil", err)
	}
	if c.stop() {
		t.Fatal("context hook is still registered after Close")
	}
}

// closeWithin fails the test if Close takes longer than limit.
func closeWithin(t *testing.T, c *Conn, limit time.Duration) {
	t.Helper()
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	select {
	case <-closed:
	case <-time.After(limit):
		t.Fatalf("Close blocked for over %s", limit)
	}
}

// The repository closes a removed session while lookups wait on it: Close must
// not wait for a close handshake that a vanished client never answers.
func TestNewConn_CloseDoesNotWaitForUnresponsivePeer(t *testing.T) {
	_, client := wsPair(t) // the server end never reads, so it never answers a close frame
	c := NewConn(context.Background(), client, nil, nil, settings.DefaultEthernetMTU)
	closeWithin(t, c, time.Second)
}

// A client that stopped reading leaves the session sender blocked in Write;
// closing the session must release that write at once.
func TestNewConn_CloseReleasesBlockedWrite(t *testing.T) {
	_, client := wsPair(t) // the server end never reads, so socket buffers fill up
	c := NewConn(context.Background(), client, nil, nil, settings.DefaultEthernetMTU)
	writeErr := make(chan error, 1)
	go func() {
		packet := make([]byte, settings.DefaultEthernetMTU)
		for {
			if _, err := c.Write(packet); err != nil {
				writeErr <- err
				return
			}
		}
	}()
	time.Sleep(200 * time.Millisecond) // let the writer fill the buffers and block

	closeWithin(t, c, time.Second)
	select {
	case err := <-writeErr:
		if err == nil {
			t.Fatal("blocked Write returned nil after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not release the blocked Write")
	}
}

func TestNewConn_DeadlinesDoNotInterruptIO(t *testing.T) {
	server, client := wsPair(t)
	c := NewConn(context.Background(), client, nil, nil, settings.DefaultEthernetMTU)
	past := time.Now().Add(-time.Second)
	for name, set := range map[string]func(time.Time) error{
		"SetDeadline":      c.SetDeadline,
		"SetReadDeadline":  c.SetReadDeadline,
		"SetWriteDeadline": c.SetWriteDeadline,
	} {
		if err := set(past); err != nil {
			t.Fatalf("%s = %v", name, err)
		}
	}

	if err := server.Write(t.Context(), websocket.MessageBinary, []byte("in")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if n, err := c.Read(buf); err != nil || string(buf[:n]) != "in" {
		t.Fatalf("Read = (%q, %v), want (\"in\", nil)", buf[:n], err)
	}
	if _, err := c.Write([]byte("out")); err != nil {
		t.Fatalf("Write = %v", err)
	}
	if _, data, err := server.Read(t.Context()); err != nil || string(data) != "out" {
		t.Fatalf("server Read = (%q, %v), want (\"out\", nil)", data, err)
	}
}
