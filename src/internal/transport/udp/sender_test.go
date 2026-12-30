package udp

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"

	"golang.org/x/crypto/chacha20poly1305"

	"tungo/internal/protocol/chacha20"
	udpcrypto "tungo/internal/protocol/chacha20/udp"
)

const testMTU = 1400

type recordedBatch struct {
	data        []byte
	segmentSize int
}

// recordingConn copies every batch and fails writes with err.
type recordingConn struct {
	batches []recordedBatch
	err     error
	closed  int
	addr    netip.AddrPort
}

func (c *recordingConn) WriteBatch(batch []byte, segmentSize int) error {
	c.batches = append(c.batches, recordedBatch{bytes.Clone(batch), segmentSize})
	return c.err
}
func (c *recordingConn) Close() error                    { c.closed++; return nil }
func (c *recordingConn) SetAddrPort(addr netip.AddrPort) { c.addr = addr }

// sizeConn records batch sizes without copying, for allocation checks.
type sizeConn struct{ written chan int }

func (c sizeConn) WriteBatch(batch []byte, _ int) error { c.written <- len(batch); return nil }
func (sizeConn) Close() error                           { return nil }
func (sizeConn) SetAddrPort(netip.AddrPort)             {}

// tagCrypto keeps the UDP wire layout: it fills the prefix, leaves the payload
// readable and appends a tag in place.
type tagCrypto struct{}

func (tagCrypto) Encrypt(data []byte) ([]byte, error) {
	for i := range chacha20.UDPPayloadOffset {
		data[i] = 0xaa
	}
	for range chacha20.UDPAEADTag {
		data = append(data, 0xbb)
	}
	return data, nil
}

type failingCrypto struct{ err error }

func (c failingCrypto) Encrypt([]byte) ([]byte, error) { return nil, c.err }

func repeat(size, count int) []int { return slices.Repeat([]int{size}, count) }

// payload returns size bytes that identify the packet by its index.
func payload(index, size int) []byte { return bytes.Repeat([]byte{byte(index + 1)}, size) }

// splitBatches returns the payload of every datagram the way the kernel cuts the batches.
func splitBatches(t *testing.T, batches []recordedBatch) [][]byte {
	t.Helper()
	var payloads [][]byte
	for i, batch := range batches {
		if batch.segmentSize <= 0 || len(batch.data) == 0 {
			t.Fatalf("batch %d: %d bytes with segment size %d", i, len(batch.data), batch.segmentSize)
		}
		for datagram := range slices.Chunk(batch.data, batch.segmentSize) {
			if len(datagram) < chacha20.UDPOverhead {
				t.Fatalf("batch %d: datagram of %d bytes", i, len(datagram))
			}
			payloads = append(payloads, datagram[chacha20.UDPPayloadOffset:len(datagram)-chacha20.UDPAEADTag])
		}
	}
	return payloads
}

func TestSender_Batches(t *testing.T) {
	for _, tt := range []struct {
		name  string
		sizes []int
		want  []int // datagrams in each batch
	}{
		{"single packet", []int{1400}, []int{1}},
		{"equal packets", repeat(1400, 10), []int{10}},
		{"short packet ends the batch", []int{1400, 1400, 600, 1400}, []int{3, 1}},
		{"equal short packets start a new batch", []int{1400, 600, 600}, []int{2, 1}},
		{"larger packet starts a new batch", []int{52, 1400, 1400}, []int{1, 2}},
		{"slightly larger packet starts a new batch", []int{100, 116}, []int{1, 1}},
		{"mixed", []int{1400, 1400, 1400, 600, 1400, 52, 1400}, []int{4, 2, 1}},
		{"segment limit", repeat(52, 130), []int{64, 64, 2}},
		{"short packet within the segment limit", append(repeat(100, 63), 52, 100), []int{64, 1}},
		{"byte limit", repeat(1400, 100), []int{45, 45, 10}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn := &recordingConn{}
				sender := NewSender(conn, tagCrypto{}, testMTU)
				for i, size := range tt.sizes {
					packet := payload(i, size)
					if err := sender.Send(packet); err != nil {
						t.Fatal(err)
					}
					clear(packet) // callers reuse their buffer
				}
				go func() { _ = sender.Run() }()
				synctest.Wait()
				if err := sender.Close(); err != nil {
					t.Fatal(err)
				}

				var got []int
				for i, batch := range conn.batches {
					if len(batch.data) > batchCap {
						t.Fatalf("batch %d is %d bytes, limit is %d", i, len(batch.data), batchCap)
					}
					got = append(got, (len(batch.data)+batch.segmentSize-1)/batch.segmentSize)
				}
				if !slices.Equal(got, tt.want) {
					t.Fatalf("datagrams per batch = %v, want %v", got, tt.want)
				}
				payloads := splitBatches(t, conn.batches)
				if len(payloads) != len(tt.sizes) {
					t.Fatalf("sent %d datagrams, want %d", len(payloads), len(tt.sizes))
				}
				for i, size := range tt.sizes {
					if !bytes.Equal(payloads[i], payload(i, size)) {
						t.Fatalf("datagram %d differs from packet %d", i, i)
					}
				}
			})
		})
	}
}

// A queued packet must not wait for others.
func TestSender_SendsWithoutWaitingForFullBatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := &recordingConn{}
		sender := NewSender(conn, tagCrypto{}, testMTU)
		go func() { _ = sender.Run() }()
		for i := range 3 {
			if err := sender.Send(payload(i, 100)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if len(conn.batches) != i+1 {
				t.Fatalf("batches = %d after %d packets", len(conn.batches), i+1)
			}
		}
		_ = sender.Close()
	})
}

// A write error loses its batch only: UDP errors are transient.
func TestSender_WriteErrorDoesNotStopSender(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := &recordingConn{err: errors.New("no buffer space available")}
		sender := NewSender(conn, tagCrypto{}, testMTU)
		sizes := []int{1400, 52, 1400}
		for i, size := range sizes {
			if err := sender.Send(payload(i, size)); err != nil {
				t.Fatal(err)
			}
		}
		go func() { _ = sender.Run() }()
		synctest.Wait()

		payloads := splitBatches(t, conn.batches)
		if len(payloads) != len(sizes) {
			t.Fatalf("tried to send %d datagrams, want each of %d once", len(payloads), len(sizes))
		}
		if err := sender.Send(payload(0, 10)); err != nil {
			t.Fatalf("Send after a write error = %v, want nil", err)
		}
		_ = sender.Close()
	})
}

func TestSender_EncryptionErrorStopsSender(t *testing.T) {
	for _, before := range []int{0, 1} {
		cause := errors.New("nonce exhausted")
		conn := &recordingConn{}
		sender := NewSender(conn, failingCrypto{cause}, testMTU)
		for range before + 1 {
			if err := sender.Send([]byte("packet")); err != nil {
				t.Fatal(err)
			}
		}
		if err := sender.Run(); !errors.Is(err, ErrEncryptionFailed) || !errors.Is(err, cause) {
			t.Fatalf("Run error = %v, want ErrEncryptionFailed wrapping the cause", err)
		}
		if err := sender.Send([]byte("packet")); !errors.Is(err, ErrEncryptionFailed) {
			t.Fatalf("Send error = %v, want the error that stopped the sender", err)
		}
		if len(conn.batches) != 0 {
			t.Fatalf("batches = %d, want 0", len(conn.batches))
		}
		_ = sender.Close() // must not block after Run returned
	}
}

func TestSender_SendRejectsOversizedPacket(t *testing.T) {
	sender := NewSender(&recordingConn{}, tagCrypto{}, testMTU)
	if err := sender.Send(make([]byte, testMTU)); err != nil {
		t.Fatalf("Send of an MTU-sized packet = %v, want nil", err)
	}
	if err := sender.Send(make([]byte, testMTU+1)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Send error = %v, want io.ErrShortBuffer", err)
	}
}

func TestSender_SendDropsWhenQueueIsFull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := &recordingConn{}
		sender := NewSender(conn, tagCrypto{}, testMTU)
		for range cap(sender.dataq) {
			if err := sender.Send([]byte("packet")); err != nil {
				t.Fatal(err)
			}
		}
		if err := sender.Send([]byte("packet")); !errors.Is(err, ErrSendQueueFull) {
			t.Fatalf("Send error = %v, want ErrSendQueueFull", err)
		}

		go func() { _ = sender.Run() }()
		synctest.Wait()
		if err := sender.Send([]byte("packet")); err != nil {
			t.Fatalf("Send after the queue drained = %v, want nil", err)
		}
		synctest.Wait()
		if got := len(splitBatches(t, conn.batches)); got != cap(sender.dataq)+1 {
			t.Fatalf("sent %d datagrams, want %d", got, cap(sender.dataq)+1)
		}
		_ = sender.Close()
	})
}

// Close must return only after Run stops encrypting: the owner zeroizes keys next.
func TestSender_CloseWaitsForRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		encrypting, release := make(chan struct{}), make(chan struct{})
		conn := &recordingConn{}
		sender := NewSender(conn, blockingCrypto{encrypting, release}, testMTU)
		result := make(chan error, 1)
		go func() { result <- sender.Run() }()
		if err := sender.Send([]byte("packet")); err != nil {
			t.Fatal(err)
		}
		<-encrypting

		closed := make(chan struct{})
		go func() {
			_ = sender.Close()
			close(closed)
		}()
		synctest.Wait()
		select {
		case <-closed:
			t.Fatal("Close returned while a packet was being encrypted")
		default:
		}
		if err := sender.Send([]byte("packet")); !errors.Is(err, ErrSenderClosed) {
			t.Fatalf("Send while closing = %v, want ErrSenderClosed", err)
		}

		close(release)
		<-closed
		if err := <-result; !errors.Is(err, ErrSenderClosed) {
			t.Fatalf("Run error = %v, want ErrSenderClosed", err)
		}
		if err := sender.Close(); err != nil || conn.closed != 1 {
			t.Fatalf("second Close = %v, transport closed %d times; want nil, 1", err, conn.closed)
		}
	})
}

type blockingCrypto struct{ encrypting, release chan struct{} }

func (c blockingCrypto) Encrypt(data []byte) ([]byte, error) {
	c.encrypting <- struct{}{}
	<-c.release
	return tagCrypto{}.Encrypt(data)
}

func TestSender_ForwardsAddrPort(t *testing.T) {
	conn := &recordingConn{}
	roamed := netip.MustParseAddrPort("198.51.100.7:4500")
	NewSender(conn, tagCrypto{}, testMTU).SetAddrPort(roamed)
	if conn.addr != roamed {
		t.Fatalf("transport address = %v, want %v", conn.addr, roamed)
	}
}

// Batches sent through a real socket, with GSO where the kernel supports it,
// must arrive as datagrams the client can decrypt.
func TestSender_ClientDecryptsBatches(t *testing.T) {
	newCipher := func(key byte) cipher.AEAD {
		aead, err := chacha20poly1305.New(bytes.Repeat([]byte{key}, chacha20poly1305.KeySize))
		if err != nil {
			t.Fatal(err)
		}
		return aead
	}
	sessionID := [32]byte{1}
	serverCrypto := udpcrypto.NewCrypto(sessionID, newCipher(1), newCipher(2), true)
	clientCrypto := udpcrypto.NewCrypto(sessionID, newCipher(2), newCipher(1), false)

	listener, client := listenRegistrationUDP(t), listenRegistrationUDP(t)
	conn := NewRegistrationConn(
		listener, client.LocalAddr().(*net.UDPAddr).AddrPort(),
		listener.LocalAddr().(*net.UDPAddr).AddrPort().Addr(), &mockQueue{},
	)
	sender := NewSender(conn, serverCrypto, testMTU)
	sizes := slices.Concat(repeat(1400, 20), []int{600}, repeat(52, 40), []int{1400})
	for i, size := range sizes {
		if err := sender.Send(payload(i, size)); err != nil {
			t.Fatal(err)
		}
	}
	go func() { _ = sender.Run() }()
	defer func() { _ = sender.Close() }()

	buf := make([]byte, FrameBudget(testMTU))
	for i, size := range sizes {
		n, err := client.Read(buf)
		if err != nil {
			t.Fatalf("datagram %d: %v", i, err)
		}
		plaintext, _, err := clientCrypto.Decrypt(buf[:n])
		if err != nil {
			t.Fatalf("datagram %d: %v", i, err)
		}
		if !bytes.Equal(plaintext, payload(i, size)) {
			t.Fatalf("datagram %d differs from packet %d", i, i)
		}
	}
}

func BenchmarkSender(b *testing.B) {
	conn := sizeConn{written: make(chan int, 1)}
	sender := NewSender(conn, tagCrypto{}, testMTU)
	go func() { _ = sender.Run() }()
	packet := make([]byte, testMTU)
	b.ReportAllocs()
	b.SetBytes(testMTU)
	for b.Loop() {
		if err := sender.Send(packet); err != nil {
			b.Fatal(err)
		}
		<-conn.written
	}
	_ = sender.Close()
}
