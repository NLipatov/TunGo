package udp

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"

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

// discardConn accepts every batch, for allocation checks.
type discardConn struct{}

func (discardConn) WriteBatch([]byte, int) error { return nil }
func (discardConn) Close() error                 { return nil }
func (discardConn) SetAddrPort(netip.AddrPort)   {}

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

// failingCrypto encrypts the first left packets and fails with err afterwards.
type failingCrypto struct {
	left int
	err  error
}

func (c *failingCrypto) Encrypt(data []byte) ([]byte, error) {
	if c.left == 0 {
		return nil, c.err
	}
	c.left--
	return tagCrypto{}.Encrypt(data)
}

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

// assertPayloads checks that batches carry packets 0, 1, ... of the given sizes.
func assertPayloads(t *testing.T, batches []recordedBatch, sizes []int) {
	t.Helper()
	payloads := splitBatches(t, batches)
	if len(payloads) != len(sizes) {
		t.Fatalf("sent %d datagrams, want %d", len(payloads), len(sizes))
	}
	for i, size := range sizes {
		if !bytes.Equal(payloads[i], payload(i, size)) {
			t.Fatalf("datagram %d differs from packet %d", i, i)
		}
	}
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
			conn := &recordingConn{}
			sender := NewSender(conn, tagCrypto{}, testMTU)
			for i, size := range tt.sizes {
				packet := payload(i, size)
				if err := sender.Append(packet); err != nil {
					t.Fatal(err)
				}
				clear(packet) // callers reuse their buffer
			}
			if err := sender.Flush(); err != nil {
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
			assertPayloads(t, conn.batches, tt.sizes)
		})
	}
}

// Append only collects packets; Flush sends them once.
func TestSender_FlushSendsAppendedPackets(t *testing.T) {
	conn := &recordingConn{}
	sender := NewSender(conn, tagCrypto{}, testMTU)
	flush := func(wantBatches int) {
		t.Helper()
		if err := sender.Flush(); err != nil {
			t.Fatal(err)
		}
		if len(conn.batches) != wantBatches {
			t.Fatalf("batches = %d, want %d", len(conn.batches), wantBatches)
		}
	}
	flush(0) // nothing to send

	sizes := []int{100, 100, 1400}
	for i, size := range sizes[:2] {
		if err := sender.Append(payload(i, size)); err != nil {
			t.Fatal(err)
		}
	}
	if len(conn.batches) != 0 {
		t.Fatal("Append sent a batch that was not full")
	}
	flush(1)
	flush(1) // already sent

	// The next batch must not inherit the previous segment size.
	if err := sender.Append(payload(2, sizes[2])); err != nil {
		t.Fatal(err)
	}
	flush(2)
	assertPayloads(t, conn.batches, sizes)
}

// A write error loses its batch only: UDP errors are transient.
func TestSender_WriteErrorLosesOnlyItsBatch(t *testing.T) {
	cause := errors.New("no buffer space available")
	conn := &recordingConn{err: cause}
	sender := NewSender(conn, tagCrypto{}, testMTU)
	sizes := []int{52, 1400, 1400}

	// The second packet does not fit, so Append sends the first one and fails.
	// The caller treats Append errors as fatal, so it must not see this one.
	for i, size := range sizes[:2] {
		if err := sender.Append(payload(i, size)); err != nil {
			t.Fatalf("Append of packet %d = %v, want nil", i, err)
		}
	}
	if len(conn.batches) != 1 {
		t.Fatalf("batches = %d, want 1", len(conn.batches))
	}
	if err := sender.Flush(); !errors.Is(err, ErrWriteFailed) || !errors.Is(err, cause) {
		t.Fatalf("Flush error = %v, want ErrWriteFailed wrapping the cause", err)
	}

	conn.err = nil
	if err := sender.Append(payload(2, sizes[2])); err != nil {
		t.Fatal(err)
	}
	if err := sender.Flush(); err != nil {
		t.Fatalf("Flush after a write error = %v, want nil", err)
	}
	assertPayloads(t, conn.batches, sizes) // each packet was tried exactly once
}

// A packet that failed to encrypt must not corrupt the packets before it.
// Send must not leave its packet, or packets appended before it, in the batch.
func TestSender_SendDoesNotWaitForFlush(t *testing.T) {
	conn := &recordingConn{}
	sender := NewSender(conn, tagCrypto{}, testMTU)
	if err := sender.Append(payload(0, 100)); err != nil {
		t.Fatal(err)
	}
	if err := sender.Send(payload(1, 100)); err != nil {
		t.Fatal(err)
	}
	assertPayloads(t, conn.batches, repeat(100, 2))
}

func TestSender_SendReportsErrors(t *testing.T) {
	writeErr := errors.New("write failed")
	sender := NewSender(&recordingConn{err: writeErr}, tagCrypto{}, testMTU)
	if err := sender.Send(payload(0, 100)); !errors.Is(err, ErrWriteFailed) || !errors.Is(err, writeErr) {
		t.Fatalf("Send() = %v, want ErrWriteFailed with its cause", err)
	}
	if err := sender.Send(make([]byte, DatagramBudget(testMTU))); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Send() of an oversized packet = %v, want io.ErrShortBuffer", err)
	}
}

func TestSender_AppendReportsEncryptionError(t *testing.T) {
	for _, before := range []int{0, 2} {
		cause := errors.New("nonce exhausted")
		conn := &recordingConn{}
		sender := NewSender(conn, &failingCrypto{left: before, err: cause}, testMTU)
		for i := range before {
			if err := sender.Append(payload(i, 100)); err != nil {
				t.Fatal(err)
			}
		}
		if err := sender.Append(payload(before, 100)); !errors.Is(err, ErrEncryptionFailed) || !errors.Is(err, cause) {
			t.Fatalf("Append error = %v, want ErrEncryptionFailed wrapping the cause", err)
		}
		if err := sender.Flush(); err != nil {
			t.Fatal(err)
		}
		assertPayloads(t, conn.batches, repeat(100, before))
	}
}

func TestSender_AppendRejectsOversizedPacket(t *testing.T) {
	conn := &recordingConn{}
	sender := NewSender(conn, tagCrypto{}, testMTU)
	if err := sender.Append(payload(0, testMTU)); err != nil {
		t.Fatalf("Append of an MTU-sized packet = %v, want nil", err)
	}
	if err := sender.Append(payload(1, testMTU+1)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Append error = %v, want io.ErrShortBuffer", err)
	}
	if err := sender.Flush(); err != nil {
		t.Fatal(err)
	}
	assertPayloads(t, conn.batches, []int{testMTU})
}

// The TUN loop and the service packets of the transport loop share a sender.
func TestSender_ConcurrentUse(t *testing.T) {
	const goroutines, packets = 4, 200
	conn := &recordingConn{}
	sender := NewSender(conn, tagCrypto{}, testMTU)
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Go(func() {
			for i := range packets {
				if err := sender.Append(payload(g, 100+g)); err != nil {
					t.Error(err)
				}
				if i%3 == 0 {
					if err := sender.Flush(); err != nil {
						t.Error(err)
					}
				}
			}
		})
	}
	wg.Wait()
	if err := sender.Flush(); err != nil {
		t.Fatal(err)
	}

	sent := make(map[string]int)
	for _, packet := range splitBatches(t, conn.batches) {
		sent[string(packet)]++
	}
	for g := range goroutines {
		if got := sent[string(payload(g, 100+g))]; got != packets {
			t.Fatalf("sent %d intact packets of goroutine %d, want %d", got, g, packets)
		}
	}
}

func TestSender_DoesNotAllocate(t *testing.T) {
	sender := NewSender(discardConn{}, tagCrypto{}, testMTU)
	packet := make([]byte, testMTU)
	allocs := testing.AllocsPerRun(100, func() {
		for range 50 { // more than one batch
			if err := sender.Append(packet); err != nil {
				t.Fatal(err)
			}
		}
		if err := sender.Flush(); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("allocations = %v, want 0", allocs)
	}
}

func TestSender_CloseClosesTransport(t *testing.T) {
	conn := &recordingConn{}
	if err := NewSender(conn, tagCrypto{}, testMTU).Close(); err != nil {
		t.Fatal(err)
	}
	if conn.closed != 1 {
		t.Fatalf("transport closed %d times, want 1", conn.closed)
	}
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
	conn := NewServerConn(
		listener, client.LocalAddr().(*net.UDPAddr).AddrPort(),
		listener.LocalAddr().(*net.UDPAddr).AddrPort().Addr(), &mockQueue{},
	)
	sender := NewSender(conn, serverCrypto, testMTU)
	sizes := slices.Concat(repeat(1400, 20), []int{600}, repeat(52, 40), []int{1400})
	for i, size := range sizes {
		if err := sender.Append(payload(i, size)); err != nil {
			t.Fatal(err)
		}
	}
	if err := sender.Flush(); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, DatagramBudget(testMTU))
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
	sender := NewSender(discardConn{}, tagCrypto{}, testMTU)
	packet := make([]byte, testMTU)
	b.ReportAllocs()
	b.SetBytes(testMTU)
	for b.Loop() {
		if err := sender.Append(packet); err != nil {
			b.Fatal(err)
		}
	}
	_ = sender.Flush()
}
