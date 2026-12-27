package tcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
	"tungo/internal/config/settings"

	"tungo/internal/protocol/chacha20"
)

type plaintextCrypto struct {
	plaintext []byte
}

func (c *plaintextCrypto) Encrypt(data []byte) ([]byte, error)    { return data, nil }
func (c *plaintextCrypto) Decrypt([]byte) ([]byte, uint16, error) { return c.plaintext, 0, nil }

const testWaitTimeout = time.Second

// recordingWrite describes one transport Write.
type recordingWrite struct {
	size   int
	frames int
}

// recordingWriteCloser splits every Write into its length-prefixed frames, hands each frame payload
// to packets, describes the Write itself on writes, and reports Close via closed.
type recordingWriteCloser struct {
	packets   chan []byte
	writes    chan recordingWrite
	closed    chan struct{}
	closeOnce sync.Once
	err       error
}

func newRecordingWriteCloser() *recordingWriteCloser {
	return &recordingWriteCloser{
		packets: make(chan []byte, 1024),
		writes:  make(chan recordingWrite, 1024),
		closed:  make(chan struct{}),
	}
}

func (w *recordingWriteCloser) Write(data []byte) (int, error) {
	frames := 0
	for rest := data; len(rest) > 0; frames++ {
		end := LengthPrefix + int(binary.BigEndian.Uint16(rest))
		w.packets <- append([]byte(nil), rest[LengthPrefix:end]...)
		rest = rest[end:]
	}
	w.writes <- recordingWrite{size: len(data), frames: frames}
	if w.err != nil {
		return 0, w.err
	}
	return len(data), nil
}

func (w *recordingWriteCloser) Close() error {
	w.closeOnce.Do(func() { close(w.closed) })
	return nil
}

// blockingWriteCloser blocks every Write until Close is called.
type blockingWriteCloser struct {
	writing   chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

func newBlockingWriteCloser() *blockingWriteCloser {
	return &blockingWriteCloser{writing: make(chan struct{}, 1), closed: make(chan struct{})}
}

func (w *blockingWriteCloser) Write([]byte) (int, error) {
	w.writing <- struct{}{}
	<-w.closed
	return 0, io.ErrClosedPipe
}

func (w *blockingWriteCloser) Close() error {
	w.closeOnce.Do(func() { close(w.closed) })
	return nil
}

// epochCrypto tags each frame with the epoch active at encryption time.
type epochCrypto struct {
	epoch byte
}

func (c *epochCrypto) Encrypt(frame []byte) ([]byte, error) {
	return append(frame, c.epoch), nil
}

type failingEncryptCrypto struct{}

func (failingEncryptCrypto) Encrypt([]byte) ([]byte, error) {
	return nil, errors.New("nonce exhausted")
}

func startSender(t *testing.T, writer io.WriteCloser, crypto interface {
	Encrypt([]byte) ([]byte, error)
}) *Sender {
	t.Helper()
	sender := NewSender(writer, crypto, settings.DefaultEthernetMTU)
	go func() { _ = sender.Run() }()
	t.Cleanup(func() { _ = sender.Close() })
	return sender
}

// runSender runs sender in the background and delivers what Run returns.
func runSender(sender *Sender) <-chan error {
	result := make(chan error, 1)
	go func() { result <- sender.Run() }()
	return result
}

func waitRunResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(testWaitTimeout):
		t.Fatal("timed out waiting for Run to return")
		return nil
	}
}

func waitPacket(t *testing.T, packets <-chan []byte) []byte {
	t.Helper()
	select {
	case packet := <-packets:
		return packet
	case <-time.After(testWaitTimeout):
		t.Fatal("timed out waiting for written packet")
		return nil
	}
}

func waitClosed(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(testWaitTimeout):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestSender_SendReservesEpochPrefixAndKeepsOrder(t *testing.T) {
	writer := newRecordingWriteCloser()
	sender := startSender(t, writer, &plaintextCrypto{})
	payloads := [][]byte{[]byte("first"), []byte("second"), []byte("third")}

	for _, payload := range payloads {
		if err := sender.Send(payload); err != nil {
			t.Fatalf("Send(%q): %v", payload, err)
		}
	}
	for _, want := range payloads {
		got := waitPacket(t, writer.packets)
		if !bytes.Equal(got[:chacha20.TCPEpochPrefixSize], make([]byte, chacha20.TCPEpochPrefixSize)) {
			t.Fatalf("epoch prefix = %x, want reserved zeros", got[:chacha20.TCPEpochPrefixSize])
		}
		if !bytes.Equal(got[chacha20.TCPEpochPrefixSize:], want) {
			t.Fatalf("payload = %q, want %q", got[chacha20.TCPEpochPrefixSize:], want)
		}
	}
}

func TestSender_SendCopiesPayload(t *testing.T) {
	writer := newRecordingWriteCloser()
	sender := NewSender(writer, &plaintextCrypto{}, settings.DefaultEthernetMTU)
	payload := []byte("original")

	if err := sender.Send(payload); err != nil {
		t.Fatal(err)
	}
	copy(payload, "mutated!")
	go func() { _ = sender.Run() }()
	t.Cleanup(func() { _ = sender.Close() })

	if got := waitPacket(t, writer.packets); string(got[chacha20.TCPEpochPrefixSize:]) != "original" {
		t.Fatalf("payload = %q, want copy taken at Send", got[chacha20.TCPEpochPrefixSize:])
	}
}

func TestSender_BatchesQueuedFramesIntoOneWrite(t *testing.T) {
	writer := newRecordingWriteCloser()
	sender := NewSender(writer, &plaintextCrypto{}, settings.DefaultEthernetMTU)
	payloads := [][]byte{[]byte("first"), []byte("second"), []byte("third")}
	for _, payload := range payloads {
		if err := sender.Send(payload); err != nil {
			t.Fatal(err)
		}
	}
	go func() { _ = sender.Run() }()
	t.Cleanup(func() { _ = sender.Close() })

	select {
	case write := <-writer.writes:
		if write.frames != len(payloads) {
			t.Fatalf("frames in first write = %d, want %d", write.frames, len(payloads))
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("timed out waiting for batched write")
	}
	for _, want := range payloads {
		if got := waitPacket(t, writer.packets); !bytes.Equal(got[chacha20.TCPEpochPrefixSize:], want) {
			t.Fatalf("payload = %q, want %q", got[chacha20.TCPEpochPrefixSize:], want)
		}
	}
}

func TestSender_BatchStaysWithinCapacity(t *testing.T) {
	writer := newRecordingWriteCloser()
	sender := NewSender(writer, &plaintextCrypto{}, settings.DefaultEthernetMTU)
	payload := make([]byte, settings.DefaultEthernetMTU)
	const queued = 64
	for range queued {
		if err := sender.Send(payload); err != nil {
			t.Fatal(err)
		}
	}
	go func() { _ = sender.Run() }()
	t.Cleanup(func() { _ = sender.Close() })

	frames, writes := 0, 0
	for frames < queued {
		select {
		case write := <-writer.writes:
			if write.size > batchCap {
				t.Fatalf("write size = %d, want at most %d", write.size, batchCap)
			}
			frames += write.frames
			writes++
		case <-time.After(testWaitTimeout):
			t.Fatalf("timed out after %d of %d frames", frames, queued)
		}
	}
	if writes < 2 {
		t.Fatalf("writes = %d, want queued frames split across several batches", writes)
	}
}

func TestSender_SendDropsWithoutBlockingWhenQueueFull(t *testing.T) {
	sender := NewSender(newRecordingWriteCloser(), &plaintextCrypto{}, settings.DefaultEthernetMTU)

	for range cap(sender.dataq) {
		if err := sender.Send([]byte("x")); err != nil {
			t.Fatalf("Send while queue has room: %v", err)
		}
	}
	if err := sender.Send([]byte("x")); !errors.Is(err, ErrSendQueueFull) {
		t.Fatalf("Send on full queue error = %v, want %v", err, ErrSendQueueFull)
	}
}

// The size limit follows the MTU given to the sender, not a fixed constant.
func TestSender_PayloadLimitFollowsMTU(t *testing.T) {
	const mtu = 9000
	writer := newRecordingWriteCloser()
	sender := NewSender(writer, &plaintextCrypto{}, mtu)
	go func() { _ = sender.Run() }()
	t.Cleanup(func() { _ = sender.Close() })

	if err := sender.Send(make([]byte, mtu)); err != nil {
		t.Fatalf("Send of an MTU-sized payload: %v", err)
	}
	select {
	case <-writer.writes:
	case <-time.After(testWaitTimeout):
		t.Fatal("MTU-sized payload was not written")
	}
	if err := sender.Send(make([]byte, mtu+1)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Send above MTU error = %v, want %v", err, io.ErrShortBuffer)
	}
}

func TestSender_RejectsOversizedPayload(t *testing.T) {
	sender := NewSender(newRecordingWriteCloser(), &plaintextCrypto{}, settings.DefaultEthernetMTU)
	oversized := make([]byte, settings.DefaultEthernetMTU+1)

	if err := sender.Send(oversized); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Send error = %v, want %v", err, io.ErrShortBuffer)
	}
	if err := sender.SendControl(oversized, nil); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("SendControl error = %v, want %v", err, io.ErrShortBuffer)
	}
}

func TestSender_ControlAfterRunsBeforeNextEncryption(t *testing.T) {
	writer := newRecordingWriteCloser()
	crypto := &epochCrypto{}
	sender := startSender(t, writer, crypto)

	if err := sender.SendControl([]byte("ack"), func() { crypto.epoch = 1 }); err != nil {
		t.Fatal(err)
	}
	ack := waitPacket(t, writer.packets)
	if err := sender.Send([]byte("data")); err != nil {
		t.Fatal(err)
	}
	data := waitPacket(t, writer.packets)

	if epoch := ack[len(ack)-1]; epoch != 0 {
		t.Fatalf("ack encrypted with epoch %d, want 0", epoch)
	}
	if epoch := data[len(data)-1]; epoch != 1 {
		t.Fatalf("data after ack encrypted with epoch %d, want 1", epoch)
	}
}

func TestSender_CloseUnblocksPendingWrite(t *testing.T) {
	writer := newBlockingWriteCloser()
	sender := NewSender(writer, &plaintextCrypto{}, settings.DefaultEthernetMTU)
	go func() { _ = sender.Run() }()

	if err := sender.Send([]byte("x")); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, writer.writing, "write to start")

	closed := make(chan struct{})
	go func() {
		_ = sender.Close()
		close(closed)
	}()
	waitClosed(t, closed, "Close to return while write was blocked")
}

func TestSender_CloseIsIdempotent(t *testing.T) {
	sender := NewSender(newRecordingWriteCloser(), &plaintextCrypto{}, settings.DefaultEthernetMTU)
	result := runSender(sender)

	if err := sender.Close(); err != nil {
		t.Fatal(err)
	}
	if err := waitRunResult(t, result); !errors.Is(err, ErrSenderClosed) {
		t.Fatalf("Run after Close error = %v, want %v", err, ErrSenderClosed)
	}
	if err := sender.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sender.Send([]byte("x")); !errors.Is(err, ErrSenderClosed) {
		t.Fatalf("Send after Close error = %v, want %v", err, ErrSenderClosed)
	}
	if err := sender.SendControl([]byte("x"), nil); !errors.Is(err, ErrSenderClosed) {
		t.Fatalf("SendControl after Close error = %v, want %v", err, ErrSenderClosed)
	}
}

func TestSender_FailureClosesTransport(t *testing.T) {
	for _, tt := range []struct {
		name    string
		crypto  interface{ Encrypt([]byte) ([]byte, error) }
		err     error
		wantErr error
	}{
		{name: "encryption", crypto: failingEncryptCrypto{}, wantErr: ErrEncryptionFailed},
		{name: "transport write", crypto: &plaintextCrypto{}, err: io.ErrClosedPipe, wantErr: ErrWriteFailed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			writer := newRecordingWriteCloser()
			writer.err = tt.err
			sender := NewSender(writer, tt.crypto, settings.DefaultEthernetMTU)
			result := runSender(sender)

			if err := sender.Send([]byte("x")); err != nil {
				t.Fatal(err)
			}
			waitClosed(t, writer.closed, "transport close")

			// Run reports the failure itself, not a generic close.
			runErr := waitRunResult(t, result)
			if !errors.Is(runErr, tt.wantErr) || (tt.err != nil && !errors.Is(runErr, tt.err)) {
				t.Fatalf("Run error = %v, want %v wrapping %v", runErr, tt.wantErr, tt.err)
			}
			if err := sender.Send([]byte("x")); !errors.Is(err, tt.wantErr) {
				t.Fatalf("Send after failure error = %v, want %v", err, tt.wantErr)
			}
			if err := sender.SendControl([]byte("x"), nil); !errors.Is(err, tt.wantErr) {
				t.Fatalf("SendControl after failure error = %v, want %v", err, tt.wantErr)
			}
			if err := sender.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
