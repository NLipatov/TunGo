package tcp

import (
	"bytes"
	"errors"
	"io"
	"runtime"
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

// recordingWrite describes one WriteFrames call: the total size of its frames and their count.
type recordingWrite struct {
	size   int
	frames int
}

// recordingFrameWriter hands a copy of every written frame to packets, describes each
// WriteFrames call on writes, and reports Close via closed.
type recordingFrameWriter struct {
	packets   chan []byte
	writes    chan recordingWrite
	closed    chan struct{}
	closeOnce sync.Once
	err       error
}

func newRecordingFrameWriter() *recordingFrameWriter {
	return &recordingFrameWriter{
		packets: make(chan []byte, 1024),
		writes:  make(chan recordingWrite, 1024),
		closed:  make(chan struct{}),
	}
}

func (w *recordingFrameWriter) WriteFrames(frames [][]byte) error {
	size := 0
	for _, frame := range frames {
		w.packets <- bytes.Clone(frame)
		size += len(frame)
	}
	w.writes <- recordingWrite{size: size, frames: len(frames)}
	return w.err
}

func (w *recordingFrameWriter) Close() error {
	w.closeOnce.Do(func() { close(w.closed) })
	return nil
}

// blockingFrameWriter blocks every WriteFrames call until Close is called.
type blockingFrameWriter struct {
	writing   chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

func newBlockingFrameWriter() *blockingFrameWriter {
	return &blockingFrameWriter{writing: make(chan struct{}, 1), closed: make(chan struct{})}
}

func (w *blockingFrameWriter) WriteFrames([][]byte) error {
	w.writing <- struct{}{}
	<-w.closed
	return io.ErrClosedPipe
}

func (w *blockingFrameWriter) Close() error {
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

func startSender(t *testing.T, writer FrameWriteCloser, crypto interface {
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
	writer := newRecordingFrameWriter()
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

// Callers that batch use Append and Flush; over TCP a packet must not depend on Flush.
func TestSender_AppendSendsWithoutFlush(t *testing.T) {
	writer := newRecordingFrameWriter()
	sender := startSender(t, writer, &plaintextCrypto{})
	if err := sender.Append([]byte("packet")); err != nil {
		t.Fatal(err)
	}
	if got := waitPacket(t, writer.packets)[chacha20.TCPEpochPrefixSize:]; string(got) != "packet" {
		t.Fatalf("sent %q, want %q", got, "packet")
	}
	if err := sender.Flush(); err != nil {
		t.Fatal(err)
	}
}

func TestSender_SendCopiesPayload(t *testing.T) {
	writer := newRecordingFrameWriter()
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
	writer := newRecordingFrameWriter()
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
	writer := newRecordingFrameWriter()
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
	sender := NewSender(newRecordingFrameWriter(), &plaintextCrypto{}, settings.DefaultEthernetMTU)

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
	writer := newRecordingFrameWriter()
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
	sender := NewSender(newRecordingFrameWriter(), &plaintextCrypto{}, settings.DefaultEthernetMTU)
	oversized := make([]byte, settings.DefaultEthernetMTU+1)

	if err := sender.Send(oversized); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Send error = %v, want %v", err, io.ErrShortBuffer)
	}
	if err := sender.SendControl(oversized, nil); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("SendControl error = %v, want %v", err, io.ErrShortBuffer)
	}
}

func TestSender_ControlAfterRunsBeforeNextEncryption(t *testing.T) {
	writer := newRecordingFrameWriter()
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
	writer := newBlockingFrameWriter()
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
	sender := NewSender(newRecordingFrameWriter(), &plaintextCrypto{}, settings.DefaultEthernetMTU)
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
			writer := newRecordingFrameWriter()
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

// heldFrameWriter hands the frames of each WriteFrames call to frames as given,
// without copying, and blocks the call until Close.
type heldFrameWriter struct {
	frames    chan [][]byte
	closed    chan struct{}
	closeOnce sync.Once
}

func newHeldFrameWriter() *heldFrameWriter {
	return &heldFrameWriter{frames: make(chan [][]byte, 1), closed: make(chan struct{})}
}

func (w *heldFrameWriter) WriteFrames(frames [][]byte) error {
	w.frames <- frames
	<-w.closed
	return io.ErrClosedPipe
}

func (w *heldFrameWriter) Close() error {
	w.closeOnce.Do(func() { close(w.closed) })
	return nil
}

// Encryption works in place, so a frame handed to WriteFrames lives in its
// task's pooled buffer: the sender must not return that buffer to the pool,
// where the next Send would overwrite it, until the write has returned.
func TestSender_KeepsBuffersUntilWriteReturns(t *testing.T) {
	// With one P a buffer put back early is the one the next Send gets.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	writer := newHeldFrameWriter()
	sender := NewSender(writer, &plaintextCrypto{}, settings.DefaultEthernetMTU)
	payloads := [][]byte{[]byte("first"), []byte("second"), []byte("third")}
	for _, payload := range payloads {
		if err := sender.Send(payload); err != nil {
			t.Fatal(err)
		}
	}
	go func() { _ = sender.Run() }()
	t.Cleanup(func() { _ = sender.Close() })

	var frames [][]byte
	select {
	case frames = <-writer.frames:
	case <-time.After(testWaitTimeout):
		t.Fatal("timed out waiting for the write")
	}
	overwrite := bytes.Repeat([]byte("X"), 16)
	for range 64 {
		if err := sender.Send(overwrite); err != nil {
			t.Fatal(err)
		}
	}

	if len(frames) != len(payloads) {
		t.Fatalf("frames in write = %d, want %d", len(frames), len(payloads))
	}
	for i, want := range payloads {
		if got := frames[i][chacha20.TCPEpochPrefixSize:]; !bytes.Equal(got, want) {
			t.Fatalf("frame %d = %q while being written, want %q", i, got, want)
		}
	}
}

// failingNthEncryptCrypto fails the nth Encrypt call and passes the others through.
type failingNthEncryptCrypto struct {
	n     int
	calls int
}

func (c *failingNthEncryptCrypto) Encrypt(data []byte) ([]byte, error) {
	c.calls++
	if c.calls == c.n {
		return nil, errors.New("nonce exhausted")
	}
	return data, nil
}

// A control frame that fails to encrypt or write fails the sender like a data frame does.
func TestSender_ControlFailureClosesTransport(t *testing.T) {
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
			writer := newRecordingFrameWriter()
			writer.err = tt.err
			sender := NewSender(writer, tt.crypto, settings.DefaultEthernetMTU)
			result := runSender(sender)
			afterCalled := make(chan struct{}, 1)

			if err := sender.SendControl([]byte("x"), func() { afterCalled <- struct{}{} }); err != nil {
				t.Fatal(err)
			}
			waitClosed(t, writer.closed, "transport close")

			if err := waitRunResult(t, result); !errors.Is(err, tt.wantErr) {
				t.Fatalf("Run error = %v, want %v", err, tt.wantErr)
			}
			select {
			case <-afterCalled:
				t.Fatal("after ran for a control frame that was not written")
			default:
			}
			if err := sender.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A frame that fails to encrypt while a batch is being collected fails the sender
// before anything of that batch is written.
func TestSender_EncryptionFailureInsideBatch(t *testing.T) {
	writer := newRecordingFrameWriter()
	sender := NewSender(writer, &failingNthEncryptCrypto{n: 2}, settings.DefaultEthernetMTU)
	for range 2 {
		if err := sender.Send([]byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	result := runSender(sender) // both frames are queued, so they land in one batch

	if err := waitRunResult(t, result); !errors.Is(err, ErrEncryptionFailed) {
		t.Fatalf("Run error = %v, want %v", err, ErrEncryptionFailed)
	}
	waitClosed(t, writer.closed, "transport close")
	select {
	case w := <-writer.writes:
		t.Fatalf("wrote %d frames of a failed batch", w.frames)
	default:
	}
}

func TestSender_SendControlRefusedOnceClosing(t *testing.T) {
	sender := NewSender(newRecordingFrameWriter(), &plaintextCrypto{}, settings.DefaultEthernetMTU)
	close(sender.closing) // Close has begun; the writer has not stopped yet

	if err := sender.SendControl([]byte("x"), nil); !errors.Is(err, ErrSenderClosed) {
		t.Fatalf("SendControl while closing error = %v, want %v", err, ErrSenderClosed)
	}
}

// SendControl waits for room in the control queue, but not past the sender's end.
func TestSender_SendControlWaitingForRoomEndsWithSender(t *testing.T) {
	stopErr := errors.New("writer stopped")
	for _, tt := range []struct {
		name    string
		stop    func(*Sender)
		wantErr error
	}{
		{name: "closing", stop: func(s *Sender) { close(s.closing) }, wantErr: ErrSenderClosed},
		{name: "writer stopped", stop: func(s *Sender) { s.err = stopErr; close(s.done) }, wantErr: stopErr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sender := NewSender(newRecordingFrameWriter(), &plaintextCrypto{}, settings.DefaultEthernetMTU)
			for range cap(sender.controlq) { // nothing runs the queue, so it stays full
				if err := sender.SendControl([]byte("x"), nil); err != nil {
					t.Fatal(err)
				}
			}
			result := make(chan error, 1)
			go func() { result <- sender.SendControl([]byte("x"), nil) }()
			select {
			case err := <-result:
				t.Fatalf("SendControl on a full queue returned %v without waiting", err)
			case <-time.After(20 * time.Millisecond):
			}

			tt.stop(sender)

			select {
			case err := <-result:
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("SendControl error = %v, want %v", err, tt.wantErr)
				}
			case <-time.After(testWaitTimeout):
				t.Fatal("SendControl kept waiting after the sender ended")
			}
		})
	}
}
