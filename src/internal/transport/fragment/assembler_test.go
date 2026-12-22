package fragment

import (
	"bytes"
	"errors"
	"testing"
)

// testChunk builds a fragment by hand: [id][cur][total][payload].
func testChunk(id, cur, total byte, payload []byte) []byte {
	return append([]byte{id, cur, total}, payload...)
}

// testData returns n bytes with a non-repeating-ish pattern, so misplaced
// fragments change the assembled message.
func testData(n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(i*7 + i/251)
	}
	return data
}

// assembleAll feeds chunks in the given order and returns the message reported
// as done by the last call; every earlier call must not complete.
func assembleAll(t *testing.T, a *Assembler, chunks [][]byte, order []int) []byte {
	t.Helper()
	for i, idx := range order {
		msg, done, err := a.Assemble(chunks[idx])
		if err != nil {
			t.Fatalf("Assemble(chunk %d) error = %v", idx, err)
		}
		last := i == len(order)-1
		if done != last {
			t.Fatalf("Assemble(chunk %d) done = %v, want %v", idx, done, last)
		}
		if last {
			return msg
		}
	}
	t.Fatal("no chunks fed")
	return nil
}

func inOrder(n int) []int {
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	return order
}

func mustSplit(t *testing.T, data []byte, maxChunkSize int) [][]byte {
	t.Helper()
	chunks, err := Split(data, maxChunkSize)
	if err != nil {
		t.Fatalf("Split(%d bytes, %d) error = %v", len(data), maxChunkSize, err)
	}
	return chunks
}

// ---------------------------
// Split
// ---------------------------

func TestSplit_SmallMessageIsOneChunk(t *testing.T) {
	data := testData(100)
	chunks := mustSplit(t, data, 1232)

	if len(chunks) != 1 {
		t.Fatalf("got %d chunks, want 1", len(chunks))
	}
	if chunks[0][1] != 0 || chunks[0][2] != 1 {
		t.Fatalf("header cur=%d total=%d, want cur=0 total=1", chunks[0][1], chunks[0][2])
	}
	if !bytes.Equal(chunks[0][FragmentHeaderSize:], data) {
		t.Fatal("single chunk payload differs from data")
	}
}

// Pins the wire layout: [id][cur][total][payload], same id in every chunk,
// cur counting from 0, payloads concatenating back to the data.
func TestSplit_WireLayout(t *testing.T) {
	data := testData(1337)
	const maxChunkSize = 500
	chunks := mustSplit(t, data, maxChunkSize)

	if len(chunks) != 3 {
		t.Fatalf("got %d chunks, want 3", len(chunks))
	}
	id := chunks[0][0]
	var joined []byte
	for i, c := range chunks {
		if len(c) > maxChunkSize {
			t.Fatalf("chunk %d is %d bytes, exceeds maxChunkSize %d", i, len(c), maxChunkSize)
		}
		if len(c) <= FragmentHeaderSize {
			t.Fatalf("chunk %d has no payload", i)
		}
		if c[0] != id {
			t.Fatalf("chunk %d id = %d, want %d", i, c[0], id)
		}
		if int(c[1]) != i {
			t.Fatalf("chunk %d cur = %d", i, c[1])
		}
		if int(c[2]) != len(chunks) {
			t.Fatalf("chunk %d total = %d, want %d", i, c[2], len(chunks))
		}
		joined = append(joined, c[FragmentHeaderSize:]...)
	}
	if !bytes.Equal(joined, data) {
		t.Fatal("concatenated payloads differ from data")
	}
}

// maxChunkSize includes the header: a message that exactly fills
// maxChunkSize-header bytes per chunk needs no extra chunk.
func TestSplit_MaxChunkSizeIncludesHeader(t *testing.T) {
	const maxChunkSize = 100
	payload := maxChunkSize - FragmentHeaderSize

	chunks := mustSplit(t, testData(2*payload), maxChunkSize)
	if len(chunks) != 2 {
		t.Fatalf("got %d chunks, want 2", len(chunks))
	}
	for i, c := range chunks {
		if len(c) != maxChunkSize {
			t.Fatalf("chunk %d is %d bytes, want %d", i, len(c), maxChunkSize)
		}
	}

	if chunks := mustSplit(t, testData(2*payload+1), maxChunkSize); len(chunks) != 3 {
		t.Fatalf("one byte over: got %d chunks, want 3", len(chunks))
	}
}

// Every call picks a fresh id, so a retransmission never mixes with the
// leftovers of an earlier send. With a random byte, 65 identical ids in a row
// happen with probability 256^-64.
func TestSplit_FreshIDPerCall(t *testing.T) {
	data := testData(10)
	first := mustSplit(t, data, 1232)[0][0]
	for range 64 {
		if mustSplit(t, data, 1232)[0][0] != first {
			return
		}
	}
	t.Fatal("Split returned the same id for 65 calls")
}

func TestSplit_RejectsInvalidInput(t *testing.T) {
	for _, tc := range []struct {
		name         string
		data         []byte
		maxChunkSize int
	}{
		{"empty data", nil, 1232},
		{"no room for payload", testData(10), FragmentHeaderSize},
		{"negative chunk size", testData(10), -1},
		{"message too large", testData(MaxFragmentedMessageSize + 1), 1232},
		{"too many fragments", testData(MaxFragments + 1), FragmentHeaderSize + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chunks, err := Split(tc.data, tc.maxChunkSize)
			if err == nil {
				t.Fatalf("Split() = %d chunks, want error", len(chunks))
			}
		})
	}
}

func TestSplit_AcceptsLimits(t *testing.T) {
	if _, err := Split(testData(MaxFragmentedMessageSize), 1232); err != nil {
		t.Fatalf("max-size message: %v", err)
	}
	if chunks, err := Split(testData(MaxFragments), FragmentHeaderSize+1); err != nil || len(chunks) != MaxFragments {
		t.Fatalf("max fragments: %d chunks, err = %v", len(chunks), err)
	}
}

// ---------------------------
// Assemble
// ---------------------------

func TestAssemble_RoundTrip(t *testing.T) {
	data := testData(1337)
	chunks := mustSplit(t, data, 400) // 4 chunks

	for _, tc := range []struct {
		name  string
		order []int
	}{
		{"in order", []int{0, 1, 2, 3}},
		{"reversed", []int{3, 2, 1, 0}},
		{"shuffled", []int{2, 0, 3, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var a Assembler
			if got := assembleAll(t, &a, chunks, tc.order); !bytes.Equal(got, data) {
				t.Fatal("assembled message differs from data")
			}
		})
	}
}

func TestAssemble_SingleChunkIsDoneImmediately(t *testing.T) {
	data := testData(100)
	var a Assembler
	msg, done, err := a.Assemble(mustSplit(t, data, 1232)[0])
	if err != nil || !done {
		t.Fatalf("Assemble() done = %v, err = %v; want done", done, err)
	}
	if !bytes.Equal(msg, data) {
		t.Fatal("assembled message differs from data")
	}
}

func TestAssemble_IgnoresDuplicates(t *testing.T) {
	data := testData(300)
	chunks := mustSplit(t, data, 200)
	var a Assembler

	for range 2 {
		if _, done, err := a.Assemble(chunks[0]); err != nil || done {
			t.Fatalf("Assemble(chunk 0) done = %v, err = %v; want pending", done, err)
		}
	}
	msg, done, err := a.Assemble(chunks[1])
	if err != nil || !done {
		t.Fatalf("Assemble(chunk 1) done = %v, err = %v; want done", done, err)
	}
	if !bytes.Equal(msg, data) {
		t.Fatal("assembled message differs from data")
	}
}

// A duplicate slot must not be overwritten: the first copy wins.
func TestAssemble_DuplicateDoesNotOverwrite(t *testing.T) {
	var a Assembler
	if _, _, err := a.Assemble(testChunk(7, 0, 2, []byte("first"))); err != nil {
		t.Fatal(err)
	}
	if _, done, err := a.Assemble(testChunk(7, 0, 2, []byte("other"))); err != nil || done {
		t.Fatalf("duplicate: done = %v, err = %v; want ignored", done, err)
	}
	msg, done, err := a.Assemble(testChunk(7, 1, 2, []byte("-tail")))
	if err != nil || !done {
		t.Fatalf("done = %v, err = %v", done, err)
	}
	if string(msg) != "first-tail" {
		t.Fatalf("got %q, want %q", msg, "first-tail")
	}
}

// The motivating case for the id: attempt A lost a fragment, attempt B carries
// a different message. B must assemble cleanly even if its fragments arrive in
// an order that would complete A's leftover slots.
func TestAssemble_NewIDDropsStaleAssembly(t *testing.T) {
	var a Assembler
	if _, _, err := a.Assemble(testChunk(1, 0, 2, []byte("A0"))); err != nil {
		t.Fatal(err)
	}
	// A1 lost; attempt B starts with its second fragment.
	if _, done, err := a.Assemble(testChunk(2, 1, 2, []byte("B1"))); err != nil || done {
		t.Fatalf("B1: done = %v, err = %v; want pending", done, err)
	}
	msg, done, err := a.Assemble(testChunk(2, 0, 2, []byte("B0")))
	if err != nil || !done {
		t.Fatalf("B0: done = %v, err = %v; want done", done, err)
	}
	if string(msg) != "B0B1" {
		t.Fatalf("got %q, want %q", msg, "B0B1")
	}
}

// A late fragment of an older attempt starts its own assembly; it is not
// mixed into the previous message's slots.
func TestAssemble_LateFragmentOfOldAttemptDoesNotComplete(t *testing.T) {
	var a Assembler
	if _, _, err := a.Assemble(testChunk(1, 0, 2, []byte("A0"))); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Assemble(testChunk(2, 0, 2, []byte("B0"))); err != nil {
		t.Fatal(err)
	}
	if _, done, err := a.Assemble(testChunk(1, 1, 2, []byte("A1"))); err != nil || done {
		t.Fatalf("late A1: done = %v, err = %v; want pending (A0 was dropped)", done, err)
	}
}

func TestAssemble_TotalMismatchWithinIDIsRejected(t *testing.T) {
	var a Assembler
	if _, _, err := a.Assemble(testChunk(5, 0, 3, []byte("x"))); err != nil {
		t.Fatal(err)
	}
	_, done, err := a.Assemble(testChunk(5, 1, 2, []byte("y")))
	if !errors.Is(err, ErrInvalidFragment) || done {
		t.Fatalf("done = %v, err = %v; want ErrInvalidFragment", done, err)
	}

	// The broken assembly is dropped: the remaining slots of the 3-part
	// message do not complete it.
	for cur := byte(1); cur < 3; cur++ {
		if _, done, _ := a.Assemble(testChunk(5, cur, 3, []byte("z"))); done {
			t.Fatal("assembly completed after a total mismatch dropped it")
		}
	}
}

func TestAssemble_RejectsMalformedChunks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		chunk []byte
	}{
		{"empty", nil},
		{"header only id", []byte{1}},
		{"header only id cur", []byte{1, 0}},
		{"no payload", []byte{1, 0, 1}},
		{"zero total", testChunk(1, 0, 0, []byte("x"))},
		{"cur equals total", testChunk(1, 2, 2, []byte("x"))},
		{"cur beyond total", testChunk(1, 9, 2, []byte("x"))},
		{"too many fragments", testChunk(1, 0, MaxFragments+1, []byte("x"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var a Assembler
			msg, done, err := a.Assemble(tc.chunk)
			if !errors.Is(err, ErrInvalidFragment) {
				t.Fatalf("err = %v, want ErrInvalidFragment", err)
			}
			if done || len(msg) != 0 {
				t.Fatalf("malformed chunk produced done = %v, %d bytes", done, len(msg))
			}
		})
	}
}

func TestAssemble_RejectsOversizedMessage(t *testing.T) {
	var a Assembler
	half := testData(MaxFragmentedMessageSize/2 + 1)
	if _, _, err := a.Assemble(testChunk(3, 0, 2, half)); err != nil {
		t.Fatal(err)
	}
	_, done, err := a.Assemble(testChunk(3, 1, 2, half))
	if !errors.Is(err, ErrFragmentedMessageTooLarge) || done {
		t.Fatalf("done = %v, err = %v; want ErrFragmentedMessageTooLarge", done, err)
	}
}

// A single chunk larger than the whole message budget is rejected before it
// is stored.
func TestAssemble_RejectsOversizedSingleChunk(t *testing.T) {
	var a Assembler
	_, done, err := a.Assemble(testChunk(3, 0, 1, testData(MaxFragmentedMessageSize+1)))
	if !errors.Is(err, ErrFragmentedMessageTooLarge) || done {
		t.Fatalf("done = %v, err = %v; want ErrFragmentedMessageTooLarge", done, err)
	}
}

// Duplicates are not stored, so they must not count against the size budget:
// a retransmitted fragment repeated many times is not "too large".
func TestAssemble_DuplicatesDoNotCountTowardsSize(t *testing.T) {
	var a Assembler
	head := testChunk(6, 0, 2, testData(1000))
	for i := range 10 {
		if _, done, err := a.Assemble(head); err != nil || done {
			t.Fatalf("copy %d of chunk 0: done = %v, err = %v; want pending", i, done, err)
		}
	}
	msg, done, err := a.Assemble(testChunk(6, 1, 2, testData(500)))
	if err != nil || !done {
		t.Fatalf("chunk 1: done = %v, err = %v; want done", done, err)
	}
	if len(msg) != 1500 {
		t.Fatalf("assembled %d bytes, want 1500", len(msg))
	}
}

// After the budget is exceeded the assembly is dropped: the same id starts
// over instead of failing on every following fragment.
func TestAssemble_OversizeDropsAssembly(t *testing.T) {
	var a Assembler
	half := testData(MaxFragmentedMessageSize/2 + 1)
	if _, _, err := a.Assemble(testChunk(3, 0, 2, half)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Assemble(testChunk(3, 1, 2, half)); !errors.Is(err, ErrFragmentedMessageTooLarge) {
		t.Fatalf("err = %v, want ErrFragmentedMessageTooLarge", err)
	}

	if _, done, err := a.Assemble(testChunk(3, 0, 2, []byte("ab"))); err != nil || done {
		t.Fatalf("same id after drop, chunk 0: done = %v, err = %v; want pending", done, err)
	}
	msg, done, err := a.Assemble(testChunk(3, 1, 2, []byte("cd")))
	if err != nil || !done || string(msg) != "abcd" {
		t.Fatalf("got %q, done = %v, err = %v; want %q", msg, done, err, "abcd")
	}
}

// After an error the assembler keeps working for the next message.
func TestAssemble_RecoversAfterError(t *testing.T) {
	var a Assembler
	if _, _, err := a.Assemble([]byte{1}); err == nil {
		t.Fatal("want error for malformed chunk")
	}
	data := testData(700)
	chunks := mustSplit(t, data, 400)
	if got := assembleAll(t, &a, chunks, inOrder(len(chunks))); !bytes.Equal(got, data) {
		t.Fatal("assembled message differs from data")
	}
}

// After a message completes, the same fragments assemble again (e.g. a
// retransmitted msg1 that reuses the id by chance) instead of being treated
// as duplicates of the finished message.
func TestAssemble_ResetsAfterCompletion(t *testing.T) {
	var a Assembler
	data := testData(700)
	chunks := mustSplit(t, data, 400)
	for i := range 2 {
		if got := assembleAll(t, &a, chunks, inOrder(len(chunks))); !bytes.Equal(got, data) {
			t.Fatalf("round %d: assembled message differs from data", i)
		}
	}
}

// id 0 is a valid random id. An empty assembler must not mistake it for the
// continuation of an assembly that does not exist.
func TestAssemble_IDZeroOnFreshAssembler(t *testing.T) {
	var a Assembler
	if _, done, err := a.Assemble(testChunk(0, 0, 2, []byte("ab"))); err != nil || done {
		t.Fatalf("first chunk with id 0: done = %v, err = %v; want pending", done, err)
	}
	msg, done, err := a.Assemble(testChunk(0, 1, 2, []byte("cd")))
	if err != nil || !done || string(msg) != "abcd" {
		t.Fatalf("got %q, done = %v, err = %v; want %q", msg, done, err, "abcd")
	}

	// And again after a completed message has reset the assembler.
	msg, done, err = a.Assemble(testChunk(0, 0, 1, []byte("ef")))
	if err != nil || !done || string(msg) != "ef" {
		t.Fatalf("after reset: got %q, done = %v, err = %v; want %q", msg, done, err, "ef")
	}
}

// One assembler lives for a whole session and collects every rekey message,
// so the size budget applies per message, not to the assembler's lifetime.
func TestAssemble_SizeBudgetIsPerMessage(t *testing.T) {
	var a Assembler
	data := testData(1337)
	for i := range 5 {
		chunks := mustSplit(t, data, 1232)
		if got := assembleAll(t, &a, chunks, inOrder(len(chunks))); !bytes.Equal(got, data) {
			t.Fatalf("message %d: assembled message differs from data", i)
		}
	}
}

// Dropped and abandoned assemblies must not count against the next message's
// budget either.
func TestAssemble_SizeBudgetResetsOnNewID(t *testing.T) {
	var a Assembler
	for i := range 5 {
		// An abandoned attempt: first half only.
		if _, _, err := a.Assemble(testChunk(byte(2*i+1), 0, 2, testData(1000))); err != nil {
			t.Fatalf("abandoned attempt %d: %v", i, err)
		}
	}
	data := testData(1337)
	chunks := mustSplit(t, data, 1232)
	for _, c := range chunks {
		c[0] = 200 // never an abandoned attempt's id, so Split's random id cannot collide
	}
	if got := assembleAll(t, &a, chunks, inOrder(len(chunks))); !bytes.Equal(got, data) {
		t.Fatal("assembled message differs from data")
	}
}

// Every error that drops the assembly leaves the assembler as good as new:
// the next message assembles, including one with id 0.
func TestAssemble_DroppedAssemblyLeavesCleanState(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup [][]byte
		want  error
	}{
		{
			"total mismatch",
			[][]byte{testChunk(5, 0, 3, []byte("x")), testChunk(5, 1, 2, []byte("y"))},
			ErrInvalidFragment,
		},
		{
			"too large",
			[][]byte{
				testChunk(5, 0, 2, testData(MaxFragmentedMessageSize/2+1)),
				testChunk(5, 1, 2, testData(MaxFragmentedMessageSize/2+1)),
			},
			ErrFragmentedMessageTooLarge,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var a Assembler
			var err error
			for _, c := range tc.setup {
				_, _, err = a.Assemble(c)
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if _, _, err := a.Assemble(testChunk(0, 0, 2, []byte("ab"))); err != nil {
				t.Fatalf("next message, chunk 0: %v", err)
			}
			msg, done, err := a.Assemble(testChunk(0, 1, 2, []byte("cd")))
			if err != nil || !done || string(msg) != "abcd" {
				t.Fatalf("got %q, done = %v, err = %v; want %q", msg, done, err, "abcd")
			}
		})
	}
}

// Split accepts a message of exactly MaxFragmentedMessageSize bytes, so the
// receiver must accept it too.
func TestAssemble_AcceptsMaxSizeMessage(t *testing.T) {
	var a Assembler
	data := testData(MaxFragmentedMessageSize)
	chunks := mustSplit(t, data, 1232)
	if got := assembleAll(t, &a, chunks, inOrder(len(chunks))); !bytes.Equal(got, data) {
		t.Fatal("assembled message differs from data")
	}
}

// A malformed datagram (junk, a corrupted fragment) is rejected before it
// touches state: the assembly in progress still completes.
func TestAssemble_MalformedChunkKeepsAssembly(t *testing.T) {
	for _, tc := range []struct {
		name  string
		chunk []byte
	}{
		{"short", []byte{9}},
		{"zero total", testChunk(9, 0, 0, []byte("x"))},
		{"cur beyond total", testChunk(9, 5, 2, []byte("x"))},
		{"too many fragments", testChunk(9, 0, MaxFragments+1, []byte("x"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var a Assembler
			if _, _, err := a.Assemble(testChunk(4, 0, 2, []byte("head"))); err != nil {
				t.Fatal(err)
			}
			if _, _, err := a.Assemble(tc.chunk); !errors.Is(err, ErrInvalidFragment) {
				t.Fatalf("malformed chunk: err = %v, want ErrInvalidFragment", err)
			}
			msg, done, err := a.Assemble(testChunk(4, 1, 2, []byte("tail")))
			if err != nil || !done || string(msg) != "headtail" {
				t.Fatalf("got %q, done = %v, err = %v; want %q", msg, done, err, "headtail")
			}
		})
	}
}

// Transports read datagrams into a reused buffer, so Assemble must copy the
// payload instead of keeping a reference to the chunk.
func TestAssemble_CopiesChunkPayload(t *testing.T) {
	var a Assembler
	buf := testChunk(4, 0, 2, []byte("head"))
	if _, _, err := a.Assemble(buf); err != nil {
		t.Fatal(err)
	}
	copy(buf[FragmentHeaderSize:], "XXXX") // the reader reuses its buffer

	msg, done, err := a.Assemble(testChunk(4, 1, 2, []byte("tail")))
	if err != nil || !done {
		t.Fatalf("done = %v, err = %v", done, err)
	}
	if string(msg) != "headtail" {
		t.Fatalf("got %q, want %q: payload was not copied", msg, "headtail")
	}
}
