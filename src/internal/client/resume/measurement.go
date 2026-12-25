package resume

import "time"

// Measurement holds the two intervals compared by the resume detector.
type Measurement struct {
	// On Unix, Gap is WallElapsed minus MonotonicElapsed.
	WallElapsed      time.Duration
	MonotonicElapsed time.Duration
	// On Windows, WallElapsed is unused and Gap is MonotonicElapsed minus ExpectedTick.
	ExpectedTick time.Duration
	Gap          time.Duration
}
