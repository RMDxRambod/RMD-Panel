// Package logsample bounds hot-path logging (round 6): the first
// occurrence logs immediately, then 1 in N, with the suppressed
// count folded into the sampled line. An upstream outage or a
// relay-refusal flood used to write one log line per query/
// connection — disk and CPU spent exactly when the box is busiest.
package logsample

import (
	"fmt"
	"log"
	"sync/atomic"
)

type Sampler struct {
	n          uint64
	count      atomic.Uint64
	suppressed atomic.Uint64
}

// New returns a sampler logging the 1st, then every n-th event.
func New(n uint64) *Sampler {
	if n == 0 {
		n = 128
	}
	return &Sampler{n: n}
}

// Printf logs format/args if this occurrence is sampled in.
func (s *Sampler) Printf(format string, args ...any) {
	if s == nil {
		log.Printf(format, args...)
		return
	}
	c := s.count.Add(1)
	if c != 1 && c%s.n != 0 {
		s.suppressed.Add(1)
		return
	}
	msg := fmt.Sprintf(format, args...)
	if sup := s.suppressed.Swap(0); sup > 0 {
		msg += fmt.Sprintf(" (+%d similar suppressed)", sup)
	}
	log.Print(msg)
}

// Count is the total events seen (tests/metrics).
func (s *Sampler) Count() uint64 { return s.count.Load() }
