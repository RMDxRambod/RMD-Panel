package proxy

import (
	"bytes"
	"net"
	"strings"
	"time"
)

// Fragmentation is paid per relayed connection, so its cost has to be bounded
// independently of what the operator puts in the config: a 1-byte chunk with a
// 100 ms delay over a 16 KiB ClientHello would emit 16384 packets to a third
// party and pin the goroutine for half an hour. Both the packet count and the
// total sleep are capped.
//
// Round 48: the shipped defaults (chunk 2, delay 5 ms) hit the then
// 64-fragment cap on every ordinary ClientHello, so every TLS relay paid
// 63 gaps x 5 ms = ~315 ms before the handshake finished leaving — on
// top of the dial, on every connection, for a game client that opens dozens.
// Fragmenting the whole hello finely was never the point; splitting the SNI
// hostname across segments is. When the hostname is found in the hello (the
// normal case) it is cut into three writes at points inside the name, so no
// single segment carries the whole name and the cost is two gaps. The
// fine-chunk path remains only as a fallback for a hello whose name cannot
// be located verbatim (split across TLS records), and its total sleep is
// capped at maxFragmentBudget whatever the config says.
const (
	// maxFragments caps the fallback path's write count. Sixteen
	// segments still cut a hostname that spans records, and keep the
	// per-gap sleep above timer granularity so the budget below is
	// the real cost, not sleep overshoot multiplied by 63 gaps.
	maxFragments      = 16
	maxFragmentBudget = 25 * time.Millisecond
)

// SendFragmented writes data so the SNI hostname never travels whole in one
// segment, with a micro-delay between segments to bypass DPI SNI inspection.
// hostname is the name ExtractSNI read from data; when it cannot be located
// in data, data is written in chunkSize pieces instead. Either way the total
// sleep never exceeds maxFragmentBudget.
func SendFragmented(conn net.Conn, data []byte, hostname string, chunkSize int, delayMs int) error {
	delay := time.Duration(delayMs) * time.Millisecond
	if delay < 0 {
		delay = 0
	}

	if start, ok := sniNameOffset(data, hostname); ok && len(hostname) > 2 {
		// Two cut points inside the name: three segments, none of which
		// contains the whole hostname.
		cut1 := start + len(hostname)/3
		cut2 := start + 2*len(hostname)/3
		if cut1 <= start {
			cut1 = start + 1
		}
		if cut2 <= cut1 {
			cut2 = cut1 + 1
		}
		gap := delay
		if gap*2 > maxFragmentBudget {
			gap = maxFragmentBudget / 2
		}
		for i, part := range [][]byte{data[:cut1], data[cut1:cut2], data[cut2:]} {
			if i > 0 && gap > 0 {
				time.Sleep(gap)
			}
			if _, err := conn.Write(part); err != nil {
				return err
			}
		}
		return nil
	}

	total := len(data)
	if chunkSize <= 0 || chunkSize >= total {
		_, err := conn.Write(data)
		return err
	}

	// Raise the chunk size until the write count fits the cap, rounding up so
	// the last chunk is never larger than the rest. The cap is also
	// delay-aware: with a real per-gap delay, fewer, larger fragments
	// keep the configured gap (and its segment separation) inside the
	// budget instead of scaling the gap down to timer granularity,
	// where sleep overshoot multiplied by many gaps became the cost.
	limit := maxFragments
	if delay > 0 {
		if maxGaps := int(maxFragmentBudget / delay); maxGaps+1 < limit {
			limit = max(maxGaps+1, 2)
		}
	}
	if n := (total + chunkSize - 1) / chunkSize; n > limit {
		chunkSize = (total + limit - 1) / limit
	}
	fragments := (total + chunkSize - 1) / chunkSize

	if gaps := time.Duration(fragments - 1); gaps > 0 && delay*gaps > maxFragmentBudget {
		delay = maxFragmentBudget / gaps
	}

	for offset := 0; offset < total; offset += chunkSize {
		end := min(offset+chunkSize, total)
		if _, err := conn.Write(data[offset:end]); err != nil {
			return err
		}
		if end < total && delay > 0 {
			time.Sleep(delay)
		}
	}
	return nil
}

// sniNameOffset locates the hostname bytes inside a ClientHello. The name in
// the server_name extension is preceded by its entry header — name_type 0x00
// and the two-byte name length — so the search anchors on that prefix rather
// than the bare name, which could in principle occur earlier in random or
// ticket bytes and put both cut points outside the real SNI. Matching is
// case-insensitive: DNS names are, and a client may send mixed case.
func sniNameOffset(data []byte, hostname string) (int, bool) {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if host == "" || len(host) > 0xffff {
		return 0, false
	}
	prefix := []byte{sniHostName, byte(len(host) >> 8), byte(len(host))}
	for i := 0; i+3+len(host) <= len(data); {
		j := bytes.Index(data[i:], prefix)
		if j < 0 {
			return 0, false
		}
		i += j
		if i+3+len(host) > len(data) {
			return 0, false
		}
		if strings.EqualFold(string(data[i+3:i+3+len(host)]), host) {
			return i + 3, true
		}
		i++
	}
	return 0, false
}
