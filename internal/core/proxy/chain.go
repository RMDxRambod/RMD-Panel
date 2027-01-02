package proxy

import (
	"context"
	"time"
)

// ChainProxied reports whether host or any CNAME hop it
// chains through proxies for this client, applying the
// relay-admission veto (matcher.RelayAdmissionVeto) in
// chain order. It is the ONE admission rule both relay
// wirings share: the node gateway (internal/nodeagent
// Route) and the internal default node
// (cmd/whiteprivatedns). Round 87: the internal engine
// carried its own copy without the veto, so a blocked,
// forced-direct or downloads-vetoed name chaining into a
// proxied zone relayed on the internal node while the
// gateway refused the identical connection.
//
// veto is the presented name's own verdict taking
// precedence: a vetoed SNI/Host name never relays, even
// when a chain hop proxies -- DNS served that name its
// real chain address, so a connection presenting it here
// is not one DNS steered to the node. The scenario the
// chain check exists for is untouched: a PLAIN direct name
// (no veto verdict) chaining into a proxied name still
// admits via the hop.
//
// The chain is walked IN ORDER and the first decisive
// verdict wins (round 86): a vetoed hop before the first
// proxied hop refuses -- any later proxied hop admitting
// the relay let a name chaining through a blocked or
// forced-direct hop bypass that hop's verdict entirely.
//
// failOpenOnLookupError is for REVALIDATION of an
// established relay only: the relay was admitted when the
// chain resolved, access/quota/client identity are
// re-checked separately by the sever sweep, and a
// transient lookup error is not evidence the policy
// changed -- severing on it dropped live game sessions on
// every upstream hiccup. The next sweep re-checks; a chain
// that then resolves without a proxied hop severs as
// before. Initial admission stays fail-closed: a NEW
// connection whose chain cannot be verified admits
// nothing, or any direct name could relay during an
// upstream outage. A vetoed host or hop also severs on
// revalidation: fail-open covers lookup errors, not a
// policy verdict on the name itself.
//
// lookup resolves host's CNAME chain (excluding host, in
// order); nil means no chain source, so only host's own
// verdict can admit.
func ChainProxied(match, veto func(string) bool,
	lookup func(ctx context.Context, host string) ([]string, error),
	host string, failOpenOnLookupError bool) bool {
	if veto != nil && veto(host) {
		return false
	}
	if match(host) {
		return true
	}
	if lookup == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	chain, err := lookup(ctx, host)
	cancel()
	for _, hop := range chain {
		if veto != nil && veto(hop) {
			return false
		}
		if match(hop) {
			return true
		}
	}
	if err != nil && failOpenOnLookupError {
		return true
	}
	return false
}
