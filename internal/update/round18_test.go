package update

import (
	"testing"
	"time"
)

// Round 18: the operation guard window covers the helper unit's
// worst-case budget (TimeoutStartSec 3600 + TimeoutStopSec 900
// rollback tail), so a live operation is never declared dead
// mid-rollback, and a dead one still recovers.
func TestRound18OperationWindowCoversHelperBudget(t *testing.T) {
	if operationWindow <= 3600*time.Second+900*time.Second {
		t.Fatalf("operationWindow %v does not cover helper 3600s + stop 900s",
			operationWindow)
	}
}
