package update

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// Round 9 bug 14: clearing an expired operation guard raced
// with a successor. Two processes read the expired guard; A
// cleared it and installed a fresh guard; B's unconditional
// clear then deleted A's live guard, letting a third operation
// interleave. Clears are compare-and-delete on the exact
// record read.
func TestRound9ExpiredGuardClearDoesNotDeleteSuccessor(t *testing.T) {
	c := helperChecker(t)
	expired, _ := json.Marshal(operationState{
		Action: "update", Tag: "v2.2.1",
		StartedAt: time.Now().Add(-operationWindow - time.Minute).Unix(),
	})
	if err := os.WriteFile(c.operationPath(), expired, 0o600); err != nil {
		t.Fatal(err)
	}
	// Process B has read the expired guard's exact bytes and
	// is about to clear it.
	staleRaw := expired
	// Process A takes over with a fresh guard.
	release, err := c.acquireOperation("rollback", "v2.2.0")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if !c.InProgress() {
		t.Fatal("successor guard not active")
	}
	// B now performs its delayed clear of the expired record:
	// the successor's live guard must survive.
	if c.clearOperationIf(staleRaw) {
		t.Fatal("stale clear reported success against successor guard")
	}
	if !c.InProgress() {
		t.Fatal("stale clear deleted the successor's live guard")
	}
	// The successor's own release still works.
	release()
	if c.InProgress() {
		t.Fatal("guard stuck after successor release")
	}
}

func TestRound9OldOwnerReleaseDoesNotDeleteSuccessor(t *testing.T) {
	c := helperChecker(t)
	releaseOld, err := c.acquireOperation("update", "v2.2.1")
	if err != nil {
		t.Fatal(err)
	}
	// Old guard expires and a successor takes over.
	expired, _ := json.Marshal(operationState{
		Action: "update", Tag: "v2.2.1",
		StartedAt: time.Now().Add(-operationWindow - time.Minute).Unix(),
	})
	if err := os.WriteFile(c.operationPath(), expired, 0o600); err != nil {
		t.Fatal(err)
	}
	releaseNew, err := c.acquireOperation("update", "v2.2.2")
	if err != nil {
		t.Fatal(err)
	}
	defer releaseNew()
	// The old owner's late release must not clear the new guard.
	releaseOld()
	if !c.InProgress() {
		t.Fatal("old owner release deleted successor guard")
	}
}
