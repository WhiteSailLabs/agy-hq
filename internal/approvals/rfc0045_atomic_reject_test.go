package approvals

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRFC0045AtomicRejectAndReconcileExternalConcurrency(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	prop, err := CreateWithOptions(vaultDir, CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Reply to Alice",
		Command:         "hq watch status",
		TargetConnector: "work-mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-race-1",
	})
	if err != nil {
		t.Fatalf("CreateWithOptions: %v", err)
	}

	// Race RejectProposalWithOptions vs ReconcileExternalProposal concurrently:
	// strictly ONE must succeed, the other must see ErrApprovalNotFound.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	start := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		errs[0] = RejectProposalWithOptions(vaultDir, prop.ID, RejectOptions{
			Reason:         "owner rejected",
			SuppressResume: true,
		})
	}()
	go func() {
		defer wg.Done()
		<-start
		_, errs[1] = ReconcileExternalProposal(vaultDir, prop.ID, "owner_replied_externally", now)
	}()
	close(start)
	wg.Wait()

	winners := 0
	notFound := 0
	for _, e := range errs {
		if e == nil {
			winners++
		} else if errors.Is(e, ErrApprovalNotFound) {
			notFound++
		} else {
			t.Fatalf("unexpected error in concurrent claim race: %v", e)
		}
	}
	if winners != 1 || notFound != 1 {
		t.Fatalf("expected exactly 1 winner and 1 ErrApprovalNotFound, got winners=%d notFound=%d errs=%v", winners, notFound, errs)
	}

	// Verify zero leftover dotfiles in memory/pending/.
	entries, _ := os.ReadDir(filepath.Join(vaultDir, "memory", "pending"))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".rejecting-") || strings.HasPrefix(e.Name(), ".reconciling-") {
			t.Fatalf("leftover atomic claim dotfile found: %s", e.Name())
		}
	}

	// Verify exactly 1 intervention record logged.
	recs, err := LoadInterventions(vaultDir)
	if err != nil || len(recs) != 1 {
		t.Fatalf("expected exactly 1 intervention record, got len=%d err=%v", len(recs), err)
	}

	// Standalone ReconcileExternalProposal records Decision="reconciled_external", Dismissed=true.
	prop2, err := CreateWithOptions(vaultDir, CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Reply to Bob",
		Command:         "hq watch status",
		TargetConnector: "work-mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-reconcile-2",
	})
	if err != nil {
		t.Fatalf("CreateWithOptions(2): %v", err)
	}
	got, err := ReconcileExternalProposal(vaultDir, prop2.ID, "owner_replied_externally (m-99)", now)
	if err != nil {
		t.Fatalf("ReconcileExternalProposal: %v", err)
	}
	if got.Status != "reconciled_external" {
		t.Fatalf("expected Status=reconciled_external, got %q", got.Status)
	}
	recs2, _ := LoadInterventions(vaultDir)
	last := recs2[len(recs2)-1]
	if last.Decision != "reconciled_external" || !last.Dismissed || !strings.Contains(last.Output, "m-99") {
		t.Fatalf("unexpected reconciled_external intervention record: %+v", last)
	}
}
