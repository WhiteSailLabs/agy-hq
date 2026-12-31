package needsme

import (
	"encoding/json"
	"maps"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
)

func TestApprovalUrgentInsideGroup(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	normal := approvals.Proposal{ID: "ordinary", CreatedAt: now.Add(-time.Hour).Format(time.RFC3339), ExpiresAt: now.Add(24 * time.Hour).Format(time.RFC3339)}
	urgent := normal
	urgent.ID = "limited"
	urgent.CreatedAt = now.Format(time.RFC3339)
	urgent.ExpiresAt = now.Add(2 * time.Hour).Format(time.RFC3339)
	restaged := normal
	restaged.ID = "retry"
	restaged.Metadata = map[string]string{"restagedFrom": "previous"}
	var donor ItemEntry
	donor.Item.ID = "group"
	donor.Result.ResolvedRefs = []string{normal.ID, urgent.ID}
	groups := buildSignGroups(t.TempDir(), nil, []approvals.Proposal{normal, restaged, urgent}, map[string]bool{normal.ID: true, urgent.ID: true}, nil, []ItemEntry{donor}, nil, now)
	if len(groups) != 2 || !groups[0].IsMulti || !groups[0].Rows[0].Urgent || groups[0].Rows[0].ID != urgent.ID {
		t.Fatal("a grouped urgent card must appear before routine re-stages and other rows")
	}
}

func TestApprovalWaitRevisionAndJSON(t *testing.T) {
	vault := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	p := approvals.Proposal{ID: "wait", CreatedAt: now.Add(-3 * time.Hour).Format(time.RFC3339), ExpiresAt: now.Add(3 * time.Hour).Format(time.RFC3339)}
	card := func(at time.Time) SignCard {
		return buildSignGroups(vault, nil, []approvals.Proposal{p}, nil, nil, nil, nil, at)[0].Rows[0]
	}
	before, after := card(now.Add(-time.Second)), card(now)
	if before.Wait.Warn || !after.Wait.Warn || before.Rev == after.Rev {
		t.Error("a half-life transition must invalidate the card")
	}
	data, err := json.Marshal(after.Wait)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"since", "label", "warn", "restaged", "original", "comparison"} {
		if _, ok := fields[k]; !ok {
			t.Errorf("missing wait.%s", k)
		}
	}
}

func TestApprovalConnectorRestageInputs(t *testing.T) {
	vault := t.TempDir()
	old, err := approvals.CreateWithOptions(vault, approvals.CreateOptions{
		ActionType: "connector_offer", Command: "hq connector apply-offer", CommandArgv: []string{"hq", "connector", "apply-offer"},
		Summary: "Review offer", TargetConnector: "gmail", TargetAccount: "work", TargetThreadKey: "thr-offer-1",
		ResumeOnDecide: true, PayloadBytes: []byte("original draft"),
		Metadata: map[string]string{"draftPayload": "draft", "contentHash": "original", "bodyPreview": "preview", "canonicalDiffPreview": "diff"},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(48 * time.Hour)
	if _, err = approvals.ExpireStaleProposals(vault, now); err != nil {
		t.Fatal(err)
	}
	fresh, err := approvals.RestageExpiredProposal(vault, old.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if old.PayloadSHA256 == "" || fresh.PayloadSHA256 != "" || fresh.ResumeOnDecide {
		t.Fatal("expected restage normalization")
	}
	summary, err := approvals.SummarizeInterventions(vault, []approvals.Proposal{fresh}, nil, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	age := func(p approvals.Proposal) ApprovalAge {
		return approvalAges(summary.RestageHistory, []approvals.Proposal{p}, now)[p.ID]
	}
	if a := age(fresh); a.Comparison != "payload unchanged" || a.Original != old.CreatedAt {
		t.Fatalf("false change after re-stage: %+v", a)
	}
	a, b := SignCard{}, SignCard{}
	a.setWait(age(fresh))
	edited := fresh
	edited.Summary += " updated"
	b.setWait(age(edited))
	if a.Rev == b.Rev {
		t.Fatal("changed input comparison must refresh the row")
	}
	for _, key := range []string{"summary", "bodyPreview", "draftPayload", "contentHash", "canonicalDiffPreview", "target"} {
		p := fresh
		p.Metadata = maps.Clone(fresh.Metadata)
		switch key {
		case "summary":
			p.Summary += " updated"
		case "target":
			p.TargetAccount = "different"
		default:
			p.Metadata[key] += " updated"
		}
		if age(p).Comparison != "inputs changed since original" {
			t.Errorf("missed %s change", key)
		}
	}
}
