package outbox

import (
	"testing"
	"time"
)

func TestReArmOnUpdateDispatchEpochAndOneZeroOne(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	first, cooled, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill: "pulse",
		Scope:       "engineering",
		Tier:        TierInterrupt,
		IncidentKey: "pulse:ws:w1",
		Detector:    "D9:workspace_review_pulse",
		Title:       "Workspace Needs Action (1): w1",
		Summary:     "PR#1 waiting",
	}, AddOptions{UpdateExisting: true, ReArmOnUpdate: true}, now)
	if err != nil || cooled {
		t.Fatalf("initial add failed: cooled=%v err=%v", cooled, err)
	}
	if first.DispatchEpoch != 0 {
		t.Fatalf("expected initial DispatchEpoch=0, got %d", first.DispatchEpoch)
	}

	// Simulate delivered + quiet-hours downgraded + mobile queued + transient fields.
	deliveredAt := now.Add(2 * time.Minute).Format(time.RFC3339)
	mobileAt := now.Add(3 * time.Minute).Format(time.RFC3339)
	surfacedAt := now.Add(1 * time.Minute).Format(time.RFC3339)
	if err := WithOutboxLock(vaultDir, func() error {
		all, _ := LoadAllUnlocked(vaultDir)
		all[0].Status = StatusDelivered
		all[0].DeliveredAt = deliveredAt
		all[0].MobileQueuedAt = mobileAt
		all[0].ConsoleSurfacedAt = surfacedAt
		all[0].Tier = TierBriefRollup
		all[0].DowngradedBy = "quiet_hours"
		all[0].FrontDeskDeliveredAt = deliveredAt
		all[0].FrontDeskDeferred = true
		all[0].DeliveryAttempts = 2
		all[0].LastDeliveryError = "transient"
		all[0].NextAttemptAt = now.Add(10 * time.Minute).Format(time.RFC3339)
		return SaveCanonicalUnlocked(vaultDir, all)
	}); err != nil {
		t.Fatal(err)
	}

	rearmed, cooled, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill: "pulse",
		Scope:       "engineering",
		Tier:        TierInterrupt,
		IncidentKey: "pulse:ws:w1",
		Title:       "Workspace Needs Action (2): w1",
		Summary:     "PR#1, PR#2 waiting",
	}, AddOptions{UpdateExisting: true, ReArmOnUpdate: true}, now.Add(15*time.Minute))
	if err != nil || cooled {
		t.Fatalf("rearm add failed: cooled=%v err=%v", cooled, err)
	}
	if rearmed.ID != first.ID || rearmed.Status != StatusPending || rearmed.Tier != TierInterrupt || rearmed.DowngradedBy != "" {
		t.Fatalf("unexpected rearmed item: %+v", rearmed)
	}
	if rearmed.DispatchEpoch != 1 {
		t.Fatalf("expected DispatchEpoch=1, got %d", rearmed.DispatchEpoch)
	}
	if rearmed.DeliveredAt != deliveredAt || rearmed.MobileQueuedAt != mobileAt || rearmed.ConsoleSurfacedAt != surfacedAt {
		t.Fatalf("immutable timestamps altered: %+v", rearmed)
	}
	if rearmed.DeliveryAttempts != 0 || rearmed.FrontDeskDeferred || rearmed.FrontDeskDeliveredAt != "" || rearmed.LastDeliveryError != "" || rearmed.NextAttemptAt != "" {
		t.Fatalf("transient delivery fields not cleared: %+v", rearmed)
	}
	if rearmed.Detector != "D9:workspace_review_pulse" {
		t.Fatalf("expected Detector preserved, got %q", rearmed.Detector)
	}

	// R3-2: 1->0->1 expire open row and re-emit within cooldown -> must NOT be cooled down.
	if _, err := ExpireItemsByID(vaultDir, map[string]string{rearmed.ID: "condition_cleared"}, now.Add(20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	reemitted, cooled, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill: "pulse",
		Scope:       "engineering",
		Tier:        TierInterrupt,
		IncidentKey: "pulse:ws:w1",
		Title:       "Workspace Needs Action (1): w1",
		Summary:     "PR#3 waiting",
	}, AddOptions{UpdateExisting: true, ReArmOnUpdate: true}, now.Add(25*time.Minute))
	if err != nil || cooled || reemitted.Tier != TierInterrupt || reemitted.Status != StatusPending {
		t.Fatalf("expected 1->0->1 re-emission to bypass closed cooldown, got cooled=%v err=%v item=%+v", cooled, err, reemitted)
	}

	// Tainted items must ignore ReArmOnUpdate.
	tainted, _, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill: "inbox-triage",
		Tier:        TierInterrupt,
		Tainted:     true,
		Connector:   "mail",
		Account:     "work",
		ThreadKey:   "th-1",
		Title:       "External",
		Summary:     "hi",
	}, AddOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	_ = WithOutboxLock(vaultDir, func() error {
		all, _ := LoadAllUnlocked(vaultDir)
		for i := range all {
			if all[i].ID == tainted.ID {
				all[i].Status = StatusDelivered
				all[i].DeliveredAt = deliveredAt
			}
		}
		return SaveCanonicalUnlocked(vaultDir, all)
	})
	tUpd, _, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill: "inbox-triage",
		Tier:        TierInterrupt,
		Tainted:     true,
		Connector:   "mail",
		Account:     "work",
		ThreadKey:   "th-1",
		Title:       "External updated",
		Summary:     "hi 2",
	}, AddOptions{UpdateExisting: true, ReArmOnUpdate: true}, now.Add(30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if tUpd.Status != StatusDelivered || tUpd.DispatchEpoch != 0 {
		t.Fatalf("expected tainted item to ignore ReArmOnUpdate, got status=%s epoch=%d", tUpd.Status, tUpd.DispatchEpoch)
	}
}

func TestLayer2StartVerbInferenceAndCorroboratedMerge(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	it, _, err := Add(vaultDir, OutboxItem{
		SourceSkill: "inbox-triage",
		Tier:        TierInterrupt,
		Title:       "Town hall starts in ~20m",
		Summary:     "Join link inside",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	wantRU := now.Add(80 * time.Minute).Format(time.RFC3339)
	if it.RelevantUntil != wantRU || it.RelevantUntilCorroborated {
		t.Fatalf("expected inferred relevantUntil=%s (corroborated=false), got %s (corroborated=%v)", wantRU, it.RelevantUntil, it.RelevantUntilCorroborated)
	}

	// Expire / due verbs must NOT infer RelevantUntil.
	for _, title := range []string{"Offer expires in 2h", "Invoice due in 1h", "Call starts tomorrow"} {
		noInf, _, err := Add(vaultDir, OutboxItem{
			SourceSkill: "inbox-triage",
			Tier:        TierInterrupt,
			Title:       title,
			Summary:     "details",
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		if noInf.RelevantUntil != "" {
			t.Fatalf("expected no RelevantUntil inferred for %q, got %s", title, noInf.RelevantUntil)
		}
	}

	// Corroborated RelevantUntil preserved against uncorroborated update, overwritten by corroborated update.
	corrRU := now.Add(3 * time.Hour).Format(time.RFC3339)
	uncorrRU := now.Add(9 * time.Hour).Format(time.RFC3339)
	corrRU2 := now.Add(4 * time.Hour).Format(time.RFC3339)
	_, _, err = AddWithOptions(vaultDir, OutboxItem{
		SourceSkill:               "pulse",
		Tier:                      TierInterrupt,
		IncidentKey:               "pulse:corr:1",
		Title:                     "Corroborated",
		Summary:                   "v1",
		RelevantUntil:             corrRU,
		RelevantUntilCorroborated: true,
	}, AddOptions{UpdateExisting: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	upd1, _, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill:               "pulse",
		Tier:                      TierInterrupt,
		IncidentKey:               "pulse:corr:1",
		Title:                     "Corroborated",
		Summary:                   "v2",
		RelevantUntil:             uncorrRU,
		RelevantUntilCorroborated: false,
	}, AddOptions{UpdateExisting: true}, now.Add(time.Minute))
	if err != nil || upd1.RelevantUntil != corrRU {
		t.Fatalf("expected corroborated RelevantUntil %s preserved, got %s (err=%v)", corrRU, upd1.RelevantUntil, err)
	}
	upd2, _, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill:               "pulse",
		Tier:                      TierInterrupt,
		IncidentKey:               "pulse:corr:1",
		Title:                     "Corroborated",
		Summary:                   "v3",
		RelevantUntil:             corrRU2,
		RelevantUntilCorroborated: true,
	}, AddOptions{UpdateExisting: true}, now.Add(2*time.Minute))
	if err != nil || upd2.RelevantUntil != corrRU2 {
		t.Fatalf("expected corroborated RelevantUntil updated to %s, got %s (err=%v)", corrRU2, upd2.RelevantUntil, err)
	}
}
