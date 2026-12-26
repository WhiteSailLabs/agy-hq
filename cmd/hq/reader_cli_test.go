package main

import (
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestAuthorizeSelfTaintRead_BriefReaderTokenAllowsActiveSubagentRejectsTaskAutoSuperseded(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()
	issuerConv := "00000000-0000-0000-0000-000000000100"

	mint := func(t *testing.T) string {
		t.Helper()
		tok, _, err := taint.MintBriefReaderToken(vaultDir, issuerConv, "gmail", "work", []string{"th-1", "th-2"}, 10*time.Minute, now)
		if err != nil {
			t.Fatalf("MintBriefReaderToken: %v", err)
		}
		return tok
	}

	// 1. Active, non-superseded Front Desk subagent registered with Kind="subagent" MUST be allowed!
	subConv := "00000000-0000-0000-0000-000000000201"
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:             "subagent-brief-quarantined-gmail-reader",
		Title:                "[Subagent:brief] Quarantined Gmail Reader",
		Kind:                 "subagent",
		ParentConversationID: issuerConv,
		ConversationID:       subConv,
		Status:               "active",
		CreatedAt:            now.Format(time.RFC3339),
		LastUpdatedAt:        now.Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask(subagent): %v", err)
	}
	batchKeys, resolvedConv, err := authorizeSelfTaintRead(vaultDir, subConv, "watch", "gmail", "work", "", "", 0, []string{"th-1"}, "", mint(t), "")
	if err != nil {
		t.Fatalf("expected active Kind=subagent child to consume --brief-reader-token, got err: %v", err)
	}
	if resolvedConv != subConv || len(batchKeys) != 2 {
		t.Fatalf("unexpected resolvedConv=%q batchKeys=%v", resolvedConv, batchKeys)
	}

	// 2. Registered Kind="task" MUST be rejected.
	taskConv := "00000000-0000-0000-0000-000000000202"
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "regular-task",
		Title:          "[Task:core] Regular Task",
		Kind:           "task",
		ConversationID: taskConv,
		Status:         "active",
		CreatedAt:      now.Format(time.RFC3339),
		LastUpdatedAt:  now.Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask(task): %v", err)
	}
	if _, _, err := authorizeSelfTaintRead(vaultDir, taskConv, "watch", "gmail", "work", "", "", 0, []string{"th-1"}, "", mint(t), ""); err == nil || !strings.Contains(err.Error(), "registered task conversation") {
		t.Fatalf("expected Kind=task rejected, got: %v", err)
	}

	// 3. Registered Kind="auto" MUST be rejected.
	autoConv := "00000000-0000-0000-0000-000000000203"
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "auto-worker-1",
		Title:          "[Auto] Triage",
		Kind:           "auto",
		ConversationID: autoConv,
		Status:         "active",
		CreatedAt:      now.Format(time.RFC3339),
		LastUpdatedAt:  now.Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask(auto): %v", err)
	}
	if _, _, err := authorizeSelfTaintRead(vaultDir, autoConv, "watch", "gmail", "work", "", "", 0, []string{"th-1"}, "", mint(t), ""); err == nil || !strings.Contains(err.Error(), "existing task or auto attempt") {
		t.Fatalf("expected Kind=auto rejected, got: %v", err)
	}

	// 4. Superseded conversation ID (even on a Kind="subagent" row) MUST be rejected.
	supConv := "00000000-0000-0000-0000-000000000204"
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:                  "subagent-retried",
		Title:                     "[Subagent:brief] Retried",
		Kind:                      "subagent",
		ConversationID:            "00000000-0000-0000-0000-000000000299",
		SupersededConversationIDs: []string{supConv},
		Status:                    "active",
		CreatedAt:                 now.Format(time.RFC3339),
		LastUpdatedAt:             now.Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask(superseded): %v", err)
	}
	if _, _, err := authorizeSelfTaintRead(vaultDir, supConv, "watch", "gmail", "work", "", "", 0, []string{"th-1"}, "", mint(t), ""); err == nil || !strings.Contains(err.Error(), "existing task or auto attempt") {
		t.Fatalf("expected superseded subagent attempt rejected, got: %v", err)
	}

	// 5. Fenced subagent MUST be rejected.
	fencedConv := "00000000-0000-0000-0000-000000000205"
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "subagent-fenced",
		Title:          "[Subagent:brief] Fenced",
		Kind:           "subagent",
		ConversationID: fencedConv,
		Status:         "active",
		FencedAt:       now.Format(time.RFC3339),
		CreatedAt:      now.Format(time.RFC3339),
		LastUpdatedAt:  now.Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask(fenced): %v", err)
	}
	if _, _, err := authorizeSelfTaintRead(vaultDir, fencedConv, "watch", "gmail", "work", "", "", 0, []string{"th-1"}, "", mint(t), ""); err == nil || !strings.Contains(err.Error(), "existing task or auto attempt") {
		t.Fatalf("expected fenced subagent rejected, got: %v", err)
	}
}
