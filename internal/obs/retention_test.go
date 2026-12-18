package obs

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPruneOldTurnsAndReleaseIdleIndexes(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	oldAt := now.Add(-40 * 24 * time.Hour).Format(time.RFC3339)
	midAt := now.Add(-20 * 24 * time.Hour).Format(time.RFC3339)
	newAt := now.Add(-2 * time.Hour).Format(time.RFC3339)

	idx := &ObsIndex{
		Version: currentObsIndexVersion,
		Conversations: map[string]ConversationMetrics{
			"old": {
				ConversationID: "old",
				Title:          "Old task",
				LastActiveAt:   oldAt,
				Self:           TokenRollup{TurnCount: 1, GrossTokens: 1000},
				Turns:          []TurnMetrics{{TurnIndex: 1, EndedAt: oldAt, GrossTokens: 1000, PromptPreview: "hello"}},
			},
			"mid": {
				ConversationID: "mid",
				Title:          "Mid task",
				LastActiveAt:   midAt,
				Self:           TokenRollup{TurnCount: 1, GrossTokens: 500},
				Turns: []TurnMetrics{{
					TurnIndex:     1,
					EndedAt:       midAt,
					GrossTokens:   500,
					PromptPreview: "mid preview",
					ToolTimings:   map[string]ToolTimingStat{"read_file": {Count: 1, TotalMs: 10}},
				}},
			},
			"recent": {
				ConversationID: "recent",
				Title:          "Recent task",
				LastActiveAt:   newAt,
				Self:           TokenRollup{TurnCount: 1, GrossTokens: 300},
				Turns: []TurnMetrics{{
					TurnIndex:     1,
					EndedAt:       newAt,
					GrossTokens:   300,
					PromptPreview: "recent preview",
					ToolTimings:   map[string]ToolTimingStat{"read_file": {Count: 2, TotalMs: 20}},
				}},
			},
			"untitled": {
				ConversationID: "untitled",
				LastActiveAt:   newAt,
				Self:           TokenRollup{TurnCount: 1, GrossTokens: 100},
				Turns:          []TurnMetrics{{TurnIndex: 1, EndedAt: newAt, PromptPreview: "keep me"}},
			},
		},
	}

	pruned, changed := PruneOldTurns(idx, now, DefaultObsTurnRetention, DefaultObsToolTimingRetention)
	if !changed || pruned != 1 {
		t.Fatalf("expected pruned=1 changed=true, got pruned=%d changed=%v", pruned, changed)
	}
	if len(idx.Conversations["old"].Turns) != 0 || idx.Conversations["old"].Self.GrossTokens != 1000 {
		t.Fatalf("old turns should be dropped with Self preserved: %+v", idx.Conversations["old"])
	}
	if idx.Conversations["mid"].Turns[0].PromptPreview != "" || len(idx.Conversations["mid"].Turns[0].ToolTimings) != 0 {
		t.Fatalf("mid preview and old toolTimings should be cleared: %+v", idx.Conversations["mid"].Turns[0])
	}
	if idx.Conversations["recent"].Turns[0].PromptPreview != "" || len(idx.Conversations["recent"].Turns[0].ToolTimings) != 1 {
		t.Fatalf("recent preview should clear while toolTimings stays: %+v", idx.Conversations["recent"].Turns[0])
	}
	if idx.Conversations["untitled"].Turns[0].PromptPreview != "keep me" {
		t.Fatalf("untitled preview must be kept until Title resolves: %+v", idx.Conversations["untitled"].Turns[0])
	}

	// Second pass is a no-op.
	if _, ch2 := PruneOldTurns(idx, now, DefaultObsTurnRetention, DefaultObsToolTimingRetention); ch2 {
		t.Fatalf("expected second prune pass to be a no-op")
	}

	// ReleaseIdleIndexes flushes dirty index and clears mem.idx.
	vaultDir := t.TempDir()
	clean := filepath.Clean(vaultDir)
	obsCacheMu.Lock()
	obsMemByV[clean] = &obsMemCacheEntry{
		idx:            idx,
		lastCheckedAt:  time.Now().Add(-10 * time.Minute),
		lastAccessedAt: time.Now().Add(-10 * time.Minute),
		dirtyOnDisk:    true,
	}
	obsCacheMu.Unlock()
	defer func() {
		obsCacheMu.Lock()
		delete(obsMemByV, clean)
		obsCacheMu.Unlock()
	}()

	if n := ReleaseIdleIndexes(vaultDir, 2*time.Minute); n != 1 {
		t.Fatalf("expected 1 released index, got %d", n)
	}
	if _, err := os.Stat(obsIndexFilePath(vaultDir)); err != nil {
		t.Fatalf("expected dirty index flushed before release: %v", err)
	}
	obsCacheMu.Lock()
	releasedIdx := obsMemByV[clean].idx
	obsCacheMu.Unlock()
	if releasedIdx != nil {
		t.Fatalf("expected mem.idx nil after release")
	}
}
