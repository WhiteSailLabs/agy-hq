package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/radar"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/vault"
)

func TestPhase2BSessionStartRadarZone2InjectionAndTaintSkip(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	// Seed Zone-1 USER.md + 1 active fact + 1 trusted human turn journal.
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	_ = os.WriteFile(filepath.Join(vaultDir, "USER.md"), []byte("# User\n- Prefers concise answers.\n"), 0o600)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "facts.jsonl"), []byte(`{"id":"fact-01","topic":"testing","statement":"Always run go test before push","verified":true}`+"\n"), 0o600)
	jDir := filepath.Join(vaultDir, "memory", "journal", now.Format("2006-01-02"))
	_ = os.MkdirAll(jDir, 0o700)
	jRaw, _ := json.Marshal(vault.JournalRecord{
		Timestamp:      now.Add(-10 * time.Minute).Format(time.RFC3339),
		ConversationID: "conv-recent",
		ExecutionNum:   1,
		UserPrompt:     "Finalize checkout latency benchmark for PR #77",
	})
	_ = os.WriteFile(filepath.Join(jDir, "conv-recent-1.json"), jRaw, 0o600)

	if _, err := radar.RefreshTopOfMind(context.Background(), vaultDir, radar.RefreshOptions{Now: now, SkipOutbound: true}); err != nil {
		t.Fatal(err)
	}

	runStart := func(convID, prompt string) string {
		var out bytes.Buffer
		in := mustJSONLine(map[string]interface{}{
			"conversationId": convID,
			"lastUserInput":  prompt,
		})
		if err := HandleSessionStart(strings.NewReader(in), &out, vaultDir); err != nil {
			t.Fatalf("HandleSessionStart(%s): %v", convID, err)
		}
		var resp struct {
			InjectSteps []struct {
				SystemMessage struct {
					SystemMessage string `json:"systemMessage"`
				} `json:"systemMessage"`
			} `json:"injectSteps"`
		}
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil || len(resp.InjectSteps) == 0 {
			return ""
		}
		return resp.InjectSteps[0].SystemMessage.SystemMessage
	}

	trustedMsg := runStart("conv-trusted", "hello")
	radarIdx := strings.Index(trustedMsg, "## Live Top-of-Mind Radar (Last 24h)")
	factsIdx := strings.Index(trustedMsg, "## Active Vault Facts")
	if radarIdx < 0 {
		t.Fatalf("expected radar section in trusted SessionStart: %s", trustedMsg)
	}
	if factsIdx >= 0 && radarIdx > factsIdx {
		t.Errorf("expected radar section above Active Vault Facts (radar=%d facts=%d)", radarIdx, factsIdx)
	}
	// Verify radar block <= 550 bytes.
	endIdx := strings.Index(trustedMsg[radarIdx:], "\n\n## ")
	radarBlock := trustedMsg[radarIdx:]
	if endIdx > 0 {
		radarBlock = radarBlock[:endIdx]
	}
	if len(radarBlock) > radar.DefaultZone2MaxBytes {
		t.Errorf("radar block exceeded 550 bytes: len=%d", len(radarBlock))
	}

	// Tainted session MUST NOT receive radar section.
	if err := taint.MarkSession(vaultDir, "conv-tainted", "gmail:work"); err != nil {
		t.Fatal(err)
	}
	taintedMsg := runStart("conv-tainted", "hello")
	if strings.Contains(taintedMsg, "## Live Top-of-Mind Radar") {
		t.Errorf("expected radar section omitted on tainted session")
	}

	// Lean auto session MUST NOT receive radar section.
	autoMsg := runStart("conv-auto", "[Auto] scheduled run [hq-trigger:core/sleep-consolidate]")
	if strings.Contains(autoMsg, "## Live Top-of-Mind Radar") {
		t.Errorf("expected radar section omitted on leanAuto session")
	}
}
