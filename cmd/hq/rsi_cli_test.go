package main

import (
	"strings"
	"testing"

	"github.com/zjshen14/agy-hq/internal/rsi"
)

func TestFormatEvalSplitLine(t *testing.T) {
	base := rsi.EvalSplitMetrics{
		Conversations:        3,
		Turns:                7,
		ErrorRatePer100Turns: 12.5,
		MeanTokensPerTurn:    1500,
		P95TokensPerSession:  4000,
		P99TokensPerSession:  5000,
		MaxTokensPerSession:  5000,
	}

	emptyOut := formatEvalSplitLine("Selection Split:", base)
	if strings.Contains(emptyOut, "()") || strings.HasSuffix(strings.TrimSpace(emptyOut), ")") {
		t.Fatalf("expected no session ID suffix when MaxTokensSessionID is empty, got %q", emptyOut)
	}
	if !strings.Contains(emptyOut, "p95=4.0k · p99=5.0k · max=5.0k/sess") {
		t.Fatalf("unexpected formatted tail in %q", emptyOut)
	}

	withID := base
	withID.MaxTokensSessionID = "abcdef1234567890"
	idOut := formatEvalSplitLine("Held-Out Split:", withID)
	if !strings.HasSuffix(idOut, "max=5.0k/sess (abcdef12)") {
		t.Fatalf("expected truncated session ID suffix (abcdef12), got %q", idOut)
	}

	ctrlID := base
	ctrlID.MaxTokensSessionID = "ab\x1b[31m\n\r\t\x7fcd9999"
	ctrlOut := formatEvalSplitLine("Held-Out Split:", ctrlID)
	if strings.ContainsAny(ctrlOut, "\x1b\n\r\t\x7f") {
		t.Fatalf("expected ASCII control characters stripped, got %q", ctrlOut)
	}
	if !strings.HasSuffix(ctrlOut, "max=5.0k/sess (ab[31mcd)") {
		t.Fatalf("expected sanitized 8-char session ID (ab[31mcd), got %q", ctrlOut)
	}

	onlyCtrl := base
	onlyCtrl.MaxTokensSessionID = "\x1b\n\x7f"
	onlyCtrlOut := formatEvalSplitLine("Held-Out Split:", onlyCtrl)
	if strings.Contains(onlyCtrlOut, "()") || strings.HasSuffix(strings.TrimSpace(onlyCtrlOut), ")") {
		t.Fatalf("expected no empty parentheses when ID has only control chars, got %q", onlyCtrlOut)
	}
}
