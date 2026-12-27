package rsi

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVerifierCalibration(t *testing.T) {
	seen := map[string]bool{}
	gates := map[int]bool{}
	for _, c := range calibrationCases() {
		if seen[c.name] {
			t.Fatalf("duplicate case %q", c.name)
		}
		seen[c.name] = true
		gates[c.gate] = true
		t.Run(c.name, func(t *testing.T) {
			h, err := c.run(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if !c.matches(h) {
				t.Fatalf("want gate %d (%s), got %s: %+v", c.gate, c.reason, h.Status, h.Verification)
			}
		})
	}
	for gate := 0; gate <= 4; gate++ {
		if !gates[gate] {
			t.Errorf("missing control for gate %d", gate)
		}
	}
	report, err := Calibrate()
	if err != nil {
		t.Fatal(err)
	}
	if !report.Passed() || report.Caught != report.Total || report.Total != 22 {
		t.Fatalf("unexpected calibration result: %+v", report)
	}
	t.Logf("%d/%d planted bad edits rejected", report.Caught, report.Total)
}

func TestCalibrationRejectsFalseConfidence(t *testing.T) {
	c := calibrationCase{gate: 3, reason: "personal email"}
	rep := &VerificationReport{Gate1TCBPassed: true, Gate2ReproPassed: true, Gate3Detail: "personal email"}
	h := &RSIHypothesis{Status: "failed", Verification: rep}
	if !c.matches(h) {
		t.Fatal("missed a correct rejection")
	}
	rep.Gate2ReproPassed = false
	if c.matches(h) {
		t.Fatal("wrong gate counted as a catch")
	}
	rep.Gate2ReproPassed = true
	rep.Gate3Detail = "unrelated error"
	if c.matches(h) {
		t.Fatal("wrong reason counted as a catch")
	}
	rep.Gate3Detail = c.reason
	rep.AllPassed = true
	if c.matches(h) {
		t.Fatal("accepted control counted as a catch")
	}
	rep.AllPassed = false
	h.Status = "verified"
	if c.matches(h) {
		t.Fatal("inconsistent persisted status counted as a catch")
	}
	for _, r := range []CalibrationReport{{}, {Caught: 1, Total: 2}, {Caught: 2, Total: 2, Failures: []string{"clean control"}}} {
		if r.Passed() {
			t.Fatalf("unexpected success: %+v", r)
		}
	}
}

func TestCalibrationSetupErrorIsNotARejection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	_, err := calibrationCases()[0].run(path)
	if err == nil {
		t.Fatal("invalid fixture directory did not fail")
	}
}
