package rewardtest

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestApprovalModeIsExplicitAndLegacyManualDigestStable(t *testing.T) {
	p := testPlan()
	raw, err := json.Marshal(p)
	if err != nil || strings.Contains(string(raw), "approval") {
		t.Fatal("legacy plan serialization changed")
	}
	if p.ApprovalMode() != Manual {
		t.Fatal("legacy plan became automatic")
	}
	p.Approval = Automatic
	p.ReviewSeconds = 0
	if p.Validate() != nil {
		t.Fatal("valid auto plan rejected")
	}
	p.Approval = "anything"
	if p.Validate() == nil {
		t.Fatal("unknown policy accepted")
	}
	p.Approval = Automatic
	p.ReviewSeconds = 30
	if p.Validate() == nil {
		t.Fatal("ambiguous review settings accepted")
	}
}
