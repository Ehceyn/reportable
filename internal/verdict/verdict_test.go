package verdict

import (
	"testing"
	"time"

	"github.com/Ehceyn/reportable/internal/model"
)

var (
	appliesFrom = time.Date(2026, 9, 10, 22, 0, 0, 0, time.UTC) // 11 September 2026, 00:00 in Brussels
	detected    = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	aware       = time.Date(2026, 12, 3, 14, 30, 0, 0, time.UTC)
)

func TestDecide(t *testing.T) {
	tests := []struct {
		name       string
		in         Input
		wantAnswer Answer
		wantRule   Rule
		wantOpen   int
	}{
		// --- A public listing alone never means "yes".
		{
			name:       "publicly exploited, nothing assessed: a person must decide",
			in:         Input{PubliclyExploited: true},
			wantAnswer: NeedsDecision,
			wantRule:   RuleAssessmentIncomplete,
			wantOpen:   2,
		},
		{
			name:       "publicly exploited, explicitly unknown: a person must decide",
			in:         Input{PubliclyExploited: true, Exploitable: model.Unknown, Exploited: model.Unknown},
			wantAnswer: NeedsDecision,
			wantRule:   RuleAssessmentIncomplete,
			wantOpen:   2,
		},
		{
			name:       "exploitable in the product, exploitation in the product not yet assessed",
			in:         Input{PubliclyExploited: true, Exploitable: model.Yes},
			wantAnswer: NeedsDecision,
			wantRule:   RuleAssessmentIncomplete,
			wantOpen:   1,
		},

		// --- Guidance paragraph 218(i): not exploitable in the product.
		{
			name:       "not exploitable in the product",
			in:         Input{PubliclyExploited: true, Exploitable: model.No},
			wantAnswer: NotReportable,
			wantRule:   RuleNotExploitable,
		},
		{
			name:       "not exploitable and not exploited",
			in:         Input{PubliclyExploited: true, Exploitable: model.No, Exploited: model.No},
			wantAnswer: NotReportable,
			wantRule:   RuleNotExploitable,
		},

		// --- Guidance paragraph 218(ii): not exploited in the product.
		{
			name:       "exploitable but not exploited in the product",
			in:         Input{PubliclyExploited: true, Exploitable: model.Yes, Exploited: model.No},
			wantAnswer: NotReportable,
			wantRule:   RuleNotExploited,
		},
		{
			name:       "not exploited in the product, exploitability not assessed",
			in:         Input{PubliclyExploited: true, Exploited: model.No},
			wantAnswer: NotReportable,
			wantRule:   RuleNotExploited,
		},

		// --- Article 14(1): exploited in the product.
		{
			name:       "exploited in the product",
			in:         Input{PubliclyExploited: true, Exploitable: model.Yes, Exploited: model.Yes, AwareAt: aware},
			wantAnswer: Reportable,
			wantRule:   RuleExploitedInProduct,
		},
		{
			name:       "exploited in the product, exploitability left unknown",
			in:         Input{PubliclyExploited: true, Exploited: model.Yes, AwareAt: aware},
			wantAnswer: Reportable,
			wantRule:   RuleExploitedInProduct,
		},
		{
			name:       "exploited in the product with no public listing (a zero-day in own code)",
			in:         Input{PubliclyExploited: false, Exploited: model.Yes, AwareAt: aware},
			wantAnswer: Reportable,
			wantRule:   RuleExploitedInProduct,
		},

		// --- Guidance paragraph 217: no retroactive reporting.
		{
			name: "aware of the exploitation before Article 14 applied",
			in: Input{PubliclyExploited: true, Exploited: model.Yes,
				AwareAt: time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)},
			wantAnswer: NotReportable,
			wantRule:   RuleBeforeApplication,
		},
		{
			name: "aware one second before Article 14 applied",
			in: Input{PubliclyExploited: true, Exploited: model.Yes,
				AwareAt: appliesFrom.Add(-time.Second)},
			wantAnswer: NotReportable,
			wantRule:   RuleBeforeApplication,
		},
		{
			name: "aware at the exact moment Article 14 began to apply",
			in: Input{PubliclyExploited: true, Exploited: model.Yes,
				AwareAt: appliesFrom},
			wantAnswer: Reportable,
			wantRule:   RuleExploitedInProduct,
		},

		// --- Things that cannot be true together.
		{
			name:       "not exploitable yet exploited: contradiction, a person must resolve it",
			in:         Input{PubliclyExploited: true, Exploitable: model.No, Exploited: model.Yes, AwareAt: aware},
			wantAnswer: NeedsDecision,
			wantRule:   RuleContradiction,
			wantOpen:   2,
		},

		// --- No evidence of exploitation anywhere.
		{
			name:       "no public listing and nothing recorded",
			in:         Input{},
			wantAnswer: NotReportable,
			wantRule:   RuleNoExploitation,
		},
		{
			name:       "no public listing, exploitable in the product",
			in:         Input{Exploitable: model.Yes},
			wantAnswer: NotReportable,
			wantRule:   RuleNoExploitation,
		},

		// --- Hand-edited files: unexpected values behave as "unknown".
		{
			name:       "unrecognised values are treated as unknown",
			in:         Input{PubliclyExploited: true, Exploitable: "maybe", Exploited: "perhaps"},
			wantAnswer: NeedsDecision,
			wantRule:   RuleAssessmentIncomplete,
			wantOpen:   2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := tt.in
			in.AppliesFrom = appliesFrom
			in.FirstDetected = detected

			got := Decide(in)
			if got.Answer != tt.wantAnswer {
				t.Errorf("answer = %q, want %q (reason: %s)", got.Answer, tt.wantAnswer, got.Reason)
			}
			if got.Rule != tt.wantRule {
				t.Errorf("rule = %q, want %q", got.Rule, tt.wantRule)
			}
			if len(got.Open) != tt.wantOpen {
				t.Errorf("open questions = %v, want %d of them", got.Open, tt.wantOpen)
			}
			if got.Reason == "" {
				t.Error("every answer must come with a reason")
			}
			if got.Answer != NeedsDecision && got.Basis == "" {
				t.Error("every yes or no must cite its legal basis")
			}
			if got.Answer == Reportable && got.AwareAt.IsZero() {
				t.Error("a reportable answer must carry the time the deadlines are counted from")
			}
			if got.Answer != Reportable && !got.AwareAt.IsZero() {
				t.Error("only a reportable answer carries a time of awareness")
			}
		})
	}
}

// The deadlines must be counted from the time the person recorded, exactly.
func TestDecideUsesRecordedAwareness(t *testing.T) {
	got := Decide(Input{Exploited: model.Yes, AwareAt: aware, FirstDetected: detected, AppliesFrom: appliesFrom})
	if !got.AwareAt.Equal(aware) {
		t.Errorf("AwareAt = %v, want the recorded %v", got.AwareAt, aware)
	}
	if got.AwareAtAssumed {
		t.Error("a recorded time of awareness must not be flagged as assumed")
	}
}

// Without a recorded time the earliest plausible moment is used, and the
// result says so. A deadline must never be shown later than it could be.
func TestDecideFallsBackToFirstDetection(t *testing.T) {
	got := Decide(Input{Exploited: model.Yes, FirstDetected: detected, AppliesFrom: appliesFrom})
	if got.Answer != Reportable {
		t.Fatalf("answer = %q, want reportable", got.Answer)
	}
	if !got.AwareAt.Equal(detected) {
		t.Errorf("AwareAt = %v, want the time of first detection %v", got.AwareAt, detected)
	}
	if !got.AwareAtAssumed {
		t.Error("an assumed time of awareness must be flagged")
	}
}

// The single most important property: whatever else is true, a vulnerability
// recorded as exploited in the product, after Article 14 began to apply, and
// not contradicted, is reportable. Nothing may turn that into a "no".
func TestExploitedInProductIsNeverANo(t *testing.T) {
	for _, public := range []bool{true, false} {
		for _, exploitable := range []model.Tri{model.Yes, model.Unknown, ""} {
			got := Decide(Input{
				PubliclyExploited: public,
				Exploitable:       exploitable,
				Exploited:         model.Yes,
				AwareAt:           aware,
				FirstDetected:     detected,
				AppliesFrom:       appliesFrom,
			})
			if got.Answer != Reportable {
				t.Errorf("public=%v exploitable=%q: answer = %q, want reportable", public, exploitable, got.Answer)
			}
		}
	}
}

// And the converse: without a person recording exploitation in the product,
// the answer is never "yes", however the vulnerability is listed publicly.
func TestNeverReportableWithoutRecordedExploitation(t *testing.T) {
	for _, public := range []bool{true, false} {
		for _, exploitable := range []model.Tri{model.Yes, model.No, model.Unknown} {
			for _, exploited := range []model.Tri{model.No, model.Unknown} {
				got := Decide(Input{
					PubliclyExploited: public,
					Exploitable:       exploitable,
					Exploited:         exploited,
					AwareAt:           aware,
					FirstDetected:     detected,
					AppliesFrom:       appliesFrom,
				})
				if got.Answer == Reportable {
					t.Errorf("public=%v exploitable=%q exploited=%q: answer is reportable, but no exploitation in the product was recorded",
						public, exploitable, exploited)
				}
			}
		}
	}
}
