// Package verdict answers the question the whole tool exists for: must this
// vulnerability be reported under Article 14 of the Cyber Resilience Act?
//
// The logic is deliberately small, has no dependencies on the rest of the
// program, and is covered case by case in verdict_test.go. Every change to it
// should be reviewed by a person and should cite the legal text it relies on.
//
// # Legal basis
//
// Article 14(1) of Regulation (EU) 2024/2847 requires a manufacturer to notify
// "any actively exploited vulnerability contained in the product with digital
// elements that it becomes aware of".
//
// The Commission's guidance (OJ C, C/2026/6013, 17.11.2026) narrows what that
// means for a vulnerability in a third-party component:
//
//   - Paragraph 218: such a vulnerability must be notified by the product's
//     manufacturer, but not if it "(i) cannot be exploited in its product with
//     digital elements (e.g. because the vulnerable code is not reachable) or
//     (ii) has not been exploited in its product with digital elements".
//   - Paragraph 213: the manufacturer has "become aware" when, after an initial
//     assessment, it has "a reasonable degree of certainty" that a
//     vulnerability contained in its product is being actively exploited.
//   - Paragraph 217: exploitation the manufacturer was already aware of before
//     11 September 2026 does not have to be reported retroactively.
//
// A public listing of a vulnerability as exploited (CISA KEV, ENISA EUVD) shows
// that it has been exploited somewhere. It does not show that it can be, or
// has been, exploited in a particular product. Those two questions can only be
// answered by the manufacturer, so a public listing alone never produces a
// "yes" here. It produces "needs a decision", and the recorded decision then
// produces "yes" or "no".
package verdict

import (
	"time"

	"github.com/Ehceyn/reportable/internal/model"
)

// Answer is the outcome for one vulnerability.
type Answer string

const (
	// Reportable: Article 14 notifications are required.
	Reportable Answer = "yes"
	// NotReportable: no Article 14 notification is required.
	NotReportable Answer = "no"
	// NeedsDecision: a person has to assess the vulnerability first.
	NeedsDecision Answer = "needs-decision"
)

// Rule names the rule that produced an answer. It is stable, so that tests
// and reports can refer to it.
type Rule string

const (
	RuleNotExploitable       Rule = "not-exploitable-in-product"
	RuleNotExploited         Rule = "not-exploited-in-product"
	RuleBeforeApplication    Rule = "aware-before-article-14-applied"
	RuleExploitedInProduct   Rule = "exploited-in-product"
	RuleContradiction        Rule = "contradictory-assessment"
	RuleAssessmentIncomplete Rule = "assessment-incomplete"
	RuleNoExploitation       Rule = "no-evidence-of-exploitation"
)

// Input is everything the answer depends on.
type Input struct {
	// PubliclyExploited is true when a public source lists the vulnerability
	// as exploited.
	PubliclyExploited bool
	// Exploitable records whether the vulnerability can be exploited in the
	// product, as assessed by the manufacturer.
	Exploitable model.Tri
	// Exploited records whether there is reliable evidence that the
	// vulnerability has been exploited in the product.
	Exploited model.Tri
	// AwareAt is when the manufacturer became aware of that exploitation.
	// Zero means it was not recorded.
	AwareAt time.Time
	// FirstDetected is when this tool first flagged the vulnerability.
	FirstDetected time.Time
	// AppliesFrom is the moment from which Article 14 applies.
	AppliesFrom time.Time
}

// Result is the answer with its justification.
type Result struct {
	Answer Answer
	Rule   Rule
	// Reason explains the answer in one or two plain sentences.
	Reason string
	// Basis is the legal text the rule relies on.
	Basis string
	// Open lists the questions a person still has to answer. It is only set
	// when Answer is NeedsDecision.
	Open []string
	// AwareAt is the moment the reporting deadlines are counted from. It is
	// only set when Answer is Reportable.
	AwareAt time.Time
	// AwareAtAssumed is true when AwareAt was not recorded by a person and
	// the time of first detection was used instead.
	AwareAtAssumed bool
}

// The two questions only the manufacturer can answer.
const (
	QuestionExploitable = "Can this vulnerability be exploited in your product?"
	QuestionExploited   = "Is there reliable evidence that it has been exploited in your product?"
)

// Decide applies the rules, in order.
func Decide(in Input) Result {
	exploitable := in.Exploitable.Normalised()
	exploited := in.Exploited.Normalised()

	// A vulnerability that has been exploited in the product is, by that
	// fact, exploitable in it. Recording both "not exploitable" and
	// "exploited" is a mistake that a person must resolve.
	if exploitable == model.No && exploited == model.Yes {
		return Result{
			Answer: NeedsDecision,
			Rule:   RuleContradiction,
			Reason: "The recorded assessment says the vulnerability cannot be exploited in the product and also that it has been exploited in the product. Both cannot be true.",
			Open:   []string{QuestionExploitable, QuestionExploited},
		}
	}

	if exploitable == model.No {
		return Result{
			Answer: NotReportable,
			Rule:   RuleNotExploitable,
			Reason: "You recorded that this vulnerability cannot be exploited in your product. It is therefore not an actively exploited vulnerability contained in your product.",
			Basis:  "Commission guidance C/2026/6013, paragraph 218, point (i)",
		}
	}

	if exploited == model.No {
		return Result{
			Answer: NotReportable,
			Rule:   RuleNotExploited,
			Reason: "You recorded that there is no reliable evidence of this vulnerability having been exploited in your product. Mandatory reporting does not apply unless that changes.",
			Basis:  "Commission guidance C/2026/6013, paragraph 218, point (ii)",
		}
	}

	if exploited == model.Yes {
		awareAt, assumed := in.AwareAt, false
		if awareAt.IsZero() {
			// Use the earliest plausible moment, so that no deadline is
			// ever shown later than it could really be.
			awareAt, assumed = in.FirstDetected, true
		}
		if !in.AppliesFrom.IsZero() && !awareAt.IsZero() && awareAt.Before(in.AppliesFrom) {
			return Result{
				Answer: NotReportable,
				Rule:   RuleBeforeApplication,
				Reason: "You became aware of the active exploitation before 11 September 2026, the date from which Article 14 applies. Such cases do not have to be reported retroactively.",
				Basis:  "Regulation (EU) 2024/2847, Article 71(2); Commission guidance C/2026/6013, paragraph 217",
			}
		}
		return Result{
			Answer:         Reportable,
			Rule:           RuleExploitedInProduct,
			Reason:         "You recorded reliable evidence that this vulnerability has been exploited in your product. It is an actively exploited vulnerability contained in your product and must be notified.",
			Basis:          "Regulation (EU) 2024/2847, Article 14(1) and (2)",
			AwareAt:        awareAt,
			AwareAtAssumed: assumed,
		}
	}

	// From here on, whether it has been exploited in the product is unknown.
	if !in.PubliclyExploited {
		return Result{
			Answer: NotReportable,
			Rule:   RuleNoExploitation,
			Reason: "No public source lists this vulnerability as exploited, and no exploitation in your product has been recorded.",
			Basis:  "Regulation (EU) 2024/2847, Article 3(42)",
		}
	}

	open := []string{QuestionExploited}
	reason := "This vulnerability is publicly known to be exploited and affects a component of your product. You recorded that it can be exploited in your product. Whether you must report it now depends on whether it has been exploited in your product."
	if exploitable == model.Unknown {
		open = []string{QuestionExploitable, QuestionExploited}
		reason = "This vulnerability is publicly known to be exploited and affects a component of your product. Whether you must report it depends on two things only you can establish: whether it can be exploited in your product, and whether it has been."
	}
	return Result{
		Answer: NeedsDecision,
		Rule:   RuleAssessmentIncomplete,
		Reason: reason,
		Basis:  "Commission guidance C/2026/6013, paragraphs 213 and 218",
		Open:   open,
	}
}
