package report

import "fmt"

// FlowDetectorID is the data-flow detector. Its findings supersede a regex
// finding at the same location when they rate that location at least as high,
// because a trace then says everything the single-line match did and more.
const FlowDetectorID = "PIPA-FLOW-001"

// Dedupe drops regex findings that a flow finding already covers at the same
// file and line. The regex detectors are kept as a safety net for code the
// lexer cannot follow; this only prevents double-reporting the same risk.
//
// A flow finding covers a regex finding only if its risk level is at least as
// high. A regex finding rated higher than every flow finding on its line is
// kept, so adding the flow detector never lowers the highest risk reported at
// a location (and never flips a --fail-on gate from failing to passing).
//
// A flow finding absorbs the RelatedLaws of each regex finding it covers, so a
// legal citation only the regex detector knew about is not lost. Laws go only
// to covering flow findings: a lower-rated flow finding on the same line is a
// different, lesser risk and does not inherit them. Order of the surviving
// findings is preserved.
func Dedupe(findings []Finding) []Finding {
	if len(findings) == 0 {
		return nil
	}

	// First pass: the highest flow risk at each location decides which regex
	// findings there are covered.
	flowRank := make(map[string]int)
	for _, f := range findings {
		if f.DetectorID != FlowDetectorID {
			continue
		}
		key := locationKey(f)
		if rank, ok := flowRank[key]; !ok || riskRank(f.RiskLevel) > rank {
			flowRank[key] = riskRank(f.RiskLevel)
		}
	}

	// Second pass: collect the covered regex findings per location, in order,
	// so their laws can be handed to the flow findings that cover them.
	covered := make(map[string][]Finding)
	for _, f := range findings {
		if f.DetectorID == FlowDetectorID {
			continue
		}
		key := locationKey(f)
		if rank, ok := flowRank[key]; ok && riskRank(f.RiskLevel) <= rank {
			covered[key] = append(covered[key], f)
		}
	}

	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		key := locationKey(f)
		if f.DetectorID != FlowDetectorID {
			if rank, ok := flowRank[key]; ok && riskRank(f.RiskLevel) <= rank {
				continue
			}
			out = append(out, f)
			continue
		}

		for _, c := range covered[key] {
			if riskRank(c.RiskLevel) <= riskRank(f.RiskLevel) {
				f.RelatedLaws = unionLaws(f.RelatedLaws, c.RelatedLaws)
			}
		}
		out = append(out, f)
	}
	return out
}

// unionLaws returns a new slice containing base's elements in order,
// followed by any elements of extra not already present in base, in
// first-seen order. Neither base nor extra is mutated.
func unionLaws(base, extra []string) []string {
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, law := range base {
		if !seen[law] {
			seen[law] = true
			out = append(out, law)
		}
	}
	for _, law := range extra {
		if !seen[law] {
			seen[law] = true
			out = append(out, law)
		}
	}
	return out
}

func locationKey(f Finding) string {
	return fmt.Sprintf("%s:%d", f.FilePath, f.LineNumber)
}
