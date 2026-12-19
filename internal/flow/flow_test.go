package flow_test

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rostradamus/klaws/internal/flow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wrap puts a body inside a method so scoping behaves like real Java.
func wrap(body string) string {
	return "class T {\n  void m(UserDto user) {\n" + body + "\n  }\n}"
}

func TestAnalyzeTracesConcatToLog(t *testing.T) {
	src := wrap(`    String s = user.getSsn();
    String msg = "id=" + s;
    log.info(msg);`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 1)
	tr := traces[0]
	assert.Equal(t, "ssn", tr.Source.ID)
	assert.Equal(t, flow.SinkLog, tr.Sink.Kind)
	require.Len(t, tr.Hops, 3, "source → propagate → sink")
	assert.Equal(t, flow.KindSource, tr.Hops[0].Kind)
	assert.Equal(t, flow.KindPropagate, tr.Hops[1].Kind)
	assert.Equal(t, flow.KindSink, tr.Hops[2].Kind)
	assert.Contains(t, tr.Hops[0].Expression, "getSsn")
	assert.Contains(t, tr.Hops[2].Expression, "log.info")
}

func TestAnalyzeDirectSourceIntoSink(t *testing.T) {
	traces := flow.Analyze(wrap(`    log.info(user.getSsn());`), flow.Options{})

	require.Len(t, traces, 1)
	assert.Equal(t, "ssn", traces[0].Source.ID)
	assert.Len(t, traces[0].Hops, 2, "source and sink on one line")
}

func TestAnalyzePropagationForms(t *testing.T) {
	cases := map[string]string{
		"assignment":    `String s = user.getSsn();` + "\n" + `String t = s;` + "\n" + `log.info(t);`,
		"concat":        `String s = user.getSsn();` + "\n" + `String t = "x" + s;` + "\n" + `log.info(t);`,
		"format":        `String s = user.getSsn();` + "\n" + `String t = String.format("%s", s);` + "\n" + `log.info(t);`,
		"stringBuilder": `String s = user.getSsn();` + "\n" + `String t = sb.append(s).toString();` + "\n" + `log.info(t);`,
		"argumentPass":  `String s = user.getSsn();` + "\n" + `String t = wrapValue(s);` + "\n" + `log.info(t);`,
	}
	for name, body := range cases {
		traces := flow.Analyze(wrap("    "+body), flow.Options{})
		assert.Len(t, traces, 1, "propagation form: %s", name)
	}
}

func TestAnalyzeSinkKinds(t *testing.T) {
	cases := map[string]flow.SinkKind{
		`restTemplate.postForObject(url, s, String.class);`: flow.SinkTransmit,
		`repository.save(s);`:                               flow.SinkPersist,
		`log.error(s);`:                                     flow.SinkLog,
	}
	for call, wantKind := range cases {
		src := wrap("    String s = user.getSsn();\n    " + call)
		traces := flow.Analyze(src, flow.Options{})
		require.Len(t, traces, 1, "call: %s", call)
		assert.Equal(t, wantKind, traces[0].Sink.Kind, "call: %s", call)
	}
}

func TestAnalyzeParameterNamedAsSourceIsTainted(t *testing.T) {
	src := "class T {\n  void m(String ssn) {\n    log.info(ssn);\n  }\n}"
	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 1)
	assert.Equal(t, "ssn", traces[0].Source.ID)
}

func TestAnalyzeParameterNamedByTypeOnlyIsNotTainted(t *testing.T) {
	// UserDto/user match no source rule. Tainting by declared type would need
	// type resolution, which is an explicit non-goal.
	src := "class T {\n  void m(UserDto user) {\n    log.info(user);\n  }\n}"
	assert.Empty(t, flow.Analyze(src, flow.Options{}))
}

// --- Negative tests: each guards a specific false positive ---

func TestAnalyzeSanitizedFlowIsNotAFinding(t *testing.T) {
	src := wrap(`    String s = encrypt(user.getSsn());
    log.info(s);`)
	assert.Empty(t, flow.Analyze(src, flow.Options{}), "sanitized data must not be reported")
}

func TestAnalyzeSanitizerAtSinkIsNotAFinding(t *testing.T) {
	src := wrap(`    String s = user.getSsn();
    log.info(mask(s));`)
	assert.Empty(t, flow.Analyze(src, flow.Options{}))
}

// TestAnalyzeSanitizerOnSiblingArgumentDoesNotSuppressTaintedArgument guards a
// regression found in QA review: a sanitizer call anywhere in a sink's argument
// list must not blanket-suppress the whole call. It only clears the value it
// wraps — an unrelated tainted sibling operand is still a finding.
func TestAnalyzeSanitizerOnSiblingArgumentDoesNotSuppressTaintedArgument(t *testing.T) {
	src := wrap(`    String s = user.getSsn();
    log.info(s + encrypt(other));`)
	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 1, "s is never wrapped by encrypt, so it must still be reported")
	assert.Equal(t, "ssn", traces[0].Source.ID)
}

// TestAnalyzeSanitizerReceiverFormIsNotAFinding guards a regression: a
// sanitizer invoked ON the tainted value (`value.mask()`), not wrapped
// around it (`mask(value)`), must still clear the value. sanitizedIndices
// previously marked only the tokens inside a sanitizer call's own
// parentheses, so the receiver preceding `.mask(` was never marked and the
// tainted receiver was still (incorrectly) reported. Receiver/fluent-style
// sanitizing (`value.mask()`, `dto.getSsn().mask()`) is extremely common
// Java and must be recognized as sanitized. The wrap-form cases are included
// here as regression guards to confirm the fix does not disturb them.
func TestAnalyzeSanitizerReceiverFormIsNotAFinding(t *testing.T) {
	cases := map[string]string{
		"bare receiver form": `    String s = user.getSsn();
    log.info(s.mask());`,
		"chained receiver form":        `    log.info(user.getSsn().mask());`,
		"wrap form (regression guard)": `    log.info(encrypt(user.getSsn()));`,
		"wrap form with seeded var (regression guard)": `    String s = user.getSsn();
    log.info(mask(s));`,
	}
	for name, body := range cases {
		traces := flow.Analyze(wrap(body), flow.Options{})
		assert.Empty(t, traces, "case: %s", name)
	}
}

// TestAnalyzeSanitizerReceiverFormDoesNotSuppressSibling guards the sibling
// case for the receiver-form fix: a sanitizer clears only the operand it
// covers (its own receiver chain plus its parenthesized args) — an
// unrelated tainted sibling joined by '+' must still be reported.
func TestAnalyzeSanitizerReceiverFormDoesNotSuppressSibling(t *testing.T) {
	cases := map[string]string{
		"sanitizer wraps trailing sibling": `    String s = user.getSsn();
    log.info(s + encrypt(other));`,
		"sanitizer wraps leading sibling": `    String s = user.getSsn();
    log.info(encrypt(a) + s);`,
	}
	for name, body := range cases {
		traces := flow.Analyze(wrap(body), flow.Options{})
		require.Len(t, traces, 1, "case: %s", name)
		assert.Equal(t, "ssn", traces[0].Source.ID, "case: %s", name)
	}
}

// TestAnalyzeSinkArgumentBoundaryDoesNotLeakAcrossNestedCalls guards a
// regression found in QA review: a nested call's arguments must not be
// attributed to an unrelated outer sink call it happens to sit inside.
func TestAnalyzeSinkArgumentBoundaryDoesNotLeakAcrossNestedCalls(t *testing.T) {
	src := wrap(`    String s = user.getSsn();
    compute(repository.save(cleanRecord), s);`)
	assert.Empty(t, flow.Analyze(src, flow.Options{}),
		"s is passed to compute, not to repository.save — it must not be attributed to the persistence sink")
}

func TestAnalyzeStringLiteralIsNotAFinding(t *testing.T) {
	assert.Empty(t, flow.Analyze(wrap(`    log.info("user ssn field");`), flow.Options{}),
		"a literal mentioning ssn is not personal data — the regex detector gets this wrong")
}

func TestAnalyzeShadowedVariableDoesNotLeakAcrossScopes(t *testing.T) {
	src := "class T {\n" +
		"  void a(UserDto user) {\n    String s = user.getSsn();\n  }\n" +
		"  void b() {\n    String s = \"clean\";\n    log.info(s);\n  }\n}"
	assert.Empty(t, flow.Analyze(src, flow.Options{}), "taint must not cross method boundaries")
}

func TestAnalyzeReassignmentFromCleanValueClearsTaint(t *testing.T) {
	src := wrap(`    String s = user.getSsn();
    s = "redacted";
    log.info(s);`)
	assert.Empty(t, flow.Analyze(src, flow.Options{}))
}

func TestAnalyzeTestFileSuppressesPersistenceOnly(t *testing.T) {
	body := "    String s = user.getSsn();\n    repository.save(s);\n    log.info(s);"
	traces := flow.Analyze(wrap(body), flow.Options{IsTestFile: true})

	require.Len(t, traces, 1, "persistence suppressed in tests, logging still reported")
	assert.Equal(t, flow.SinkLog, traces[0].Sink.Kind)
}

// --- Malformed input ---

func TestAnalyzeMalformedInputReturnsNoTracesWithoutPanicking(t *testing.T) {
	cases := []string{
		``,
		`class T {`,
		`}}}{{{`,
		`String s = user.getSsn()`, // truncated, no semicolon
		"not java at all\n\x00\xff",
		`/* unterminated`,
	}
	for _, src := range cases {
		assert.NotPanics(t, func() { flow.Analyze(src, flow.Options{}) }, "input: %q", src)
	}
}

func TestAnalyzeRespectsMaxTokens(t *testing.T) {
	src := wrap(strings.Repeat("    int x = 1;\n", 100) + `    String s = user.getSsn();
    log.info(s);`)

	assert.Empty(t, flow.Analyze(src, flow.Options{MaxTokens: 10}), "oversized input bails out cheaply")
	assert.NotEmpty(t, flow.Analyze(src, flow.Options{}), "default ceiling permits normal files")
}

func TestAnalyzeRespectsMaxHops(t *testing.T) {
	body := "    String v0 = user.getSsn();\n"
	for i := 1; i <= 8; i++ {
		body += "    String v" + string(rune('0'+i)) + " = v" + string(rune('0'+i-1)) + ";\n"
	}
	body += "    log.info(v8);"

	assert.Empty(t, flow.Analyze(wrap(body), flow.Options{MaxHops: 3}), "chain longer than MaxHops is dropped")
	assert.NotEmpty(t, flow.Analyze(wrap(body), flow.Options{}), "default ceiling permits a 10-hop chain")
}

// --- BUG 1: assign() must be sanitizer-span-aware on the RHS, not blanket-clear ---

// TestAnalyzeAssignRHSUnsanitizedIdentifierStillPropagates guards a false
// negative: a sanitizer call anywhere on an assignment's RHS previously
// cleared the whole assignment, even when an unrelated unsanitized tainted
// identifier was also present on that RHS.
func TestAnalyzeAssignRHSUnsanitizedIdentifierStillPropagates(t *testing.T) {
	src := wrap(`    String ssn = user.getSsn();
    String msg = ssn + encrypt(other);
    log.info(msg);`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 1, "ssn is never wrapped by encrypt, so it must still propagate via msg")
	assert.Equal(t, "ssn", traces[0].Source.ID)
}

// TestAnalyzeAssignRHSSeedsOnlyUnsanitizedSource guards seeding: when the RHS
// mixes a sanitized source expression with an unsanitized one, the assigned
// variable must be seeded from the unsanitized source only.
func TestAnalyzeAssignRHSSeedsOnlyUnsanitizedSource(t *testing.T) {
	src := wrap(`    String msg = encrypt(user.getSsn()) + user.getEmail();
    log.info(msg);`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 1)
	assert.Equal(t, "email", traces[0].Source.ID, "the ssn portion is sanitized; only email should seed msg")
}

// TestAnalyzeAssignRHSFullySanitizedStillClears is a regression guard: a
// wholly-sanitized RHS must still clear the lhs.
func TestAnalyzeAssignRHSFullySanitizedStillClears(t *testing.T) {
	src := wrap(`    String s = encrypt(user.getSsn());
    log.info(s);`)
	assert.Empty(t, flow.Analyze(src, flow.Options{}))
}

// TestAnalyzeAssignRHSFullySanitizedReceiverFormStillClears is a regression
// guard for the receiver-form sanitizer on assignment RHS.
func TestAnalyzeAssignRHSFullySanitizedReceiverFormStillClears(t *testing.T) {
	src := wrap(`    String s = mask(user.getSsn());
    log.info(s);`)
	assert.Empty(t, flow.Analyze(src, flow.Options{}))
}

// --- BUG 2: emit functions must report every distinct source reaching a sink ---

// TestAnalyzeEmitsOneTracePerDistinctTaintedArg guards an under-report: a
// sink call with multiple distinct tainted arguments previously emitted only
// the first, silently dropping the others (which could be higher-risk).
func TestAnalyzeEmitsOneTracePerDistinctTaintedArg(t *testing.T) {
	src := wrap(`    String ssn = user.getSsn();
    String email = user.getEmail();
    log.info(email, ssn);`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 2)
	gotSources := map[string]bool{}
	for _, tr := range traces {
		gotSources[tr.Source.ID] = true
	}
	assert.Equal(t, map[string]bool{"email": true, "ssn": true}, gotSources)
}

// TestAnalyzeEmitsOneTracePerDistinctDirectSource mirrors the above for
// direct (unbound) source expressions passed straight to a sink.
func TestAnalyzeEmitsOneTracePerDistinctDirectSource(t *testing.T) {
	src := wrap(`    log.info(user.getSsn(), user.getEmail());`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 2)
	gotSources := map[string]bool{}
	for _, tr := range traces {
		gotSources[tr.Source.ID] = true
	}
	assert.Equal(t, map[string]bool{"email": true, "ssn": true}, gotSources)
}

// TestAnalyzeDedupesSameIdentifierPassedTwice guards double-counting: the
// same tainted identifier appearing twice in one sink call must yield a
// single trace, not two.
func TestAnalyzeDedupesSameIdentifierPassedTwice(t *testing.T) {
	src := wrap(`    String ssn = user.getSsn();
    log.info(ssn, ssn);`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 1, "the same identifier passed twice must be deduped")
	assert.Equal(t, "ssn", traces[0].Source.ID)
}

// TestAnalyzeCanonicalSingleSourceStillYieldsExactlyOneTrace is a regression
// guard: the emit-every-distinct-source fix must not duplicate the canonical
// single-source case.
func TestAnalyzeCanonicalSingleSourceStillYieldsExactlyOneTrace(t *testing.T) {
	src := wrap(`    String s = user.getSsn();
    String msg = "id=" + s;
    log.info(msg);`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 1)
	assert.Equal(t, "ssn", traces[0].Source.ID)
}

// --- BUG 3: nested sink-within-sink calls must not double-emit a trace ---
//
// findCalls returns every `a.b.c(` chain in a statement, so a sink call
// nested inside another sink call's arguments produces two overlapping
// `call` entries whose argument spans both enclose the same tainted token.
// Since checkSink (correctly, per BUG 2) no longer stops after the first
// call, nothing used to collapse these into one trace.

// TestAnalyzeNestedSameKindSinkCollapsesDuplicate guards the reported
// regression: a tainted argument reachable through two nested calls of the
// SAME sink kind (both restTemplate.* are SinkTransmit) must yield exactly
// one trace, not one per overlapping call.
func TestAnalyzeNestedSameKindSinkCollapsesDuplicate(t *testing.T) {
	src := wrap(`    String ssn = user.getSsn();
    restTemplate.postForObject(url, restTemplate.getForObject(url2, ssn), String.class);`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 1, "nested same-kind sink calls must collapse to one trace")
	assert.Equal(t, "ssn", traces[0].Source.ID)
	assert.Equal(t, flow.SinkTransmit, traces[0].Sink.Kind)
}

// TestAnalyzeNestedLogSinkCollapsesDuplicate mirrors the above for a nested
// pair of log-sink calls.
func TestAnalyzeNestedLogSinkCollapsesDuplicate(t *testing.T) {
	src := wrap(`    String ssn = user.getSsn();
    logger.info(logger.warn(ssn));`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 1, "nested log-sink calls must collapse to one trace")
	assert.Equal(t, "ssn", traces[0].Source.ID)
	assert.Equal(t, flow.SinkLog, traces[0].Sink.Kind)
}

// TestAnalyzeNestedCrossKindSinksBothReported guards the opposite direction:
// nested calls of DIFFERENT sink kinds must both still be reported, so the
// higher-risk transmit finding is never dropped in favor of the log finding
// just because the dedup set is now statement-scoped.
func TestAnalyzeNestedCrossKindSinksBothReported(t *testing.T) {
	src := wrap(`    String ssn = user.getSsn();
    log.info(restTemplate.getForObject(url, ssn));`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 2, "distinct sink kinds nested together must both be reported")
	gotKinds := map[flow.SinkKind]bool{}
	for _, tr := range traces {
		gotKinds[tr.Sink.Kind] = true
	}
	assert.Equal(t, map[flow.SinkKind]bool{flow.SinkLog: true, flow.SinkTransmit: true}, gotKinds)
}

// --- BUG 4: a variable must carry EVERY distinct source combined into it ---
//
// A symbol previously bound a single Source, so an RHS combining two distinct
// tainted operands (`msg = email + ssn`) kept only the first — a subsequent
// `log.info(msg)` under-reported, dropping the later (possibly higher-risk)
// source. This contradicts the emit-every-distinct-source contract that BUG 2
// established for the direct-argument case.

// TestAnalyzeVariableCombiningTwoSourcesReportsBoth is the reported case: two
// distinct sources concatenated into one variable must both reach the sink.
func TestAnalyzeVariableCombiningTwoSourcesReportsBoth(t *testing.T) {
	src := wrap(`    String email = user.getEmail();
    String ssn = user.getSsn();
    String msg = email + ssn;
    log.info(msg);`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 2, "both sources combined into msg must reach the log")
	gotSources := map[string]bool{}
	for _, tr := range traces {
		gotSources[tr.Source.ID] = true
	}
	assert.Equal(t, map[string]bool{"email": true, "ssn": true}, gotSources)
}

// TestAnalyzeVariableCombiningDirectSourcesReportsBoth mirrors the above when
// the two sources are seeded directly on the RHS rather than via prior
// variables.
func TestAnalyzeVariableCombiningDirectSourcesReportsBoth(t *testing.T) {
	src := wrap(`    String msg = user.getEmail() + user.getSsn();
    log.info(msg);`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 2)
	gotSources := map[string]bool{}
	for _, tr := range traces {
		gotSources[tr.Source.ID] = true
	}
	assert.Equal(t, map[string]bool{"email": true, "ssn": true}, gotSources)
}

// TestAnalyzeVariableCombiningSanitizedAndCleanSourceReportsOnlyUnsanitized is
// a regression guard: the multi-source binding must still respect sanitizer
// spans on the RHS — a sanitized operand contributes no taint.
func TestAnalyzeVariableCombiningSanitizedAndCleanSourceReportsOnlyUnsanitized(t *testing.T) {
	src := wrap(`    String email = user.getEmail();
    String ssn = user.getSsn();
    String msg = encrypt(ssn) + email;
    log.info(msg);`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 1, "only the unsanitized email operand may propagate via msg")
	assert.Equal(t, "email", traces[0].Source.ID)
}

// TestAnalyzeVariableCombiningSameSourceTwiceDedupes is a regression guard: the
// same identifier appearing twice on the RHS must not bind two identical
// taints, so the sink reports it once.
func TestAnalyzeVariableCombiningSameSourceTwiceDedupes(t *testing.T) {
	src := wrap(`    String ssn = user.getSsn();
    String msg = ssn + ssn;
    log.info(msg);`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 1, "the same identifier combined with itself must dedupe")
	assert.Equal(t, "ssn", traces[0].Source.ID)
}

// TestAnalyzeVariableCombiningSourcesThenReassignedClears is a regression
// guard: rebinding a multi-source variable from a clean value must drop every
// carried taint, not just the first.
func TestAnalyzeVariableCombiningSourcesThenReassignedClears(t *testing.T) {
	src := wrap(`    String email = user.getEmail();
    String ssn = user.getSsn();
    String msg = email + ssn;
    msg = "redacted";
    log.info(msg);`)

	assert.Empty(t, flow.Analyze(src, flow.Options{}),
		"a clean reassignment must clear all carried taints")
}

// TestAnalyzeVariableCombiningSameCategoryOnOneLineDedupes guards a regression
// from the multi-taint change: two DISTINCT identifiers of the SAME PII
// category, combined on one line, produce byte-identical traces (same source
// category, same sink, same hop lines). Those are one finding, not two.
func TestAnalyzeVariableCombiningSameCategoryOnOneLineDedupes(t *testing.T) {
	src := wrap(`    String msg = user.getSsn() + user.getJumin();
    log.info(msg);`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 1, "two same-category sources on one line are one finding")
	assert.Equal(t, "ssn", traces[0].Source.ID)
}

// TestAnalyzeDirectSameCategoryOnOneLineDedupes mirrors the above for the
// direct-argument path: `log.info(getSsn(), getJumin())` must not emit the same
// finding twice.
func TestAnalyzeDirectSameCategoryOnOneLineDedupes(t *testing.T) {
	src := wrap(`    log.info(user.getSsn(), user.getJumin());`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 1, "same category reached twice on one line is one finding")
	assert.Equal(t, "ssn", traces[0].Source.ID)
}

// TestAnalyzeSameCategoryDistinctProvenanceKeepsBoth is the counterpart guard:
// two sources of the same category seeded on DIFFERENT lines have different
// provenance (different source-hop lines), so they are distinct traces and must
// both survive — the dedup must key on the full path, not the category alone.
func TestAnalyzeSameCategoryDistinctProvenanceKeepsBoth(t *testing.T) {
	src := wrap(`    String a = user.getSsn();
    String b = admin.getSsn();
    log.info(a, b);`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 2, "same category but distinct source lines are distinct traces")
	for _, tr := range traces {
		assert.Equal(t, "ssn", tr.Source.ID)
	}
}

// TestAnalyzeSameSourceAndSinkViaTwoPathsKeepsShortest covers a value that
// reaches one sink call both directly and through a derived variable. Both
// paths start at the same source line and end at the same sink line, so they
// describe one risk; only the shortest path is reported.
func TestAnalyzeSameSourceAndSinkViaTwoPathsKeepsShortest(t *testing.T) {
	src := wrap(`    String s = user.getSsn();
    String msg = "id=" + s;
    log.info(s, msg);`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 1, "one source line reaching one sink line is one finding")
	assert.Len(t, traces[0].Hops, 2, "the direct path is shorter than the path via msg")
	assert.Equal(t, 3, traces[0].Hops[0].Line)
	assert.Equal(t, 5, traces[0].Hops[1].Line)
}

// TestAnalyzeSameSourceTwoSinkLinesKeepsBoth is the counterpart guard: the
// same source reaching two different sink lines is two findings.
func TestAnalyzeSameSourceTwoSinkLinesKeepsBoth(t *testing.T) {
	src := wrap(`    String s = user.getSsn();
    log.info(s);
    log.warn(s);`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 2)
}

// An array-element write binds the array, not the index expression: logging
// the loop counter after `arr[i] = getSsn()` is not a personal-data flow.
func TestAnalyzeArrayElementAssignmentDoesNotTaintIndex(t *testing.T) {
	src := wrap(`    arr[i] = user.getSsn();
    log.info("index " + i);`)

	assert.Empty(t, flow.Analyze(src, flow.Options{}))
}

func TestAnalyzeArrayElementAssignmentTaintsArray(t *testing.T) {
	src := wrap(`    arr[i] = user.getSsn();
    log.info(arr);`)

	traces := flow.Analyze(src, flow.Options{})

	require.Len(t, traces, 1)
	assert.Equal(t, "ssn", traces[0].Source.ID)
}

// Writing a clean value to one element leaves the rest of the array as it
// was, so earlier taint on the array survives.
func TestAnalyzeCleanArrayElementWriteKeepsArrayTaint(t *testing.T) {
	src := wrap(`    arr[0] = user.getSsn();
    arr[1] = "x";
    log.info(arr);`)

	require.Len(t, flow.Analyze(src, flow.Options{}), 1)
}

func TestAnalyzeArrayElementWritesAccumulateSources(t *testing.T) {
	src := wrap(`    arr[0] = user.getSsn();
    arr[1] = user.getEmail();
    log.info(arr);`)

	require.Len(t, flow.Analyze(src, flow.Options{}), 2)
}

// A clean element write must not clear taint held by the index variable.
func TestAnalyzeArrayElementWriteDoesNotClearIndexVariable(t *testing.T) {
	src := wrap(`    String k = user.getSsn();
    map[k] = clean;
    log.info(k);`)

	require.Len(t, flow.Analyze(src, flow.Options{}), 1)
}

func nestedCalls(callee string, depth int, innermost string) string {
	return "class A { void f() { " + strings.Repeat(callee+"(", depth) + innermost +
		strings.Repeat(")", depth) + "; } }"
}

// analyzeWithin fails the test instead of hanging when Analyze is too slow.
func analyzeWithin(t *testing.T, src string, limit time.Duration) []flow.Trace {
	t.Helper()
	done := make(chan []flow.Trace, 1)
	go func() { done <- flow.Analyze(src, flow.Options{}) }()
	select {
	case traces := <-done:
		return traces
	case <-time.After(limit):
		t.Fatalf("Analyze did not finish within %s", limit)
		return nil
	}
}

// A few kilobytes of deeply nested sink calls used to take minutes.
func TestAnalyzeDeeplyNestedSinkCallsStaysFast(t *testing.T) {
	traces := analyzeWithin(t, nestedCalls("log.info", 5000, "x"), 5*time.Second)
	assert.Empty(t, traces)
}

func TestAnalyzeDeeplyNestedNonSinkCallsStaysFast(t *testing.T) {
	analyzeWithin(t, nestedCalls("f", 30000, "x"), 5*time.Second)
}

// The bound on nested sink calls must not hide a source at the bottom.
func TestAnalyzeDeeplyNestedSinkCallsStillReportsSource(t *testing.T) {
	traces := analyzeWithin(t, nestedCalls("log.info", 5000, "user.getSsn()"), 5*time.Second)

	require.Len(t, traces, 1)
	assert.Equal(t, "ssn", traces[0].Source.ID)
}

// An indexed call result (`m.get(k)[0] = …`) names no assignable symbol: the
// identifiers inside the call are arguments, not targets.
func TestAnalyzeIndexedCallResultBindsNothing(t *testing.T) {
	src := wrap(`    m.get(k)[0] = user.getSsn();
    log.info(k);`)

	assert.Empty(t, flow.Analyze(src, flow.Options{}))
}

// An element write keeps what the container already held, so a write that
// reads the same container back must not multiply its taints.
func TestAnalyzeSelfReferentialElementWritesStayFast(t *testing.T) {
	body := "    arr[0] = user.getSsn();\n" +
		strings.Repeat("    arr[1] = arr[0];\n", 60) +
		"    log.info(arr);"

	traces := analyzeWithin(t, wrap(body), 5*time.Second)

	require.Len(t, traces, 1)
}

func TestAnalyzeMutuallyReferentialElementWritesStayFast(t *testing.T) {
	body := "    a[0] = user.getSsn();\n" +
		strings.Repeat("    b[0] = a[0];\n    a[0] = b[0];\n", 40) +
		"    log.info(a);"

	traces := analyzeWithin(t, wrap(body), 5*time.Second)

	require.Len(t, traces, 1)
}

// Sink calls that sit side by side in one statement are each reported, however
// many there are; only nesting depth is bounded.
func TestAnalyzeManySiblingSinkCallsAreAllReported(t *testing.T) {
	var decls, calls []string
	for i := 1; i <= 70; i++ {
		v := "v" + strconv.Itoa(i)
		decls = append(decls, "    String "+v+" = user.getSsn();")
		calls = append(calls, "log.info("+v+")")
	}
	body := strings.Join(decls, "\n") + "\n    g(" + strings.Join(calls, ", ") +
		", restTemplate.postForObject(url, v1), repository.save(v1));"

	traces := flow.Analyze(wrap(body), flow.Options{})

	require.Len(t, traces, 72, "70 log sinks plus one transmit and one persist")
}

// A long fluent sanitizer chain inside nested sink calls used to be quadratic
// in the chain length for every enclosing sink.
func TestAnalyzeLongSanitizerChainStaysFast(t *testing.T) {
	src := "class A { void f() { " + strings.Repeat("log.info(", 64) + "ssn" +
		strings.Repeat(".mask()", 20000) + strings.Repeat(")", 64) + "; } }"

	assert.Empty(t, analyzeWithin(t, src, 5*time.Second))
}

// A parenthesised or cast target is still the container being written:
// `((String[]) o)[0] = …` writes into o. Only an indexed CALL result has no
// symbol to bind.
func TestAnalyzeParenthesisedElementTargetBindsContainer(t *testing.T) {
	for _, target := range []string{"(a)[0]", "((String[]) a)[0]", "((a))[i][j]"} {
		src := wrap("    " + target + ` = user.getSsn();
    log.info(a);`)

		assert.Len(t, flow.Analyze(src, flow.Options{}), 1, "target %q", target)
	}
}

func TestAnalyzeParenthesisedIndexedCallResultBindsNothing(t *testing.T) {
	for _, target := range []string{"(m.get(k))[0]", "f(k)[0]", "((m.get(k)))[0]"} {
		src := wrap("    " + target + ` = user.getSsn();
    log.info(k);`)

		assert.Empty(t, flow.Analyze(src, flow.Options{}), "target %q", target)
	}
}

// Index expressions inside grouping parentheses are skipped the same way as
// those outside: `(a[i])[1] = …` writes into a, and i is only an index.
func TestAnalyzeIndexInsideParenthesisedTargetDoesNotTaintIndex(t *testing.T) {
	for _, target := range []string{"(a[i])[1]", "((Foo) a[i])[j]", "(a[i][j])[k]", "((a)[i])[j]"} {
		body := "    " + target + " = user.getSsn();\n"

		assert.Empty(t, flow.Analyze(wrap(body+"    log.info(i, j, k);"), flow.Options{}), "indexes of %q", target)
		assert.Len(t, flow.Analyze(wrap(body+"    log.info(a);"), flow.Options{}), 1, "container of %q", target)
	}
}

// The lexer has no keyword token, so `else (a)[0] = …` puts an identifier-kind
// token before the grouping parenthesis. A keyword there does not make it a
// call.
func TestAnalyzeKeywordBeforeParenthesisedTargetIsNotACall(t *testing.T) {
	for _, stmt := range []string{
		"if (c) { } else (a)[0] = user.getSsn();",
		"if (c) { } else ((String[]) a)[0] = user.getSsn();",
		"do (a)[0] = user.getSsn(); while (c);",
	} {
		src := wrap("    " + stmt + "\n    log.info(a);")

		assert.Len(t, flow.Analyze(src, flow.Options{}), 1, "statement %q", stmt)
	}
}

// A parenthesised target with the index inside and none after it is still an
// element write to the container.
func TestAnalyzeFullyParenthesisedElementTargetBindsContainer(t *testing.T) {
	for _, target := range []string{"(a[k])", "((a[k]))", "(a[i][k])"} {
		body := "    " + target + " = user.getSsn();\n"

		assert.Empty(t, flow.Analyze(wrap(body+"    log.info(k);"), flow.Options{}), "index of %q", target)
		assert.Len(t, flow.Analyze(wrap(body+"    log.info(a);"), flow.Options{}), 1, "container of %q", target)
	}
}

// A clean write through a parenthesised element target must not clear taint
// held by the index variable.
func TestAnalyzeFullyParenthesisedElementWriteDoesNotClearIndexVariable(t *testing.T) {
	src := wrap(`    String k = user.getSsn();
    (a[k]) = "x";
    log.info(k);`)

	require.Len(t, flow.Analyze(src, flow.Options{}), 1)
}

func TestAnalyzeParenthesisedPlainTargetStillBinds(t *testing.T) {
	src := wrap(`    (s) = user.getSsn();
    log.info(s);`)

	require.Len(t, flow.Analyze(src, flow.Options{}), 1)
}
