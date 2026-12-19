package flow

import (
	"strconv"
	"strings"
)

type analyzer struct {
	toks   []Token
	lines  []string
	scopes *scopeStack
	opts   Options
	traces []Trace
	// sources memoizes MatchSource per identifier text. A file repeats a
	// small set of identifiers many times, and nested sink calls re-examine
	// the same ones once per enclosing call.
	sources map[string]sourceMatch
}

type sourceMatch struct {
	rule SourceRule
	ok   bool
}

// matchSource is MatchSource with per-analysis memoization.
func (a *analyzer) matchSource(name string) (SourceRule, bool) {
	if m, hit := a.sources[name]; hit {
		return m.rule, m.ok
	}
	rule, ok := MatchSource(name)
	if a.sources == nil {
		a.sources = make(map[string]sourceMatch)
	}
	a.sources[name] = sourceMatch{rule: rule, ok: ok}
	return rule, ok
}

// lineText returns the trimmed source text of a 1-indexed line.
func (a *analyzer) lineText(line int) string {
	if line < 1 || line > len(a.lines) {
		return ""
	}
	return strings.TrimSpace(a.lines[line-1])
}

// walk splits the token stream into statements on ';', '{' and '}', maintaining
// the scope stack as braces open and close.
func (a *analyzer) walk() {
	start := 0
	for i, tok := range a.toks {
		if tok.Kind != TokenPunct {
			continue
		}
		switch tok.Text {
		case ";":
			a.statement(a.toks[start:i])
			start = i + 1
		case "{":
			seg := a.toks[start:i]
			a.scopes.push()
			a.params(seg) // parameters belong to the scope the brace opens
			start = i + 1
		case "}":
			a.statement(a.toks[start:i])
			a.scopes.pop()
			start = i + 1
		}
	}
}

// params taints parameter names that match a source rule. A parameter taints
// only by NAME: `void f(String ssn)` taints ssn, `void f(UserDto user)` taints
// nothing — tainting by declared type would require type resolution, which is
// an explicit non-goal.
func (a *analyzer) params(seg []Token) {
	open := indexPunct(seg, "(")
	if open < 0 {
		return
	}
	close := lastIndexPunct(seg, ")")
	if close <= open {
		return
	}

	inner := seg[open+1 : close]
	for i := 1; i < len(inner); i++ {
		prev, cur := inner[i-1], inner[i]
		// A parameter is `Type name`: two adjacent identifiers.
		if prev.Kind != TokenIdent || cur.Kind != TokenIdent {
			continue
		}
		rule, ok := a.matchSource(cur.Text)
		if !ok {
			continue
		}
		a.scopes.set(cur.Text, []taint{{
			Source: rule,
			Hops: []Hop{{
				Line:       cur.Line,
				Expression: a.lineText(cur.Line),
				Kind:       KindSource,
				Note:       "source: " + rule.Label + " (parameter)",
			}},
		}})
	}
}

// statement processes one statement: first any assignment, then any sink.
// A statement can be both, as in `String r = restTemplate.post(ssn);`.
func (a *analyzer) statement(seg []Token) {
	if len(seg) == 0 {
		return
	}
	if eq := topLevelAssign(seg); eq > 0 {
		name, element := lhsTarget(seg[:eq])
		a.assign(name, element, seg[eq+1:])
	}
	a.checkSink(seg)
}

// assign rebinds lhs to EVERY distinct source combined into the right-hand
// side. `msg = email + ssn` binds both, so a later `log.info(msg)` reports each
// one — mirroring the emit-every-distinct-source contract checkSink applies to
// direct arguments. A sanitizer clears only the operand it covers (per
// sanitizedIndices), never the whole RHS, so an unsanitized tainted operand
// elsewhere still taints lhs. Each RHS identifier is considered once (its first,
// unsanitized occurrence): a symbol already tainted in scope propagates its
// carried taints; otherwise a bare source identifier seeds a new one.
//
// When element is true the target is one element of lhs (`arr[i] = …`), not
// lhs itself. Writing one element adds to what the container may hold and
// overwrites nothing else in it, so new taints are appended to the existing
// binding and a clean value clears nothing.
func (a *analyzer) assign(lhs string, element bool, rhs []Token) {
	if lhs == "" || len(rhs) == 0 {
		return
	}

	sanitized := sanitizedIndices(rhs)

	var collected []taint
	handled := make(map[string]bool)
	note := propagateNote(rhs)
	for i, tok := range rhs {
		if tok.Kind != TokenIdent || sanitized[i] || handled[tok.Text] {
			continue
		}

		if existing, ok := a.scopes.get(tok.Text); ok {
			handled[tok.Text] = true
			for _, ex := range existing {
				hops := append(cloneHops(ex.Hops), Hop{
					Line:       tok.Line,
					Expression: a.lineText(tok.Line),
					Kind:       KindPropagate,
					Note:       note,
				})
				if len(hops) > a.opts.MaxHops {
					continue // this chain is too long; drop it, keep the rest
				}
				collected = append(collected, taint{Source: ex.Source, Hops: hops})
			}
			continue
		}

		if rule, ok := a.matchSource(tok.Text); ok {
			handled[tok.Text] = true
			collected = append(collected, taint{Source: rule, Hops: []Hop{{
				Line:       tok.Line,
				Expression: a.lineText(tok.Line),
				Kind:       KindSource,
				Note:       "source: " + rule.Label,
			}}})
		}
	}

	// No unsanitized tainted symbol and no unsanitized source identifier
	// survived on the RHS, so any prior taint on lhs is gone.
	if element {
		if len(collected) == 0 {
			return
		}
		existing, _ := a.scopes.get(lhs)
		a.scopes.set(lhs, mergeTaints(existing, collected))
		return
	}
	if len(collected) == 0 {
		a.scopes.clear(lhs)
		return
	}
	a.scopes.set(lhs, collected)
}

// maxTaintsPerSymbol bounds how many distinct taints one symbol accumulates
// through element writes. Reaching it takes that many separate personal-data
// reads, on different lines, written into a single container.
const maxTaintsPerSymbol = 256

// mergeTaints returns existing followed by the taints in added that bring a
// new origin, where an origin is a source category seeded on a given line. For
// an origin already present the route with fewer hops is kept, in its original
// position. Routes to the same origin differ only in the path taken; a sink
// reports one trace per origin either way (see shortestPerEndpoints), so
// holding every route would only grow the binding — and an element write that
// reads its own container back (`arr[j] = arr[i]`) would double it each time.
// Neither argument is modified.
func mergeTaints(existing, added []taint) []taint {
	merged := make([]taint, 0, len(existing)+len(added))
	index := make(map[string]int, len(existing)+len(added))
	for _, group := range [][]taint{existing, added} {
		for _, t := range group {
			key := originKey(t)
			if i, ok := index[key]; ok {
				if len(t.Hops) < len(merged[i].Hops) {
					merged[i] = t
				}
				continue
			}
			if len(merged) == maxTaintsPerSymbol {
				continue
			}
			index[key] = len(merged)
			merged = append(merged, t)
		}
	}
	return merged
}

// originKey identifies where a taint came from: its source category and the
// line it was seeded on.
func originKey(t taint) string {
	line := 0
	if len(t.Hops) > 0 {
		line = t.Hops[0].Line
	}
	return t.Source.ID + "\x00" + strconv.Itoa(line)
}

// checkSink emits a trace for every distinct tainted source that reaches a
// dangerous destination. It processes every sink call found in the
// statement — not just the first — so a statement with multiple sink calls
// (or a single call with multiple tainted arguments) reports every one of
// them, rather than stopping at the first match and silently dropping the
// rest (which may be the higher-risk source).
//
// seen dedupes by (identifier text, sink Kind) for the WHOLE statement, not
// per call. findCalls returns every `a.b.c(` chain in the statement, so a
// sink call nested inside another sink call's arguments — e.g.
// `restTemplate.postForObject(url, restTemplate.getForObject(url2, ssn), ...)`
// — produces two overlapping `call` entries whose argument spans both
// enclose the same tainted token; without a statement-scoped seen set, that
// token would be emitted once per enclosing call. Keying on sink Kind (not
// identifier alone) still lets a genuinely cross-kind expression like
// `log.info(restTemplate.getForObject(url, ssn))` report both the transmit
// and the log finding: keying on identifier alone could keep only whichever
// sink findCalls happens to visit first and silently drop the other — which
// must never be the higher-risk one.
func (a *analyzer) checkSink(seg []Token) {
	seen := make(map[string]bool)
	// enclosing holds the argEnd of each inspected sink call that is still
	// open at the current position, outermost first.
	var enclosing []int
	for _, call := range findCalls(seg) {
		rule, ok := MatchSink(call.text)
		if !ok {
			continue
		}
		if rule.Kind == SinkPersist && a.opts.IsTestFile {
			continue
		}

		// findCalls yields calls in order of their '(', so every call that
		// ended before this one starts is no longer enclosing it.
		for len(enclosing) > 0 && enclosing[len(enclosing)-1] <= call.argStart {
			enclosing = enclosing[:len(enclosing)-1]
		}
		// A sink call's arguments are scanned in full, so a token is scanned
		// once per sink call enclosing it. Bounding that nesting depth keeps
		// the work linear in the statement's length. Sink calls side by side
		// are never skipped, whatever their number. A sink skipped here sits
		// inside maxSinkNesting other sink calls; its arguments are still seen
		// by those, so the only thing lost is a report for a sink kind that
		// none of them has, or for a value one of them sees as sanitized.
		if len(enclosing) >= maxSinkNesting {
			continue
		}
		enclosing = append(enclosing, call.argEnd)

		args := seg[call.argStart:call.argEnd]
		sanitized := sanitizedIndices(args)

		a.emitFromTaintedArg(args, sanitized, rule, seen)
		a.emitFromDirectSource(args, sanitized, rule, seen)
	}
}

// maxSinkNesting bounds how deeply sink calls may be nested inside one another
// before checkSink stops inspecting the inner ones. Hand-written code nests
// them once or twice.
const maxSinkNesting = 64

// seenKey composes the statement-scoped dedup key for an identifier reaching
// a sink of the given kind. See checkSink for why Kind is part of the key.
func seenKey(identifier string, kind SinkKind) string {
	return identifier + "|" + strconv.Itoa(int(kind))
}

// dedupeTraces removes structurally-identical traces, preserving first-seen
// order. Two distinct identifiers of the SAME PII category combined on one
// line — whether into a variable (`msg = getSsn() + getJumin()`) or passed to
// one sink call (`log.info(getSsn(), getJumin())`) — yield byte-identical
// traces: same source category, same sink, same hop lines and notes. The report
// renders those as one indistinguishable finding, so only the first is kept.
// Traces that differ in provenance — a same-category source seeded on a
// different line — have different hop lines and are therefore preserved.
func dedupeTraces(traces []Trace) []Trace {
	if len(traces) < 2 {
		return traces
	}
	seen := make(map[string]bool, len(traces))
	out := make([]Trace, 0, len(traces))
	for _, t := range traces {
		key := traceKey(t)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, t)
	}
	return shortestPerEndpoints(out)
}

// shortestPerEndpoints collapses traces that share a source category, source
// line, sink kind and sink line, keeping the one with the fewest hops (the
// first seen on a tie) at the position of the first. A value that reaches one
// sink call both directly and through a derived variable — `log.info(s, msg)`
// where msg was built from s — is one risk at one location; reporting each
// intermediate route separately only repeats the same finding.
func shortestPerEndpoints(traces []Trace) []Trace {
	if len(traces) < 2 {
		return traces
	}
	index := make(map[string]int, len(traces))
	out := make([]Trace, 0, len(traces))
	for _, t := range traces {
		if len(t.Hops) == 0 {
			out = append(out, t)
			continue
		}
		key := endpointsKey(t)
		i, ok := index[key]
		if !ok {
			index[key] = len(out)
			out = append(out, t)
			continue
		}
		if len(t.Hops) < len(out[i].Hops) {
			out[i] = t
		}
	}
	return out
}

// endpointsKey identifies where a trace starts and ends, ignoring the route.
func endpointsKey(t Trace) string {
	first, last := t.Hops[0], t.Hops[len(t.Hops)-1]
	return t.Source.ID + "\x00" + strconv.Itoa(int(t.Sink.Kind)) +
		"\x00" + strconv.Itoa(first.Line) + "\x00" + strconv.Itoa(last.Line)
}

// traceKey identifies a trace by everything the report can show for it: the
// source category, the sink kind, and each hop's line, kind and note. Two
// traces with the same key render identically and are the same finding.
func traceKey(t Trace) string {
	var sb strings.Builder
	sb.WriteString(t.Source.ID)
	sb.WriteByte(0)
	sb.WriteString(strconv.Itoa(int(t.Sink.Kind)))
	for _, h := range t.Hops {
		sb.WriteByte(0)
		sb.WriteString(strconv.Itoa(h.Line))
		sb.WriteByte('|')
		sb.WriteString(strconv.Itoa(int(h.Kind)))
		sb.WriteByte('|')
		sb.WriteString(h.Note)
	}
	return sb.String()
}

// sanitizedIndices marks which token indices within args are covered by a
// sanitizer call. A sanitizer clears only the value it covers: in
// `log.info(s + encrypt(other))`, only `other` is marked, so the unwrapped
// sibling `s` is still reported. Blanket-suppressing the whole call whenever
// any sanitizer appears anywhere in the argument list — regardless of what it
// covers — would silently drop that finding.
//
// A sanitizer covers two things: the tokens inside its own parentheses (the
// WRAP form, `encrypt(s)`) and the receiver chain it is invoked on (the
// RECEIVER form, `s.mask()` or `user.getSsn().mask()`), since fluent-style
// sanitizing is invoked ON the tainted value rather than wrapped around it.
func sanitizedIndices(args []Token) []bool {
	marks := make([]bool, len(args))

	var sanitizers []call
	for _, c := range findCalls(args) {
		if IsSanitizer(c.text) {
			sanitizers = append(sanitizers, c)
		}
	}
	if len(sanitizers) == 0 {
		return marks
	}

	// Spans overlap heavily in a fluent chain (`s.mask().mask()…` — every
	// call's receiver chain reaches back to `s`), so marking each span token
	// by token is quadratic. Record span boundaries and sweep once instead.
	opens := matchingOpens(args)
	chainStarts := make(map[int]int, len(sanitizers))
	delta := make([]int, len(args)+1)
	for _, c := range sanitizers {
		end := c.argEnd
		if end > len(args) {
			end = len(args)
		}

		// The receiver chain (if any) starts at or before c.argStart-1, the
		// index of the sanitizer's own '('. Marking from there through end
		// covers both the WRAP span and the RECEIVER span in one pass.
		start := c.argStart
		if parenIdx := c.argStart - 1; parenIdx >= 0 && parenIdx < len(args) {
			if s := receiverChainStart(args, parenIdx, opens, chainStarts); s >= 0 && s < start {
				start = s
			}
		}
		if start < 0 {
			start = 0
		}
		if start < end {
			delta[start]++
			delta[end]--
		}
	}
	depth := 0
	for i := range marks {
		depth += delta[i]
		marks[i] = depth > 0
	}
	return marks
}

// receiverChainStart walks backward from just before a call's own '(' (at
// args[parenIdx]) over the dotted receiver chain that precedes it — e.g. the
// `user.getSsn()` in `user.getSsn().mask()`. It stops at a '+', a ',', an
// unmatched '(', or the start of args, and returns the index at which the
// receiver chain begins. It returns parenIdx (an empty span) if there is no
// receiver chain to include.
//
// opens maps each ')' to its '(' (see matchingOpens). When the walk crosses an
// earlier call `…)`, the rest of the walk is exactly that call's own receiver
// chain, so results are recorded in memo per '(' index and reused: a chain of
// n calls is walked once in total rather than once per call.
func receiverChainStart(args []Token, parenIdx int, opens []int, memo map[int]int) int {
	// visited collects the '(' indices whose chain start is the result.
	visited := []int{parenIdx}
	i := parenIdx - 1
	result := -1
	for i >= 0 {
		tok := args[i]
		if tok.Kind == TokenIdent || (tok.Kind == TokenPunct && tok.Text == ".") {
			i--
			continue
		}
		if tok.Kind == TokenPunct && tok.Text == ")" {
			open := opens[i]
			if open < 0 {
				break // malformed/unbalanced: stop without jumping
			}
			if known, ok := memo[open]; ok {
				result = known
				break
			}
			visited = append(visited, open)
			i = open - 1
			continue
		}
		break // '+', ',', an unmatched '(', or anything else ends the chain
	}
	if result < 0 {
		result = i + 1
	}
	for _, p := range visited {
		memo[p] = result
	}
	return result
}

// emitFromTaintedArg reports every tainted symbol passed to a sink — one trace
// per distinct taint the symbol carries, since a variable may combine several
// sources (`msg = email + ssn`). Identifiers wrapped by a sanitizer call (per
// sanitized) are skipped. An identifier bound in scope is claimed for seen
// (added to it, keyed on its text plus this sink's Kind — see checkSink) as
// soon as it's found tainted, even if a carried hop chain exceeds MaxHops and
// is thereby skipped from emission — it is a scoped variable, not a bare source
// expression, so emitFromDirectSource must not also consider it.
func (a *analyzer) emitFromTaintedArg(args []Token, sanitized []bool, rule SinkRule, seen map[string]bool) {
	for i, tok := range args {
		if tok.Kind != TokenIdent || sanitized[i] {
			continue
		}
		key := seenKey(tok.Text, rule.Kind)
		if seen[key] {
			continue
		}
		existing, ok := a.scopes.get(tok.Text)
		if !ok {
			continue
		}
		seen[key] = true
		for _, t := range existing {
			hops := append(cloneHops(t.Hops), Hop{
				Line:       tok.Line,
				Expression: a.lineText(tok.Line),
				Kind:       KindSink,
				Note:       "sink: " + rule.Label,
			})
			if len(hops) > a.opts.MaxHops {
				continue
			}
			a.traces = append(a.traces, Trace{Source: t.Source, Sink: rule, Hops: hops})
		}
	}
}

// emitFromDirectSource reports every `log.info(user.getSsn())` — a source that
// reaches a sink without ever being bound to a variable. Identifiers wrapped
// by a sanitizer call (per sanitized), or already claimed for this sink's
// Kind by emitFromTaintedArg (per seen — see checkSink for the key), are
// skipped.
func (a *analyzer) emitFromDirectSource(args []Token, sanitized []bool, rule SinkRule, seen map[string]bool) {
	for i, tok := range args {
		if tok.Kind != TokenIdent || sanitized[i] {
			continue
		}
		key := seenKey(tok.Text, rule.Kind)
		if seen[key] {
			continue
		}
		src, ok := a.matchSource(tok.Text)
		if !ok {
			continue
		}
		seen[key] = true
		a.traces = append(a.traces, Trace{Source: src, Sink: rule, Hops: []Hop{
			{Line: tok.Line, Expression: a.lineText(tok.Line), Kind: KindSource, Note: "source: " + src.Label},
			{Line: tok.Line, Expression: a.lineText(tok.Line), Kind: KindSink, Note: "sink: " + rule.Label},
		}})
	}
}

// propagateNote describes how data moved, for the trace display.
func propagateNote(rhs []Token) string {
	for _, tok := range rhs {
		if tok.Kind == TokenPunct && tok.Text == "+" {
			return "propagates via concat"
		}
	}
	for _, tok := range rhs {
		if tok.Kind != TokenIdent {
			continue
		}
		switch tok.Text {
		case "format":
			return "propagates via String.format"
		case "append":
			return "propagates via StringBuilder"
		}
	}
	return "propagates via assignment"
}

type call struct {
	text     string // dotted chain, e.g. "log.info"
	argStart int    // index just past '('
	argEnd   int    // index of the matching ')'
}

// findCalls extracts every `a.b.c(` chain in a statement. Each call's argument
// span is bounded to its own matching parenthesis, so a sink call's arguments
// never spill into a sibling call's arguments or code that follows the call —
// e.g. in `compute(repository.save(clean), s)`, `s` must not be attributed to
// repository.save, and in `log.info(s + encrypt(other))`, a sanitizer applied
// to `other` must not suppress the unsanitized use of `s`.
func findCalls(seg []Token) []call {
	var calls []call
	closes := matchingParens(seg)
	for i := 0; i < len(seg); i++ {
		if seg[i].Kind != TokenPunct || seg[i].Text != "(" {
			continue
		}
		// Walk backwards over the dotted chain preceding '('.
		end := i
		j := i - 1
		for j >= 0 && (seg[j].Kind == TokenIdent || (seg[j].Kind == TokenPunct && seg[j].Text == ".")) {
			j--
		}
		if j+1 >= end {
			continue
		}
		close := closes[i]
		if close < 0 {
			close = len(seg) // unbalanced parens: fall back to end of segment
		}
		var sb strings.Builder
		for _, tok := range seg[j+1 : end] {
			sb.WriteString(tok.Text)
		}
		if sb.Len() > 0 {
			calls = append(calls, call{text: sb.String(), argStart: i + 1, argEnd: close})
		}
	}
	return calls
}

// matchingParens returns, for each '(' in seg, the index of the ')' that
// closes it, or -1 if it is never closed (malformed/truncated input). Entries
// for every other token are -1. One pass with a stack keeps this linear in
// len(seg); matching each '(' by scanning forward separately was quadratic on
// deeply nested calls.
func matchingParens(seg []Token) []int {
	closes := make([]int, len(seg))
	var open []int
	for i, tok := range seg {
		closes[i] = -1
		if tok.Kind != TokenPunct {
			continue
		}
		switch tok.Text {
		case "(":
			open = append(open, i)
		case ")":
			if n := len(open); n > 0 {
				closes[open[n-1]] = i
				open = open[:n-1]
			}
		}
	}
	return closes
}

// matchingOpens is the inverse of matchingParens: for each ')' in seg it gives
// the index of the '(' it closes, or -1 if there is none. Entries for every
// other token are -1.
func matchingOpens(seg []Token) []int {
	opens := make([]int, len(seg))
	for i := range opens {
		opens[i] = -1
	}
	for open, close := range matchingParens(seg) {
		if close >= 0 {
			opens[close] = open
		}
	}
	return opens
}

// topLevelAssign returns the index of the statement's '=' when it is a plain
// assignment, or -1. It ignores '==', '!=', '<=', '>=' and anything inside
// parentheses, so `if (a == b)` and `f(x = 1)` are not treated as assignments.
func topLevelAssign(seg []Token) int {
	depth := 0
	for i, tok := range seg {
		if tok.Kind != TokenPunct {
			continue
		}
		switch tok.Text {
		case "(", "[":
			depth++
		case ")", "]":
			depth--
		case "=":
			if depth != 0 {
				continue
			}
			if i > 0 && seg[i-1].Kind == TokenPunct &&
				(seg[i-1].Text == "=" || seg[i-1].Text == "!" || seg[i-1].Text == "<" ||
					seg[i-1].Text == ">" || seg[i-1].Text == "+" || seg[i-1].Text == "-") {
				continue
			}
			if i+1 < len(seg) && seg[i+1].Kind == TokenPunct && seg[i+1].Text == "=" {
				continue // this is the first '=' of '=='
			}
			return i
		}
	}
	return -1
}

// lhsTarget returns the symbol an assignment writes to: the last identifier
// before '=', skipping any trailing index expressions. This handles `String s`
// (declaration), `s` (reassignment) and `this.s`. For an indexed target such
// as `arr[i]` or `grid[r][c]` it returns the container (`arr`, `grid`) with
// element set — the identifiers inside the brackets select which element is
// written and are not themselves assigned. Grouping or cast parentheses
// around the container are looked through; an indexed call result
// (`m.get(k)[0]`) yields no symbol.
func lhsTarget(lhs []Token) (name string, element bool) {
	i := len(lhs) - 1
	var opens []int
walk:
	for i >= 0 && lhs[i].Kind == TokenPunct {
		switch lhs[i].Text {
		case "]":
			open := matchingBracketBackward(lhs, i)
			if open < 0 {
				break walk // unbalanced: fall through to the plain scan
			}
			// `int[] arr` has an empty pair that is part of the type, not an
			// index; only a non-empty pair makes this an element write.
			if open < i-1 {
				element = true
			}
			i = open - 1
		case ")":
			// If the ')' closes a call — `m.get(k)[0] = …` — the target is a
			// call result: there is no symbol to bind, and scanning further
			// back would land on the call's argument. Otherwise the
			// parentheses only group or cast — `((String[]) o)[0] = …`,
			// `(a[i])[j] = …`, `(a[i]) = …` — so step inside and keep
			// skipping indexes there.
			if opens == nil {
				opens = matchingOpens(lhs)
			}
			open := opens[i]
			if open < 0 {
				break walk // unbalanced: fall through to the plain scan
			}
			if open > 0 && isCallee(lhs[open-1]) {
				return "", false
			}
			i--
		default:
			break walk
		}
	}
	for ; i >= 0; i-- {
		if lhs[i].Kind == TokenIdent {
			return lhs[i].Text, element
		}
	}
	return "", false
}

// isCallee reports whether tok, sitting directly before a '(', makes that
// parenthesis a call. The lexer has no keyword token, so the statement
// keywords that may precede a parenthesised expression are excluded by name:
// in `else (a)[0] = …` the parentheses group, they do not call `else`.
func isCallee(tok Token) bool {
	if tok.Kind != TokenIdent {
		return false
	}
	switch tok.Text {
	case "else", "do", "return", "yield", "throw", "assert":
		return false
	}
	return true
}

// matchingBracketBackward returns the index of the '[' that opens the ']' at
// seg[close], or -1 if the brackets never balance.
func matchingBracketBackward(seg []Token, close int) int {
	depth := 0
	for i := close; i >= 0; i-- {
		if seg[i].Kind != TokenPunct {
			continue
		}
		switch seg[i].Text {
		case "]":
			depth++
		case "[":
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func indexPunct(seg []Token, text string) int {
	for i, tok := range seg {
		if tok.Kind == TokenPunct && tok.Text == text {
			return i
		}
	}
	return -1
}

func lastIndexPunct(seg []Token, text string) int {
	for i := len(seg) - 1; i >= 0; i-- {
		if seg[i].Kind == TokenPunct && seg[i].Text == text {
			return i
		}
	}
	return -1
}
