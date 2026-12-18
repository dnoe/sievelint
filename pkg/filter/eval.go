package filter

import (
	"encoding/json"
	"fmt"
	"math/big"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/dnoe/sievelint/pkg/jsonpath"
)

type targetKind int

const (
	targetBody targetKind = iota
	targetHeader
	targetMetaPayloadBytes
	targetMetaContentType
	targetGCSSize
	targetGCSContentType
	targetGCSCRC32C
	targetGCSMD5
	targetGCSHash
)

type compiledTarget struct {
	kind   targetKind
	body   jsonpath.CompiledPath
	header string
}

type compiledOp int

const (
	opEq compiledOp = iota
	opNeq
	opIEq
	opIn
	opNotIn
	opPrefix
	opSuffix
	opContains
	opIContains
	opRegex
	opGt
	opGte
	opLt
	opLte
	opBetween
	opExists
	opMissing
	opIsNull
	opNotNull
	opIsEmpty
	opTypeIs
	opLenEq
	opLenGt
	opLenGte
	opLenLt
	opLenLte
	opArrayAny
	opArrayAll
)

type scalarKind int

const (
	scalarKindNone scalarKind = iota
	scalarKindNull
	scalarKindBool
	scalarKindString
	scalarKindNumber
)

type compiledNode struct {
	isLogic  bool
	logicOp  string // "all", "any", "not"
	children []*compiledNode

	target  compiledTarget
	op      compiledOp
	valKind scalarKind
	boolVal bool
	strVal  string
	strLow  string
	ratVal  *big.Rat
	ratMin  *big.Rat
	ratMax  *big.Rat
	intVal  int64
	setStr  map[string]struct{}
	setRat  []*big.Rat
	setBool [2]bool // [false, true]
	setNull bool
	re      *regexp.Regexp
	sub     *compiledNode
}

type compiledRule struct {
	id      string
	name    string
	enabled bool
	root    *compiledNode
}

// Program is a compiled, validated filter pipeline for a route.
type Program struct {
	mode    string
	rules   []compiledRule
	usesGCS bool
}

// Compile validates and precompiles rules under mode ("filter_out" or "allow_only").
func Compile(mode string, rules []Rule) (*Program, error) {
	normMode, err := NormalizeMode(mode)
	if err != nil {
		return nil, err
	}
	if len(rules) > MaxRules {
		return nil, fmt.Errorf("%w: too many rules (%d > %d)", ErrInvalidProgram, len(rules), MaxRules)
	}
	state := &compileState{seenIDs: make(map[string]struct{}, len(rules))}
	compiled := make([]compiledRule, 0, len(rules))
	for i, r := range rules {
		id := strings.TrimSpace(r.ID)
		if id == "" {
			id = fmt.Sprintf("rule_%d", i+1)
		}
		if len(id) > 64 {
			return nil, fmt.Errorf("%w: rule id %q too long", ErrInvalidProgram, id)
		}
		if _, dup := state.seenIDs[id]; dup {
			return nil, fmt.Errorf("%w: duplicate rule id %q", ErrInvalidProgram, id)
		}
		state.seenIDs[id] = struct{}{}

		name := strings.TrimSpace(r.Name)
		if name == "" {
			name = id
		}
		if len(name) > MaxRuleNameLen {
			return nil, fmt.Errorf("%w: rule name too long for %q", ErrInvalidProgram, id)
		}

		root, err := state.compileExpr(r.Match, 1, false)
		if err != nil {
			return nil, fmt.Errorf("%w: rule %q: %v", ErrInvalidProgram, id, err)
		}
		compiled = append(compiled, compiledRule{
			id:      id,
			name:    name,
			enabled: r.IsEnabled(),
			root:    root,
		})
	}
	return &Program{mode: normMode, rules: compiled, usesGCS: state.usesGCS}, nil
}

// UsesGCSMetadata reports whether any compiled rule references $gcs.* fields.
func (p *Program) UsesGCSMetadata() bool {
	return p != nil && p.usesGCS
}

// CompileRulesJSON decodes raw JSON rules and compiles them.
func CompileRulesJSON(mode string, raw []byte) (*Program, error) {
	rules, err := DecodeRulesJSON(raw)
	if err != nil {
		return nil, err
	}
	return Compile(mode, rules)
}

func (p *Program) Mode() string {
	if p == nil || p.mode == "" {
		return ModeFilterOut
	}
	return p.mode
}

type compileState struct {
	predCount int
	usesGCS   bool
	seenIDs   map[string]struct{}
}

func (s *compileState) compileExpr(e Expr, depth int, insideArray bool) (*compiledNode, error) {
	if depth > MaxASTDepth {
		return nil, fmt.Errorf("AST depth exceeds %d", MaxASTDepth)
	}
	hasAll := e.All != nil
	hasAny := e.Any != nil
	hasNot := e.Not != nil
	hasLeaf := strings.TrimSpace(e.Path) != "" || strings.TrimSpace(e.Op) != ""

	kindCount := 0
	if hasAll {
		kindCount++
	}
	if hasAny {
		kindCount++
	}
	if hasNot {
		kindCount++
	}
	if hasLeaf {
		kindCount++
	}
	if kindCount == 0 {
		return nil, fmt.Errorf("empty expression node (provide one of all, any, not, or path+op)")
	}
	if kindCount > 1 {
		return nil, fmt.Errorf("expression node must specify exactly one of all, any, not, or leaf predicate")
	}

	if hasAll || hasAny || hasNot {
		if e.Value != nil || e.Values != nil || e.Min != nil || e.Max != nil || e.Pattern != "" || e.SubExpr != nil {
			return nil, fmt.Errorf("logic node does not accept value, values, min, max, pattern, or sub_expr")
		}
	}

	if hasAll || hasAny {
		var childrenSrc []Expr
		logic := "all"
		if hasAll {
			childrenSrc = e.All
		} else {
			logic = "any"
			childrenSrc = e.Any
		}
		if len(childrenSrc) == 0 {
			return nil, fmt.Errorf("%s cannot be empty", logic)
		}
		children := make([]*compiledNode, 0, len(childrenSrc))
		for _, ch := range childrenSrc {
			cn, err := s.compileExpr(ch, depth+1, insideArray)
			if err != nil {
				return nil, err
			}
			children = append(children, cn)
		}
		return &compiledNode{isLogic: true, logicOp: logic, children: children}, nil
	}
	if hasNot {
		cn, err := s.compileExpr(*e.Not, depth+1, insideArray)
		if err != nil {
			return nil, err
		}
		return &compiledNode{isLogic: true, logicOp: "not", children: []*compiledNode{cn}}, nil
	}

	s.predCount++
	if s.predCount > MaxTotalPredicates {
		return nil, fmt.Errorf("total leaf predicates exceed %d", MaxTotalPredicates)
	}

	tgt, err := compileTarget(e.Path, insideArray)
	if err != nil {
		return nil, err
	}
	if tgt.kind >= targetGCSSize {
		s.usesGCS = true
	}
	node := &compiledNode{target: tgt}
	op := strings.ToLower(strings.TrimSpace(e.Op))
	switch op {
	case "eq":
		if e.Values != nil || e.Min != nil || e.Max != nil || e.Pattern != "" || e.SubExpr != nil {
			return nil, fmt.Errorf("op eq only accepts value")
		}
		if e.Value == nil {
			return nil, fmt.Errorf("op eq requires value (use is_null for null check)")
		}
		if err := precompileScalar(node, e.Value); err != nil {
			return nil, fmt.Errorf("op eq invalid value: %w", err)
		}
		node.op = opEq
	case "neq":
		if e.Values != nil || e.Min != nil || e.Max != nil || e.Pattern != "" || e.SubExpr != nil {
			return nil, fmt.Errorf("op neq only accepts value")
		}
		if e.Value == nil {
			return nil, fmt.Errorf("op neq requires value (use not_null for non-null check)")
		}
		if err := precompileScalar(node, e.Value); err != nil {
			return nil, fmt.Errorf("op neq invalid value: %w", err)
		}
		node.op = opNeq
	case "ieq":
		if e.Values != nil || e.Min != nil || e.Max != nil || e.Pattern != "" || e.SubExpr != nil {
			return nil, fmt.Errorf("op ieq only accepts value")
		}
		sv, ok := e.Value.(string)
		if !ok {
			return nil, fmt.Errorf("op ieq requires a string value")
		}
		node.op = opIEq
		node.strLow = strings.ToLower(sv)
	case "in", "not_in":
		if e.Value != nil || e.Min != nil || e.Max != nil || e.Pattern != "" || e.SubExpr != nil {
			return nil, fmt.Errorf("op %s only accepts values", op)
		}
		if op == "in" {
			node.op = opIn
		} else {
			node.op = opNotIn
		}
		if len(e.Values) == 0 {
			return nil, fmt.Errorf("op %s requires non-empty values list", op)
		}
		if len(e.Values) > MaxSetValues {
			return nil, fmt.Errorf("op %s exceeds %d values", op, MaxSetValues)
		}
		for _, item := range e.Values {
			switch x := item.(type) {
			case nil:
				node.setNull = true
			case bool:
				if x {
					node.setBool[1] = true
				} else {
					node.setBool[0] = true
				}
			case string:
				if node.setStr == nil {
					node.setStr = make(map[string]struct{}, len(e.Values))
				}
				node.setStr[x] = struct{}{}
			case json.Number, int, int64, uint64:
				r, err := parseExactDecimal(x)
				if err != nil {
					return nil, fmt.Errorf("op %s invalid value: %w", op, err)
				}
				node.setRat = append(node.setRat, r)
			default:
				return nil, fmt.Errorf("op %s invalid value: expected scalar JSON constant", op)
			}
		}
	case "prefix", "suffix", "icontains":
		if e.Values != nil || e.Min != nil || e.Max != nil || e.Pattern != "" || e.SubExpr != nil {
			return nil, fmt.Errorf("op %s only accepts value", op)
		}
		sv, ok := scalarString(e.Value)
		if !ok || sv == "" {
			return nil, fmt.Errorf("op %s requires non-empty string value", op)
		}
		node.strVal = sv
		node.strLow = strings.ToLower(sv)
		switch op {
		case "prefix":
			node.op = opPrefix
		case "suffix":
			node.op = opSuffix
		case "icontains":
			node.op = opIContains
		}
	case "contains":
		if e.Values != nil || e.Min != nil || e.Max != nil || e.Pattern != "" || e.SubExpr != nil {
			return nil, fmt.Errorf("op contains only accepts value")
		}
		if e.Value == nil {
			return nil, fmt.Errorf("op contains requires non-nil value")
		}
		if err := precompileScalar(node, e.Value); err != nil {
			return nil, fmt.Errorf("op contains: %w", err)
		}
		if node.valKind == scalarKindString && node.strVal == "" {
			return nil, fmt.Errorf("op contains requires non-empty value")
		}
		node.op = opContains
	case "regex":
		if e.Values != nil || e.Min != nil || e.Max != nil || e.SubExpr != nil {
			return nil, fmt.Errorf("op regex only accepts pattern or value")
		}
		if e.Pattern != "" && e.Value != nil {
			return nil, fmt.Errorf("op regex cannot specify both pattern and value")
		}
		pat := e.Pattern
		if pat == "" {
			if sv, ok := e.Value.(string); ok {
				pat = sv
			} else if e.Value != nil {
				return nil, fmt.Errorf("op regex requires a string pattern")
			}
		}
		if pat == "" || len(pat) > MaxRegexLen {
			return nil, fmt.Errorf("op regex requires pattern of 1..%d chars", MaxRegexLen)
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("invalid regex %q: %w", pat, err)
		}
		node.op = opRegex
		node.re = re
	case "gt", "gte", "lt", "lte":
		if e.Values != nil || e.Min != nil || e.Max != nil || e.Pattern != "" || e.SubExpr != nil {
			return nil, fmt.Errorf("op %s only accepts value", op)
		}
		r, err := parseExactDecimal(e.Value)
		if err != nil {
			return nil, fmt.Errorf("op %s: %w", op, err)
		}
		node.ratVal = r
		switch op {
		case "gt":
			node.op = opGt
		case "gte":
			node.op = opGte
		case "lt":
			node.op = opLt
		case "lte":
			node.op = opLte
		}
	case "between":
		if e.Value != nil || e.Values != nil || e.Pattern != "" || e.SubExpr != nil {
			return nil, fmt.Errorf("op between only accepts min and max")
		}
		rMin, err := parseExactDecimal(e.Min)
		if err != nil {
			return nil, fmt.Errorf("op between min: %w", err)
		}
		rMax, err := parseExactDecimal(e.Max)
		if err != nil {
			return nil, fmt.Errorf("op between max: %w", err)
		}
		if rMin.Cmp(rMax) > 0 {
			return nil, fmt.Errorf("op between requires min <= max")
		}
		node.op = opBetween
		node.ratMin = rMin
		node.ratMax = rMax
	case "exists", "missing", "is_null", "not_null", "is_empty":
		if e.Value != nil || e.Values != nil || e.Min != nil || e.Max != nil || e.Pattern != "" || e.SubExpr != nil {
			return nil, fmt.Errorf("op %s does not accept value, values, min, max, pattern, or sub_expr", op)
		}
		switch op {
		case "exists":
			node.op = opExists
		case "missing":
			node.op = opMissing
		case "is_null":
			node.op = opIsNull
		case "not_null":
			node.op = opNotNull
		case "is_empty":
			node.op = opIsEmpty
		}
	case "type_is":
		if e.Values != nil || e.Min != nil || e.Max != nil || e.Pattern != "" || e.SubExpr != nil {
			return nil, fmt.Errorf("op type_is only accepts value")
		}
		sv, ok := e.Value.(string)
		if !ok {
			return nil, fmt.Errorf("op type_is requires string value")
		}
		sv = strings.ToLower(strings.TrimSpace(sv))
		switch sv {
		case "string", "number", "boolean", "object", "array", "null":
		default:
			return nil, fmt.Errorf("invalid type_is target %q", sv)
		}
		node.op = opTypeIs
		node.strLow = sv
	case "len_eq", "len_gt", "len_gte", "len_lt", "len_lte":
		if e.Values != nil || e.Min != nil || e.Max != nil || e.Pattern != "" || e.SubExpr != nil {
			return nil, fmt.Errorf("op %s only accepts value", op)
		}
		n, err := parseNonNegInt64(e.Value)
		if err != nil {
			return nil, fmt.Errorf("op %s: %w", op, err)
		}
		node.intVal = n
		switch op {
		case "len_eq":
			node.op = opLenEq
		case "len_gt":
			node.op = opLenGt
		case "len_gte":
			node.op = opLenGte
		case "len_lt":
			node.op = opLenLt
		case "len_lte":
			node.op = opLenLte
		}
	case "array_any", "array_all":
		if e.Value != nil || e.Values != nil || e.Min != nil || e.Max != nil || e.Pattern != "" {
			return nil, fmt.Errorf("op %s only accepts sub_expr", op)
		}
		if e.SubExpr == nil {
			return nil, fmt.Errorf("op %s requires sub_expr", op)
		}
		sub, err := s.compileExpr(*e.SubExpr, depth+1, true)
		if err != nil {
			return nil, fmt.Errorf("op %s sub_expr: %w", op, err)
		}
		node.sub = sub
		if op == "array_any" {
			node.op = opArrayAny
		} else {
			node.op = opArrayAll
		}
	default:
		return nil, fmt.Errorf("unsupported operator %q", e.Op)
	}
	return node, nil
}

func precompileScalar(node *compiledNode, v any) error {
	switch x := v.(type) {
	case nil:
		node.valKind = scalarKindNull
		return nil
	case bool:
		node.valKind = scalarKindBool
		node.boolVal = x
		return nil
	case string:
		node.valKind = scalarKindString
		node.strVal = x
		return nil
	case json.Number, int, int64, uint64:
		r, err := parseExactDecimal(x)
		if err != nil {
			return err
		}
		node.valKind = scalarKindNumber
		node.ratVal = r
		return nil
	default:
		return fmt.Errorf("expected scalar JSON constant")
	}
}

func compileTarget(raw string, allowRoot bool) (compiledTarget, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return compiledTarget{}, fmt.Errorf("path is required")
	}
	if strings.HasPrefix(p, "$header.") {
		name := strings.TrimSpace(strings.TrimPrefix(p, "$header."))
		if name == "" {
			return compiledTarget{}, fmt.Errorf("empty header name in %q", p)
		}
		return compiledTarget{kind: targetHeader, header: textproto.CanonicalMIMEHeaderKey(name)}, nil
	}
	switch p {
	case "$meta.payload_bytes":
		return compiledTarget{kind: targetMetaPayloadBytes}, nil
	case "$meta.content_type":
		return compiledTarget{kind: targetMetaContentType}, nil
	case "$gcs.size":
		return compiledTarget{kind: targetGCSSize}, nil
	case "$gcs.content_type":
		return compiledTarget{kind: targetGCSContentType}, nil
	case "$gcs.crc32c":
		return compiledTarget{kind: targetGCSCRC32C}, nil
	case "$gcs.md5":
		return compiledTarget{kind: targetGCSMD5}, nil
	case "$gcs.hash":
		return compiledTarget{kind: targetGCSHash}, nil
	}
	cp, err := jsonpath.CompileSingle(p, allowRoot)
	if err != nil {
		return compiledTarget{}, err
	}
	return compiledTarget{kind: targetBody, body: cp}, nil
}

func validateScalarConstant(v any) error {
	switch v.(type) {
	case nil, string, bool:
		return nil
	case json.Number, int, int64, uint64:
		_, err := parseExactDecimal(v)
		return err
	default:
		return fmt.Errorf("expected scalar JSON constant")
	}
}

func scalarString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func parseNonNegInt64(v any) (int64, error) {
	switch x := v.(type) {
	case int:
		if x < 0 {
			return 0, fmt.Errorf("must be non-negative")
		}
		return int64(x), nil
	case int64:
		if x < 0 {
			return 0, fmt.Errorf("must be non-negative")
		}
		return x, nil
	case json.Number:
		n, err := strconv.ParseInt(x.String(), 10, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("must be non-negative integer")
		}
		return n, nil
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("must be non-negative integer")
		}
		return n, nil
	default:
		return 0, fmt.Errorf("expected non-negative integer")
	}
}

// Evaluate executes all enabled rules against input and determines forward vs drop.
func (p *Program) Evaluate(in EvalInput) EvalResult {
	if p == nil {
		return EvalResult{Action: ActionForward}
	}
	var trace []RuleTrace
	if in.Trace {
		trace = make([]RuleTrace, 0, len(p.rules))
	}

	var matchedID, matchedName string
	matchedAny := false

	for _, r := range p.rules {
		if !r.enabled {
			if in.Trace {
				trace = append(trace, RuleTrace{RuleID: r.id, RuleName: r.name, Enabled: false, Matched: false})
			}
			continue
		}
		m := evalNode(r.root, in.Doc, in)
		if in.Trace {
			trace = append(trace, RuleTrace{RuleID: r.id, RuleName: r.name, Enabled: true, Matched: m})
		}
		if m && !matchedAny {
			matchedAny = true
			matchedID = r.id
			matchedName = r.name
			if !in.Trace {
				break
			}
		}
	}

	if p.Mode() == ModeAllowOnly {
		if matchedAny {
			return EvalResult{
				Action:          ActionForward,
				MatchedRuleID:   matchedID,
				MatchedRuleName: matchedName,
				Trace:           trace,
			}
		}
		return EvalResult{
			Action:          ActionDrop,
			MatchedRuleID:   DefaultDenyRuleID,
			MatchedRuleName: DefaultDenyRuleName,
			Trace:           trace,
		}
	}

	// Default: ModeFilterOut
	if matchedAny {
		return EvalResult{
			Action:          ActionDrop,
			MatchedRuleID:   matchedID,
			MatchedRuleName: matchedName,
			Trace:           trace,
		}
	}
	return EvalResult{Action: ActionForward, Trace: trace}
}

func evalNode(n *compiledNode, scope any, in EvalInput) bool {
	if n == nil {
		return false
	}
	if n.isLogic {
		switch n.logicOp {
		case "all":
			for _, ch := range n.children {
				if !evalNode(ch, scope, in) {
					return false
				}
			}
			return true
		case "any":
			for _, ch := range n.children {
				if evalNode(ch, scope, in) {
					return true
				}
			}
			return false
		case "not":
			return !evalNode(n.children[0], scope, in)
		default:
			return false
		}
	}

	val, exists := resolveTarget(n.target, scope, in)

	switch n.op {
	case opExists:
		return exists
	case opMissing:
		return !exists
	case opIsNull:
		return exists && val == nil
	case opNotNull:
		return exists && val != nil
	case opIsEmpty:
		if !exists || val == nil {
			return true
		}
		switch x := val.(type) {
		case string:
			return x == ""
		case []any:
			return len(x) == 0
		case map[string]any:
			return len(x) == 0
		default:
			return false
		}
	case opTypeIs:
		if !exists {
			return false
		}
		return jsonTypeName(val) == n.strLow
	}

	if !exists {
		return false
	}

	switch n.op {
	case opEq:
		return n.eqScalar(val)
	case opNeq:
		return !n.eqScalar(val)
	case opIEq:
		sv, ok := val.(string)
		return ok && strings.ToLower(sv) == n.strLow
	case opIn:
		return n.inSet(val)
	case opNotIn:
		return !n.inSet(val)
	case opPrefix:
		sv, ok := val.(string)
		return ok && strings.HasPrefix(sv, n.strVal)
	case opSuffix:
		sv, ok := val.(string)
		return ok && strings.HasSuffix(sv, n.strVal)
	case opContains:
		switch x := val.(type) {
		case string:
			if n.valKind != scalarKindString || n.strVal == "" {
				return false
			}
			return strings.Contains(x, n.strVal)
		case []any:
			for _, item := range x {
				if n.eqScalar(item) {
					return true
				}
			}
			return false
		default:
			return false
		}
	case opIContains:
		switch x := val.(type) {
		case string:
			return strings.Contains(strings.ToLower(x), n.strLow)
		case []any:
			for _, item := range x {
				if s, ok := item.(string); ok && strings.ToLower(s) == n.strLow {
					return true
				}
			}
			return false
		default:
			return false
		}
	case opRegex:
		sv, ok := val.(string)
		return ok && n.re.MatchString(sv)
	case opGt, opGte, opLt, opLte, opBetween:
		rVal, err := parseExactDecimal(val)
		if err != nil {
			return false
		}
		switch n.op {
		case opGt:
			return rVal.Cmp(n.ratVal) > 0
		case opGte:
			return rVal.Cmp(n.ratVal) >= 0
		case opLt:
			return rVal.Cmp(n.ratVal) < 0
		case opLte:
			return rVal.Cmp(n.ratVal) <= 0
		case opBetween:
			return rVal.Cmp(n.ratMin) >= 0 && rVal.Cmp(n.ratMax) <= 0
		}
		return false
	case opLenEq, opLenGt, opLenGte, opLenLt, opLenLte:
		l, ok := valueLength(val)
		if !ok {
			return false
		}
		switch n.op {
		case opLenEq:
			return l == n.intVal
		case opLenGt:
			return l > n.intVal
		case opLenGte:
			return l >= n.intVal
		case opLenLt:
			return l < n.intVal
		case opLenLte:
			return l <= n.intVal
		}
		return false
	case opArrayAny:
		arr, ok := val.([]any)
		if !ok {
			return false
		}
		for _, elem := range arr {
			if evalNode(n.sub, elem, in) {
				return true
			}
		}
		return false
	case opArrayAll:
		arr, ok := val.([]any)
		if !ok || len(arr) == 0 {
			return false
		}
		for _, elem := range arr {
			if !evalNode(n.sub, elem, in) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func (n *compiledNode) eqScalar(val any) bool {
	switch n.valKind {
	case scalarKindNull:
		return val == nil
	case scalarKindBool:
		bv, ok := val.(bool)
		return ok && bv == n.boolVal
	case scalarKindString:
		sv, ok := val.(string)
		return ok && sv == n.strVal
	case scalarKindNumber:
		switch val.(type) {
		case json.Number, int, int64, uint64:
		default:
			return false
		}
		r, err := parseExactDecimal(val)
		if err != nil {
			return false
		}
		return r.Cmp(n.ratVal) == 0
	default:
		return false
	}
}

func (n *compiledNode) inSet(val any) bool {
	switch x := val.(type) {
	case nil:
		return n.setNull
	case bool:
		if x {
			return n.setBool[1]
		}
		return n.setBool[0]
	case string:
		if n.setStr == nil {
			return false
		}
		_, ok := n.setStr[x]
		return ok
	case json.Number, int, int64, uint64:
		if len(n.setRat) == 0 {
			return false
		}
		r, err := parseExactDecimal(x)
		if err != nil {
			return false
		}
		for _, cand := range n.setRat {
			if r.Cmp(cand) == 0 {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func resolveTarget(t compiledTarget, scope any, in EvalInput) (any, bool) {
	switch t.kind {
	case targetHeader:
		if in.Headers == nil {
			return nil, false
		}
		vals, ok := in.Headers[t.header]
		if !ok || len(vals) == 0 {
			return nil, false
		}
		return strings.Join(vals, ", "), true
	case targetMetaPayloadBytes:
		return json.Number(strconv.FormatInt(in.PayloadBytes, 10)), true
	case targetMetaContentType:
		if in.ContentType == "" {
			return nil, false
		}
		return in.ContentType, true
	case targetGCSSize:
		if in.GCSMeta == nil || in.GCSMeta.Size < 0 {
			return nil, false
		}
		return json.Number(strconv.FormatInt(in.GCSMeta.Size, 10)), true
	case targetGCSContentType:
		if in.GCSMeta == nil || in.GCSMeta.ContentType == "" {
			return nil, false
		}
		return in.GCSMeta.ContentType, true
	case targetGCSCRC32C:
		if in.GCSMeta == nil || in.GCSMeta.CRC32C == "" {
			return nil, false
		}
		return in.GCSMeta.CRC32C, true
	case targetGCSMD5:
		if in.GCSMeta == nil || in.GCSMeta.MD5 == "" {
			return nil, false
		}
		return in.GCSMeta.MD5, true
	case targetGCSHash:
		if in.GCSMeta == nil || in.GCSMeta.Hash == "" {
			return nil, false
		}
		return in.GCSMeta.Hash, true
	default:
		return t.body.Eval(scope)
	}
}

func valueLength(v any) (int64, bool) {
	switch x := v.(type) {
	case string:
		return int64(utf8.RuneCountInString(x)), true
	case []any:
		return int64(len(x)), true
	case map[string]any:
		return int64(len(x)), true
	default:
		return 0, false
	}
}

func jsonTypeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case json.Number, int, int64, uint64:
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return "unknown"
	}
}
