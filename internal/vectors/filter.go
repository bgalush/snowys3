package vectors

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// CompiledFilter holds a parameterized SQLite WHERE expression targeting
// metadata_json alongside its bound positional arguments.
type CompiledFilter struct {
	SQL  string
	Args []any
}

type filterOp string

const (
	opEq         filterOp = "$eq"
	opNe         filterOp = "$ne"
	opGt         filterOp = "$gt"
	opGte        filterOp = "$gte"
	opLt         filterOp = "$lt"
	opLte        filterOp = "$lte"
	opIn         filterOp = "$in"
	opNin        filterOp = "$nin"
	opStartsWith filterOp = "$startsWith"
)

type filterValKind uint8

const (
	valString filterValKind = iota + 1
	valNumber
	valBool
	valNull
)

type filterValue struct {
	kind  filterValKind
	str   string
	num   any // int64 or float64
	boolV bool
}

type filterNode interface {
	compile(b *sqlBuilder)
}

type logicalNode struct {
	joiner   string // " AND " or " OR "
	children []filterNode
}

func (n *logicalNode) compile(b *sqlBuilder) {
	if len(n.children) == 1 {
		n.children[0].compile(b)
		return
	}
	b.write("(")
	for i, child := range n.children {
		if i > 0 {
			b.write(n.joiner)
		}
		child.compile(b)
	}
	b.write(")")
}

type predicateNode struct {
	path   string
	op     filterOp
	value  filterValue
	values []filterValue
}

func (n *predicateNode) compile(b *sqlBuilder) {
	switch n.op {
	case opEq:
		compileEq(b, n.path, n.value)
	case opNe:
		b.write("(NOT COALESCE(")
		compileEq(b, n.path, n.value)
		b.write(", 0))")
	case opGt:
		compileOrdered(b, n.path, ">", n.value)
	case opGte:
		compileOrdered(b, n.path, ">=", n.value)
	case opLt:
		compileOrdered(b, n.path, "<", n.value)
	case opLte:
		compileOrdered(b, n.path, "<=", n.value)
	case opIn:
		compileIn(b, n.path, n.values)
	case opNin:
		if len(n.values) == 0 {
			b.write("(1 = 1)")
			return
		}
		b.write("(NOT COALESCE(")
		compileIn(b, n.path, n.values)
		b.write(", 0))")
	case opStartsWith:
		b.write("(json_type(metadata_json, ?) = 'text' AND substr(json_extract(metadata_json, ?), 1, length(?)) = ?)")
		b.addArgs(n.path, n.path, n.value.str, n.value.str)
	}
}

func compileEq(b *sqlBuilder, path string, v filterValue) {
	switch v.kind {
	case valString:
		b.write("(json_type(metadata_json, ?) = 'text' AND json_extract(metadata_json, ?) = ?)")
		b.addArgs(path, path, v.str)
	case valNumber:
		b.write("(json_type(metadata_json, ?) IN ('integer', 'real') AND json_extract(metadata_json, ?) = ?)")
		b.addArgs(path, path, v.num)
	case valBool:
		if v.boolV {
			b.write("(json_type(metadata_json, ?) = 'true')")
		} else {
			b.write("(json_type(metadata_json, ?) = 'false')")
		}
		b.addArgs(path)
	case valNull:
		b.write("(json_type(metadata_json, ?) = 'null')")
		b.addArgs(path)
	}
}

func compileOrdered(b *sqlBuilder, path, sqlOp string, v filterValue) {
	switch v.kind {
	case valNumber:
		b.write("(json_type(metadata_json, ?) IN ('integer', 'real') AND json_extract(metadata_json, ?) ")
		b.write(sqlOp)
		b.write(" ?)")
		b.addArgs(path, path, v.num)
	case valString:
		b.write("(json_type(metadata_json, ?) = 'text' AND json_extract(metadata_json, ?) ")
		b.write(sqlOp)
		b.write(" ?)")
		b.addArgs(path, path, v.str)
	case valBool, valNull:
		// Unreachable: validated during parsing.
		b.write("(0 = 1)")
	}
}

func compileIn(b *sqlBuilder, path string, values []filterValue) {
	if len(values) == 0 {
		b.write("(0 = 1)")
		return
	}

	var stringsList []any
	var numbersList []any
	var hasTrue, hasFalse, hasNull bool

	for _, v := range values {
		switch v.kind {
		case valString:
			stringsList = append(stringsList, v.str)
		case valNumber:
			numbersList = append(numbersList, v.num)
		case valBool:
			if v.boolV {
				hasTrue = true
			} else {
				hasFalse = true
			}
		case valNull:
			hasNull = true
		}
	}

	parts := 0
	b.write("(")
	if len(stringsList) > 0 {
		writeTypeInClause(b, path, "json_type(metadata_json, ?) = 'text'", stringsList, &parts)
	}
	if len(numbersList) > 0 {
		writeTypeInClause(b, path, "json_type(metadata_json, ?) IN ('integer', 'real')", numbersList, &parts)
	}
	if hasTrue {
		writeBoolOrNullClause(b, path, "'true'", &parts)
	}
	if hasFalse {
		writeBoolOrNullClause(b, path, "'false'", &parts)
	}
	if hasNull {
		writeBoolOrNullClause(b, path, "'null'", &parts)
	}
	b.write(")")
}

func writeTypeInClause(b *sqlBuilder, path, typeCond string, vals []any, parts *int) {
	if *parts > 0 {
		b.write(" OR ")
	}
	*parts++
	b.write("(")
	b.write(typeCond)
	b.write(" AND json_extract(metadata_json, ?) IN (")
	b.addArgs(path, path)
	for i, val := range vals {
		if i > 0 {
			b.write(", ")
		}
		b.write("?")
		b.addArgs(val)
	}
	b.write("))")
}

func writeBoolOrNullClause(b *sqlBuilder, path, jsonTypeLiteral string, parts *int) {
	if *parts > 0 {
		b.write(" OR ")
	}
	*parts++
	b.write("(json_type(metadata_json, ?) = ")
	b.write(jsonTypeLiteral)
	b.write(")")
	b.addArgs(path)
}

type sqlBuilder struct {
	sb   strings.Builder
	args []any
}

func (b *sqlBuilder) write(s string) {
	b.sb.WriteString(s)
}

func (b *sqlBuilder) addArgs(args ...any) {
	b.args = append(b.args, args...)
}

type filterParser struct {
	nonFilterable map[string]struct{}
	predicates    int
}

// CompileFilter parses and validates an AWS S3 Vectors-aligned JSON metadata filter
// and compiles it to a strictly typed, fully parameterized SQLite WHERE expression.
func CompileFilter(raw json.RawMessage, nonFilterableKeys []string) (*CompiledFilter, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, newValidationError("filter", "The filter must not be empty.")
	}
	if !utf8.Valid(trimmed) {
		return nil, newValidationError("filter", "The filter must be valid UTF-8 JSON.")
	}
	if trimmed[0] != '{' {
		return nil, newValidationError("filter", "The filter must be a JSON object.")
	}

	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return nil, newValidationError("filter", "The filter must be a valid JSON object.")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, newValidationError("filter", "The filter contains trailing JSON data.")
	}

	nf := make(map[string]struct{}, len(nonFilterableKeys))
	for _, k := range nonFilterableKeys {
		nf[k] = struct{}{}
	}

	p := &filterParser{nonFilterable: nf}
	node, err := p.parseObject(root, 1)
	if err != nil {
		return nil, err
	}

	var b sqlBuilder
	node.compile(&b)
	return &CompiledFilter{
		SQL:  b.sb.String(),
		Args: b.args,
	}, nil
}

func (p *filterParser) parseObject(obj map[string]any, depth int) (filterNode, error) {
	if depth > MaxFilterDepth {
		return nil, newValidationError("filter", fmt.Sprintf("The filter exceeds maximum nesting depth of %d.", MaxFilterDepth))
	}
	if len(obj) == 0 {
		return nil, newValidationError("filter", "Filter objects must not be empty.")
	}

	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	children := make([]filterNode, 0, len(keys))
	for _, k := range keys {
		child, err := p.parseObjectEntry(k, obj[k], depth)
		if err != nil {
			return nil, err
		}
		children = append(children, child)
	}

	if len(children) == 1 {
		return children[0], nil
	}
	return &logicalNode{joiner: " AND ", children: children}, nil
}

func (p *filterParser) parseObjectEntry(key string, val any, depth int) (filterNode, error) {
	switch key {
	case "$and":
		return p.parseLogicalArray(" AND ", "$and", val, depth)
	case "$or":
		return p.parseLogicalArray(" OR ", "$or", val, depth)
	}
	if strings.HasPrefix(key, "$") {
		return nil, newValidationError("filter", fmt.Sprintf("Unknown filter operator %q.", key))
	}
	if err := p.validateFieldKey(key); err != nil {
		return nil, err
	}

	path, err := formatSQLiteJSONPath(key)
	if err != nil {
		return nil, err
	}

	if opMap, ok := val.(map[string]any); ok {
		return p.parseFieldOperatorMap(path, opMap)
	}

	fv, err := parseScalarValue(val)
	if err != nil {
		return nil, newValidationError("filter", fmt.Sprintf("Invalid filter value for key %q: %s", key, err.Error()))
	}
	if err := p.countPredicate(); err != nil {
		return nil, err
	}
	return &predicateNode{path: path, op: opEq, value: fv}, nil
}

func (p *filterParser) parseLogicalArray(joiner, opName string, val any, depth int) (filterNode, error) {
	arr, ok := val.([]any)
	if !ok {
		return nil, newValidationError("filter", fmt.Sprintf("Operator %s requires a JSON array.", opName))
	}
	if len(arr) == 0 {
		return nil, newValidationError("filter", fmt.Sprintf("Operator %s must not be empty.", opName))
	}

	children := make([]filterNode, 0, len(arr))
	for i, elem := range arr {
		subObj, ok := elem.(map[string]any)
		if !ok {
			return nil, newValidationError("filter", fmt.Sprintf("Operator %s[%d] must be a JSON object.", opName, i))
		}
		child, err := p.parseObject(subObj, depth+1)
		if err != nil {
			return nil, err
		}
		children = append(children, child)
	}

	return &logicalNode{joiner: joiner, children: children}, nil
}

func (p *filterParser) parseFieldOperatorMap(path string, opMap map[string]any) (filterNode, error) {
	if len(opMap) == 0 {
		return nil, newValidationError("filter", "Field operator object must not be empty.")
	}

	ops := make([]string, 0, len(opMap))
	for op := range opMap {
		ops = append(ops, op)
	}
	sort.Strings(ops)

	children := make([]filterNode, 0, len(ops))
	for _, rawOp := range ops {
		pred, err := p.parseFieldOperator(path, rawOp, opMap[rawOp])
		if err != nil {
			return nil, err
		}
		children = append(children, pred)
	}

	if len(children) == 1 {
		return children[0], nil
	}
	return &logicalNode{joiner: " AND ", children: children}, nil
}

func (p *filterParser) parseFieldOperator(path, rawOp string, rawVal any) (filterNode, error) {
	if err := p.countPredicate(); err != nil {
		return nil, err
	}

	switch filterOp(rawOp) {
	case opEq, opNe:
		fv, err := parseScalarValue(rawVal)
		if err != nil {
			return nil, newValidationError("filter", fmt.Sprintf("Operator %s requires a scalar value: %s", rawOp, err.Error()))
		}
		return &predicateNode{path: path, op: filterOp(rawOp), value: fv}, nil

	case opGt, opGte, opLt, opLte:
		fv, err := parseOrderedValue(rawVal)
		if err != nil {
			return nil, newValidationError("filter", fmt.Sprintf("Operator %s requires a finite number or string value.", rawOp))
		}
		return &predicateNode{path: path, op: filterOp(rawOp), value: fv}, nil

	case opIn, opNin:
		values, err := parseArrayValues(rawOp, rawVal)
		if err != nil {
			return nil, err
		}
		return &predicateNode{path: path, op: filterOp(rawOp), values: values}, nil

	case opStartsWith:
		s, ok := rawVal.(string)
		if !ok {
			return nil, newValidationError("filter", "Operator $startsWith requires a string value.")
		}
		return &predicateNode{path: path, op: opStartsWith, value: filterValue{kind: valString, str: s}}, nil

	default:
		return nil, newValidationError("filter", fmt.Sprintf("Unknown filter operator %q.", rawOp))
	}
}

func (p *filterParser) validateFieldKey(key string) error {
	if key == "" {
		return newValidationError("filter", "Metadata filter key must not be empty.")
	}
	if len(key) > MaxKeyBytes {
		return newValidationError("filter", fmt.Sprintf("Metadata filter key exceeds maximum length of %d bytes.", MaxKeyBytes))
	}
	if !utf8.ValidString(key) || strings.IndexByte(key, 0) >= 0 {
		return newValidationError("filter", "Metadata filter key must be valid UTF-8 without NUL bytes.")
	}
	if _, blocked := p.nonFilterable[key]; blocked {
		return newValidationError("filter", fmt.Sprintf("Metadata key %q is non-filterable on this index.", key))
	}
	return nil
}

func (p *filterParser) countPredicate() error {
	p.predicates++
	if p.predicates > MaxFilterPredicates {
		return newValidationError("filter", fmt.Sprintf("The filter exceeds maximum of %d predicates.", MaxFilterPredicates))
	}
	return nil
}

func parseScalarValue(v any) (filterValue, error) {
	switch val := v.(type) {
	case string:
		return filterValue{kind: valString, str: val}, nil
	case bool:
		return filterValue{kind: valBool, boolV: val}, nil
	case nil:
		return filterValue{kind: valNull}, nil
	case json.Number:
		num, err := parseJSONNumber(val)
		if err != nil {
			return filterValue{}, err
		}
		return filterValue{kind: valNumber, num: num}, nil
	default:
		return filterValue{}, errors.New("expected string, number, boolean, or null")
	}
}

func parseOrderedValue(v any) (filterValue, error) {
	switch val := v.(type) {
	case string:
		return filterValue{kind: valString, str: val}, nil
	case json.Number:
		num, err := parseJSONNumber(val)
		if err != nil {
			return filterValue{}, err
		}
		return filterValue{kind: valNumber, num: num}, nil
	default:
		return filterValue{}, errors.New("expected number or string")
	}
}

func parseArrayValues(opName string, rawVal any) ([]filterValue, error) {
	arr, ok := rawVal.([]any)
	if !ok {
		return nil, newValidationError("filter", fmt.Sprintf("Operator %s requires a JSON array.", opName))
	}
	if len(arr) > MaxFilterPredicates {
		return nil, newValidationError("filter", fmt.Sprintf("Operator %s supports at most %d items.", opName, MaxFilterPredicates))
	}
	values := make([]filterValue, 0, len(arr))
	for i, elem := range arr {
		fv, err := parseScalarValue(elem)
		if err != nil {
			return nil, newValidationError("filter", fmt.Sprintf("Operator %s[%d]: %s", opName, i, err.Error()))
		}
		values = append(values, fv)
	}
	return values, nil
}

func parseJSONNumber(n json.Number) (any, error) {
	s := n.String()
	if !strings.ContainsAny(s, ".eE") {
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return iv, nil
		}
	}
	fv, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) {
		return nil, errors.New("number must be finite")
	}
	return fv, nil
}

// formatSQLiteJSONPath builds a bound SQLite JSON path expression ($."<key>")
// using JSON string escaping without HTML escaping. The returned string is
// always passed as a bound '?' SQL parameter, never concatenated into SQL.
func formatSQLiteJSONPath(key string) (string, error) {
	var buf bytes.Buffer
	buf.WriteString("$.")
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(key); err != nil {
		return "", newValidationError("filter", "Metadata filter key could not be encoded as a JSON path.")
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}
