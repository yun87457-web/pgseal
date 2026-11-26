package diff

import (
	"strconv"
	"strings"
)

// Change classifies a column type transition on the Postgres type lattice.
type Change int

const (
	// ChangeNone means the two types are equivalent after normalization.
	ChangeNone Change = iota
	// ChangeWidenSafe is a lossless widening that is invisible to clients
	// (varchar(n)->varchar(m>n), varchar->text, numeric(p,s)->numeric(p+k,s), float4->float8).
	ChangeWidenSafe
	// ChangeWidenInt is a lossless widening that can still break clients with
	// fixed-width decoders (int2->int4->int8->numeric).
	ChangeWidenInt
	// ChangeTZ is a timestamp<->timestamptz (or time<->timetz) flip.
	ChangeTZ
	// ChangeNarrow is a potentially lossy narrowing.
	ChangeNarrow
	// ChangeIncompat is a change between unrelated types.
	ChangeIncompat
)

type parsedType struct {
	base string
	args []int
	dims int
	raw  string
}

var baseAliases = map[string]string{
	"smallint": "int2", "int2": "int2", "smallserial": "int2", "serial2": "int2",
	"integer": "int4", "int": "int4", "int4": "int4", "serial": "int4", "serial4": "int4",
	"bigint": "int8", "int8": "int8", "bigserial": "int8", "serial8": "int8",
	"numeric": "numeric", "decimal": "numeric",
	"real": "float4", "float4": "float4",
	"double precision": "float8", "float8": "float8", "float": "float8",
	"character varying": "varchar", "varchar": "varchar",
	"character": "char", "char": "char", "bpchar": "char",
	"text":                        "text",
	"timestamp without time zone": "timestamp", "timestamp": "timestamp",
	"timestamp with time zone": "timestamptz", "timestamptz": "timestamptz",
	"time without time zone": "time", "time": "time",
	"time with time zone": "timetz", "timetz": "timetz",
	"boolean": "bool", "bool": "bool",
}

func parseType(s string) parsedType {
	raw := strings.ToLower(strings.TrimSpace(s))
	p := parsedType{raw: raw}
	t := raw
	for strings.HasSuffix(t, "[]") {
		p.dims++
		t = strings.TrimSpace(strings.TrimSuffix(t, "[]"))
	}
	// Strip a trailing "[n]" style array bound as well.
	for strings.HasSuffix(t, "]") {
		i := strings.LastIndex(t, "[")
		if i < 0 {
			break
		}
		p.dims++
		t = strings.TrimSpace(t[:i])
	}
	if i := strings.Index(t, "("); i >= 0 {
		if j := strings.Index(t[i:], ")"); j > 0 {
			inner := t[i+1 : i+j]
			for _, part := range strings.Split(inner, ",") {
				n, err := strconv.Atoi(strings.TrimSpace(part))
				if err != nil {
					n = -1
				}
				p.args = append(p.args, n)
			}
			t = strings.TrimSpace(t[:i] + " " + t[i+j+1:])
		}
	}
	t = strings.Join(strings.Fields(t), " ")
	t = strings.ReplaceAll(t, "\"", "")
	t = strings.TrimPrefix(t, "public.")
	if b, ok := baseAliases[t]; ok {
		t = b
	}
	p.base = t
	return p
}

func (p parsedType) equal(o parsedType) bool {
	if p.base != o.base || p.dims != o.dims || len(p.args) != len(o.args) {
		return false
	}
	for i := range p.args {
		if p.args[i] != o.args[i] {
			return false
		}
	}
	return true
}

func intRank(base string) int {
	switch base {
	case "int2":
		return 1
	case "int4":
		return 2
	case "int8":
		return 3
	}
	return 0
}

// intDigits is the number of decimal integer digits an integer type can hold.
func intDigits(base string) int {
	switch base {
	case "int2":
		return 5
	case "int4":
		return 10
	case "int8":
		return 19
	}
	return 0
}

// numericShape returns (integerDigits, scale, bounded).
func numericShape(p parsedType) (int, int, bool) {
	if len(p.args) == 0 || p.args[0] < 0 {
		return 0, 0, false
	}
	prec := p.args[0]
	scale := 0
	if len(p.args) > 1 && p.args[1] > 0 {
		scale = p.args[1]
	}
	return prec - scale, scale, true
}

func timePrecision(p parsedType) int {
	if len(p.args) > 0 && p.args[0] >= 0 {
		return p.args[0]
	}
	return 6
}

// varLen returns the declared length, or -1 when unbounded.
func varLen(p parsedType) int {
	if p.base == "text" {
		return -1
	}
	if len(p.args) > 0 && p.args[0] > 0 {
		return p.args[0]
	}
	if p.base == "char" {
		return 1
	}
	return -1
}

// ClassifyTypeChange classifies a before->after column type transition and
// returns a short human-readable note describing the verdict.
func ClassifyTypeChange(before, after string) (Change, string) {
	b, a := parseType(before), parseType(after)
	if b.equal(a) {
		return ChangeNone, ""
	}
	if b.dims != a.dims {
		return ChangeIncompat, "array dimensionality changed"
	}
	bi, ai := intRank(b.base), intRank(a.base)
	switch {
	case bi > 0 && ai > 0:
		if ai > bi {
			return ChangeWidenInt, "integer widening: fixed-width client decoders may overflow"
		}
		return ChangeNarrow, "integer narrowing: values may overflow"
	case bi > 0 && a.base == "numeric":
		id, _, bounded := numericShape(a)
		if !bounded || id >= intDigits(b.base) {
			return ChangeWidenInt, "integer to numeric widening: clients now receive decimals"
		}
		return ChangeNarrow, "numeric integer-digit capacity is smaller than the source integer type"
	case b.base == "numeric" && ai > 0:
		return ChangeNarrow, "numeric to integer narrowing: fractional digits lost"
	case b.base == "numeric" && a.base == "numeric":
		bid, bs, bb := numericShape(b)
		aid, as, ab := numericShape(a)
		switch {
		case !ab:
			return ChangeWidenSafe, "numeric precision unbounded"
		case !bb:
			return ChangeNarrow, "numeric bounded from unbounded"
		case aid < bid:
			return ChangeNarrow, "numeric integer-digit capacity reduced"
		case as < bs:
			return ChangeNarrow, "numeric scale reduced: fractional digits lost"
		default:
			return ChangeWidenSafe, "numeric precision widened"
		}
	case b.base == "float4" && a.base == "float8":
		return ChangeWidenSafe, "float4 to float8 widening"
	case b.base == "float8" && a.base == "float4":
		return ChangeNarrow, "float8 to float4 narrowing: precision lost"
	case (b.base == "timestamp" && a.base == "timestamptz") || (b.base == "timestamptz" && a.base == "timestamp") ||
		(b.base == "time" && a.base == "timetz") || (b.base == "timetz" && a.base == "time"):
		return ChangeTZ, "time zone semantics changed"
	case b.base == a.base && (b.base == "timestamp" || b.base == "timestamptz" || b.base == "time" || b.base == "timetz"):
		if timePrecision(a) >= timePrecision(b) {
			return ChangeWidenSafe, "time precision widened"
		}
		return ChangeNarrow, "time precision reduced"
	case isText(b.base) && isText(a.base):
		return classifyText(b, a)
	}
	return ChangeIncompat, "unrelated type change"
}

func isText(base string) bool {
	return base == "varchar" || base == "text" || base == "char"
}

func classifyText(b, a parsedType) (Change, string) {
	bl, al := varLen(b), varLen(a)
	if b.base == "char" && a.base == "char" {
		if al >= bl {
			return ChangeWidenSafe, "char length widened"
		}
		return ChangeNarrow, "char length reduced"
	}
	if a.base == "char" {
		return ChangeNarrow, "variable-length text to fixed-width char: padding semantics change"
	}
	// b is varchar/text/char, a is varchar/text.
	if al == -1 {
		return ChangeWidenSafe, "text length limit removed"
	}
	if bl == -1 {
		return ChangeNarrow, "text length limit introduced"
	}
	if al >= bl {
		return ChangeWidenSafe, "text length limit widened"
	}
	return ChangeNarrow, "text length limit reduced"
}
