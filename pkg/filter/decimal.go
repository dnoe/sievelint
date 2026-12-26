package filter

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

const (
	maxDecimalLen = 64
	maxDecimalExp = 400
)

var ErrInvalidNumber = errors.New("invalid exact decimal value")

// ParseExactDecimal converts a JSON scalar number (json.Number, string, int, int64, uint64)
// into an exact *big.Rat while bounding length and exponent magnitude to prevent OOM DoS.
func ParseExactDecimal(v any) (*big.Rat, error) {
	return parseExactDecimal(v)
}

func parseExactDecimal(v any) (*big.Rat, error) {
	var raw string
	switch x := v.(type) {
	case json.Number:
		raw = x.String()
	case string:
		raw = strings.TrimSpace(x)
	case int:
		return new(big.Rat).SetInt64(int64(x)), nil
	case int64:
		return new(big.Rat).SetInt64(x), nil
	case uint64:
		var r big.Rat
		r.SetFrac(new(big.Int).SetUint64(x), big.NewInt(1))
		return &r, nil
	default:
		return nil, fmt.Errorf("%w: non-numeric value", ErrInvalidNumber)
	}
	if raw == "" || len(raw) > maxDecimalLen {
		return nil, fmt.Errorf("%w: empty or exceeds %d chars", ErrInvalidNumber, maxDecimalLen)
	}
	if err := validateDecimalSyntaxAndExp(raw); err != nil {
		return nil, err
	}
	r, ok := new(big.Rat).SetString(raw)
	if !ok {
		return nil, fmt.Errorf("%w: malformed number %q", ErrInvalidNumber, raw)
	}
	return r, nil
}

func validateDecimalSyntaxAndExp(raw string) error {
	s := raw
	if s[0] == '+' || s[0] == '-' {
		s = s[1:]
	}
	if s == "" {
		return fmt.Errorf("%w: sign only", ErrInvalidNumber)
	}
	mantissa := s
	if idx := strings.IndexAny(s, "eE"); idx >= 0 {
		mantissa = s[:idx]
		expStr := s[idx+1:]
		if expStr == "" {
			return fmt.Errorf("%w: missing exponent", ErrInvalidNumber)
		}
		expVal, err := strconv.Atoi(expStr)
		if err != nil || expVal > maxDecimalExp || expVal < -maxDecimalExp {
			return fmt.Errorf("%w: exponent out of bounds [-%d, %d]", ErrInvalidNumber, maxDecimalExp, maxDecimalExp)
		}
	}
	if mantissa == "" || mantissa == "." {
		return fmt.Errorf("%w: empty mantissa", ErrInvalidNumber)
	}
	dots := 0
	digits := 0
	for i := 0; i < len(mantissa); i++ {
		ch := mantissa[i]
		switch {
		case ch >= '0' && ch <= '9':
			digits++
		case ch == '.':
			dots++
			if dots > 1 {
				return fmt.Errorf("%w: multiple decimal points", ErrInvalidNumber)
			}
		default:
			return fmt.Errorf("%w: unexpected character %q", ErrInvalidNumber, ch)
		}
	}
	if digits == 0 {
		return fmt.Errorf("%w: no digits in mantissa", ErrInvalidNumber)
	}
	return nil
}

// valuesEqual compares two JSON scalar values without float arithmetic.
// Numbers compare by exact mathematical value (19.99 == 19.990 == 1.999e1).
func valuesEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	switch x := a.(type) {
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case string:
		y, ok := b.(string)
		return ok && x == y
	case json.Number, int, int64, uint64:
		// Only match strings/bools with numbers if b is also numeric; JSON distinguishes "1" and 1.
		switch b.(type) {
		case json.Number, int, int64, uint64:
		default:
			return false
		}
		ra, errA := parseExactDecimal(a)
		rb, errB := parseExactDecimal(b)
		if errA != nil || errB != nil {
			return false
		}
		return ra.Cmp(rb) == 0
	default:
		return false
	}
}
