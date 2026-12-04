package history

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strconv"
)

// Values is a series of numbers in which NaN means "no data". In JSON a
// missing value is null, since JSON has no NaN.
type Values []float32

// MarshalJSON writes six significant digits, which is all a float32 can be
// trusted for and keeps a month of data small enough to send to a browser.
func (v Values) MarshalJSON() ([]byte, error) {
	b := make([]byte, 0, len(v)*8+2)
	b = append(b, '[')
	for i, x := range v {
		if i > 0 {
			b = append(b, ',')
		}
		if isNaN(x) || math.IsInf(float64(x), 0) {
			b = append(b, "null"...)
			continue
		}
		b = strconv.AppendFloat(b, float64(x), 'g', 6, 32)
	}
	return append(b, ']'), nil
}

// UnmarshalJSON accepts numbers and nulls.
func (v *Values) UnmarshalJSON(data []byte) error {
	var raw []*float64
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	out := make(Values, len(raw))
	for i, p := range raw {
		switch {
		case p == nil:
			out[i] = nan32
		case math.IsNaN(*p) || math.IsInf(*p, 0) || math.Abs(*p) > math.MaxFloat32:
			return errors.New("value out of range")
		default:
			out[i] = float32(*p)
		}
	}
	*v = out
	return nil
}
