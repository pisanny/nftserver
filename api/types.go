package api

import (
	"encoding/json"
	"strconv"
)

type JSONStringOrNumber string

func (p *JSONStringOrNumber) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*p = JSONStringOrNumber(s)
		return nil
	}
	var n float64
	if err := json.Unmarshal(data, &n); err == nil {
		*p = JSONStringOrNumber(strconv.FormatFloat(n, 'f', -1, 64))
		return nil
	}
	return nil
}

func (p *JSONStringOrNumber) String() string {
	return string(*p)
}