package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const SchemaVersion = 1

type ReportHeader struct {
	SchemaVersion int             `json:"schema_version"`
	Complete      bool            `json:"complete"`
	Unavailable   UnavailableList `json:"unavailable"`
}

func NewReportHeader(complete bool, unavailable ...Unavailable) ReportHeader {
	return ReportHeader{SchemaVersion: SchemaVersion, Complete: complete, Unavailable: unavailable}
}

type Unavailable struct {
	What   string `json:"what"`
	Reason string `json:"reason"`
	Detail string `json:"detail"`
}

type UnavailableList []Unavailable

// A slice-level marshaler keeps nil lists empty without hiding fields on a report that embeds ReportHeader.
func (u UnavailableList) MarshalJSON() ([]byte, error) {
	if u == nil {
		return []byte("[]"), nil
	}
	return json.Marshal([]Unavailable(u))
}

type Location struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Moderate Severity = "moderate"
	Low      Severity = "low"
	Info     Severity = "info"
)

func ParseSeverity(value string) (Severity, error) {
	s := Severity(value)
	if s.Rank() == 0 {
		return "", fmt.Errorf("unknown severity %q", value)
	}
	return s, nil
}

// Higher ranks mean more severe; zero is reserved for invalid values.
func (s Severity) Rank() int {
	switch s {
	case Critical:
		return 5
	case High:
		return 4
	case Moderate:
		return 3
	case Low:
		return 2
	case Info:
		return 1
	default:
		return 0
	}
}

func (s Severity) MarshalJSON() ([]byte, error) {
	if _, err := ParseSeverity(string(s)); err != nil {
		return nil, err
	}
	return json.Marshal(string(s))
}

func (s *Severity) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	parsed, err := ParseSeverity(value)
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

type SeveritySummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Moderate int `json:"moderate"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Total    int `json:"total"`
}

// Commands render their own human summary; this method only writes JSON reports.
func (o *Output) WriteReport(report any) error {
	if !o.JSON {
		return errors.New("report output requires JSON mode")
	}
	data, err := json.Marshal(report)
	if err != nil {
		return err
	}
	if len(data) == 0 || data[0] != '{' {
		return errors.New("report must be a JSON object")
	}
	fields, err := objectFields(data)
	if err != nil {
		return err
	}
	if err := validateHeader(fields); err != nil {
		return err
	}
	data = append(data, '\n')
	n, err := o.stdout.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

var errHeader = errors.New("report header requires schema_version 1, complete, and a non-null unavailable array of entries with what, reason and detail, and no repeated key")

// Decoding into a struct matches keys without regard to case and lets absent or null fields through,
// so the header is checked against the exact wire keys instead.
func validateHeader(fields map[string]json.RawMessage) error {
	var version int
	var complete bool
	var unavailable []json.RawMessage
	for _, field := range []struct {
		key    string
		target any
	}{{"schema_version", &version}, {"complete", &complete}, {"unavailable", &unavailable}} {
		if err := decodeRequired(fields, field.key, field.target); err != nil {
			return err
		}
	}
	if version != SchemaVersion {
		return errHeader
	}
	for _, raw := range unavailable {
		entry, err := objectFields(raw)
		if err != nil {
			return err
		}
		for _, key := range []string{"what", "reason", "detail"} {
			var text string
			if err := decodeRequired(entry, key, &text); err != nil {
				return err
			}
			if text == "" {
				return errHeader
			}
		}
	}
	return nil
}

func decodeRequired(fields map[string]json.RawMessage, key string, target any) error {
	raw, ok := fields[key]
	if !ok || string(bytes.TrimSpace(raw)) == "null" {
		return errHeader
	}
	if err := json.Unmarshal(raw, target); err != nil {
		return fmt.Errorf("invalid report header: %w", err)
	}
	return nil
}

// objectFields splits one JSON object into its members. Unmarshalling into a map keeps only the last of a
// repeated key, which would let an invalid earlier value reach the writer.
func objectFields(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errHeader
	}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("invalid report header: %w", err)
		}
		key, _ := tok.(string)
		if _, repeated := fields[key]; repeated {
			return nil, errHeader
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, fmt.Errorf("invalid report header: %w", err)
		}
		fields[key] = value
	}
	return fields, nil
}
