package output

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"testing"
)

func strictDecode(t *testing.T, data []byte, target any) {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		t.Fatalf("decode shared shape %s: %v", data, err)
	}
}

func TestSchemaExamples(t *testing.T) {
	doc, err := os.ReadFile("../../docs/schema.md")
	if err != nil {
		t.Fatal(err)
	}
	examples := regexp.MustCompile("(?s)```json\\n(.*?)\\n```").FindAllSubmatch(doc, -1)
	if len(examples) != 4 {
		t.Fatalf("want four command examples, got %d", len(examples))
	}
	for _, example := range regexp.MustCompile("`(\\{[^`\\n]*\\})`").FindAllSubmatch(doc, -1) {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(example[1], &fields); err != nil {
			t.Fatalf("invalid inline JSON example: %s: %v", example[1], err)
		}
		if _, ok := fields["help"]; ok {
			strictDecode(t, example[1], new(struct {
				Help string `json:"help"`
			}))
		} else if _, ok := fields["version"]; ok {
			strictDecode(t, example[1], new(struct {
				Version string `json:"version"`
				Commit  string `json:"commit,omitempty"`
				Date    string `json:"date,omitempty"`
			}))
		} else {
			strictDecode(t, example[1], new(Error))
		}
	}
	for i, example := range examples {
		t.Run([]string{"detect", "deps", "lint", "audit"}[i], func(t *testing.T) {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(example[1], &fields); err != nil {
				t.Fatal(err)
			}
			headerFields := make(map[string]json.RawMessage)
			for _, name := range []string{"schema_version", "complete", "unavailable"} {
				value, ok := fields[name]
				if !ok || bytes.Equal(value, []byte("null")) {
					t.Fatalf("missing required non-null field %s", name)
				}
				headerFields[name] = value
			}
			headerJSON, err := json.Marshal(headerFields)
			if err != nil {
				t.Fatal(err)
			}
			var header ReportHeader
			strictDecode(t, headerJSON, &header)
			if header.SchemaVersion != SchemaVersion || header.Complete != (len(header.Unavailable) == 0) {
				t.Fatalf("inconsistent header: %+v", header)
			}
			checkSharedShapes(t, example[1])
			if i >= 2 {
				var summary SeveritySummary
				if i == 2 {
					var lintFields map[string]json.RawMessage
					if err := json.Unmarshal(fields["summary"], &lintFields); err != nil {
						t.Fatal(err)
					}
					for _, name := range []string{"critical", "high", "moderate", "low", "info", "total", "suppressed", "skipped"} {
						if value, ok := lintFields[name]; !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
							t.Fatalf("missing required non-null lint summary field %s", name)
						}
					}
					var lintSummary struct {
						SeveritySummary
						Suppressed int `json:"suppressed"`
						Skipped    int `json:"skipped"`
					}
					strictDecode(t, fields["summary"], &lintSummary)
					summary = lintSummary.SeveritySummary
				} else {
					strictDecode(t, fields["summary"], &summary)
				}
				var findings []json.RawMessage
				if err := json.Unmarshal(fields["findings"], &findings); err != nil {
					t.Fatal(err)
				}
				if summary.Total != len(findings) || summary.Total != summary.Critical+summary.High+summary.Moderate+summary.Low+summary.Info {
					t.Fatalf("inconsistent summary: %+v", summary)
				}
			}
		})
	}
}

func checkSharedShapes(t *testing.T, data json.RawMessage) {
	t.Helper()
	var list []json.RawMessage
	if json.Unmarshal(data, &list) == nil {
		for _, child := range list {
			checkSharedShapes(t, child)
		}
		return
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return
	}
	if severity, ok := fields["severity"]; ok {
		var value Severity
		strictDecode(t, severity, &value)
	}
	if locations, ok := fields["locations"]; ok {
		var values []Location
		strictDecode(t, locations, &values)
		for _, location := range values {
			checkLocation(t, location)
		}
	}
	if _, ok := fields["file"]; ok {
		locationJSON, err := json.Marshal(map[string]json.RawMessage{"file": fields["file"], "line": fields["line"]})
		if err != nil {
			t.Fatal(err)
		}
		var location Location
		strictDecode(t, locationJSON, &location)
		checkLocation(t, location)
	}
	for _, child := range fields {
		checkSharedShapes(t, child)
	}
}

func checkLocation(t *testing.T, location Location) {
	t.Helper()
	if location.File == "" || location.Line < 1 || bytes.ContainsRune([]byte(location.File), '\\') {
		t.Fatalf("invalid location: %+v", location)
	}
}
