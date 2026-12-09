package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func roundTrip[T any](t *testing.T, value T, want string) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil || string(data) != want {
		t.Fatalf("marshal = %s, %v; want %s", data, err, want)
	}
	var decoded T
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&decoded); err != nil || !reflect.DeepEqual(value, decoded) {
		t.Fatalf("round trip = %#v, %v; want %#v", decoded, err, value)
	}
}

func TestSharedTypesRoundTrip(t *testing.T) {
	u := Unavailable{What: "scan", Reason: "scanner_missing", Detail: "Install Trivy"}
	t.Run("unavailable", func(t *testing.T) {
		roundTrip(t, u, `{"what":"scan","reason":"scanner_missing","detail":"Install Trivy"}`)
	})
	t.Run("unavailable_list", func(t *testing.T) {
		roundTrip(t, UnavailableList{u}, `[{"what":"scan","reason":"scanner_missing","detail":"Install Trivy"}]`)
	})
	t.Run("header", func(t *testing.T) {
		roundTrip(t, NewReportHeader(false, u), `{"schema_version":1,"complete":false,"unavailable":[{"what":"scan","reason":"scanner_missing","detail":"Install Trivy"}]}`)
	})
	t.Run("location", func(t *testing.T) {
		roundTrip(t, Location{File: "build/Dockerfile", Line: 3}, `{"file":"build/Dockerfile","line":3}`)
	})
	t.Run("summary", func(t *testing.T) {
		roundTrip(t, SeveritySummary{Critical: 1, High: 2, Moderate: 3, Low: 4, Info: 5, Total: 15}, `{"critical":1,"high":2,"moderate":3,"low":4,"info":5,"total":15}`)
	})
}

func TestEmptyHeader(t *testing.T) {
	for _, header := range []ReportHeader{{}, NewReportHeader(true), {SchemaVersion: SchemaVersion, Unavailable: UnavailableList{}}} {
		data, err := json.Marshal(header)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		if len(fields) != 3 || string(fields["unavailable"]) != "[]" || string(fields["complete"]) != strconv.FormatBool(header.Complete) {
			t.Fatalf("unexpected header: %s", data)
		}
	}
}

func TestSeverity(t *testing.T) {
	for _, tc := range []struct {
		value Severity
		name  string
		rank  int
	}{
		{Critical, "critical", 5},
		{High, "high", 4},
		{Moderate, "moderate", 3},
		{Low, "low", 2},
		{Info, "info", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseSeverity(tc.name)
			if err != nil || parsed != tc.value || tc.value.Rank() != tc.rank {
				t.Fatalf("parse=%q err=%v rank=%d", parsed, err, tc.value.Rank())
			}
			roundTrip(t, tc.value, `"`+tc.name+`"`)
		})
	}
}

func TestInvalidSeverity(t *testing.T) {
	for _, value := range []string{"medium", "HIGH", "", "unknown"} {
		if _, err := ParseSeverity(value); err == nil || Severity(value).Rank() != 0 {
			t.Errorf("accepted invalid severity %q", value)
		}
		if _, err := json.Marshal(Severity(value)); err == nil {
			t.Errorf("marshaled invalid severity %q", value)
		}
	}
	for _, data := range []string{`"medium"`, `"HIGH"`, `""`, `null`, `42`, `{}`, `true`} {
		severity := Low
		if err := json.Unmarshal([]byte(data), &severity); err == nil || severity != Low {
			t.Errorf("decode %s = %q, %v; want unchanged low and error", data, severity, err)
		}
	}
}

type testReport struct {
	ReportHeader
	Findings []string `json:"findings"`
}

func TestWriteReport(t *testing.T) {
	var stdout, stderr bytes.Buffer
	out := New(&stdout, &stderr)
	out.JSON = true
	report := testReport{ReportHeader: NewReportHeader(true), Findings: []string{"one"}}
	if err := out.WriteReport(report); err != nil {
		t.Fatal(err)
	}
	want := "{\"schema_version\":1,\"complete\":true,\"unavailable\":[],\"findings\":[\"one\"]}\n"
	if stdout.String() != want || stderr.Len() != 0 {
		t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	d := json.NewDecoder(&stdout)
	var decoded testReport
	if err := d.Decode(&decoded); err != nil || !reflect.DeepEqual(report.Findings, decoded.Findings) {
		t.Fatalf("report=%+v err=%v", decoded, err)
	}
	if err := d.Decode(new(any)); err != io.EOF {
		t.Fatalf("trailing document: %v", err)
	}
}

type brokenWriter struct{ short bool }

func (w brokenWriter) Write([]byte) (int, error) {
	if w.short {
		return 0, nil
	}
	return 0, errors.New("write failed")
}

func TestWriteReportFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		json   bool
		value  any
		writer io.Writer
		want   string
	}{
		{"plain", false, NewReportHeader(true), nil, "requires JSON mode"},
		{"encoding", true, make(chan int), nil, "unsupported type"},
		{"scalar", true, "report", nil, "must be a JSON object"},
		{"null", true, nil, nil, "must be a JSON object"},
		{"array", true, []int{}, nil, "must be a JSON object"},
		{"missing_header", true, struct{}{}, nil, "report header requires"},
		{"zero_header", true, testReport{}, nil, "report header requires"},
		{"missing_complete", true, map[string]any{"schema_version": 1, "unavailable": []Unavailable{}}, nil, "report header requires"},
		{"null_unavailable", true, map[string]any{"schema_version": 1, "complete": true, "unavailable": nil}, nil, "report header requires"},
		{"invalid_complete", true, map[string]any{"schema_version": 1, "complete": "true", "unavailable": []Unavailable{}}, nil, "invalid report header"},
		{"invalid_unavailable", true, map[string]any{"schema_version": 1, "complete": false, "unavailable": "unknown"}, nil, "invalid report header"},
		{"key_case", true, map[string]any{"schema_version": 1, "Complete": true, "unavailable": []Unavailable{}}, nil, "report header requires"},
		{"null_entry", true, map[string]any{"schema_version": 1, "complete": false, "unavailable": []any{nil}}, nil, "report header requires"},
		{"partial_entry", true, map[string]any{"schema_version": 1, "complete": false, "unavailable": []any{map[string]any{"what": "scan"}}}, nil, "report header requires"},
		{"entry_key_case", true, map[string]any{"schema_version": 1, "complete": false, "unavailable": []any{map[string]any{"What": "scan", "reason": "r", "detail": "d"}}}, nil, "report header requires"},
		{"null_entry_field", true, map[string]any{"schema_version": 1, "complete": false, "unavailable": []any{map[string]any{"what": "scan", "reason": nil, "detail": "d"}}}, nil, "report header requires"},
		{"empty_entry_field", true, NewReportHeader(false, Unavailable{What: "scan", Reason: "", Detail: "d"}), nil, "report header requires"},
		{"invalid_entry_field", true, map[string]any{"schema_version": 1, "complete": false, "unavailable": []any{map[string]any{"what": "scan", "reason": 7, "detail": "d"}}}, nil, "invalid report header"},
		{"wrong_version", true, map[string]any{"schema_version": 2, "complete": true, "unavailable": []Unavailable{}}, nil, "report header requires"},
		{"repeated_key", true, json.RawMessage(`{"schema_version":1,"complete":"yes","complete":true,"unavailable":[]}`), nil, "report header requires"},
		{"repeated_entry_key", true, json.RawMessage(`{"schema_version":1,"complete":false,"unavailable":[{"what":"scan","reason":7,"reason":"r","detail":"d"}]}`), nil, "report header requires"},
		{"scalar_entry", true, json.RawMessage(`{"schema_version":1,"complete":false,"unavailable":[7]}`), nil, "report header requires"},
		{"write", true, NewReportHeader(true), brokenWriter{}, "write failed"},
		{"short_write", true, NewReportHeader(true), brokenWriter{short: true}, "short write"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			writer := tc.writer
			if writer == nil {
				writer = &stdout
			}
			out := New(writer, &stderr)
			out.JSON = tc.json
			err := out.WriteReport(tc.value)
			if err == nil || !strings.Contains(err.Error(), tc.want) || stdout.Len() != 0 || stderr.Len() != 0 {
				t.Fatalf("err=%v stdout=%q stderr=%q", err, stdout.String(), stderr.String())
			}
		})
	}
}

func TestReportBeforeFailure(t *testing.T) {
	var stdout, stderr bytes.Buffer
	out := New(&stdout, &stderr)
	out.JSON = true
	if err := out.WriteReport(NewReportHeader(false, Unavailable{What: "scan", Reason: "scanner_missing", Detail: "Install Trivy"})); err != nil {
		t.Fatal(err)
	}
	if status := out.Finish(errors.New("nothing measured"), false, ""); status != 1 {
		t.Fatalf("status=%d", status)
	}
	if !json.Valid(stdout.Bytes()) || stderr.String() != "{\"code\":\"command_failed\",\"message\":\"nothing measured\"}\n" {
		t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}
