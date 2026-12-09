package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

func TestPrintable(t *testing.T) {
	bs := string(rune(92))
	for _, tc := range []struct{ input, want string }{
		{"app/Dockerfile", "app/Dockerfile"},
		{"na" + string(rune(0xef)) + "ve/" + string(rune(0x65e5)), "na" + string(rune(0xef)) + "ve/" + string(rune(0x65e5))},
		{"a" + string(rune(9)) + "b", "a" + bs + "u0009b"},
		{"a" + string(rune(10)) + "b", "a" + bs + "u000ab"},
		{string(rune(27)) + "[31mred", bs + "u001b[31mred"},
		{"a" + string(rune(0x7f)) + "b" + string(rune(0x85)) + "c", "a" + bs + "u007fb" + bs + "u0085c"},
		{"safe" + string(rune(0x202e)) + "gnp.exe", "safe" + bs + "u202egnp.exe"},
		{"bad" + string([]byte{0xff}) + "byte", "bad" + bs + "xffbyte"},
		{"", ""},
	} {
		if got := Printable(tc.input); got != tc.want {
			t.Errorf("Printable(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestFinishEscapesDiagnostic(t *testing.T) {
	esc := string(rune(27))
	failure := errors.New("open build" + esc + "[2J/Dockerfile: permission denied\nsecond line")
	var stdout, stderr bytes.Buffer
	if status := New(&stdout, &stderr).Finish(failure, false, ""); status != 1 {
		t.Fatalf("status=%d", status)
	}
	want := "open build" + string(rune(92)) + "u001b[2J/Dockerfile: permission denied second line\n"
	if stdout.Len() != 0 || stderr.String() != want {
		t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	out := New(&stdout, &stderr)
	out.JSON = true
	stderr.Reset()
	var decoded Error
	if out.Finish(failure, false, ""); json.Unmarshal(stderr.Bytes(), &decoded) != nil || decoded.Message != failure.Error() || bytes.ContainsRune(stderr.Bytes(), 27) {
		t.Fatalf("stderr=%q", stderr.String())
	}
}
