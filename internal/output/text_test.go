package output

import "testing"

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
