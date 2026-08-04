package dnsaddr

import "testing"

func TestNormalize(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"", "1.1.1.1:53"},
		{"8.8.8.8", "8.8.8.8:53"},
		{"DNS.EXAMPLE.COM:5353", "dns.example.com:5353"},
		{"2001:db8::53", "[2001:db8::53]:53"},
		{"[2001:db8::53]:5353", "[2001:db8::53]:5353"},
	}
	for _, tc := range tests {
		got, err := Normalize(tc.in)
		if err != nil {
			t.Fatalf("Normalize(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("Normalize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeRejectsInvalidAddresses(t *testing.T) {
	for _, in := range []string{"https://1.1.1.1", "1.1.1.1:0", "1.1.1.1:70000", "[2001:db8::1", ":53"} {
		if _, err := Normalize(in); err == nil {
			t.Fatalf("Normalize(%q) should fail", in)
		}
	}
}
