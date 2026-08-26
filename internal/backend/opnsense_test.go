package backend

import "testing"

// The alias utility refuses a single-host prefix with a 500 and accepts the
// bare address. Everything else in this program normalises a source TO a
// prefix, so the store's own spelling is precisely the one this API rejects.
func TestHostFormMatchesWhatTheAliasUtilityAccepts(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"192.0.2.5/32", "192.0.2.5"},
		{"192.0.2.5", "192.0.2.5"},
		{"192.0.2.0/24", "192.0.2.0/24"}, // a real network goes as written
		{"2001:db8::1/128", "2001:db8::1"},
		{"nonsense", "nonsense"}, // unparseable is passed through untouched
	} {
		if got := hostForm(tc.in); got != tc.want {
			t.Fatalf("hostForm(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
