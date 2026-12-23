package upstreamprovider

import "testing"

func TestValidProviderID(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		id   string
		want bool
	}{
		{"google", true},
		{"github-prod", true},
		{"okta_1", true},
		{"aBcDeFgHiJkLmNoPqRsTuVwX", true},
		{"", false},
		{".", false},
		{"..", false},
		{"-bad", false},
		{"_bad", false},
		{"bad/id", false},
		{"bad id", false},
		{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", false}, // 65 chars
	} {
		if got := ValidProviderID(tc.id); got != tc.want {
			t.Errorf("ValidProviderID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}
