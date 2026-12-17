package bypass

import (
	"testing"
	"time"
)

func TestVerify(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	now := time.Unix(1_800_000_000, 0)
	good := Sign(secret, "app.example.com", now)

	cases := map[string]struct {
		header, host string
		at           time.Time
		want         bool
	}{
		"valid":                 {good, "app.example.com", now.Add(time.Minute), true},
		"host case-insensitive": {good, "APP.example.com", now, true},
		"expired":               {good, "app.example.com", now.Add(6 * time.Minute), false},
		"from the future":       {good, "app.example.com", now.Add(-time.Minute), false},
		"other host":            {good, "admin.example.com", now, false},
		"tampered":              {good[:len(good)-1] + "0", "app.example.com", now, false},
		"garbage":               {"nope", "app.example.com", now, false},
	}
	for name, tc := range cases {
		if got := Verify(secret, tc.header, tc.host, tc.at, 5*time.Minute); got != tc.want {
			t.Errorf("%s: got %v want %v", name, got, tc.want)
		}
	}
	if Verify([]byte("other-secret-other-secret-other-s"), good, "app.example.com", now, 5*time.Minute) {
		t.Error("verified with wrong secret")
	}
}
