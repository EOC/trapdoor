package canary

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

var secret = []byte("0123456789abcdef0123456789abcdef")

func TestRoundTrip(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, k := range []string{"203.0.113.7/32", "2001:db8:0:1::/64"} {
		key := netip.MustParsePrefix(k)
		tok, info, err := Issue(secret, key, now)
		if err != nil {
			t.Fatal(err)
		}
		if got := FindTokens("Authorization: Bearer " + tok + "\n"); len(got) != 1 || got[0] != tok {
			t.Fatalf("FindTokens did not find %s: %v", tok, got)
		}
		dec, err := Decode(secret, tok)
		if err != nil {
			t.Fatalf("decode %s: %v", tok, err)
		}
		if dec.Key != key || !dec.IssuedAt.Equal(now) || dec.ID != info.ID {
			t.Errorf("decoded %+v, want key %s at %s id %s", dec, key, now, info.ID)
		}
	}
}

func TestDecodeRejects(t *testing.T) {
	tok, _, _ := Issue(secret, netip.MustParsePrefix("203.0.113.7/32"), time.Now())
	flip := func(s string, i int) string {
		b := []byte(s)
		if b[i] == 'a' {
			b[i] = 'b'
		} else {
			b[i] = 'a'
		}
		return string(b)
	}
	cases := map[string]string{
		"payload tampered": flip(tok, 6),
		"mac tampered":     flip(tok, len(tok)-2),
		"no prefix":        strings.TrimPrefix(tok, "tdk_"),
		"no dot":           strings.Replace(tok, ".", "", 1),
	}
	for name, bad := range cases {
		if _, err := Decode(secret, bad); err == nil {
			t.Errorf("%s: decoded tampered token", name)
		}
	}
	if _, err := Decode([]byte("another-secret-another-secret-xx"), tok); err == nil {
		t.Error("decoded with wrong secret")
	}
}

func TestAWSPair(t *testing.T) {
	id, sec, err := NewAWSPair(secret)
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 20 || len(sec) != 40 {
		t.Fatalf("id %q (%d) secret %q (%d)", id, len(id), sec, len(sec))
	}
	if got := FindAWSKeyIDs("aws_access_key_id=" + id); len(got) != 1 || got[0] != id {
		t.Fatalf("FindAWSKeyIDs = %v", got)
	}
}

// The Worker has no store, so it must recognise our AWS-style ids by
// themselves and leave everyone else's real ones alone.
func TestAWSKeyIDVerifiesWithoutStore(t *testing.T) {
	id, _, err := NewAWSPair(secret)
	if err != nil {
		t.Fatal(err)
	}
	if !IsOurAWSKeyID(secret, id) {
		t.Errorf("%s not recognised", id)
	}
	if IsOurAWSKeyID([]byte("another-secret-another-secret-xx"), id) {
		t.Error("recognised with wrong secret")
	}
	for _, other := range []string{"AKIAABCDEFGHIJKLMNOP", "AKIA", "", "AKIA0000000000000000"} {
		if IsOurAWSKeyID(secret, other) {
			t.Errorf("claimed foreign key %q", other)
		}
	}
}

// The same credentials are checked in worker/test/index.test.ts: if this
// format changes, the Worker stops recognising canaries.
func TestFormatSharedWithWorker(t *testing.T) {
	info, err := Decode(secret, "tdk_aecmwadra5vutuqax2mgmpouji.swids7amh7b5lp7fml7nkxwc")
	if err != nil || info.Key.String() != "203.0.113.7/32" {
		t.Errorf("token: %+v, %v", info, err)
	}
	if !IsOurAWSKeyID(secret, "AKIAGHEHTT6V5I345LMQ") {
		t.Error("aws key id not recognised")
	}
}
