package clientip

import (
	"errors"
	"net/http/httptest"
	"net/netip"
	"testing"
)

var (
	trusted = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	secret  = []byte("0123456789abcdef0123456789abcdef")
)

func TestFromRequest(t *testing.T) {
	cases := map[string]struct {
		peer, edge, ip string
		want           string
		wantErr        bool
	}{
		"trusted v4":        {"127.0.0.1:5000", string(secret), "203.0.113.7", "203.0.113.7", false},
		"mapped v4 unmaps":  {"127.0.0.1:5000", string(secret), "::ffff:203.0.113.7", "203.0.113.7", false},
		"untrusted peer":    {"198.51.100.1:5000", string(secret), "203.0.113.7", "", true},
		"wrong edge secret": {"127.0.0.1:5000", "nope", "203.0.113.7", "", true},
		"missing ip":        {"127.0.0.1:5000", string(secret), "", "", true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tc.peer
			r.Header.Set(HeaderEdge, tc.edge)
			r.Header.Set(HeaderClientIP, tc.ip)
			got, err := FromRequest(r, trusted, secret)
			if tc.wantErr {
				if !errors.Is(err, ErrUntrusted) {
					t.Fatalf("err = %v, want ErrUntrusted", err)
				}
				return
			}
			if err != nil || got.String() != tc.want {
				t.Fatalf("got %v, %v; want %s", got, err, tc.want)
			}
		})
	}
}

func TestKeyAndKVKey(t *testing.T) {
	cases := map[string]struct{ key, kv string }{
		"203.0.113.7":           {"203.0.113.7/32", "tarpit:203.0.113.7/32"},
		"2001:db8:0:1:aaaa::5":  {"2001:db8:0:1::/64", "tarpit:2001:0db8:0000:0001::/64"},
		"::ffff:198.51.100.200": {"198.51.100.200/32", "tarpit:198.51.100.200/32"},
	}
	for in, want := range cases {
		k := Key(netip.MustParseAddr(in))
		if k.String() != want.key {
			t.Errorf("Key(%s) = %s, want %s", in, k, want.key)
		}
		if kv := KVKey(k); kv != want.kv {
			t.Errorf("KVKey(%s) = %s, want %s", in, kv, want.kv)
		}
	}
}
