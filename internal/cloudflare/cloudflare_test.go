package cloudflare

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type call struct{ method, path, query, body string }

func fakeAPI(t *testing.T, respond func(call) (int, string)) (*Client, *[]call) {
	t.Helper()
	var calls []call
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("auth header %q", r.Header.Get("Authorization"))
		}
		b, _ := io.ReadAll(r.Body)
		c := call{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, string(b)}
		calls = append(calls, c)
		code, body := respond(c)
		w.WriteHeader(code)
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	c := New("tok", "acc", "list", "ns")
	c.BaseURL = srv.URL
	return c, &calls
}

func TestPutTarpitKVKeyAndTTL(t *testing.T) {
	c, calls := fakeAPI(t, func(call) (int, string) { return 200, `{"success":true}` })
	p := netip.MustParsePrefix("2001:db8:0:1::/64")
	if err := c.PutTarpit(t.Context(), p, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	got := (*calls)[0]
	wantPath := "/accounts/acc/storage/kv/namespaces/ns/values/tarpit:2001:0db8:0000:0001::%2F64"
	if got.method != "PUT" || got.path != wantPath || got.query != "expiration_ttl=60" {
		t.Errorf("call %+v", got)
	}
}

func TestAddAndRemoveBan(t *testing.T) {
	c, calls := fakeAPI(t, func(cl call) (int, string) {
		if cl.method == "GET" {
			return 200, `{"success":true,"result":[{"id":"i1","ip":"203.0.113.7"},{"id":"i2","ip":"203.0.113.70"}]}`
		}
		return 200, `{"success":true,"result":{"operation_id":"op"}}`
	})
	p := netip.MustParsePrefix("203.0.113.7/32")
	if err := c.AddBan(t.Context(), p, "trapdoor"); err != nil {
		t.Fatal(err)
	}
	var items []listItem
	json.Unmarshal([]byte((*calls)[0].body), &items)
	if len(items) != 1 || items[0].IP != "203.0.113.7" {
		t.Errorf("add body %s", (*calls)[0].body)
	}
	if err := c.RemoveBan(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	del := (*calls)[2]
	if del.method != "DELETE" || !strings.Contains(del.body, `"i1"`) || strings.Contains(del.body, `"i2"`) {
		t.Errorf("delete %+v", del)
	}
}

func TestErrors(t *testing.T) {
	c, _ := fakeAPI(t, func(cl call) (int, string) {
		if cl.method == "DELETE" {
			return 404, `{"success":false}`
		}
		return 403, `{"success":false,"errors":[{"code":10000}]}`
	})
	p := netip.MustParsePrefix("203.0.113.7/32")
	if err := c.DeleteTarpit(t.Context(), p); err != nil {
		t.Errorf("deleting a missing KV key should be a no-op: %v", err)
	}
	if err := c.AddBan(t.Context(), p, ""); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("err = %v", err)
	}
}
