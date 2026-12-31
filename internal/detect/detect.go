// Package detect finds planted credentials in a request and judges how much
// they prove. A page on another site can make a visitor's browser send any URL
// and simple form body, so those can't be held against the visitor's IP. It
// can't make the browser attach a credential header.
package detect

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/example/trapdoor/internal/canary"
	"github.com/example/trapdoor/internal/store"
)

const maxBodyScan = 64 << 10

// Keep in step with CREDENTIAL_HEADERS in worker/src/index.ts.
var credentialHeaders = []string{"Authorization", "X-Api-Key", "X-Auth-Token", "Cookie"}

type Lookup func(ctx context.Context, id string) (store.Canary, error)

// Canaries lists who each genuine planted credential was issued to.
type Canaries struct {
	Strong []netip.Prefix // the client itself chose to send it
	Weak   []netip.Prefix // could have come from a link or another site's page
}

// Find scans the request, leaving the body readable in full. Strings that only
// look like canaries (forged tokens, real AWS keys) are ignored.
func Find(r *http.Request, host string, secret []byte, lookup Lookup) Canaries {
	var strong, weak strings.Builder
	weak.WriteString(r.URL.RawQuery)
	for name, values := range r.Header {
		dst := &weak
		for _, h := range credentialHeaders {
			if name == h {
				dst = &strong
			}
		}
		dst.WriteString("\n" + strings.Join(values, "\n"))
	}
	dst := &strong
	if ThirdParty(r, host) {
		dst = &weak
	}
	dst.WriteByte('\n')
	dst.Write(peekBody(r))

	return Canaries{
		Strong: owners(r.Context(), strong.String(), secret, lookup),
		Weak:   owners(r.Context(), weak.String(), secret, lookup),
	}
}

// ThirdParty reports whether a browser says another site caused this request.
// Origin covers form posts from browsers, or plain-HTTP sites, that send no
// fetch metadata.
func ThirdParty(r *http.Request, host string) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "cross-site", "same-site":
		return true
	case "":
		origin := r.Header.Get("Origin")
		if origin == "" {
			return false
		}
		u, err := url.Parse(origin)
		return err != nil || !strings.EqualFold(u.Host, host)
	default:
		return false
	}
}

func owners(ctx context.Context, text string, secret []byte, lookup Lookup) []netip.Prefix {
	var out []netip.Prefix
	for _, tok := range canary.FindTokens(text) {
		if info, err := canary.Decode(secret, tok); err == nil {
			out = append(out, info.Key)
		}
	}
	for _, id := range canary.FindAWSKeyIDs(text) {
		c, err := lookup(ctx, id)
		if err != nil {
			continue
		}
		if p, err := netip.ParsePrefix(c.IssuedTo); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func peekBody(r *http.Request) []byte {
	if r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	head, _ := io.ReadAll(io.LimitReader(r.Body, maxBodyScan))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), r.Body), r.Body}
	return head
}
