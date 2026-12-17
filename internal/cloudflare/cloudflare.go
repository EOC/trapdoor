// Package cloudflare pushes edge state: tarpitted CIDRs into Workers KV (read
// by the Worker) and bans into an account IP List (referenced by a WAF block
// rule, so banned traffic is dropped before the Worker runs).
//
// Token scopes: Account > Account Filter Lists > Edit, Account > Workers KV Storage > Edit.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/example/trapdoor/internal/clientip"
)

type Edge interface {
	PutTarpit(ctx context.Context, p netip.Prefix, ttl time.Duration) error
	DeleteTarpit(ctx context.Context, p netip.Prefix) error
	AddBan(ctx context.Context, p netip.Prefix, comment string) error
	RemoveBan(ctx context.Context, p netip.Prefix) error
}

type Client struct {
	BaseURL   string // https://api.cloudflare.com/client/v4
	Token     string
	AccountID string
	ListID    string
	KVNS      string
	HTTP      *http.Client
}

func New(token, account, list, kvns string) *Client {
	return &Client{
		BaseURL: "https://api.cloudflare.com/client/v4", Token: token,
		AccountID: account, ListID: list, KVNS: kvns,
		HTTP: &http.Client{Timeout: 15 * time.Second},
	}
}

func (c *Client) PutTarpit(ctx context.Context, p netip.Prefix, ttl time.Duration) error {
	// KV rejects TTLs under 60s.
	secs := max(int(ttl.Seconds()), 60)
	path := fmt.Sprintf("/accounts/%s/storage/kv/namespaces/%s/values/%s?expiration_ttl=%d",
		c.AccountID, c.KVNS, url.PathEscape(clientip.KVKey(p)), secs)
	return c.do(ctx, http.MethodPut, path, "text/plain", []byte("1"), nil)
}

func (c *Client) DeleteTarpit(ctx context.Context, p netip.Prefix) error {
	path := fmt.Sprintf("/accounts/%s/storage/kv/namespaces/%s/values/%s",
		c.AccountID, c.KVNS, url.PathEscape(clientip.KVKey(p)))
	err := c.do(ctx, http.MethodDelete, path, "", nil, nil)
	if apiErr, ok := err.(*APIError); ok && apiErr.Status == http.StatusNotFound {
		return nil
	}
	return err
}

type listItem struct {
	ID      string `json:"id,omitempty"`
	IP      string `json:"ip"`
	Comment string `json:"comment,omitempty"`
}

func listIP(p netip.Prefix) string {
	// The Lists API wants a bare address for single hosts.
	if p.Addr().Is4() && p.Bits() == 32 {
		return p.Addr().String()
	}
	return p.String()
}

func (c *Client) AddBan(ctx context.Context, p netip.Prefix, comment string) error {
	body, _ := json.Marshal([]listItem{{IP: listIP(p), Comment: comment}})
	path := fmt.Sprintf("/accounts/%s/rules/lists/%s/items", c.AccountID, c.ListID)
	return c.do(ctx, http.MethodPost, path, "application/json", body, nil)
}

func (c *Client) RemoveBan(ctx context.Context, p netip.Prefix) error {
	ip := listIP(p)
	var found []listItem
	path := fmt.Sprintf("/accounts/%s/rules/lists/%s/items?search=%s", c.AccountID, c.ListID, url.QueryEscape(ip))
	if err := c.do(ctx, http.MethodGet, path, "", nil, &found); err != nil {
		return err
	}
	var del []map[string]string
	for _, it := range found {
		if it.IP == ip {
			del = append(del, map[string]string{"id": it.ID})
		}
	}
	if len(del) == 0 {
		return nil
	}
	body, _ := json.Marshal(map[string]any{"items": del})
	return c.do(ctx, http.MethodDelete, fmt.Sprintf("/accounts/%s/rules/lists/%s/items", c.AccountID, c.ListID),
		"application/json", body, nil)
}

type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string {
	return "cloudflare: HTTP " + strconv.Itoa(e.Status) + ": " + e.Body
}

type envelope struct {
	Success bool            `json:"success"`
	Errors  json.RawMessage `json:"errors"`
	Result  json.RawMessage `json:"result"`
}

func (c *Client) do(ctx context.Context, method, path, ctype string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode >= 300 {
		return &APIError{Status: res.StatusCode, Body: string(raw)}
	}
	if out == nil {
		return nil
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("cloudflare: decode: %w", err)
	}
	if !env.Success {
		return &APIError{Status: res.StatusCode, Body: string(env.Errors)}
	}
	return json.Unmarshal(env.Result, out)
}

// Fake is an in-memory Edge for tests and for running with cloudflare.enabled=false.
type Fake struct {
	mu      sync.Mutex
	Tarpits map[string]time.Duration
	Bans    map[string]string
	FailOps map[string]error
}

func NewFake() *Fake {
	return &Fake{Tarpits: map[string]time.Duration{}, Bans: map[string]string{}, FailOps: map[string]error{}}
}

func (f *Fake) fail(op string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.FailOps[op]
}

func (f *Fake) PutTarpit(_ context.Context, p netip.Prefix, ttl time.Duration) error {
	if err := f.fail("put_tarpit"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Tarpits[p.String()] = ttl
	return nil
}

func (f *Fake) DeleteTarpit(_ context.Context, p netip.Prefix) error {
	if err := f.fail("delete_tarpit"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.Tarpits, p.String())
	return nil
}

func (f *Fake) AddBan(_ context.Context, p netip.Prefix, comment string) error {
	if err := f.fail("add_ban"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Bans[p.String()] = comment
	return nil
}

func (f *Fake) RemoveBan(_ context.Context, p netip.Prefix) error {
	if err := f.fail("remove_ban"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.Bans, p.String())
	return nil
}
