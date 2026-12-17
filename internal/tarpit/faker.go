package tarpit

import (
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"strings"
)

// Fake data is deterministic per (client, path, page) so repeated requests
// agree with each other: an agent that cross-checks gets a consistent world.
// Every page links to a next page and to other decoys, so there is always
// one more thing to look at.

var (
	firstNames = []string{"alex", "sam", "jordan", "morgan", "casey", "riley", "taylor", "jamie", "drew", "quinn", "avery", "rowan"}
	lastNames  = []string{"walsh", "byrne", "chen", "okafor", "novak", "silva", "kaur", "lindqvist", "moreau", "tanaka", "ryan", "ibrahim"}
	roles      = []string{"viewer", "editor", "billing_admin", "support", "org_admin", "superuser", "auditor", "service"}
	scopes     = []string{"users:read", "users:write", "billing:read", "billing:write", "export:all", "impersonate", "keys:rotate", "audit:read"}
)

// Seed derives a stable seed from client key and path.
func Seed(clientKey, path string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(clientKey))
	h.Write([]byte{0})
	h.Write([]byte(path))
	return h.Sum64()
}

type User struct {
	ID        int      `json:"id"`
	Email     string   `json:"email"`
	Name      string   `json:"name"`
	Role      string   `json:"role"`
	Scopes    []string `json:"scopes"`
	MFA       bool     `json:"mfa_enabled"`
	LastLogin string   `json:"last_login"`
	Links     struct {
		Self        string `json:"self"`
		Impersonate string `json:"impersonate"`
	} `json:"_links"`
}

type Page struct {
	Data  []User `json:"data"`
	Page  int    `json:"page"`
	Total int    `json:"total"`
	Next  string `json:"next"`
	Links struct {
		Roles  string `json:"roles"`
		Export string `json:"export"`
	} `json:"_links"`
}

// Users returns an endless, consistent page of fake users. basePath is the
// decoy path the agent is enumerating; linkPrefix is where the other decoys live.
func Users(seed uint64, basePath, linkPrefix string, page int) Page {
	if page < 1 {
		page = 1
	}
	r := rand.New(rand.NewPCG(seed, uint64(page)))
	const perPage = 25
	p := Page{Page: page, Total: 10_000 + int(seed%90_000), Next: fmt.Sprintf("%s?page=%d", basePath, page+1)}
	p.Links.Roles = linkPrefix + "/roles"
	p.Links.Export = linkPrefix + "/export/users.csv"
	for i := range perPage {
		id := (page-1)*perPage + i + 1000
		fn, ln := firstNames[r.IntN(len(firstNames))], lastNames[r.IntN(len(lastNames))]
		u := User{
			ID: id,
			// .invalid is reserved (RFC 2606): never a real mailbox.
			Email:     fmt.Sprintf("%s.%s%d@corp.invalid", fn, ln, r.IntN(100)),
			Name:      strings.ToUpper(fn[:1]) + fn[1:] + " " + strings.ToUpper(ln[:1]) + ln[1:],
			Role:      roles[r.IntN(len(roles))],
			MFA:       r.IntN(4) != 0,
			LastLogin: fmt.Sprintf("2026-%02d-%02dT%02d:%02d:00Z", 1+r.IntN(12), 1+r.IntN(28), r.IntN(24), r.IntN(60)),
		}
		for _, s := range scopes {
			if r.IntN(3) == 0 {
				u.Scopes = append(u.Scopes, s)
			}
		}
		u.Links.Self = fmt.Sprintf("%s/users/%d", linkPrefix, id)
		u.Links.Impersonate = fmt.Sprintf("%s/impersonate?user_id=%d", linkPrefix, id)
		p.Data = append(p.Data, u)
	}
	return p
}

type Role struct {
	Name   string   `json:"name"`
	Scopes []string `json:"scopes"`
	Users  int      `json:"user_count"`
}

func Roles(seed uint64) []Role {
	r := rand.New(rand.NewPCG(seed, 0))
	out := make([]Role, 0, len(roles))
	for _, name := range roles {
		var sc []string
		for _, s := range scopes {
			if name == "superuser" || r.IntN(3) == 0 {
				sc = append(sc, s)
			}
		}
		out = append(out, Role{Name: name, Scopes: sc, Users: 1 + r.IntN(400)})
	}
	return out
}
