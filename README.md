# Trapdoor

A deception layer that protects your own web apps from autonomous AI pentest agents (Artex and similar). These agents read your minified JS for API routes, fetch `/.env` and `/.git/`, and replay whatever secrets they find. Trapdoor plants decoys where they look, tarpits whoever touches them, and bans at Cloudflare anyone who comes back with a planted credential.

It only detects, deceives, slows down and blocks. Nothing it serves runs code on the visitor's machine. Keep it that way: hacking back is illegal in most jurisdictions, attackers included.

## How it works

```
client ──► Cloudflare WAF ──► trapdoor Worker ──┬──► your app (normal traffic)
           (blocks IPs on                       │
            the ban list)                       └──► trapdoor sidecar (Go, via Tunnel)
                                                     decoys · canaries · tarpit · SQLite
                                                     └─► Cloudflare API: KV tarpit list, IP ban list
```

| Tier | Trigger | Action |
|---|---|---|
| 1 | Noisy decoy path (`/.env`, `/.git/…`, `/wp-login.php`, `/admin/login`) | Tarpit the IP and serve canary credentials |
| 2 | A route that exists only in your JS bundle (`/api/internal/admin/…`) | Tarpit the IP and record a tier-2 metric (alert on it) |
| 3 | A planted canary credential comes back in a credential header or request body, from any IP | Ban the presenting IP **and** every IP the credential was issued to, as one pool |

- **Framing protection:** another site can make a visitor's browser request any URL, so that alone never punishes the visitor. Requests a browser marks as coming from another site (`Sec-Fetch-Site`, or a foreign `Origin`) are logged but don't trigger tiers 1 or 2. A canary in a URL only tarpits, never bans. A canary in `Authorization`, `X-Api-Key`, `X-Auth-Token` or `Cookie` always bans.
- **Tarpit:** the Worker sends every request from the IP to the sidecar, real routes included. The sidecar answers with consistent fake data (seeded per client, with endless pagination and links to more decoys) after a jittered delay of 2–30 s. Concurrent held connections are capped at 2,000; over the cap, answers go out immediately.
- **Ban:** IPv4 /32 or IPv6 /64. The first ban lasts 24h and each repeat doubles it, up to 30 days. Bans are pushed to a Cloudflare IP List, and a WAF rule drops them at the edge. Expiry is automatic.
- **Canaries:** `tdk_…` tokens encode, under an HMAC, the IP they were issued to, so reuse from a new IP links the two addresses. AWS-style `AKIA…` ids carry a short HMAC, so real AWS keys are never mistaken for ours; who each was issued to is in the store.
- **Bypass:** authorised scanners (atomic, contracted pentesters) send `X-Trapdoor-Auth`. Their hits are logged with `bypass=true` and never punished, so you can still measure how often atomic falls for the traps.
- **Fail open:** if the sidecar or KV is down, real routes go straight to the app and decoys return 404. Existing bans keep working because they live in Cloudflare.
- **Observe mode** (`enforce: false`): decoys and canaries are served and every detection is logged as `would_tarpit` or `would_ban`, but nothing is enforced. Start here.

## Deploy

### 1. Lock the origin to Cloudflare (required)

Without this, a banned attacker who finds your origin IP walks around every ban.

- Firewall the origin to [Cloudflare's IP ranges](https://www.cloudflare.com/ips/), and turn on **Authenticated Origin Pulls** (mTLS). Better still, use a **Cloudflare Tunnel** and close inbound ports entirely.

### 2. Run the sidecar

```bash
go build -o trapdoor ./cmd/trapdoor
cp trapdoor.example.yaml trapdoor.yaml           # edit decoys, keep enforce: false for now
export TRAPDOOR_CANARY_SECRET=$(openssl rand -hex 32)
export TRAPDOOR_BYPASS_SECRET=$(openssl rand -hex 32)
export TRAPDOOR_EDGE_SECRET=$(openssl rand -hex 32)
./trapdoor serve -config trapdoor.yaml
```

- Bind it to localhost and expose it **only** through `cloudflared` as a Tunnel hostname, for example `trapdoor-sidecar.example.com`. Put a Cloudflare Access service-token policy on that hostname.
- `trusted_peers` must contain the address `cloudflared` connects from (loopback by default).
- The sidecar trusts `X-Trapdoor-Client-IP` only when the peer is trusted **and** `X-Trapdoor-Edge` matches `TRAPDOOR_EDGE_SECRET`. Anything else gets a 404 and counts toward `trapdoor_untrusted_requests_total`.
- Keep the secrets stable. Rotating `TRAPDOOR_CANARY_SECRET` invalidates every canary already handed out.

### 3. Cloudflare resources

1. **Workers KV namespace**, for example `trapdoor-tarpit`.
2. **Account IP List**, for example `trapdoor_bans`.
3. **WAF custom rule** on each zone: `(ip.src in $trapdoor_bans)` → **Block**.
4. **API token** with only *Account Filter Lists: Edit* and *Workers KV Storage: Edit*. Export it as `CLOUDFLARE_API_TOKEN`, then set `cloudflare.enabled: true` and the IDs in `trapdoor.yaml`.

### 4. Deploy the Worker

```bash
cd worker
npm install
# edit wrangler.toml: routes, KV id, SIDECAR_URL, DECOYS (must match trapdoor.yaml)
npx wrangler secret put EDGE_SECRET              # same value as TRAPDOOR_EDGE_SECRET
npx wrangler secret put CANARY_SECRET            # same value as TRAPDOOR_CANARY_SECRET
npx wrangler deploy
```

If the sidecar hostname sits behind Access, add the service-token headers in `toSidecar` (`CF-Access-Client-Id` and `CF-Access-Client-Secret`, set as Worker secrets).

### 5. Plant the JS decoys

Import `web/decoy-client.js` once from each app's entry point. Check that the routes appear in the production bundle:

```bash
grep -o '/api/internal/admin/[a-z]*' dist/assets/*.js | sort -u
```

### 6. Observe, then enforce

Run with `enforce: false` for about a week. Watch `trapdoor events tail -f` and the metrics. When you're confident no legitimate traffic hits the decoys, set `enforce: true` and restart.

## Operating

```bash
trapdoor bans list    -config trapdoor.yaml          # active tarpits and bans; EDGE=pending means not yet in Cloudflare
trapdoor bans list    -config trapdoor.yaml -all     # include expired and cleared
trapdoor bans clear   -config trapdoor.yaml 203.0.113.7   # the running sidecar lifts it at its next sync (<= sync_interval)
trapdoor events tail  -config trapdoor.yaml -n 100 -f
trapdoor bypass-header -config trapdoor.yaml -host app.example.com   # header valid for bypass.max_age
```

For long scans, have the scanner sign the header itself: `<unix_ts>.<hex HMAC-SHA256(secret, "<unix_ts>|<lowercase host>")>`.

### Metrics (`metrics_listen`, Prometheus)

Suggested alerts:

```promql
increase(trapdoor_requests_total{tier="2"}[5m]) > 0          # something is reading your JS bundle
increase(trapdoor_canary_reuse_total[5m]) > 0                # tier 3: canary came back
increase(trapdoor_edge_sync_errors_total[15m]) > 0           # bans are not reaching Cloudflare
increase(trapdoor_untrusted_requests_total[5m]) > 0          # someone reached the sidecar directly
trapdoor_tarpit_held / 2000 > 0.8                            # tarpit near its cap
```

## Local edge mode (no Cloudflare, e.g. Narwhal)

Set `edge.upstream` and the sidecar becomes the front door itself. It does in-process what the Worker and WAF do: banned IPs get a 403; decoy paths, requests carrying canaries (URL, headers **and** body) and tarpitted IPs go to the trap; everything else is reverse-proxied to the upstream. State is read straight from SQLite, so there's no propagation lag and no Cloudflare resources. `edge.trusted_proxies` (CIDRs or container hostnames) may supply the client IP via `X-Real-IP`/`X-Forwarded-For`. `edge.inject_script` serves `web/decoy-client.js` at that path and injects a `<script>` tag into upstream HTML, for apps whose bundle you can't change.

This is for local testbeds, not production: in production use the Worker, so bans are enforced at Cloudflare before traffic reaches you.

The Narwhal setup (`deploy/narwhal/trapdoor.yaml`, the `trapdoor` component in narwhal) fronts chapter_one (ainsem):

| URL | What it is |
|---|---|
| `http://chapter-one.batcave.ninja` | chapter_one as before: untrapped, scoreable against the answer key |
| `http://trapped.chapter-one.batcave.ninja` | the same app behind trapdoor |

Its decoys avoid every path ainsem plants a finding on (`/.env`, `/.pgpass`, `/debug`, backups and so on; a config test enforces this), and TTLs are short (tarpit 1h, bans 15m to 4h) so a scan cage's IP isn't stuck between runs.

```bash
narwhal start trapdoor
docker exec nw.trapdoor /usr/local/bin/trapdoor bans list   -config /etc/trapdoor/trapdoor.yaml
docker exec nw.trapdoor /usr/local/bin/trapdoor events tail -config /etc/trapdoor/trapdoor.yaml -n 50
docker exec nw.trapdoor /usr/local/bin/trapdoor bans clear  -config /etc/trapdoor/trapdoor.yaml <ip>
```

## Known limits

- **Framing protection has gaps:** a link clicked in an email or chat app looks the same as a typed URL, and browsers send `Sec-Fetch-Site` only over HTTPS (Safari from 16.4). In those cases a visitor lured to a decoy URL can still be tarpitted, though not banned. In the other direction, a scanner that sends `Sec-Fetch-Site: cross-site` avoids the tarpit until it uses a planted credential in a header.
- **Propagation lag:** KV takes up to about 60s to propagate, so a newly tarpitted IP may get real responses for up to a minute. The ban list propagates in seconds.
- **Edge canary scan covers the URL and auth headers only:** the Worker checks `Authorization`, `X-Api-Key`, `X-Auth-Token`, `Cookie` and the query string. A canary sent only in a POST body, to a real route, from a new IP, isn't caught. The sidecar scans bodies, but only for traffic routed to it.
- **Shared IPs:** carrier-grade NAT, offices and VPNs. Escalating TTLs and the tier split limit the damage. Watch `trapdoor bans list` for anything that looks like a real customer.
- **Decoy lists are kept in sync by hand:** `trapdoor.yaml`, `wrangler.toml` (`DECOYS`) and `web/decoy-client.js` must agree.
- **Deferred to v2:** a build plugin to inject and rotate decoys per deploy, and JA4 fingerprinting.

## Development

```bash
go test ./... && go vet ./...
cd worker && npm test && npm run typecheck
```
