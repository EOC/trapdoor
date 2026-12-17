// Trapdoor edge Worker. Decides per request whether it goes to the app or to
// the trapdoor sidecar:
//
//   decoy path                      -> sidecar (404 if the sidecar is down)
//   canary-looking credential       -> sidecar (app if the sidecar is down)
//   client IP in KV tarpit list     -> sidecar (app if the sidecar is down)
//   everything else                 -> app
//
// Banned IPs never get here: a WAF custom rule on the Cloudflare IP List
// blocks them before Workers run.

export interface Env {
  TARPIT: KVNamespace;
  SIDECAR_URL: string;
  EDGE_SECRET: string;
  DECOYS: string; // JSON: [{ "path": "/.env", "prefix"?: true }]
  SIDECAR_TIMEOUT_MS?: string;
}

interface Decoy {
  path: string;
  prefix?: boolean;
}

// Must stay in step with internal/canary (tdk_ tokens, AKIA key ids).
const CANARY_RE = /tdk_[a-z2-7]{16,40}\.[a-z2-7]{24}|AKIA[A-Z2-7]{16}/;
const SCANNED_HEADERS = ["authorization", "x-api-key", "cookie", "x-auth-token"];

let decoyCache: { raw: string; decoys: Decoy[] } | undefined;

function decoys(env: Env): Decoy[] {
  if (decoyCache?.raw !== env.DECOYS) {
    decoyCache = { raw: env.DECOYS, decoys: JSON.parse(env.DECOYS || "[]") as Decoy[] };
  }
  return decoyCache.decoys;
}

export function isDecoy(path: string, list: Decoy[]): boolean {
  return list.some((d) => (d.prefix ? path.startsWith(d.path) : path === d.path));
}

export function hasCanary(req: Request, url: URL): boolean {
  if (CANARY_RE.test(url.search)) return true;
  return SCANNED_HEADERS.some((h) => CANARY_RE.test(req.headers.get(h) ?? ""));
}

// kvKey must produce exactly what internal/clientip.KVKey produces in Go:
//   "tarpit:203.0.113.7/32"  or  "tarpit:2001:0db8:0000:0001::/64"
export function kvKey(ip: string): string | null {
  ip = ip.trim();
  const v4 = parseV4(ip);
  if (v4) return `tarpit:${v4}/32`;
  const groups = parseV6(ip);
  if (!groups) return null;
  // IPv4-mapped (::ffff:a.b.c.d) is really v4.
  if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
    const v = [groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff].join(".");
    return `tarpit:${v}/32`;
  }
  const head = groups.slice(0, 4).map((g) => g.toString(16).padStart(4, "0"));
  return `tarpit:${head.join(":")}::/64`;
}

function parseV4(s: string): string | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : NaN));
  if (nums.some((n) => isNaN(n) || n > 255)) return null;
  return nums.join(".");
}

function parseV6(s: string): number[] | null {
  if (!s.includes(":")) return null;
  s = s.split("%")[0]; // drop zone id
  // Embedded IPv4 tail -> two hex groups.
  const lastColon = s.lastIndexOf(":");
  const tail = s.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseV4(tail);
    if (!v4) return null;
    const [a, b, c, d] = v4.split(".").map(Number);
    s = s.slice(0, lastColon + 1) + ((a << 8) | b).toString(16) + ":" + ((c << 8) | d).toString(16);
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const toGroups = (h: string) => (h === "" ? [] : h.split(":"));
  const left = toGroups(halves[0]);
  const right = halves.length === 2 ? toGroups(halves[1]) : [];
  const missing = 8 - left.length - right.length;
  if (halves.length === 1 ? left.length !== 8 : missing < 1) return null;
  const all = [...left, ...Array(halves.length === 2 ? missing : 0).fill("0"), ...right];
  const nums = all.map((g) => (/^[0-9a-fA-F]{1,4}$/.test(g) ? parseInt(g, 16) : NaN));
  return nums.some(isNaN) ? null : nums;
}

async function isTarpitted(env: Env, key: string | null): Promise<boolean> {
  if (!key) return false;
  try {
    return (await env.TARPIT.get(key)) !== null;
  } catch {
    return false; // fail open: KV trouble must never take the app down
  }
}

async function toSidecar(req: Request, env: Env, url: URL, clientIP: string): Promise<Response> {
  const target = new URL(url.pathname + url.search, env.SIDECAR_URL);
  const headers = new Headers(req.headers);
  headers.set("X-Trapdoor-Client-IP", clientIP);
  headers.set("X-Trapdoor-Edge", env.EDGE_SECRET);
  headers.set("X-Trapdoor-Host", url.host);
  const timeout = Number(env.SIDECAR_TIMEOUT_MS ?? "45000"); // > tarpit max_delay
  return fetch(target.toString(), {
    method: req.method,
    headers,
    body: req.method === "GET" || req.method === "HEAD" ? undefined : req.body,
    redirect: "manual",
    signal: AbortSignal.timeout(timeout),
  });
}

export default {
  async fetch(req: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);
    const clientIP = req.headers.get("CF-Connecting-IP") ?? "";
    const decoy = isDecoy(url.pathname, decoys(env));
    const canary = !decoy && hasCanary(req, url);
    const tarpitted = !decoy && !canary && (await isTarpitted(env, kvKey(clientIP)));

    if (!decoy && !canary && !tarpitted) return fetch(req);

    // Keep a copy for the fail-open path; forwarding consumes the body.
    const fallback = decoy ? null : req.clone();
    try {
      const res = await toSidecar(req, env, url, clientIP);
      if (res.status >= 500 && fallback) return fetch(fallback);
      return res;
    } catch {
      if (fallback) return fetch(fallback); // sidecar down: real routes keep working
      return new Response("Not Found", { status: 404 });
    }
  },
};
