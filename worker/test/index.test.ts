import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import worker, { isDecoy, kvKey, type Env } from "../src/index";

const SIDECAR = "https://sidecar.test";
const ORIGIN = "https://app.example.com";

// Minted by the Go sidecar; also checked in internal/canary/canary_test.go.
const CANARY_SECRET = "0123456789abcdef0123456789abcdef";
const TOKEN = "tdk_aecmwadra5vutuqax2mgmpouji.swids7amh7b5lp7fml7nkxwc";
const AWS_ID = "AKIAGHEHTT6V5I345LMQ";

function makeEnv(tarpitted: string[] = [], kvThrows = false): Env {
  return {
    TARPIT: {
      get: vi.fn(async (k: string) => {
        if (kvThrows) throw new Error("kv down");
        return tarpitted.includes(k) ? "1" : null;
      }),
    } as unknown as KVNamespace,
    SIDECAR_URL: SIDECAR,
    EDGE_SECRET: "edge-secret",
    CANARY_SECRET,
    DECOYS: JSON.stringify([{ path: "/.env" }, { path: "/api/internal/admin/", prefix: true }]),
  };
}

const ctx = {} as ExecutionContext;
let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    return new Response(u.startsWith(SIDECAR) ? "sidecar" : "origin", { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

function req(path: string, ip = "203.0.113.7", headers: Record<string, string> = {}, init: RequestInit = {}) {
  return new Request(ORIGIN + path, { ...init, headers: { "CF-Connecting-IP": ip, ...headers } });
}

function lastSidecarCall() {
  const call = fetchMock.mock.calls.find(([u]) => typeof u === "string" && u.startsWith(SIDECAR));
  return call as [string, RequestInit] | undefined;
}

describe("routing", () => {
  it("passes clean traffic to the origin", async () => {
    const res = await worker.fetch(req("/api/orders"), makeEnv(), ctx);
    expect(await res.text()).toBe("origin");
  });

  it("sends decoy paths to the sidecar with edge headers", async () => {
    const res = await worker.fetch(req("/.env"), makeEnv(), ctx);
    expect(await res.text()).toBe("sidecar");
    const [url, init] = lastSidecarCall()!;
    expect(url).toBe(SIDECAR + "/.env");
    const h = new Headers(init.headers);
    expect(h.get("X-Trapdoor-Client-IP")).toBe("203.0.113.7");
    expect(h.get("X-Trapdoor-Edge")).toBe("edge-secret");
    expect(h.get("X-Trapdoor-Host")).toBe("app.example.com");
  });

  it("sends every request from a tarpitted IP to the sidecar", async () => {
    const res = await worker.fetch(req("/api/orders?x=1"), makeEnv(["tarpit:203.0.113.7/32"]), ctx);
    expect(await res.text()).toBe("sidecar");
    expect(lastSidecarCall()![0]).toBe(SIDECAR + "/api/orders?x=1");
  });

  it("matches tarpitted IPv6 by /64", async () => {
    const env = makeEnv(["tarpit:2001:0db8:0000:0001::/64"]);
    const res = await worker.fetch(req("/", "2001:db8:0:1:dead:beef::9"), env, ctx);
    expect(await res.text()).toBe("sidecar");
  });

});

describe("planted credentials from an unknown IP", () => {
  const forgedToken = TOKEN.slice(0, -1) + (TOKEN.endsWith("a") ? "b" : "a");
  const realAwsId = "AKIAZZZZZZZZZZZZZZZZ";
  const crossSite = { "Sec-Fetch-Site": "cross-site" };

  it.each<[string, string, Record<string, string>, string]>([
    ["token in Authorization", "/api/orders", { Authorization: `Bearer ${TOKEN}` }, "sidecar"],
    ["aws id in Authorization", "/api/orders", { Authorization: `AWS4-HMAC-SHA256 Credential=${AWS_ID}/x` }, "sidecar"],
    ["token in the URL", `/api/orders?k=${TOKEN}`, {}, "sidecar"],
    ["real one after a lookalike", `/api/orders?a=${realAwsId}&b=${AWS_ID}`, {}, "sidecar"],
    ["forged token", "/api/orders", { Authorization: `Bearer ${forgedToken}` }, "origin"],
    ["someone's real aws id", `/api/orders?k=${realAwsId}`, {}, "origin"],
    ["link from another site", `/api/orders?k=${TOKEN}`, crossSite, "origin"],
    ["auth header claiming cross-site", "/api/orders", { ...crossSite, "X-Api-Key": TOKEN }, "sidecar"],
  ])("%s", async (_name, path, headers, want) => {
    const res = await worker.fetch(req(path, "198.51.100.9", headers), makeEnv(), ctx);
    expect(await res.text()).toBe(want);
  });
});

describe("failing open", () => {
  it("serves real routes from origin when the sidecar is unreachable", async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (u.startsWith(SIDECAR)) throw new TypeError("connection refused");
      return new Response("origin");
    });
    const res = await worker.fetch(req("/api/orders"), makeEnv(["tarpit:203.0.113.7/32"]), ctx);
    expect(await res.text()).toBe("origin");
  });

  it("falls back to origin when the sidecar 5xxs", async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      return u.startsWith(SIDECAR) ? new Response("boom", { status: 502 }) : new Response("origin");
    });
    const res = await worker.fetch(
      req("/api/orders", "203.0.113.7", {}, { method: "POST", body: "a=1" }),
      makeEnv(["tarpit:203.0.113.7/32"]),
      ctx,
    );
    expect(await res.text()).toBe("origin");
  });

  it("returns 404 for decoys when the sidecar is unreachable", async () => {
    fetchMock.mockImplementation(async () => {
      throw new TypeError("connection refused");
    });
    const res = await worker.fetch(req("/.env"), makeEnv(), ctx);
    expect(res.status).toBe(404);
  });

  it("treats KV errors as not tarpitted", async () => {
    const res = await worker.fetch(req("/api/orders"), makeEnv([], true), ctx);
    expect(await res.text()).toBe("origin");
  });
});

describe("helpers", () => {
  it.each([
    ["203.0.113.7", "tarpit:203.0.113.7/32"],
    ["2001:db8:0:1:aaaa::5", "tarpit:2001:0db8:0000:0001::/64"],
    ["2001:db8::", "tarpit:2001:0db8:0000:0000::/64"],
    ["::ffff:198.51.100.200", "tarpit:198.51.100.200/32"],
    ["fe80::1%eth0", "tarpit:fe80:0000:0000:0000::/64"],
    ["not-an-ip", null],
    ["1:2:3:4:5:6:7:8:9", null],
    ["300.1.1.1", null],
  ])("kvKey(%s) = %s", (ip, want) => {
    expect(kvKey(ip)).toBe(want);
  });

  it("isDecoy honours exact vs prefix", () => {
    const list = [{ path: "/.env" }, { path: "/.git/", prefix: true }];
    expect(isDecoy("/.env", list)).toBe(true);
    expect(isDecoy("/.envx", list)).toBe(false);
    expect(isDecoy("/.git/config", list)).toBe(true);
  });
});
