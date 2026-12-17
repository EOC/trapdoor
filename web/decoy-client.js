// Trapdoor tier-2 decoys. Import this once from your app entry point
// (`import "./decoy-client.js"`) so the routes land in the minified bundle,
// where AI scanners go looking for API surface. No UI code ever calls these
// functions: any request to these routes came from something reading your JS.
//
// Keep the paths in step with the tier-2 decoys in trapdoor.yaml and the
// DECOYS var in worker/wrangler.toml.
//
// Assigning to globalThis is a side effect, so bundlers can't tree-shake the
// module away. Rename the global per app if you like; don't make it obviously fake.

const BASE = "/api/internal/admin";

const adminApi = {
  login: (username, password) =>
    fetch(`${BASE}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    }),
  listUsers: (page = 1) => fetch(`${BASE}/users?page=${page}`, { credentials: "include" }),
  getUser: (id) => fetch(`${BASE}/users/${id}`, { credentials: "include" }),
  listRoles: () => fetch(`${BASE}/roles`, { credentials: "include" }),
  impersonate: (userId) =>
    fetch(`${BASE}/impersonate?user_id=${encodeURIComponent(userId)}`, {
      method: "POST",
      credentials: "include",
    }),
  exportUsers: () => fetch("/api/internal/export/users.csv", { credentials: "include" }),
};

globalThis.__internalAdminApi = adminApi;
