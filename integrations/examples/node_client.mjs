// RMD PANEL API client example (Node 18+, no dependencies).
//   export RMD_PANEL_URL="https://panel.example.com/ADMIN_PATH"  # server panel: include hidden admin path; host panel: domain root only
//   export RMD_API_KEY="rmd_..."
//   node node_client.mjs
const base = process.env.RMD_PANEL_URL.replace(/\/$/, "") + "/api/v1";
const headers = {
  Authorization: "Bearer " + process.env.RMD_API_KEY,
  "Content-Type": "application/json",
  "X-RMD-Envelope": "1",
};

async function api(method, path, body, extraHeaders = {}) {
  const res = await fetch(base + path, {
    method,
    headers: { ...headers, ...extraHeaders },
    body: body ? JSON.stringify(body) : undefined,
  });
  const json = await res.json();
  if (!json.ok) throw new Error(json.error?.code + ": " + json.error?.message);
  return json.data;
}

const status = await api("GET", "/status");
console.log("panel", status.version, "clients", status.clients);

const client = await api("POST", "/clients", {
  username: "site_" + Date.now(),
  days: 30,
  client_limit: 2,
});
console.log("subscription:", client.subscription_url);
console.log("dns:", client.dns_primary, client.dns_secondary);

// Money operation with idempotency: safe to retry with the same key.
// Server panel form; host panel: POST /resellers/{id}/wallet/charge {amount}.
const charge = await api(
  "POST",
  `/resellers/${process.env.RMD_RESELLER_ID}/wallet`,
  { action: "credit", amount: 100000 },
  { "Idempotency-Key": "charge-" + Date.now() },
).catch((e) => ({ skipped: e.message }));
console.log("wallet charge:", charge);
