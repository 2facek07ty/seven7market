import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const source = readFileSync("worker.js", "utf8");
const start = source.indexOf("function resolveAdminPermission(path, method) {");
assert.notEqual(start, -1, "Central administrator permission resolver must exist");
const end = source.indexOf("\n}\n\nasync function adminHasPermission", start);
assert.notEqual(end, -1, "Permission resolver boundary must be identifiable");

const resolverSource = source.slice(start, end + 2);
const resolveAdminPermission = vm.runInNewContext(`${resolverSource}; resolveAdminPermission`);

const cases = [
  ["/api/ads/public", "GET", null],
  ["/api/products", "GET", null],
  ["/api/orders", "POST", null],
  ["/api/pos/login", "POST", null],
  ["/api/pos/logout", "POST", null],
  ["/api/pos/session", "GET", null],
  ["/api/admin/challenge", "POST", null],
  ["/api/login", "POST", null],
  ["/api/admin/session", "GET", null],
  ["/api/orders", "GET", "orders.read"],
  ["/api/orders/42/status", "PUT", "orders.manage"],
  ["/api/orders/42/delivery-fee", "PUT", "orders.manage"],
  ["/api/orders/42/items", "PUT", "orders.manage"],
  ["/api/orders/42/archive", "PUT", "orders.archive"],
  ["/api/club/members/7/points", "POST", "club.points.manage"],
  ["/api/admin/users", "GET", "admin.manage"],
  ["/api/products", "POST", "catalog.manage"],
  ["/api/unlisted-sensitive-route", "GET", "admin.manage"],
  ["/api/unlisted-sensitive-route", "POST", "admin.manage"],
  ["/health", "GET", null],
];

for (const [path, method, expected] of cases) {
  assert.equal(
    resolveAdminPermission(path, method),
    expected,
    `${method} ${path} must resolve to ${String(expected)}`
  );
}

console.log(`Administrator route-policy tests passed (${cases.length} cases).`);
