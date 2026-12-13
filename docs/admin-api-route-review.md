# SEVEN MARKET Worker API review — administrator migration

Reviewed against the current `worker.js`, `admin.html`, and storefront `index.html` on the administrator feature branch. This is a route inventory and migration plan, not an authorization change.

## Existing authentication model

- `POST /api/login` accepts one shared `ADMIN_PASSWORD` secret and creates a signed cookie session.
- The session payload is stateless and is not associated with an individual administrator row.
- Most administrative APIs call `verifySession(request, env.ADMIN_PASSWORD)`.
- `admin.html` currently asks only for a password; it has no administrator username or role-aware interface.
- `admin.html`'s `logout()` currently stops polling and reloads the page; it does not call the existing `POST /api/logout` endpoint to clear the cookie.
- The generic API gate checks that `ADMIN_PASSWORD` exists, but that check alone is not authentication.

## Routes that must remain public or independently authenticated

| Route | Current purpose | Migration treatment |
|---|---|---|
| `GET /api/ads/public` | Storefront public ads | Remain public |
| `GET /api/products` | Storefront product catalogue | Remain public; inspect response fields for data minimization |
| `POST /api/orders` | Customer submits an order | Remain public with validation, abuse controls, and same-origin protections where applicable |
| `POST /api/pos/login` | POS employee/device login | Keep POS authentication separate |
| `POST /api/pos/logout` | POS session revocation | Keep POS authentication separate |
| `GET /api/pos/session` | POS session status | Keep POS authentication separate |

## Administrative route groups

These routes are currently protected by the shared admin session in their route handlers or by the generic mutation guard, and need explicit role/permission checks during migration:

- POS administration: `GET/POST /api/pos/employees`, `PUT/DELETE /api/pos/employees/:id`, `GET/POST /api/pos/terminals`, `PUT/DELETE /api/pos/terminals/:id`, and `GET /api/pos/schema-status`.
- Product/catalog administration: `POST /api/products/bulk-category`, `GET/POST /api/categories`, `PUT/DELETE /api/categories/:id`, `POST /api/demo-products`, `DELETE /api/demo-products`, `POST /api/products`, `POST /api/product-groups`, `PUT/DELETE /api/products/:id`, and `POST/PUT/DELETE /api/branch-products`.
- Advertisement administration: `GET/POST /api/ads`, `PUT/DELETE /api/ads/:id`.
- SEVEN CLUB administration: `GET /api/club/summary`, `GET /api/club/members`, `GET /api/club/members/:id/transactions`, `POST /api/club/members`, and `POST /api/club/purchases`.
- Orders: `GET /api/orders`, `GET /api/orders/archived`, `PUT /api/orders/:id/archive`, `PUT /api/orders/:id/restore`, and `PUT /api/orders/:id/status`.

## Review findings requiring explicit handling

1. `GET /api/branches` is currently inside the API router but does not call `verifySession`; the global check only verifies that the legacy secret is configured. Confirm whether this route should be admin-only (the current admin panel consumes it) and protect it accordingly.
2. `GET /api/branch-products` has no visible admin-session check in its handler. Confirm whether any storefront/public client depends on it before restricting it; do not assume it is admin-only.
3. `GET /api/products` is used by the public storefront and must not be blanket-blocked by the new administrator middleware.
4. `POST /api/orders` is the customer checkout path and must remain available without an admin session.
5. POS login/session endpoints are a separate identity boundary. Do not make POS sessions authenticate as administrators or vice versa.
6. The current admin logout UI does not call `/api/logout`; the migration should make logout revoke the database session and clear the cookie.
7. A route-by-route method matrix is required. Do not protect only by URL prefix: a single URL may support both public reads and privileged writes.
8. `GET /api/club/summary` includes sales totals and purchase amounts. The agreed admin-two dashboard must not receive these finance fields. Its response should be permission-filtered or replaced with a dedicated operational summary.
9. `GET /api/orders` returns customer and order details. The agreed role may handle orders, but response fields should be limited to what is needed for fulfilment.
10. The current shared session verifier and `ADMIN_PASSWORD` check cannot identify an actor for audit logs. All protected handlers must use the authenticated administrator identity from the database session.

## Proposed safe migration sequence

1. Add admin login/session/bootstrap helpers without changing the existing public storefront or POS routes.
2. Add `GET /api/admin/session` (or equivalent) to return authenticated identity and effective permissions for the panel.
3. Replace the admin panel password-only form with username + password and make logout revoke the active database session.
4. Create a centralized server-side route/method permission map; deny by default and pass the authenticated admin record to handlers for audit events.
5. Split finance-sensitive Club summary data from operational member/points data; ensure admin-two cannot retrieve finance fields even by direct API calls.
6. Resolve the two currently unguarded admin-panel reads (`/api/branches` and `/api/branch-products`) only after confirming their storefront dependencies.
7. Preserve the public customer order submission, public catalogue, public ads, and independent POS authentication.
8. Test every method and role against a Cloudflare D1 preview database, including revoked sessions and disabled accounts.

## Safety boundary

No Worker route or UI code is changed by this review. No migration is applied to production. Do not merge/deploy until the implementation and preview-D1 test matrix pass.


## Implemented on the administrator feature branch

The following changes now exist in the Worker and admin panel on this branch only:

- Individual username/password login, one-time owner bootstrap, database-backed sessions, logout revocation, account disable/password-reset revocation, and an owner-only second-admin account manager.
- A centralized fail-closed API permission resolver. Public product catalogue, public ads, customer order submission, and the separate POS login/session endpoints remain outside administrator authentication.
- Admin-two grants: operational order reads/status updates, per-order delivery-fee updates, quantity updates on existing order lines, SEVEN CLUB reads, manual points adjustments/redemptions/reward handover, POS cashier-account creation only, and read-only audit history.
- Owner-only order archive/restore, POS device management, employee editing/deactivation, product/catalogue/ads administration, and administrator-account management.
- Admin-two responses omit monthly sales totals and transaction amount fields; audit details are filtered to omit purchase amount and sales summary fields.
- Important administrator actions now write audit entries, including account changes, POS employee creation, order status/fee/item changes, points adjustments, redemptions, and reward handover.

## Deliberate remaining gaps

- POS attendance/productivity report endpoints do not yet exist; the permission must not be advertised as active until those APIs are built and tested.
- Customer-account soft-delete/restore is not implemented because the current app does not yet expose a complete customer-account entity/workflow.
- Order editing currently changes quantities on existing order lines only. It does not add/remove product lines or rewrite historical product prices.
- Monthly leaderboard/prize-rule configuration and financial reports remain owner-only and outside the admin-two UI.
- Cloudflare D1 preview integration, Workers runtime behavior, PBKDF2 CPU cost, and full end-to-end route tests remain blocking checks before deployment.
