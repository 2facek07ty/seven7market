# SEVEN MARKET — Administrator authorization matrix

Status: implementation specification for review; not a production authorization policy yet.
Default rule: deny every permission not explicitly granted below. The owner account is the only account allowed to manage administrator accounts and permission assignments.

## Account model

- Exactly two administrator roles are in scope now: `owner` and `admin_two`.
- A second store branch is out of scope for the current rollout.
- POS cashier/branch-manager identities and sessions remain separate from administrator identities.
- Each administrator must use an individual username and password.
- Sessions must be revocable server-side. Deactivating an administrator or changing their password must revoke all their active sessions.
- Never store plaintext passwords or session tokens. Store a password hash with a unique salt and store only a hash of each random session token.
- The initial owner account must be bootstrapped through a one-time secure setup path or deployment secret; never ship a default password.

## Explicit grants for admin_two

| Area | Permission | Decision | Notes |
|---|---|---:|---|
| Staff | Create POS employee account | Allow | Creation only |
| Staff | Read attendance/productivity reports | Allow | No editing of records |
| Staff | Edit employee profile | Deny | Owner only |
| Staff | Change employee password/PIN or role | Deny | Owner only |
| Staff | Delete, suspend, or reactivate employee | Deny | Owner only |
| Orders | Read operational order queue and statuses | Allow | Operational work only |
| Orders | Change order workflow status | Allow | Keep immutable audit trail |
| Orders | Adjust delivery fee on an individual order | Allow | Record before/after and actor |
| Returns | Record a return and its reason/items | Allow | No financial refund authority |
| Returns | Approve/execute monetary refund | Deny | Owner only |
| Customers | Soft-delete a customer account | Allow | Preserve orders and transaction history |
| Customers | Restore a soft-deleted account | Allow | Audit restoration |
| SEVEN CLUB | Manually add/correct member points | Allow | Record reason and before/after balance |
| SEVEN CLUB | Approve point redemption and confirm reward handover | Allow | Record redemption and handover |
| SEVEN CLUB | Read monthly leaderboard and member points | Allow | Read-only |
| SEVEN CLUB | Confirm monthly prize delivery | Allow | Record recipient, prize, date, actor |
| SEVEN CLUB | Change earning rules, joining rules, ranking rules, prize values/splits | Deny | Owner only |
| Dashboard | View counts of new, preparing, ready, and awaiting-delivery orders | Allow | Operational counts only |
| Finance | View sales reports, revenue comparisons, costs, or profit | Deny | Owner only |
| Private evaluations | View confidential worker evaluations/disciplinary notes | Deny | Owner only |
| Administration | Create/edit/deactivate administrators or change permissions | Deny | Owner only |
| Audit | Read audit history | Allow | No update/delete access |
| Audit | Modify or delete audit history | Deny | Database-enforced append-only records |

## Not yet granted

Product/catalog editing, category management, advertisement management, branch settings, customer personal-data exports, and any other capability not explicitly listed above remain denied to `admin_two` until the owner explicitly defines them.

## Required implementation controls

1. Authorization must be checked inside the Worker for every protected API route and HTTP method; hiding UI controls is not security.
2. Use a centralized permission map and fail closed if a permission is missing or the administrator is inactive.
3. Do not infer permissions from client-supplied role names, IDs, or request bodies.
4. Bind every session to an administrator record; validate session revocation and account status on every request.
5. Enforce same-origin checks for state-changing browser requests and use secure, HttpOnly, SameSite cookies.
6. Add login throttling and generic authentication errors; do not reveal whether a username exists.
7. Audit sensitive actions with actor, action, target, timestamp, and minimal before/after details. Never log passwords, PINs, session tokens, or unnecessary customer secrets.
8. Keep owner-only permissions server-side and prevent `admin_two` from changing their own role or permission rows.
9. Test both allowed and denied cases for every route/method against a preview D1 database before deployment.
10. Preserve the legacy login as a controlled migration fallback only until the new owner account is verified; then remove or explicitly disable the fallback.

## Deployment boundary

The schema migration is additive. Do not apply it to production until the Worker authentication, permission enforcement, owner bootstrap, migration rollback/backup plan, and preview-D1 tests are complete. Do not merge or deploy this draft merely because the SQL migration succeeds.
