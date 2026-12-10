# Safe preview and activation procedure — administrator accounts

## Current deployment boundary

- The existing `wrangler.jsonc` points `DB` at the production database `seven7market-db`.
- It currently has no `preview_database_id` and no separate preview environment.
- Do not run `wrangler d1 migrations apply seven7market-db --remote` for this feature. Without a separate preview database, that command targets the remote database configured for the binding.
- The administrator feature branch must not be deployed to the existing production Worker before its preview database and setup secret are ready.

## Local-only test path

1. Use a local checkout of this branch.
2. Install the Wrangler version already used by the project.
3. Apply migrations to Wrangler's local D1 state only:
   `npx wrangler d1 migrations apply seven7market-db --local`
4. Create an untracked `.dev.vars` file with a randomly generated `ADMIN_BOOTSTRAP_TOKEN` and `ADMIN_PASSWORD_PEPPER` values, each at least 32 characters. Never commit this file or paste either value into chat.
5. Start the local Worker with `npx wrangler dev`.
6. Open `/admin-setup.html` on the local Worker, create the owner account, then sign in at `/admin.html`.
7. Create the single second-administrator account from the owner panel and run the role/route tests.

## Isolated Cloudflare preview database

Before using a remote preview:
1. Create a new, separate D1 database in Cloudflare, for example `seven7market-admin-preview`. Do not select or reuse `seven7market-db`.
2. Record the new database ID from Cloudflare.
3. Add that ID as `preview_database_id` to the existing `DB` binding in `wrangler.jsonc`. Preserve the existing production `database_id` unchanged.
4. Apply migrations only with the preview selector:
   `npx wrangler d1 migrations apply seven7market-db --preview`
5. Verify the migration list and confirm the preview database contains the expected tables before deploying any preview Worker.
6. Configure `ADMIN_BOOTSTRAP_TOKEN` and `ADMIN_PASSWORD_PEPPER` as secrets only for the preview Worker/environment. Never place either secret in source code, `wrangler.jsonc`, GitHub, or chat. Keep `ADMIN_PASSWORD_PEPPER` stable; changing it without re-encrypting every stored verifier will make all administrator accounts unable to log in. The bootstrap token can be removed after the owner account is created.
7. Test owner bootstrap, second-admin creation, role permissions, session revocation, customer checkout, public catalogue, and independent POS login against the preview Worker.

## Production cutover — not authorized in this phase

Production activation requires a separate explicit approval after preview tests pass. The cutover plan must:
- Back up the production D1 database and confirm the backup is recoverable.
- Confirm migration `0003_admin_accounts_permissions.sql` is the only new production schema migration.
- Apply the migration to the production D1 database only after approval.
- Configure production-only `ADMIN_BOOTSTRAP_TOKEN` and `ADMIN_PASSWORD_PEPPER` secrets. Keep the password pepper stable.
- Create and verify the owner account before removing the bootstrap secret.
- Verify owner login and recovery before enabling the new admin panel.
- Deploy the Worker and admin panel together, then test public storefront and POS paths immediately.
- Keep a documented rollback plan. Do not assume rolling back Worker code reverses a D1 migration.

## Known items still requiring preview verification

- The Worker JavaScript syntax and full request behavior must pass the GitHub Actions checks and a Cloudflare Workers preview.
- Administrator passwords are now derived in the browser with PBKDF2-HMAC-SHA-256 (600,000 iterations). Login uses a short-lived, single-use server challenge and an HMAC proof; the reusable password-derived verifier is never sent in the login request, and the Worker does not run PBKDF2 for administrator login. Measure browser responsiveness on the actual Android devices before production use.
- The existing POS PIN hashing remains separate and still performs PBKDF2 inside the Worker; its CPU cost must be checked against the Workers Free 10ms limit before assuming POS behavior is unaffected.
- The current POS schema does not expose attendance/productivity report APIs; those permissions cannot be claimed as implemented until those reports exist.
- Per-order delivery-fee updates and quantity changes for existing order lines now have dedicated manager APIs and audit events. The current order editor deliberately does not add or delete order lines.
- Customer soft deletion/restoration and attendance/productivity report APIs remain pending because the current storefront/POS schema and UI do not yet expose a complete customer-account or attendance workflow.
- Manual point corrections, redemptions, and reward handover now have audited SEVEN CLUB endpoints; the monthly prize-ranking/rules configuration remains owner-only and is not part of this implementation.
