# Safe preview and activation procedure — administrator accounts

## Current deployment boundary

- The top-level D1 binding `DB` points to production database `seven7market-db`.
- The feature branch also defines a separate named Wrangler environment, `env.preview`, whose Worker name is `seven7market-preview` and whose `DB` binding points to the isolated database `seven7market-preview`.
- Do not run a migration command without explicitly selecting the `preview` environment when working on this feature.
- Do not deploy the feature branch to the production Worker.

## Local-only test path

1. Use a local checkout of this branch.
2. Install the Wrangler version already used by the project.
3. Apply migrations to Wrangler's local D1 state only:
   `npx wrangler d1 migrations apply seven7market-db --local`
4. Create an untracked `.dev.vars` file with randomly generated `ADMIN_BOOTSTRAP_TOKEN` and `ADMIN_PASSWORD_PEPPER` values, each at least 32 characters. Never commit this file or paste either value into chat.
5. Start the local Worker with `npx wrangler dev`.
6. Open `/admin-setup.html` on the local Worker, create the owner account, then sign in at `/admin.html`.
7. Create the single second-administrator account from the owner panel and run the role/route tests.

## Isolated Cloudflare preview database

The current configuration uses a named Wrangler environment (`env.preview`), not the D1 `preview_database_id` field. Select the environment explicitly in every Wrangler command:

1. Confirm `wrangler.jsonc` has the production database only in the top-level binding and the isolated test database only under `env.preview.d1_databases`.
2. Check the pending migration list for the preview environment:
   `npx wrangler d1 migrations list seven7market-preview --env preview --remote`
3. Apply migrations only to that preview environment:
   `npx wrangler d1 migrations apply seven7market-preview --env preview --remote`
4. Confirm the command output identifies the preview database and that migration `0003_admin_accounts_permissions.sql` was applied. Do not proceed if Wrangler reports the production database name or ID.
5. Set `ADMIN_BOOTSTRAP_TOKEN` and `ADMIN_PASSWORD_PEPPER` as secrets for the preview Worker only:
   `npx wrangler secret put ADMIN_BOOTSTRAP_TOKEN --env preview`
   `npx wrangler secret put ADMIN_PASSWORD_PEPPER --env preview`
   Enter secret values directly into the secure terminal prompt. Never put either value in source code, `wrangler.jsonc`, GitHub, or chat. Keep `ADMIN_PASSWORD_PEPPER` stable; changing it without re-encrypting every stored verifier will make all administrator accounts unable to log in. The bootstrap token can be removed after the owner account is created.
6. Deploy only the preview Worker:
   `npx wrangler deploy --env preview`
7. Open the preview Worker URL shown by Wrangler, not the public production URL. Test owner bootstrap, second-admin creation, role permissions, session revocation, customer checkout, public catalogue, and independent POS login against the preview Worker.
8. If a command's target is ambiguous, stop and inspect the effective Wrangler configuration before proceeding. Never substitute `--remote` alone for `--env preview --remote`.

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

- The Worker JavaScript syntax and full request behavior must pass GitHub Actions checks and a Cloudflare Workers preview.
- Administrator passwords are derived in the browser with PBKDF2-HMAC-SHA-256 (600,000 iterations). Login uses a short-lived, single-use server challenge and an HMAC proof; the reusable password-derived verifier is never sent in the login request, and the Worker does not run PBKDF2 for administrator login. Measure browser responsiveness on the actual Android devices before production use.
- The existing POS PIN hashing remains separate and still performs PBKDF2 inside the Worker; its CPU cost must be checked against the Workers Free 10ms limit before assuming POS behavior is unaffected.
- The current POS schema does not expose attendance/productivity report APIs; those permissions cannot be claimed as implemented until those reports exist.
- Per-order delivery-fee updates and quantity changes for existing order lines have dedicated manager APIs and audit events. The current order editor deliberately does not add or delete order lines.
- Customer soft deletion/restoration and attendance/productivity report APIs remain pending because the current storefront/POS schema and UI do not yet expose a complete customer-account or attendance workflow.
- Manual point corrections, redemptions, and reward handover have audited SEVEN CLUB endpoints; monthly prize-ranking/rules configuration remains owner-only and is not part of this implementation.
