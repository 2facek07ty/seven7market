# SEVEN MARKET customer authentication rollout

## Current status
- The storefront and admin authentication remain separate.
- `migrations/0001_customer_accounts.sql` defines the additive customer-account schema.
- No customer sign-in endpoint is enabled yet.
- WhatsApp is intentionally out of scope for this phase.
- Do not deploy a partially configured sign-in flow.

## Provider setup required before implementation

### Google sign-in
Create a Google OAuth 2.0 Web application client.
- Authorized JavaScript origin: `https://seven7market.sevenmarket7.workers.dev`
- Authorized redirect URI: `https://seven7market.sevenmarket7.workers.dev/api/auth/google/callback`
- Store the client ID and client secret as Cloudflare Worker secrets, never in HTML or Git.
- Use Authorization Code flow with state, nonce, PKCE where supported, exact redirect URI validation, and issuer/audience/signature validation.

### Email verification
Choose an email delivery provider that supports transactional messages and domain authentication.
Required configuration:
- API token as a Worker secret.
- Verified sender address on a domain controlled by the store.
- SPF and DKIM (and preferably DMARC) configured for that sending domain.
- Verification links/codes must be short-lived, single-use, rate-limited, and stored only as hashes.

### Phone verification
Choose an SMS provider that explicitly supports delivery to Moroccan (+212) mobile numbers.
Required configuration:
- Provider API credential as a Worker secret.
- Sender ID or approved originating number, subject to provider and local carrier rules.
- OTP must be short-lived, single-use, rate-limited by destination and IP, and stored only as a hash.
- Do not use the store's WhatsApp Business app as an SMS transport.

## Planned customer API (not implemented)
- `POST /api/customer/auth/email/request`
- `POST /api/customer/auth/email/verify`
- `POST /api/customer/auth/phone/request`
- `POST /api/customer/auth/phone/verify`
- `GET /api/customer/me`
- `POST /api/customer/logout`
- `GET /api/customer/orders`
- `GET /api/customer/club`
- `GET /api/auth/google/start`
- `GET /api/auth/google/callback`

## Security and data rules
- Customer sessions must use random opaque tokens; store only SHA-256 token hashes in D1.
- Set cookies HttpOnly, Secure, SameSite=Lax or Strict as compatible with OAuth callback, Path=/api.
- Validate Origin on state-changing browser requests and use CSRF protection.
- Never expose customer data from admin-only endpoints to a customer session.
- Do not link historical orders based on an unverified phone number. Require proof of phone ownership first.
- Link Google, email, and phone identities to one account only after proof of control of each identity; never merge accounts based on matching unverified email/phone.
- Award SEVEN CLUB points only through an idempotent ledger operation for eligible completed purchases, after the points policy is approved.
- Do not cache authenticated API responses in the service worker or browser cache.

## Rollout order
1. Confirm providers and credentials.
2. Apply and verify the D1 migration.
3. Implement and test customer sessions and email/phone verification.
4. Implement Google OAuth.
5. Add customer profile, order history, and SEVEN CLUB views.
6. Test account isolation, rate limits, CSRF, session expiry/revocation, and existing checkout/admin regression.
7. Deploy only after all provider secrets are configured and tests pass.
