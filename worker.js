
async function ensureClubTables(db) {
  await db.prepare("CREATE TABLE IF NOT EXISTS club_members (id INTEGER PRIMARY KEY AUTOINCREMENT, membership_no TEXT NOT NULL UNIQUE, first_name TEXT NOT NULL, phone TEXT NOT NULL UNIQUE, points_balance INTEGER NOT NULL DEFAULT 0, lifetime_earned INTEGER NOT NULL DEFAULT 0, show_leaderboard INTEGER NOT NULL DEFAULT 0, is_active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
  await db.prepare("CREATE TABLE IF NOT EXISTS club_transactions (id INTEGER PRIMARY KEY AUTOINCREMENT, member_id INTEGER NOT NULL, branch_id INTEGER NOT NULL, invoice_ref TEXT NOT NULL, amount_cents INTEGER NOT NULL DEFAULT 0, points_earned INTEGER NOT NULL DEFAULT 0, points_redeemed INTEGER NOT NULL DEFAULT 0, transaction_type TEXT NOT NULL DEFAULT 'purchase', staff_name TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(member_id) REFERENCES club_members(id), FOREIGN KEY(branch_id) REFERENCES branches(id), UNIQUE(branch_id, invoice_ref))").run();
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_club_transactions_member_date ON club_transactions(member_id, created_at)").run();
}
const SESSION_COOKIE = "seven_admin_session";
const SESSION_DURATION = 8 * 60 * 60;

function json(data, status = 200, headers = {}) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store", ...headers }
  });
}

function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function clearSessionCookie() {
  return `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=0`;
}


const ADMIN_SESSION_DURATION = 8 * 60 * 60;
const ADMIN_PASSWORD_ITERATIONS = 600000;
const ADMIN_TWO_GRANTS = [
  "orders.read",
  "orders.manage",
  "club.read",
  "club.points.manage",
  "staff.create",
  "audit.read"
];

function readCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(new RegExp("(?:^|;\\s*)" + name + "=([^;]+)"));
  return match ? match[1] : "";
}

async function sha256Base64Url(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return toBase64Url(new Uint8Array(digest));
}

function validAdminVerifier(value, expectedLength) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) return false;
  try { return fromBase64Url(value).length === expectedLength; } catch { return false; }
}

async function adminPepperKey(pepper, usages) {
  if (typeof pepper !== "string" || pepper.length < 32) throw new Error("ADMIN_PASSWORD_PEPPER is not configured");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(pepper));
  return crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, usages);
}

async function encryptAdminVerifier(verifier, pepper) {
  if (!validAdminVerifier(verifier, 32)) throw new Error("Invalid password verifier");
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await adminPepperKey(pepper, ["encrypt"]);
  const encrypted = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    fromBase64Url(verifier)
  ));
  const packed = new Uint8Array(iv.length + encrypted.length);
  packed.set(iv, 0);
  packed.set(encrypted, iv.length);
  return toBase64Url(packed);
}

async function decryptAdminVerifier(encryptedVerifier, pepper) {
  const packed = fromBase64Url(encryptedVerifier);
  if (packed.length !== 60) throw new Error("Invalid encrypted verifier");
  const iv = packed.slice(0, 12);
  const encrypted = packed.slice(12);
  const key = await adminPepperKey(pepper, ["decrypt"]);
  const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, encrypted);
  return new Uint8Array(decrypted);
}

async function verifyAdminProof(encryptedVerifier, challenge, proof, pepper) {
  if (!validAdminVerifier(proof, 32)) return false;
  try {
    const verifier = await decryptAdminVerifier(encryptedVerifier, pepper);
    const key = await crypto.subtle.importKey(
      "raw",
      verifier,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );
    return await crypto.subtle.verify(
      "HMAC",
      key,
      fromBase64Url(proof),
      new TextEncoder().encode(challenge)
    );
  } catch {
    return false;
  }
}

function constantTimeTextEqual(a, b) {
  const left = new TextEncoder().encode(String(a));
  const right = new TextEncoder().encode(String(b));
  let diff = left.length ^ right.length;
  const size = Math.max(left.length, right.length);
  for (let i = 0; i < size; i++) diff |= (left[i] || 0) ^ (right[i] || 0);
  return diff === 0;
}

async function createAdminDbSession(db, adminId) {
  const token = toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = await sha256Base64Url(token);
  await db.prepare(
    "INSERT INTO admin_sessions (admin_user_id, token_hash) VALUES (?, ?)"
  ).bind(adminId, tokenHash).run();
  return token;
}

async function getAdminDbSession(request, db) {
  const token = readCookie(request, SESSION_COOKIE);
  if (!token || token.length > 200) return null;
  const tokenHash = await sha256Base64Url(token);
  const row = await db.prepare(
    "SELECT s.id AS session_id, s.admin_user_id, u.username, u.display_name, u.role, u.is_active " +
    "FROM admin_sessions s JOIN admin_users u ON u.id = s.admin_user_id " +
    "WHERE s.token_hash = ? AND s.revoked_at IS NULL AND u.is_active = 1 " +
    "AND julianday('now') - julianday(s.created_at) <= ?"
  ).bind(tokenHash, ADMIN_SESSION_DURATION / 86400).first();
  if (!row) return null;
  await db.prepare("UPDATE admin_sessions SET last_seen_at = CURRENT_TIMESTAMP WHERE id = ?").bind(row.session_id).run();
  return row;
}

async function writeAdminAudit(db, actorId, action, targetType, targetId, details = {}) {
  const safeDetails = JSON.stringify(details).slice(0, 4000);
  await db.prepare(
    "INSERT INTO admin_audit_logs (actor_admin_id, action_key, target_type, target_id, details_json) VALUES (?, ?, ?, ?, ?)"
  ).bind(actorId || null, action, targetType || null, targetId == null ? null : String(targetId), safeDetails).run();
}

function resolveAdminPermission(path, method) {
  if (path === "/api/ads/public" && method === "GET") return null;
  if (path === "/api/admin/challenge" && method === "POST") return null;
  // These handlers perform their own challenge/session verification before returning data.
  if (path === "/api/login" && method === "POST") return null;
  if (path === "/api/admin/session" && method === "GET") return null;
  if (path === "/api/products" && method === "GET") return null;
  if (path === "/api/orders" && method === "POST") return null;
  if (path === "/api/pos/login" && method === "POST") return null;
  if (path === "/api/pos/logout" && method === "POST") return null;
  if (path === "/api/pos/session" && method === "GET") return null;

  if (path === "/api/branches" && method === "GET") return "orders.read";
  if (path === "/api/orders" && method === "GET") return "orders.read";
  if (path === "/api/orders/summary" && method === "GET") return "orders.read";
  if (path === "/api/orders/archived" && method === "GET") return "orders.read";
  if (/^\/api\/orders\/\d+\/status$/.test(path) && method === "PUT") return "orders.manage";
  if (/^\/api\/orders\/\d+\/delivery-fee$/.test(path) && method === "PUT") return "orders.manage";
  if (/^\/api\/orders\/\d+\/items$/.test(path) && method === "PUT") return "orders.manage";
  if (/^\/api\/orders\/\d+\/(archive|restore)$/.test(path) && method === "PUT") return "orders.archive";

  if (path === "/api/pos/employees" && method === "POST") return "staff.create";
  if (path === "/api/pos/employees" || /^\/api\/pos\/employees\/\d+$/.test(path)) return "staff.manage";
  if (path === "/api/pos/terminals" || /^\/api\/pos\/terminals\/\d+$/.test(path)) return "staff.manage";
  if (path === "/api/pos/schema-status" && method === "GET") return "staff.manage";

  if (path === "/api/club/summary" && method === "GET") return "club.read";
  if (path === "/api/club/members" && method === "GET") return "club.read";
  if (/^\/api\/club\/members\/\d+\/transactions$/.test(path) && method === "GET") return "club.read";
  if (/^\/api\/club\/members\/\d+\/(points|redeem|handover)$/.test(path) && method === "POST") return "club.points.manage";

  if (path === "/api/admin/audit" && method === "GET") return "audit.read";
  if (path === "/api/admin/users" && (method === "GET" || method === "POST")) return "admin.manage";
  if (/^\/api\/admin\/users\/\d+\/(status|password)$/.test(path) && method === "PATCH") return "admin.manage";

  if (path === "/api/ads" || /^\/api\/ads\/\d+$/.test(path)) return "catalog.manage";
  if (path === "/api/categories" || /^\/api\/categories\/\d+$/.test(path)) return "catalog.manage";
  if (path === "/api/products/bulk-category" || path === "/api/products" ||
      path === "/api/product-groups" || /^\/api\/products\/\d+$/.test(path) ||
      path === "/api/branch-products" || /^\/api\/branch-products\//.test(path) ||
      path === "/api/demo-products") return "catalog.manage";

  if (path.startsWith("/api/")) {
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) return "admin.manage";
    if (method === "GET") return "admin.manage";
  }
  return null;
}

async function adminHasPermission(db, admin, permission) {
  if (!admin) return false;
  if (admin.role === "owner") return true;
  if (admin.role !== "admin_two") return false;
  const row = await db.prepare(
    "SELECT is_allowed FROM admin_permissions WHERE admin_user_id = ? AND permission_key = ?"
  ).bind(admin.admin_user_id, permission).first();
  return Number(row?.is_allowed || 0) === 1;
}

function adminCookie(token) {
  return SESSION_COOKIE + "=" + token + "; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=" + ADMIN_SESSION_DURATION;
}

function validProduct(data) {
  return data &&
    typeof data.name === "string" &&
    data.name.trim().length > 0 &&
    data.name.length <= 150 &&
    typeof data.price === "number" &&
    Number.isFinite(data.price) &&
    data.price >= 0 &&
    typeof data.category === "string" &&
    data.category.trim().length > 0 &&
    data.category.length <= 60 &&
    (data.image === undefined || typeof data.image === "string") &&
    (data.subcategory === undefined || (typeof data.subcategory === "string" && data.subcategory.length <= 60)) &&
    (data.description === undefined || typeof data.description === "string") &&
    (data.variant_label === undefined || (typeof data.variant_label === "string" && data.variant_label.length <= 100)) &&
    (data.display_areas === undefined || (
      Array.isArray(data.display_areas) &&
      data.display_areas.length <= 4 &&
      data.display_areas.every(area => ["kids_corner","school_corner","birthday_corner","personal_care_corner"].includes(area))
    )) &&
    (data.stock === undefined ||
      (Number.isInteger(Number(data.stock)) && Number(data.stock) >= 0));
}

function validBranchProduct(data) {
  return data &&
    Number.isInteger(Number(data.branch_id)) &&
    Number(data.branch_id) > 0 &&
    Number.isInteger(Number(data.product_id)) &&
    Number(data.product_id) > 0 &&
    typeof data.price === "number" &&
    Number.isFinite(data.price) &&
    data.price >= 0 &&
    Number.isInteger(Number(data.stock_quantity)) &&
    Number(data.stock_quantity) >= 0 &&
    (data.is_available === undefined ||
      [0, 1, true, false].includes(data.is_available));
}

function validOfferData(data) {
  const isOffer = data.is_offer === 1 ||
    data.is_offer === true ||
    data.is_offer === "1";

  const isNew = data.is_new_featured === 1 ||
    data.is_new_featured === true ||
    data.is_new_featured === "1";

  let offerPrice = null;
  let offerEndsAt = null;

  if (isOffer) {
    offerPrice = Number(data.offer_price);

    if (
      !Number.isFinite(offerPrice) ||
      offerPrice <= 0 ||
      offerPrice >= data.price
    ) {
      return { valid: false };
    }

    if (data.offer_ends_at) {
      if (typeof data.offer_ends_at !== "string") {
        return { valid: false };
      }

      const date = new Date(data.offer_ends_at);

      if (Number.isNaN(date.getTime())) {
        return { valid: false };
      }

      offerEndsAt = date.toISOString();
    }
  }

  return {
    valid: true,
    is_offer: isOffer ? 1 : 0,
    offer_price: isOffer ? offerPrice : null,
    offer_ends_at: isOffer ? offerEndsAt : null,
    is_new_featured: isNew ? 1 : 0
  };
}


async function ensureAdsSchema(db) {
  await db.prepare("CREATE TABLE IF NOT EXISTS store_ads (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', image_url TEXT NOT NULL, link_url TEXT NOT NULL DEFAULT '#shop', duration_seconds INTEGER NOT NULL DEFAULT 5, is_active INTEGER NOT NULL DEFAULT 1, sort_order INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_store_ads_active_order ON store_ads(is_active, sort_order, id)").run();
}

async function ensureProductGroupingSchema(db) {
  try { await db.prepare("ALTER TABLE products ADD COLUMN parent_product_id INTEGER").run(); } catch {}
  try { await db.prepare("ALTER TABLE products ADD COLUMN variant_label TEXT NOT NULL DEFAULT ''").run(); } catch {}
  try { await db.prepare("ALTER TABLE products ADD COLUMN display_areas TEXT NOT NULL DEFAULT '[]'").run(); } catch {}
  try { await db.prepare("ALTER TABLE products ADD COLUMN subcategory TEXT NOT NULL DEFAULT ''").run(); } catch {}
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_products_parent_product_id ON products(parent_product_id)").run();
}

async function ensureCategorySchema(db) {
  await db.prepare("CREATE TABLE IF NOT EXISTS product_categories (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, parent_name TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(name, parent_name))").run();
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_product_categories_parent ON product_categories(parent_name)").run();
  await db.prepare("INSERT OR IGNORE INTO product_categories (name, parent_name) SELECT DISTINCT trim(category), '' FROM products WHERE trim(COALESCE(category, '')) <> ''").run();
  await db.prepare("INSERT OR IGNORE INTO product_categories (name, parent_name) SELECT DISTINCT trim(subcategory), trim(category) FROM products WHERE trim(COALESCE(subcategory, '')) <> '' AND trim(COALESCE(category, '')) <> ''").run();
}

async function ensureOrderArchiveSchema(db) {
  try {
    await db.prepare("ALTER TABLE orders ADD COLUMN archived_at TEXT").run();
  } catch {}
  try {
    await db.prepare("CREATE INDEX IF NOT EXISTS idx_orders_branch_archived ON orders(branch_id, archived_at, id)").run();
  } catch {}
}

async function getDefaultBranch(db) {
  return db.prepare(
    "SELECT id, name FROM branches WHERE is_active = 1 ORDER BY id LIMIT 1"
  ).first();
}


async function hashPosPin(pin, saltHex) {
  const salt = saltHex
    ? Uint8Array.from(saltHex.match(/.{1,2}/g).map(byte => parseInt(byte, 16)))
    : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(pin),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 120000, hash: "SHA-256" },
    key,
    256
  );
  const hash = Array.from(new Uint8Array(bits), byte => byte.toString(16).padStart(2, "0")).join("");
  const saltValue = Array.from(salt, byte => byte.toString(16).padStart(2, "0")).join("");
  return { salt: saltValue, hash };
}

const POS_SESSION_COOKIE = "seven_pos_session";

function clearPosSessionCookie() {
  return `${POS_SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/api/pos; Max-Age=0`;
}

async function sha256Hex(value) {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, "0")).join("");
}

async function verifyPosSession(request, db) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)seven_pos_session=([^;]+)/);
  if (!match) return null;

  try {
    const token = decodeURIComponent(match[1]);
    if (!token || token.length > 200) return null;
    const tokenHash = await sha256Hex(token);
    return await db.prepare(`
      SELECT
        s.id AS session_id,
        e.id AS employee_id,
        e.branch_id,
        e.username,
        e.display_name,
        e.role,
        t.id AS terminal_id,
        t.terminal_code,
        t.terminal_name
      FROM pos_employee_sessions s
      JOIN pos_employees e ON e.id = s.employee_id
      JOIN pos_terminals t ON t.id = s.terminal_id
      WHERE s.token_hash = ?
        AND s.revoked_at IS NULL
        AND julianday(s.expires_at) > julianday('now')
        AND e.is_active = 1
        AND t.is_active = 1
        AND e.branch_id = t.branch_id
      LIMIT 1
    `).bind(tokenHash).first();
  } catch {
    return null;
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    let authenticatedAdmin = null;


    if (path === "/api/ads/public" && method === "GET") {
      try {
        await ensureAdsSchema(env.DB);
        const rows = await env.DB.prepare("SELECT id, title, description, image_url, link_url, duration_seconds FROM store_ads WHERE is_active = 1 ORDER BY sort_order ASC, id DESC LIMIT 12").all();
        return json(rows.results || [], 200, { "Cache-Control": "public, max-age=30, stale-while-revalidate=60" });
      } catch {
        return json({ error: "تعذر تحميل الإعلانات" }, 500);
      }
    }

    if (path.startsWith("/api/")) {
            await ensureAdsSchema(env.DB);
      await ensureProductGroupingSchema(env.DB);
      await ensureCategorySchema(env.DB);

      if (path === "/api/admin/bootstrap" && method === "POST") {
        if (request.headers.get("Origin") !== url.origin) return json({ error: "طلب غير مسموح" }, 403);
        try {
          const secret = env.ADMIN_BOOTSTRAP_TOKEN;
          if (!secret || secret.length < 32 || !env.ADMIN_PASSWORD_PEPPER || env.ADMIN_PASSWORD_PEPPER.length < 32) return json({ error: "إعداد مفاتيح التهيئة والأمان غير مكتمل" }, 503);
          const data = await request.json();
          const suppliedToken = typeof data.setup_token === "string" ? data.setup_token : "";
          if (suppliedToken.length > 256) return json({ error: "تعذر إتمام التهيئة" }, 403);
          if (!constantTimeTextEqual(await sha256Base64Url(suppliedToken), await sha256Base64Url(secret))) {
            return json({ error: "تعذر إتمام التهيئة" }, 403);
          }
          const count = await env.DB.prepare("SELECT COUNT(*) AS total FROM admin_users").first();
          if (Number(count?.total || 0) !== 0) return json({ error: "تم إنشاء حساب المالك بالفعل" }, 409);
          const username = typeof data.username === "string" ? data.username.trim().toLowerCase() : "";
          const displayName = typeof data.display_name === "string" ? data.display_name.trim() : "";
          const passwordHash = typeof data.password_hash === "string" ? data.password_hash : "";
          const passwordSalt = typeof data.password_salt === "string" ? data.password_salt : "";
          if (!/^[a-z0-9._-]{3,40}$/.test(username) || displayName.length < 2 || displayName.length > 80 ||
              !validAdminVerifier(passwordHash, 32) || !validAdminVerifier(passwordSalt, 16)) {
            return json({ error: "بيانات الحساب غير صالحة. تحقق من كلمة المرور واسم المستخدم." }, 400);
          }
          const encryptedPasswordHash = await encryptAdminVerifier(passwordHash, env.ADMIN_PASSWORD_PEPPER);
          const result = await env.DB.prepare(
            "INSERT INTO admin_users (username, display_name, password_hash, password_salt, role) VALUES (?, ?, ?, ?, 'owner')"
          ).bind(username, displayName, encryptedPasswordHash, passwordSalt).run();
          const ownerId = Number(result.meta.last_row_id);
          await writeAdminAudit(env.DB, ownerId, "admin.owner_bootstrapped", "admin_user", ownerId, { username });
          const token = await createAdminDbSession(env.DB, ownerId);
          return json({ success: true, message: "تم إنشاء حساب المالك", role: "owner" }, 201, { "Set-Cookie": adminCookie(token) });
        } catch (error) {
          console.error("Admin bootstrap failed:", error instanceof Error ? error.message : String(error));
          return json({ error: "تعذر إتمام التهيئة. تحقق من تطبيق ترحيل الإدارة." }, 503);
        }
      }

      if (path === "/api/admin/challenge" && method === "POST") {
        if (request.headers.get("Origin") !== url.origin) return json({ error: "طلب غير مسموح" }, 403);
        try {
          const data = await request.json();
          const username = typeof data.username === "string" ? data.username.trim().toLowerCase() : "";
          if (!/^[a-z0-9._-]{3,40}$/.test(username)) return json({ error: "تعذر بدء تسجيل الدخول" }, 400);
          const attempts = await env.DB.prepare(
            "SELECT COUNT(*) AS total FROM admin_login_attempts WHERE lower(username) = ? AND succeeded = 0 AND attempted_at >= datetime('now', '-15 minutes')"
          ).bind(username).first();
          if (Number(attempts?.total || 0) >= 8) return json({ error: "محاولات كثيرة. انتظر 15 دقيقة ثم حاول مجدداً." }, 429);
          if (!env.ADMIN_PASSWORD_PEPPER || env.ADMIN_PASSWORD_PEPPER.length < 32) return json({ error: "إعداد حماية كلمات المرور غير مكتمل" }, 503);
          const user = await env.DB.prepare(
            "SELECT password_salt, is_active FROM admin_users WHERE lower(username) = ? LIMIT 1"
          ).bind(username).first();
          const salt = user && Number(user.is_active) === 1 ? user.password_salt : toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
          const challenge = toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
          const challengeHash = await sha256Base64Url(challenge);
          await env.DB.prepare(
            "INSERT INTO admin_login_challenges (username, challenge_hash) VALUES (?, ?)"
          ).bind(username, challengeHash).run();
          await env.DB.prepare("DELETE FROM admin_login_challenges WHERE created_at < datetime('now', '-5 minutes')").run();
          return json({ challenge, salt, iterations: ADMIN_PASSWORD_ITERATIONS, hash: "SHA-256" }, 200, { "Cache-Control": "no-store" });
        } catch {
          return json({ error: "نظام الدخول غير جاهز. تحقق من ترحيل قاعدة البيانات." }, 503);
        }
      }

      if (path === "/api/login" && method === "POST") {
        if (request.headers.get("Origin") !== url.origin) return json({ error: "طلب غير مسموح" }, 403);
        try {
          const data = await request.json();
          const username = typeof data.username === "string" ? data.username.trim().toLowerCase() : "";
          const challenge = typeof data.challenge === "string" ? data.challenge : "";
          const proof = typeof data.proof === "string" ? data.proof : "";
          if (!/^[a-z0-9._-]{3,40}$/.test(username) || !validAdminVerifier(challenge, 32) || !validAdminVerifier(proof, 32)) {
            return json({ error: "اسم المستخدم أو كلمة المرور غير صحيحة" }, 401);
          }
          const attempts = await env.DB.prepare(
            "SELECT COUNT(*) AS total FROM admin_login_attempts WHERE lower(username) = ? AND succeeded = 0 AND attempted_at >= datetime('now', '-15 minutes')"
          ).bind(username).first();
          if (Number(attempts?.total || 0) >= 8) return json({ error: "محاولات كثيرة. انتظر 15 دقيقة ثم حاول مجدداً." }, 429);

          const challengeHash = await sha256Base64Url(challenge);
          const challengeUpdate = await env.DB.prepare(
            "UPDATE admin_login_challenges SET used_at = CURRENT_TIMESTAMP WHERE lower(username) = ? AND challenge_hash = ? AND used_at IS NULL AND created_at >= datetime('now', '-2 minutes')"
          ).bind(username, challengeHash).run();
          const challengeValid = Number(challengeUpdate.meta?.changes || 0) === 1;
          const user = await env.DB.prepare(
            "SELECT id, username, display_name, password_hash, role, is_active FROM admin_users WHERE lower(username) = ? LIMIT 1"
          ).bind(username).first();
          if (!env.ADMIN_PASSWORD_PEPPER || env.ADMIN_PASSWORD_PEPPER.length < 32) return json({ error: "إعداد حماية كلمات المرور غير مكتمل" }, 503);
          const dummyVerifier = await encryptAdminVerifier("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", env.ADMIN_PASSWORD_PEPPER);
          const verifier = user?.password_hash || dummyVerifier;
          const proofValid = await verifyAdminProof(verifier, challenge, proof, env.ADMIN_PASSWORD_PEPPER);
          const valid = challengeValid && !!user && Number(user.is_active) === 1 && proofValid;
          await env.DB.prepare("INSERT INTO admin_login_attempts (username, succeeded) VALUES (?, ?)").bind(username, valid ? 1 : 0).run();
          if (!valid) return json({ error: "اسم المستخدم أو كلمة المرور غير صحيحة" }, 401);
          await env.DB.prepare("UPDATE admin_users SET last_login_at = CURRENT_TIMESTAMP WHERE id = ?").bind(user.id).run();
          const token = await createAdminDbSession(env.DB, user.id);
          await writeAdminAudit(env.DB, user.id, "admin.login", "admin_user", user.id, {});
          return json({ success: true, message: "تم تسجيل الدخول", role: user.role }, 200, { "Set-Cookie": adminCookie(token), "Cache-Control": "no-store" });
        } catch (error) {
          console.error("Admin login failed:", error instanceof Error ? error.message : String(error));
          return json({ error: "تعذر تسجيل الدخول. حاول مجدداً." }, 503);
        }
      }

      if (path === "/api/logout" && method === "POST") {
        if (request.headers.get("Origin") !== url.origin) return json({ error: "طلب غير مسموح" }, 403);
        try {
          const token = readCookie(request, SESSION_COOKIE);
          if (token) {
            const tokenHash = await sha256Base64Url(token);
            const session = await env.DB.prepare(
              "SELECT admin_user_id FROM admin_sessions WHERE token_hash = ? AND revoked_at IS NULL"
            ).bind(tokenHash).first();
            if (session) {
              await env.DB.prepare("UPDATE admin_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE token_hash = ? AND revoked_at IS NULL").bind(tokenHash).run();
              await writeAdminAudit(env.DB, session.admin_user_id, "admin.logout", "admin_user", session.admin_user_id, {});
            }
          }
        } catch { /* Cookie is cleared even if the session row is already unavailable. */ }
        return json({ success: true }, 200, { "Set-Cookie": clearSessionCookie() });
      }

      if (path === "/api/admin/session" && method === "GET") {
        try {
          const admin = await getAdminDbSession(request, env.DB);
          if (!admin) return json({ authenticated: false }, 401);
          const rows = await env.DB.prepare("SELECT permission_key FROM admin_permissions WHERE admin_user_id = ? AND is_allowed = 1").bind(admin.admin_user_id).all();
          return json({
            authenticated: true,
            user: { id: admin.admin_user_id, username: admin.username, display_name: admin.display_name, role: admin.role },
            permissions: admin.role === "owner" ? ["*"] : (rows.results || []).map(row => row.permission_key)
          });
        } catch {
          return json({ error: "تعذر التحقق من جلسة الإدارة. تأكد من تطبيق الترحيل." }, 503);
        }
      }

      if (path === "/api/admin/users" && method === "GET") {
        const actor = await getAdminDbSession(request, env.DB).catch(() => null);
        if (!actor || actor.role !== "owner") return json({ error: "هذه البيانات متاحة للمالك فقط" }, 403);
        try {
          const rows = await env.DB.prepare(
            "SELECT id, username, display_name, role, is_active, created_at, last_login_at FROM admin_users ORDER BY id"
          ).all();
          return json(rows.results || []);
        } catch { return json({ error: "تعذر تحميل حسابات الإدارة" }, 500); }
      }

      if (path === "/api/admin/users" && method === "POST") {
        if (request.headers.get("Origin") !== url.origin) return json({ error: "طلب غير مسموح" }, 403);
        const actor = await getAdminDbSession(request, env.DB).catch(() => null);
        if (!actor || actor.role !== "owner") return json({ error: "هذه العملية متاحة للمالك فقط" }, 403);
        try {
          const data = await request.json();
          const username = typeof data.username === "string" ? data.username.trim().toLowerCase() : "";
          const displayName = typeof data.display_name === "string" ? data.display_name.trim() : "";
          const passwordHash = typeof data.password_hash === "string" ? data.password_hash : "";
          const passwordSalt = typeof data.password_salt === "string" ? data.password_salt : "";
          if (!/^[a-z0-9._-]{3,40}$/.test(username) || displayName.length < 2 || displayName.length > 80 ||
              !validAdminVerifier(passwordHash, 32) || !validAdminVerifier(passwordSalt, 16)) return json({ error: "تحقق من الاسم وبيانات كلمة المرور" }, 400);
          const count = await env.DB.prepare("SELECT COUNT(*) AS total FROM admin_users WHERE role = 'admin_two'").first();
          if (Number(count?.total || 0) >= 1) return json({ error: "حساب المسؤول الثاني موجود بالفعل. لا يمكن إنشاء حساب ثالث." }, 409);
          if (!env.ADMIN_PASSWORD_PEPPER || env.ADMIN_PASSWORD_PEPPER.length < 32) return json({ error: "إعداد حماية كلمات المرور غير مكتمل" }, 503);
          const encryptedPasswordHash = await encryptAdminVerifier(passwordHash, env.ADMIN_PASSWORD_PEPPER);
          const statements = [
            env.DB.prepare("INSERT INTO admin_users (username, display_name, password_hash, password_salt, role) VALUES (?, ?, ?, ?, 'admin_two')")
              .bind(username, displayName, encryptedPasswordHash, passwordSalt)
          ];
          for (const permission of ADMIN_TWO_GRANTS) {
            statements.push(env.DB.prepare(
              "INSERT INTO admin_permissions (admin_user_id, permission_key, is_allowed, updated_by_admin_id) SELECT id, ?, 1, ? FROM admin_users WHERE lower(username) = ? AND role = 'admin_two'"
            ).bind(permission, actor.admin_user_id, username));
          }
          await env.DB.batch(statements);
          const createdUser = await env.DB.prepare("SELECT id FROM admin_users WHERE lower(username) = ? AND role = 'admin_two'").bind(username).first();
          const id = Number(createdUser.id);
          await writeAdminAudit(env.DB, actor.admin_user_id, "admin.second_account_created", "admin_user", id, { username, role: "admin_two", grants: ADMIN_TWO_GRANTS });
          return json({ success: true, id, role: "admin_two" }, 201);
        } catch (error) {
          console.error("Second admin creation failed:", error instanceof Error ? error.message : String(error));
          return json({ error: "تعذر إنشاء الحساب. قد يكون اسم المستخدم مستخدماً." }, 409);
        }
      }

      const adminUserMatch = path.match(/^\/api\/admin\/users\/(\d+)\/(status|password)$/);
      if (adminUserMatch && method === "PATCH") {
        if (request.headers.get("Origin") !== url.origin) return json({ error: "طلب غير مسموح" }, 403);
        const actor = await getAdminDbSession(request, env.DB).catch(() => null);
        if (!actor || actor.role !== "owner") return json({ error: "هذه العملية متاحة للمالك فقط" }, 403);
        const targetId = Number(adminUserMatch[1]);
        if (targetId === actor.admin_user_id) return json({ error: "لا يمكن تغيير حالة حساب المالك الحالي من هذه الواجهة" }, 400);
        try {
          const target = await env.DB.prepare("SELECT id, role FROM admin_users WHERE id = ?").bind(targetId).first();
          if (!target || target.role !== "admin_two") return json({ error: "الحساب غير موجود" }, 404);
          const data = await request.json();
          if (adminUserMatch[2] === "status") {
            const active = data.is_active === true ? 1 : data.is_active === false ? 0 : null;
            if (active === null) return json({ error: "حالة الحساب غير صحيحة" }, 400);
            await env.DB.prepare("UPDATE admin_users SET is_active = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?").bind(active, targetId).run();
            if (!active) await env.DB.prepare("UPDATE admin_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE admin_user_id = ? AND revoked_at IS NULL").bind(targetId).run();
            await writeAdminAudit(env.DB, actor.admin_user_id, active ? "admin.second_account_enabled" : "admin.second_account_disabled", "admin_user", targetId, { is_active: active });
            return json({ success: true });
          }
          const passwordHash = typeof data.password_hash === "string" ? data.password_hash : "";
          const passwordSalt = typeof data.password_salt === "string" ? data.password_salt : "";
          if (!validAdminVerifier(passwordHash, 32) || !validAdminVerifier(passwordSalt, 16)) return json({ error: "بيانات كلمة المرور الجديدة غير صالحة" }, 400);
          if (!env.ADMIN_PASSWORD_PEPPER || env.ADMIN_PASSWORD_PEPPER.length < 32) return json({ error: "إعداد حماية كلمات المرور غير مكتمل" }, 503);
          const encryptedPasswordHash = await encryptAdminVerifier(passwordHash, env.ADMIN_PASSWORD_PEPPER);
          await env.DB.prepare("UPDATE admin_users SET password_hash = ?, password_salt = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?").bind(encryptedPasswordHash, passwordSalt, targetId).run();
          await env.DB.prepare("UPDATE admin_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE admin_user_id = ? AND revoked_at IS NULL").bind(targetId).run();
          await writeAdminAudit(env.DB, actor.admin_user_id, "admin.second_account_password_changed", "admin_user", targetId, {});
          return json({ success: true });
        } catch {
          return json({ error: "تعذر تحديث حساب المسؤول الثاني" }, 500);
        }
      }

      if (path === "/api/admin/audit" && method === "GET") {
        const actor = await getAdminDbSession(request, env.DB).catch(() => null);
        if (!actor || !(await adminHasPermission(env.DB, actor, "audit.read"))) return json({ error: "غير مصرح" }, 403);
        try {
          const rows = await env.DB.prepare(
            "SELECT l.id, l.action_key, l.target_type, l.target_id, l.details_json, l.created_at, u.username AS actor_username, u.display_name AS actor_name FROM admin_audit_logs l LEFT JOIN admin_users u ON u.id = l.actor_admin_id ORDER BY l.id DESC LIMIT 100"
          ).all();
          const auditRows = rows.results || [];
          if (actor.role === "owner") return json(auditRows);
          const safeRows = auditRows.map(row => {
            let details = {};
            try { details = JSON.parse(row.details_json || "{}"); } catch { details = {}; }
            delete details.amount_cents;
            delete details.sales_this_month;
            delete details.purchases_count;
            return { ...row, details_json: JSON.stringify(details) };
          });
          return json(safeRows);
        } catch { return json({ error: "تعذر تحميل سجل العمليات" }, 500); }
      }

      // تسجيل دخول موظف الكاشير عبر PIN وجهاز مسجل
      if (path === "/api/pos/login" && method === "POST") {
        if (request.headers.get("Origin") !== url.origin) {
          return json({ error: "طلب غير مسموح" }, 403);
        }
        try {
          await env.DB.prepare(`
            CREATE TABLE IF NOT EXISTS pos_login_attempts (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              branch_id INTEGER NOT NULL,
              username TEXT NOT NULL,
              terminal_code TEXT NOT NULL,
              succeeded INTEGER NOT NULL DEFAULT 0,
              attempted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
          `).run();
          const data = await request.json();
          const branchId = Number(data.branch_id);
          const username = typeof data.username === "string" ? data.username.trim().toLowerCase() : "";
          const pin = typeof data.pin === "string" ? data.pin : "";
          const terminalCode = typeof data.terminal_code === "string" ? data.terminal_code.trim().toUpperCase() : "";
          if (!Number.isInteger(branchId) || branchId <= 0 || !/^[a-z0-9._-]{1,40}$/.test(username) ||
              !/^\\d{4,8}$/.test(pin) || !/^[A-Z0-9_-]{2,30}$/.test(terminalCode)) {
            return json({ error: "بيانات الدخول غير صحيحة" }, 400);
          }
          await env.DB.prepare("DELETE FROM pos_login_attempts WHERE attempted_at < datetime('now', '-1 day')").run();
          const attempts = await env.DB.prepare(`
            SELECT COUNT(*) AS count FROM pos_login_attempts
            WHERE branch_id = ? AND username = ? AND terminal_code = ?
              AND succeeded = 0 AND attempted_at >= datetime('now', '-15 minutes')
          `).bind(branchId, username, terminalCode).first();
          if (Number(attempts?.count || 0) >= 5) {
            return json({ error: "تم إيقاف المحاولة مؤقتاً لكثرة المحاولات. حاول بعد 15 دقيقة." }, 429);
          }
          const employee = await env.DB.prepare(`
            SELECT id, branch_id, username, display_name, role, pin_hash
            FROM pos_employees
            WHERE branch_id = ? AND username = ? AND is_active = 1
          `).bind(branchId, username).first();
          const terminal = await env.DB.prepare(`
            SELECT id, branch_id FROM pos_terminals
            WHERE branch_id = ? AND terminal_code = ? AND is_active = 1
          `).bind(branchId, terminalCode).first();
          let pinValid = false;
          if (employee && terminal && employee.branch_id === terminal.branch_id) {
            const parts = String(employee.pin_hash || "").split(":");
            if (parts.length === 2 && /^[a-f0-9]{32}$/.test(parts[0]) && /^[a-f0-9]{64}$/.test(parts[1])) {
              const calculated = await hashPosPin(pin, parts[0]);
              pinValid = calculated.hash === parts[1];
            }
          }
          if (!employee || !terminal || !pinValid) {
            await env.DB.prepare(`
              INSERT INTO pos_login_attempts (branch_id, username, terminal_code, succeeded)
              VALUES (?, ?, ?, 0)
            `).bind(branchId, username, terminalCode).run();
            return json({ error: "اسم المستخدم أو PIN أو رمز الجهاز غير صحيح" }, 401);
          }
          const token = toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
          const tokenHash = await sha256Hex(token);
          const expiresAt = new Date(Date.now() + SESSION_DURATION * 1000).toISOString();
          await env.DB.prepare(`
            INSERT INTO pos_employee_sessions (employee_id, terminal_id, token_hash, expires_at)
            VALUES (?, ?, ?, ?)
          `).bind(employee.id, terminal.id, tokenHash, expiresAt).run();
          await env.DB.prepare(`
            INSERT INTO pos_login_attempts (branch_id, username, terminal_code, succeeded)
            VALUES (?, ?, ?, 1)
          `).bind(branchId, username, terminalCode).run();
          return json(
            { success: true, employee: { id: employee.id, branch_id: employee.branch_id, username: employee.username, display_name: employee.display_name, role: employee.role }, terminal_id: terminal.id },
            200,
            { "Set-Cookie": `${POS_SESSION_COOKIE}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/api/pos; Max-Age=${SESSION_DURATION}` }
          );
        } catch {
          return json({ error: "تعذر تسجيل الدخول. تأكد من تطبيق ترحيل قاعدة بيانات POS." }, 500);
        }
      }

      if (path === "/api/pos/logout" && method === "POST") {
        if (request.headers.get("Origin") !== url.origin) return json({ error: "طلب غير مسموح" }, 403);
        try {
          const session = await verifyPosSession(request, env.DB);
          if (session) {
            const cookie = request.headers.get("Cookie") || "";
            const match = cookie.match(/(?:^|;\\s*)seven_pos_session=([^;]+)/);
            if (match) {
              const tokenHash = await sha256Hex(decodeURIComponent(match[1]));
              await env.DB.prepare("UPDATE pos_employee_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE token_hash = ? AND revoked_at IS NULL").bind(tokenHash).run();
            }
          }
          return json({ success: true }, 200, { "Set-Cookie": clearPosSessionCookie() });
        } catch {
          return json({ error: "تعذر إنهاء الجلسة" }, 500, { "Set-Cookie": clearPosSessionCookie() });
        }
      }

      if (path === "/api/pos/session" && method === "GET") {
        try {
          const session = await verifyPosSession(request, env.DB);
          if (!session) return json({ authenticated: false }, 401);
          return json({
            authenticated: true,
            employee: { id: session.employee_id, branch_id: session.branch_id, username: session.username, display_name: session.display_name, role: session.role },
            terminal: { id: session.terminal_id, code: session.terminal_code, name: session.terminal_name }
          });
        } catch {
          return json({ error: "تعذر التحقق من جلسة الكاشير" }, 500);
        }
      }

      // Central server-side authorization: deny by default for every admin API route.
      const requiredAdminPermission = resolveAdminPermission(path, method);
      if (requiredAdminPermission) {
        if (["POST", "PUT", "PATCH", "DELETE"].includes(method) && request.headers.get("Origin") !== url.origin) return json({ error: "طلب غير مسموح" }, 403);
        let admin = null;
        try { admin = await getAdminDbSession(request, env.DB); } catch { return json({ error: "نظام الإدارة غير مهيأ. تحقق من ترحيل قاعدة البيانات." }, 503); }
        if (!admin) return json({ error: "يجب تسجيل الدخول بحساب الإدارة" }, 401);
        if (!(await adminHasPermission(env.DB, admin, requiredAdminPermission))) return json({ error: "ليست لديك صلاحية لتنفيذ هذه العملية" }, 403);
        authenticatedAdmin = admin;
      }

      // فحص آمن لهيكلة قاعدة بيانات POS دون إجراء أي تعديل
      if (path === "/api/pos/schema-status" && method === "GET") {
        try {
          const productColumns = await env.DB.prepare("PRAGMA table_info(products)").all();
          const tableRows = await env.DB.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'pos_%' ORDER BY name"
          ).all();
          const branches = await env.DB.prepare(
            "SELECT id, name, is_active FROM branches ORDER BY id"
          ).all();
          const requiredTables = [
            "pos_employees", "pos_terminals", "pos_employee_sessions", "pos_login_attempts",
            "pos_shifts", "pos_sales", "pos_sale_items",
            "pos_stock_movements", "pos_returns", "pos_return_items",
            "pos_audit_logs"
          ];
          const existingTables = new Set((tableRows.results || []).map(row => row.name));
          const existingColumns = new Set((productColumns.results || []).map(row => row.name));
          return json({
            checked_at: new Date().toISOString(),
            migration_ready: requiredTables.every(name => existingTables.has(name)) &&
              ["barcode", "search_aliases", "unit_type"].every(name => existingColumns.has(name)),
            product_columns: ["barcode", "search_aliases", "unit_type"].map(name => ({
              name, exists: existingColumns.has(name)
            })),
            pos_tables: requiredTables.map(name => ({ name, exists: existingTables.has(name) })),
            branches: branches.results || []
          });
        } catch {
          return json({ error: "تعذر فحص قاعدة البيانات" }, 500);
        }
      }

      // إدارة موظفي وأجهزة الكاشير — للمدير العام فقط
      if (path === "/api/pos/employees" || /^\/api\/pos\/employees\/\d+$/.test(path)) {
        try {
          if (path === "/api/pos/employees" && method === "GET") {
            const branchId = Number(url.searchParams.get("branch_id") || 0);
            if (!Number.isInteger(branchId) || branchId <= 0) return json({ error: "رقم الفرع غير صحيح" }, 400);
            const rows = await env.DB.prepare(
              "SELECT id, branch_id, username, display_name, role, is_active, created_at FROM pos_employees WHERE branch_id = ? ORDER BY display_name"
            ).bind(branchId).all();
            return json(authenticatedAdmin?.role === "owner" ? rows.results : (rows.results || []).map(({ amount_cents, ...safeRow }) => safeRow));
          }
          if (path === "/api/pos/employees" && method === "POST") {
            const data = await request.json();
            const branchId = Number(data.branch_id);
            const username = typeof data.username === "string" ? data.username.trim().toLowerCase() : "";
            const displayName = typeof data.display_name === "string" ? data.display_name.trim() : "";
            const pin = typeof data.pin === "string" ? data.pin : "";
            const role = authenticatedAdmin?.role === "owner" && data.role === "branch_manager" ? "branch_manager" : "cashier";
            if (!Number.isInteger(branchId) || branchId <= 0 || !username || username.length > 40 ||
                !/^[a-z0-9._-]+$/.test(username) || !displayName || displayName.length > 80 ||
                !/^\d{4,8}$/.test(pin)) {
              return json({ error: "تحقق من الفرع واسم المستخدم والاسم ورقم PIN (من 4 إلى 8 أرقام)" }, 400);
            }
            const branch = await env.DB.prepare("SELECT id FROM branches WHERE id = ? AND is_active = 1").bind(branchId).first();
            if (!branch) return json({ error: "الفرع غير موجود أو غير نشط" }, 404);
            const existing = await env.DB.prepare("SELECT id FROM pos_employees WHERE branch_id = ? AND username = ?").bind(branchId, username).first();
            if (existing) return json({ error: "اسم المستخدم مستخدم بالفعل في هذا الفرع" }, 409);
            const credentials = await hashPosPin(pin);
            const created = await env.DB.prepare(
              "INSERT INTO pos_employees (branch_id, username, display_name, pin_hash) VALUES (?, ?, ?, ?)"
            ).bind(branchId, username, displayName, credentials.salt + ":" + credentials.hash).run();
            await writeAdminAudit(env.DB, authenticatedAdmin?.admin_user_id, "pos.employee_created", "pos_employee", created.meta.last_row_id, { branch_id: branchId, username, role });
            return json({ success: true, message: "تم إنشاء حساب الموظف" }, 201);
          }
          const match = path.match(/^\/api\/pos\/employees\/(\d+)$/);
          if (match && method === "PATCH") {
            const id = Number(match[1]);
            const data = await request.json();
            const active = data.is_active === true || data.is_active === 1 ? 1 :
              data.is_active === false || data.is_active === 0 ? 0 : null;
            if (active === null) return json({ error: "حالة الحساب غير صحيحة" }, 400);
            const result = await env.DB.prepare("UPDATE pos_employees SET is_active = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?").bind(active, id).run();
            if (!Number(result.meta?.changes || 0)) return json({ error: "الموظف غير موجود" }, 404);
            if (!active) {
              await env.DB.prepare("UPDATE pos_employee_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE employee_id = ? AND revoked_at IS NULL").bind(id).run();
            }
            return json({ success: true });
          }
        } catch (error) {
          console.error("POS employees API error:", error instanceof Error ? error.message : String(error));
          return json({ error: "تعذر إتمام العملية. تم تسجيل تفاصيل الخطأ للمراجعة في سجلات Worker." }, 500);
        }
      }

      if (path === "/api/pos/terminals" || /^\/api\/pos\/terminals\/\d+$/.test(path)) {
        try {
          if (path === "/api/pos/terminals" && method === "GET") {
            const branchId = Number(url.searchParams.get("branch_id") || 0);
            if (!Number.isInteger(branchId) || branchId <= 0) return json({ error: "رقم الفرع غير صحيح" }, 400);
            const rows = await env.DB.prepare(
              "SELECT id, branch_id, terminal_code, terminal_name, device_type, is_active, created_at FROM pos_terminals WHERE branch_id = ? ORDER BY id"
            ).bind(branchId).all();
            return json(rows.results);
          }
          if (path === "/api/pos/terminals" && method === "POST") {
            const data = await request.json();
            const branchId = Number(data.branch_id);
            const code = typeof data.terminal_code === "string" ? data.terminal_code.trim().toUpperCase() : "";
            const name = typeof data.terminal_name === "string" ? data.terminal_name.trim() : "";
            const deviceType = ["computer", "tablet", "phone"].includes(data.device_type) ? data.device_type : "computer";
            if (!Number.isInteger(branchId) || branchId <= 0 || !/^[A-Z0-9_-]{2,30}$/.test(code) || !name || name.length > 80) {
              return json({ error: "تحقق من الفرع ورمز الجهاز واسمه" }, 400);
            }
            const branch = await env.DB.prepare("SELECT id FROM branches WHERE id = ? AND is_active = 1").bind(branchId).first();
            if (!branch) return json({ error: "الفرع غير موجود أو غير نشط" }, 404);
            await env.DB.prepare(
              "INSERT INTO pos_terminals (branch_id, terminal_code, terminal_name, device_type) VALUES (?, ?, ?, ?)"
            ).bind(branchId, code, name, deviceType).run();
            return json({ success: true, message: "تم تسجيل جهاز الكاشير" }, 201);
          }
          const match = path.match(/^\/api\/pos\/terminals\/(\d+)$/);
          if (match && method === "PATCH") {
            const id = Number(match[1]);
            const data = await request.json();
            const active = data.is_active === true || data.is_active === 1 ? 1 :
              data.is_active === false || data.is_active === 0 ? 0 : null;
            if (active === null) return json({ error: "حالة الجهاز غير صحيحة" }, 400);
            const result = await env.DB.prepare("UPDATE pos_terminals SET is_active = ? WHERE id = ?").bind(active, id).run();
            if (!Number(result.meta?.changes || 0)) return json({ error: "الجهاز غير موجود" }, 404);
            if (!active) {
              await env.DB.prepare(
                "UPDATE pos_employee_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE terminal_id = ? AND revoked_at IS NULL"
              ).bind(id).run();
            }
            return json({ success: true });
          }
        } catch (error) {
          return json({ error: "تعذر إدارة أجهزة الكاشير. تأكد من تطبيق ترحيل قاعدة بيانات POS." }, 500);
        }
      }

      // الفروع النشطة
      if (path === "/api/branches" && method === "GET") {
        try {
          const { results } = await env.DB.prepare(
            "SELECT id, name, city, address FROM branches WHERE is_active = 1 ORDER BY id"
          ).all();

          return json(results);
        } catch {
          return json({ error: "تعذر قراءة الفروع" }, 500);
        }
      }

      // نقل مجموعة منتجات إلى قسم رئيسي وفرعي — خاص بالمدير
      if (path === "/api/products/bulk-category" && method === "POST") {
        try {
          const data = await request.json();
          const ids = Array.isArray(data.product_ids)
            ? [...new Set(data.product_ids.map(Number))]
            : [];
          const category = typeof data.category === "string" ? data.category.trim() : "";
          const subcategory = typeof data.subcategory === "string" ? data.subcategory.trim() : "";
          if (!ids.length || ids.length > 100 ||
              !ids.every(id => Number.isInteger(id) && id > 0) ||
              !category || category.length > 60 || subcategory.length > 60) {
            return json({ error: "تحقق من المنتجات والأقسام المحددة (حتى 100 منتج)" }, 400);
          }
          const main = await env.DB.prepare(
            "SELECT id FROM product_categories WHERE name = ? AND parent_name = ''"
          ).bind(category).first();
          if (!main) return json({ error: "القسم الرئيسي المحدد غير موجود" }, 400);
          if (subcategory) {
            const sub = await env.DB.prepare(
              "SELECT id FROM product_categories WHERE name = ? AND parent_name = ?"
            ).bind(subcategory, category).first();
            if (!sub) return json({ error: "القسم الفرعي لا يتبع القسم الرئيسي المحدد" }, 400);
          }
          const placeholders = ids.map(() => "?").join(",");
          const count = await env.DB.prepare(
            "SELECT COUNT(*) AS total FROM products WHERE id IN (" + placeholders + ")"
          ).bind(...ids).first();
          if (Number(count?.total || 0) !== ids.length) {
            return json({ error: "بعض المنتجات المحددة لم تعد موجودة. حدّث القائمة وحاول مجدداً." }, 409);
          }
          const updated = await env.DB.prepare(
            "UPDATE products SET category = ?, subcategory = ? WHERE id IN (" + placeholders +
            ") OR parent_product_id IN (SELECT id FROM products WHERE id IN (" + placeholders + ") AND parent_product_id IS NULL)"
          ).bind(category, subcategory, ...ids, ...ids).run();
          return json({ success: true, updated: Number(updated.meta?.changes || ids.length) });
        } catch (error) {
          return json({ error: "تعذر تحديث تصنيف المنتجات" }, 500);
        }
      }


      if (path === "/api/ads" || /^\/api\/ads\/\d+$/.test(path)) {
        try {
          if (path === "/api/ads" && method === "GET") {
            const rows = await env.DB.prepare("SELECT id, title, description, image_url, link_url, duration_seconds, is_active, sort_order, created_at, updated_at FROM store_ads ORDER BY sort_order ASC, id DESC").all();
            return json(rows.results || []);
          }
          if (path === "/api/ads" && method === "POST") {
            if (request.headers.get("Origin") !== url.origin) return json({ error: "طلب غير مسموح" }, 403);
            const data = await request.json();
            const title = typeof data.title === "string" ? data.title.trim() : "";
            const description = typeof data.description === "string" ? data.description.trim() : "";
            const imageUrl = typeof data.image_url === "string" ? data.image_url.trim() : "";
            const linkUrl = typeof data.link_url === "string" ? data.link_url.trim() : "#shop";
            const duration = Number(data.duration_seconds || 5);
            if (!title || title.length > 100 || description.length > 240 || !/^https:\/\//i.test(imageUrl) || imageUrl.length > 1500 || !(linkUrl === "#shop" || linkUrl.startsWith("/") || /^https:\/\//i.test(linkUrl)) || linkUrl.length > 1500 || ![3,4,5,6,7,8,9,10].includes(duration)) return json({ error: "تحقق من العنوان والوصف والصورة والرابط ومدة الإعلان" }, 400);
            const active = data.is_active === false || data.is_active === 0 ? 0 : 1;
            const orderRow = await env.DB.prepare("SELECT COALESCE(MAX(sort_order), 0) + 1 AS next_order FROM store_ads").first();
            await env.DB.prepare("INSERT INTO store_ads (title, description, image_url, link_url, duration_seconds, is_active, sort_order) VALUES (?, ?, ?, ?, ?, ?, ?)").bind(title, description, imageUrl, linkUrl, duration, active, Number(orderRow?.next_order || 1)).run();
            return json({ success: true }, 201);
          }
          const match = path.match(/^\/api\/ads\/(\d+)$/);
          if (match && method === "PUT") {
            if (request.headers.get("Origin") !== url.origin) return json({ error: "طلب غير مسموح" }, 403);
            const id = Number(match[1]);
            const current = await env.DB.prepare("SELECT id, sort_order FROM store_ads WHERE id = ?").bind(id).first();
            if (!current) return json({ error: "الإعلان غير موجود" }, 404);
            const data = await request.json();
            const title = typeof data.title === "string" ? data.title.trim() : "";
            const description = typeof data.description === "string" ? data.description.trim() : "";
            const imageUrl = typeof data.image_url === "string" ? data.image_url.trim() : "";
            const linkUrl = typeof data.link_url === "string" ? data.link_url.trim() : "#shop";
            const duration = Number(data.duration_seconds || 5);
            const sortOrder = Number.isInteger(Number(data.sort_order)) ? Math.max(0, Math.min(9999, Number(data.sort_order))) : Number(current.sort_order || 0);
            if (!title || title.length > 100 || description.length > 240 || !/^https:\/\//i.test(imageUrl) || imageUrl.length > 1500 || !(linkUrl === "#shop" || linkUrl.startsWith("/") || /^https:\/\//i.test(linkUrl)) || linkUrl.length > 1500 || ![3,4,5,6,7,8,9,10].includes(duration)) return json({ error: "تحقق من العنوان والوصف والصورة والرابط ومدة الإعلان" }, 400);
            const active = data.is_active === false || data.is_active === 0 ? 0 : 1;
            await env.DB.prepare("UPDATE store_ads SET title=?, description=?, image_url=?, link_url=?, duration_seconds=?, is_active=?, sort_order=?, updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(title, description, imageUrl, linkUrl, duration, active, sortOrder, id).run();
            return json({ success: true });
          }
          if (match && method === "DELETE") {
            if (request.headers.get("Origin") !== url.origin) return json({ error: "طلب غير مسموح" }, 403);
            const result = await env.DB.prepare("DELETE FROM store_ads WHERE id = ?").bind(Number(match[1])).run();
            if (!result.meta?.changes) return json({ error: "الإعلان غير موجود" }, 404);
            return json({ success: true });
          }
        } catch {
          return json({ error: "تعذر تنفيذ إدارة الإعلانات" }, 500);
        }
      }

      // إدارة الأقسام الرئيسية والفرعية — خاصة بالمدير
      if (path === "/api/categories" || /^\/api\/categories\/\d+$/.test(path)) {
        try {
          if (path === "/api/categories" && method === "GET") {
            const rows = await env.DB.prepare("SELECT id, name, parent_name FROM product_categories ORDER BY CASE WHEN parent_name = '' THEN 0 ELSE 1 END, parent_name, name").all();
            return json(rows.results);
          }
          if (path === "/api/categories" && method === "POST") {
            const data = await request.json();
            const name = typeof data.name === "string" ? data.name.trim() : "";
            const parentName = typeof data.parent_name === "string" ? data.parent_name.trim() : "";
            if (!name || name.length > 60 || parentName.length > 60) return json({ error: "اسم القسم مطلوب، والحد الأقصى 60 حرفاً" }, 400);
            if (parentName) {
              const parent = await env.DB.prepare("SELECT id FROM product_categories WHERE name = ? AND parent_name = ''").bind(parentName).first();
              if (!parent) return json({ error: "القسم الرئيسي المحدد غير موجود" }, 400);
            }
            const duplicate = await env.DB.prepare("SELECT id FROM product_categories WHERE lower(name) = lower(?) AND lower(parent_name) = lower(?)").bind(name, parentName).first();
            if (duplicate) return json({ error: "هذا القسم موجود بالفعل" }, 409);
            await env.DB.prepare("INSERT INTO product_categories (name, parent_name) VALUES (?, ?)").bind(name, parentName).run();
            return json({ success: true }, 201);
          }
          const categoryMatch = path.match(/^\/api\/categories\/(\d+)$/);
          if (categoryMatch && method === "PUT") {
            const id = Number(categoryMatch[1]);
            const data = await request.json();
            const name = typeof data.name === "string" ? data.name.trim() : "";
            if (!name || name.length > 60) return json({ error: "اسم القسم مطلوب ولا يتجاوز 60 حرفاً" }, 400);
            const current = await env.DB.prepare("SELECT id, name, parent_name FROM product_categories WHERE id = ?").bind(id).first();
            if (!current) return json({ error: "القسم غير موجود" }, 404);
            const duplicate = await env.DB.prepare("SELECT id FROM product_categories WHERE id <> ? AND lower(name) = lower(?) AND lower(parent_name) = lower(?)").bind(id, name, current.parent_name).first();
            if (duplicate) return json({ error: "يوجد قسم آخر بنفس الاسم في هذا المستوى" }, 409);
            await env.DB.prepare("UPDATE product_categories SET name = ? WHERE id = ?").bind(name, id).run();
            if (current.parent_name === "") {
              await env.DB.prepare("UPDATE products SET category = ? WHERE category = ?").bind(name, current.name).run();
              await env.DB.prepare("UPDATE product_categories SET parent_name = ? WHERE parent_name = ?").bind(name, current.name).run();
            } else {
              await env.DB.prepare("UPDATE products SET subcategory = ? WHERE category = ? AND subcategory = ?").bind(name, current.parent_name, current.name).run();
            }
            return json({ success: true });
          }
          if (categoryMatch && method === "DELETE") {
            const id = Number(categoryMatch[1]);
            const current = await env.DB.prepare("SELECT id, name, parent_name FROM product_categories WHERE id = ?").bind(id).first();
            if (!current) return json({ error: "القسم غير موجود" }, 404);
            if (current.parent_name === "") {
              const products = await env.DB.prepare("SELECT COUNT(*) AS total FROM products WHERE category = ?").bind(current.name).first();
              const children = await env.DB.prepare("SELECT COUNT(*) AS total FROM product_categories WHERE parent_name = ?").bind(current.name).first();
              if (Number(products?.total || 0) || Number(children?.total || 0)) return json({ error: "لا يمكن حذف قسم رئيسي يحتوي على منتجات أو أقسام فرعية. انقل محتوياته أولاً." }, 409);
            } else {
              const products = await env.DB.prepare("SELECT COUNT(*) AS total FROM products WHERE category = ? AND subcategory = ?").bind(current.parent_name, current.name).first();
              if (Number(products?.total || 0)) return json({ error: "لا يمكن حذف قسم فرعي يحتوي على منتجات. انقل المنتجات أولاً." }, 409);
            }
            await env.DB.prepare("DELETE FROM product_categories WHERE id = ?").bind(id).run();
            return json({ success: true });
          }
        } catch (error) {
          return json({ error: "تعذر تنفيذ إدارة الأقسام" }, 500);
        }
      }

      // منتجات المتجر
      if (path === "/api/products" && method === "GET") {
        try {
          const branchParam = url.searchParams.get("branch_id");
          const branchId = branchParam ? Number(branchParam) : null;

          if (branchParam && (!Number.isInteger(branchId) || branchId <= 0)) {
            return json({ error: "رقم الفرع غير صحيح" }, 400);
          }

          // واجهة المتجر: صفحات صغيرة وبحث وتصنيف من قاعدة البيانات
          const paginated = url.searchParams.has("page") || url.searchParams.has("limit") ||
            url.searchParams.has("search") || url.searchParams.has("category") || url.searchParams.has("subcategory");
          if (paginated) {
            const page = Number(url.searchParams.get("page") || 1);
            const limit = Number(url.searchParams.get("limit") || 24);
            const search = String(url.searchParams.get("search") || "").trim().slice(0, 100);
            const category = String(url.searchParams.get("category") || "").trim().slice(0, 60);
            const subcategory = String(url.searchParams.get("subcategory") || "").trim().slice(0, 60);
            if (!Number.isInteger(page) || page < 1 || !Number.isInteger(limit) || limit < 1 || limit > 48) {
              return json({ error: "رقم الصفحة أو عدد المنتجات غير صحيح" }, 400);
            }
            const branch = branchId ? { id: branchId } : await getDefaultBranch(env.DB);
            const activeBranchId = branch?.id || null;
            const searchLike = "%" + search + "%";
            const filterSql = `
              p.parent_product_id IS NULL
              AND (
                (bp.is_available = 1 AND bp.stock_quantity > 0)
                OR EXISTS (SELECT 1 FROM products child WHERE child.parent_product_id = p.id)
              )
              AND (? = '' OR p.category = ?)
              AND (? = '' OR p.subcategory = ?)
              AND (
                ? = '' OR lower(p.name) LIKE lower(?)
                OR lower(COALESCE(p.description, '')) LIKE lower(?)
                OR EXISTS (
                  SELECT 1 FROM products child
                  WHERE child.parent_product_id = p.id
                    AND lower(COALESCE(child.variant_label, '')) LIKE lower(?)
                )
              )
            `;
            const countRow = await env.DB.prepare(`
              SELECT COUNT(*) AS total FROM products p
              LEFT JOIN branch_products bp ON bp.product_id = p.id
                AND bp.branch_id = COALESCE(?, (SELECT id FROM branches WHERE is_active = 1 ORDER BY id LIMIT 1))
              WHERE ${filterSql}
            `).bind(activeBranchId, category, category, subcategory, subcategory, search, searchLike, searchLike, searchLike).first();
            const total = Number(countRow?.total || 0);
            const offset = (page - 1) * limit;
            const pageResult = await env.DB.prepare(`
              SELECT p.id, p.name, bp.price AS price, p.category, p.subcategory, p.image,
                p.description, p.display_areas, p.created_at, bp.stock_quantity,
                bp.is_available, bp.branch_id, bp.is_offer, bp.offer_price,
                bp.offer_ends_at, bp.is_new_featured, p.parent_product_id, p.variant_label
              FROM products p
              LEFT JOIN branch_products bp ON bp.product_id = p.id
                AND bp.branch_id = COALESCE(?, (SELECT id FROM branches WHERE is_active = 1 ORDER BY id LIMIT 1))
              WHERE ${filterSql}
              ORDER BY p.id DESC LIMIT ? OFFSET ?
            `).bind(activeBranchId, category, category, subcategory, subcategory, search, searchLike, searchLike, searchLike, limit, offset).all();

            const categoryResult = await env.DB.prepare(`
              SELECT p.category, COUNT(*) AS total
              FROM products p
              LEFT JOIN branch_products bp ON bp.product_id = p.id
                AND bp.branch_id = COALESCE(?, (SELECT id FROM branches WHERE is_active = 1 ORDER BY id LIMIT 1))
              WHERE p.parent_product_id IS NULL
                AND (
                  (bp.is_available = 1 AND bp.stock_quantity > 0)
                  OR EXISTS (
                    SELECT 1 FROM products child
                    JOIN branch_products cbp ON cbp.product_id = child.id
                    WHERE child.parent_product_id = p.id
                      AND cbp.branch_id = COALESCE(?, (SELECT id FROM branches WHERE is_active = 1 ORDER BY id LIMIT 1))
                      AND cbp.is_available = 1 AND cbp.stock_quantity > 0
                  )
                )
              GROUP BY p.category
            `).bind(activeBranchId, activeBranchId).all();

            const subcategoryResult = await env.DB.prepare(`
              SELECT p.subcategory, COUNT(*) AS total
              FROM products p
              LEFT JOIN branch_products bp ON bp.product_id = p.id
                AND bp.branch_id = COALESCE(?, (SELECT id FROM branches WHERE is_active = 1 ORDER BY id LIMIT 1))
              WHERE p.parent_product_id IS NULL AND p.category = ? AND p.subcategory <> ''
                AND (
                  (bp.is_available = 1 AND bp.stock_quantity > 0)
                  OR EXISTS (
                    SELECT 1 FROM products child JOIN branch_products cbp ON cbp.product_id = child.id
                    WHERE child.parent_product_id = p.id
                      AND cbp.branch_id = COALESCE(?, (SELECT id FROM branches WHERE is_active = 1 ORDER BY id LIMIT 1))
                      AND cbp.is_available = 1 AND cbp.stock_quantity > 0
                  )
                )
              GROUP BY p.subcategory ORDER BY p.subcategory
            `).bind(activeBranchId, category, activeBranchId).all();

            const recentResult = await env.DB.prepare(`
              SELECT p.id, p.name, bp.price, p.category, p.subcategory, p.image, p.description,
                p.display_areas, p.created_at, bp.stock_quantity, bp.is_available,
                bp.branch_id, bp.is_offer, bp.offer_price, bp.offer_ends_at,
                bp.is_new_featured, p.parent_product_id, p.variant_label
              FROM products p JOIN branch_products bp ON bp.product_id = p.id
                AND bp.branch_id = COALESCE(?, (SELECT id FROM branches WHERE is_active = 1 ORDER BY id LIMIT 1))
              WHERE p.parent_product_id IS NULL AND bp.is_new_featured = 1
                AND bp.is_available = 1 AND bp.stock_quantity > 0
              ORDER BY p.created_at DESC, p.id DESC LIMIT 4
            `).bind(activeBranchId).all();

            const offersResult = await env.DB.prepare(`
              SELECT p.id, p.name, bp.price, p.category, p.subcategory, p.image, p.description,
                p.display_areas, p.created_at, bp.stock_quantity, bp.is_available,
                bp.branch_id, bp.is_offer, bp.offer_price, bp.offer_ends_at,
                bp.is_new_featured, p.parent_product_id, p.variant_label
              FROM products p JOIN branch_products bp ON bp.product_id = p.id
                AND bp.branch_id = COALESCE(?, (SELECT id FROM branches WHERE is_active = 1 ORDER BY id LIMIT 1))
              WHERE p.parent_product_id IS NULL AND bp.is_offer = 1
                AND bp.is_available = 1 AND bp.stock_quantity > 0
                AND bp.offer_price > 0 AND bp.offer_price < bp.price
                AND bp.offer_ends_at IS NOT NULL
                AND julianday(bp.offer_ends_at) > julianday('now')
              ORDER BY bp.offer_ends_at ASC, p.id DESC LIMIT 4
            `).bind(activeBranchId).all();

            const combined = [...pageResult.results, ...recentResult.results, ...offersResult.results];
            const parentIds = [...new Set(combined.map(row => Number(row.id)))];
            const variantsByParent = new Map();
            if (activeBranchId && parentIds.length) {
              const placeholders = parentIds.map(() => "?").join(",");
              const variantsResult = await env.DB.prepare(`
                SELECT p.id, p.name, p.parent_product_id, p.variant_label, p.image,
                  bp.price, bp.stock_quantity, bp.is_available, bp.is_offer,
                  bp.offer_price, bp.offer_ends_at, bp.branch_id
                FROM products p JOIN branch_products bp ON bp.product_id = p.id
                WHERE p.parent_product_id IN (${placeholders}) AND bp.branch_id = ?
                ORDER BY p.id
              `).bind(...parentIds, activeBranchId).all();
              for (const variant of variantsResult.results) {
                const parentId = Number(variant.parent_product_id);
                if (!variantsByParent.has(parentId)) variantsByParent.set(parentId, []);
                variantsByParent.get(parentId).push(variant);
              }
            }
            const attachVariants = rows => rows.map(product => {
              const variants = variantsByParent.get(Number(product.id)) || [];
              const description = String(product.description || "").replace(/\s*\[SEVEN_DEMO_TEMP\]/g, "").trim();
              return variants.length ? { ...product, description, has_variants:true, variants } : { ...product, description };
            });
            return json({
              items: attachVariants(pageResult.results),
              recent: attachVariants(recentResult.results),
              offers: attachVariants(offersResult.results),
              category_counts: Object.fromEntries(categoryResult.results.map(row => [row.category, Number(row.total || 0)])),
              subcategory_counts: Object.fromEntries(subcategoryResult.results.map(row => [row.subcategory, Number(row.total || 0)])),
              total, page, limit, has_more: offset + pageResult.results.length < total
            });
          }

          const { results } = await env.DB.prepare(`
            SELECT
              p.id, p.name, bp.price AS price, p.category, p.subcategory, p.image,
              p.description, p.display_areas, p.created_at, bp.stock_quantity,
              bp.is_available, bp.branch_id, bp.is_offer,
              bp.offer_price, bp.offer_ends_at, bp.is_new_featured,
              p.parent_product_id, p.variant_label
            FROM products p
            LEFT JOIN branch_products bp
              ON bp.product_id = p.id
              AND bp.branch_id = COALESCE(
                ?,
                (SELECT id FROM branches WHERE is_active = 1 ORDER BY id LIMIT 1)
              )
            WHERE p.parent_product_id IS NULL
              AND (
                (bp.is_available = 1 AND bp.stock_quantity > 0)
                OR EXISTS (SELECT 1 FROM products child WHERE child.parent_product_id = p.id)
              )
            ORDER BY p.id DESC
          `).bind(branchId).all();

          const branch = branchId
            ? { id: branchId }
            : await getDefaultBranch(env.DB);
          const variantsResult = branch ? await env.DB.prepare(`
            SELECT p.id, p.name, p.parent_product_id, p.variant_label,
              p.image, bp.price, bp.stock_quantity, bp.is_available,
              bp.is_offer, bp.offer_price, bp.offer_ends_at, bp.branch_id
            FROM products p
            JOIN branch_products bp ON bp.product_id = p.id
            WHERE p.parent_product_id IS NOT NULL AND bp.branch_id = ?
            ORDER BY p.id
          `).bind(branch.id).all() : { results: [] };

          const variantsByParent = new Map();
          for (const variant of variantsResult.results) {
            const parentId = Number(variant.parent_product_id);
            if (!variantsByParent.has(parentId)) variantsByParent.set(parentId, []);
            variantsByParent.get(parentId).push(variant);
          }

          return json(results.map(product => {
            const variants = variantsByParent.get(Number(product.id)) || [];
            const cleanDescription = String(product.description || "").replace(/\s*\[SEVEN_DEMO_TEMP\]/g, "").trim();
            return variants.length
              ? { ...product, description:cleanDescription, has_variants:true, variants }
              : { ...product, description:cleanDescription };
          }));
        } catch {
          return json({ error: "تعذر قراءة المنتجات" }, 500);
        }
      }

      // منتجات الفرع للإدارة
      if (path === "/api/branch-products" && method === "GET") {
        try {
          const branchParam = url.searchParams.get("branch_id");
          const branch = branchParam
            ? { id: Number(branchParam) }
            : await getDefaultBranch(env.DB);

          if (!branch || !Number.isInteger(branch.id) || branch.id <= 0) {
            return json({ error: "الفرع غير موجود" }, 404);
          }

          const { results } = await env.DB.prepare(`
            SELECT
              bp.id,
              bp.branch_id,
              bp.product_id,
              p.name,
              p.category,
              p.subcategory,
              p.image,
              p.description,
              p.display_areas,
              p.parent_product_id,
              p.variant_label,
              bp.price,
              bp.stock_quantity,
              bp.is_available,
              bp.is_offer,
              bp.offer_price,
              bp.offer_ends_at,
              bp.is_new_featured
            FROM branch_products bp
            JOIN products p ON p.id = bp.product_id
            WHERE bp.branch_id = ?
            ORDER BY bp.id DESC
          `).bind(branch.id).all();

          return json(results);
        } catch {
          return json({ error: "تعذر قراءة منتجات الفرع" }, 500);
        }
      }

      if (path === "/api/club/summary" || path === "/api/club/members" || /^\/api\/club\/members\/\d+\/transactions$/.test(path)) {
        try {
          await ensureClubTables(env.DB);
          if (path === "/api/club/summary") {
            const a = await env.DB.prepare("SELECT COUNT(*) AS members_count, COALESCE(SUM(points_balance),0) AS points_balance, COALESCE(SUM(lifetime_earned),0) AS lifetime_earned FROM club_members WHERE is_active = 1").first();
            const d = new Date(); d.setUTCDate(1); d.setUTCHours(0,0,0,0);
            const m = await env.DB.prepare("SELECT COUNT(*) AS purchases_count, COALESCE(SUM(amount_cents),0) AS sales_cents, COALESCE(SUM(points_earned),0) AS points_this_month FROM club_transactions WHERE transaction_type = 'purchase' AND date(created_at) >= date('now','start of month')").first();
            const summary = { members_count:Number(a.members_count||0), points_balance:Number(a.points_balance||0), lifetime_earned:Number(a.lifetime_earned||0), points_this_month:Number(m.points_this_month||0) };
            if (authenticatedAdmin?.role === "owner") { summary.purchases_count = Number(m.purchases_count||0); summary.sales_this_month = Number(m.sales_cents||0)/100; }
            return json(summary);
          }
          const hm = path.match(/^\/api\/club\/members\/(\d+)\/transactions$/);
          if (hm && method === "GET") {
            const rows = await env.DB.prepare("SELECT t.id,t.invoice_ref,t.amount_cents,t.points_earned,t.points_redeemed,t.transaction_type,t.staff_name,t.note,t.created_at,b.name AS branch_name FROM club_transactions t LEFT JOIN branches b ON b.id=t.branch_id WHERE t.member_id=? ORDER BY t.id DESC LIMIT 100").bind(Number(hm[1])).all();
            return json(rows.results);
          }
          if (path === "/api/club/members" && method === "GET") {
            const q = String(url.searchParams.get("search")||"").trim().slice(0,80);
            const rows = await env.DB.prepare("SELECT id,membership_no,first_name,phone,points_balance,lifetime_earned,show_leaderboard,created_at FROM club_members WHERE is_active=1 AND (?='' OR first_name LIKE ? OR phone LIKE ? OR membership_no LIKE ?) ORDER BY id DESC LIMIT 100").bind(q,"%"+q+"%","%"+q+"%","%"+q+"%").all();
            return json(rows.results);
          }
        } catch { return json({ error: "تعذر تحميل بيانات SEVEN CLUB" }, 500); }
      }
      if (path === "/api/orders/summary" && method === "GET") {
        try {
          await ensureOrderArchiveSchema(env.DB);
          const branch = await getDefaultBranch(env.DB);
          if (!branch) return json({ new: 0, preparing: 0, ready_for_pickup: 0, out_for_delivery: 0 });
          const rows = await env.DB.prepare(
            "SELECT status, COUNT(*) AS total FROM orders WHERE branch_id = ? AND archived_at IS NULL GROUP BY status"
          ).bind(branch.id).all();
          const summary = { new: 0, preparing: 0, ready_for_pickup: 0, out_for_delivery: 0 };
          for (const row of rows.results || []) {
            if (Object.prototype.hasOwnProperty.call(summary, row.status)) summary[row.status] = Number(row.total || 0);
          }
          return json(summary, 200, { "Cache-Control": "no-store" });
        } catch {
          return json({ error: "تعذر تحميل ملخص الطلبات" }, 500);
        }
      }

      // عرض الطلبات النشطة والمؤرشفة للمدير فقط
      if (
        (path === "/api/orders" || path === "/api/orders/archived") &&
        method === "GET"
      ) {

        try {
          await ensureOrderArchiveSchema(env.DB);
          const branch = await getDefaultBranch(env.DB);

          if (!branch) {
            return json({ error: "لا يوجد فرع نشط" }, 404);
          }

          const archived = path === "/api/orders/archived";
          const { results } = await env.DB.prepare(`
            SELECT *
            FROM orders
            WHERE branch_id = ?
              AND ${archived ? "archived_at IS NOT NULL" : "archived_at IS NULL"}
            ORDER BY id DESC
            LIMIT 100
          `).bind(branch.id).all();

          for (const order of results) {
            const items = await env.DB.prepare(`
              SELECT id, product_id, product_name, unit_price, quantity, line_total
              FROM order_items
              WHERE order_id = ?
            `).bind(order.id).all();

            order.items = items.results;
          }

          return json(results);
        } catch {
          return json({ error: "تعذر تحميل الطلبات" }, 500);
        }
      }

      // أرشفة الطلب أو استرجاعه: صلاحية المدير فقط
      const orderArchiveMatch = path.match(/^\/api\/orders\/(\d+)\/(archive|restore)$/);
      if (orderArchiveMatch && method === "PUT") {

        try {
          await ensureOrderArchiveSchema(env.DB);
          const branch = await getDefaultBranch(env.DB);
          if (!branch) return json({ error: "لا يوجد فرع نشط" }, 404);

          const orderId = Number(orderArchiveMatch[1]);
          const action = orderArchiveMatch[2];
          const order = await env.DB.prepare(`
            SELECT id, status, archived_at
            FROM orders
            WHERE id = ? AND branch_id = ?
            LIMIT 1
          `).bind(orderId, branch.id).first();

          if (!order) return json({ error: "الطلب غير موجود" }, 404);

          if (action === "archive") {
            if (!["completed", "cancelled"].includes(order.status)) {
              return json({ error: "يمكن أرشفة الطلبات المكتملة أو الملغاة فقط" }, 409);
            }
            if (order.archived_at) {
              return json({ error: "الطلب مؤرشف بالفعل" }, 409);
            }
            const result = await env.DB.prepare(`
              UPDATE orders
              SET archived_at = CURRENT_TIMESTAMP
              WHERE id = ? AND branch_id = ? AND archived_at IS NULL
                AND status IN ('completed', 'cancelled')
            `).bind(orderId, branch.id).run();
            if (!result.meta.changes) return json({ error: "تعذر أرشفة الطلب" }, 409);
            await writeAdminAudit(env.DB, authenticatedAdmin?.admin_user_id, "order.archived", "order", orderId, { status: order.status });
            return json({ success: true, archived: true });
          }

          if (!order.archived_at) {
            return json({ error: "الطلب ليس في الأرشيف" }, 409);
          }
          const result = await env.DB.prepare(`
            UPDATE orders
            SET archived_at = NULL
            WHERE id = ? AND branch_id = ? AND archived_at IS NOT NULL
          `).bind(orderId, branch.id).run();
          if (!result.meta.changes) return json({ error: "تعذر استرجاع الطلب" }, 409);
          await writeAdminAudit(env.DB, authenticatedAdmin?.admin_user_id, "order.restored", "order", orderId, {});
          return json({ success: true, archived: false });
        } catch {
          return json({ error: "تعذر تنفيذ عملية الأرشفة" }, 500);
        }
      }

      const orderItemsMatch = path.match(/^\/api\/orders\/(\d+)\/items$/);
      if (orderItemsMatch && method === "PUT") {
        try {
          const data = await request.json();
          if (!Array.isArray(data.items) || data.items.length < 1 || data.items.length > 50) {
            return json({ error: "قائمة المنتجات غير صحيحة" }, 400);
          }
          const branch = await getDefaultBranch(env.DB);
          if (!branch) return json({ error: "لا يوجد فرع نشط" }, 404);
          const orderId = Number(orderItemsMatch[1]);
          const order = await env.DB.prepare(
            "SELECT id, subtotal, delivery_fee, total, status FROM orders WHERE id = ? AND branch_id = ? LIMIT 1"
          ).bind(orderId, branch.id).first();
          if (!order) return json({ error: "الطلب غير موجود" }, 404);
          if (["completed", "cancelled"].includes(order.status)) return json({ error: "لا يمكن تعديل منتجات طلب مكتمل أو ملغى" }, 409);
          const existing = await env.DB.prepare(
            "SELECT id, product_name, unit_price, quantity, line_total FROM order_items WHERE order_id = ? ORDER BY id"
          ).bind(orderId).all();
          const oldItems = existing.results || [];
          if (oldItems.length !== data.items.length) return json({ error: "يجب تعديل كميات المنتجات الحالية دون إضافة أو حذف أسطر الطلب" }, 400);
          const changes = new Map();
          for (const item of data.items) {
            const id = Number(item.id);
            const quantity = Number(item.quantity);
            if (!Number.isInteger(id) || !Number.isInteger(quantity) || quantity < 1 || quantity > 99 || changes.has(id)) {
              return json({ error: "تحقق من أرقام المنتجات والكميات (1 إلى 99)" }, 400);
            }
            changes.set(id, quantity);
          }
          const oldIds = new Set(oldItems.map(item => Number(item.id)));
          if (changes.size !== oldIds.size || [...changes.keys()].some(id => !oldIds.has(id))) {
            return json({ error: "بعض المنتجات لا تتبع هذا الطلب" }, 400);
          }
          const newItems = oldItems.map(item => ({
            id: Number(item.id),
            product_name: item.product_name,
            old_quantity: Number(item.quantity),
            quantity: changes.get(Number(item.id)),
            unit_price: Number(item.unit_price || 0),
            line_total: Math.round(Number(item.unit_price || 0) * changes.get(Number(item.id)) * 100) / 100
          }));
          if (newItems.every(item => item.quantity === item.old_quantity)) {
            return json({ success: true, unchanged: true, subtotal: Number(order.subtotal || 0), total: Number(order.total || 0) });
          }
          const statements = newItems.map(item => env.DB.prepare(
            "UPDATE order_items SET quantity = ?, line_total = ? WHERE id = ? AND order_id = ?"
          ).bind(item.quantity, item.line_total, item.id, orderId));
          statements.push(env.DB.prepare(
            "UPDATE orders SET subtotal = (SELECT COALESCE(SUM(line_total), 0) FROM order_items WHERE order_id = ?), " +
            "total = (SELECT COALESCE(SUM(line_total), 0) FROM order_items WHERE order_id = ?) + delivery_fee " +
            "WHERE id = ? AND branch_id = ? AND status NOT IN ('completed', 'cancelled')"
          ).bind(orderId, orderId, orderId, branch.id));
          await env.DB.batch(statements);
          const updated = await env.DB.prepare(
            "SELECT subtotal, delivery_fee, total FROM orders WHERE id = ? AND branch_id = ?"
          ).bind(orderId, branch.id).first();
          const auditItems = newItems.map(item => ({
            product_name: item.product_name, old_quantity: item.old_quantity, new_quantity: item.quantity
          }));
          await writeAdminAudit(env.DB, authenticatedAdmin?.admin_user_id, "order.items_changed", "order", orderId, {
            items: auditItems, old_subtotal: Number(order.subtotal || 0), new_subtotal: Number(updated.subtotal || 0),
            old_total: Number(order.total || 0), new_total: Number(updated.total || 0)
          });
          return json({ success: true, subtotal: Number(updated.subtotal || 0), delivery_fee: Number(updated.delivery_fee || 0), total: Number(updated.total || 0) });
        } catch {
          return json({ error: "تعذر تعديل منتجات الطلب" }, 500);
        }
      }

      const deliveryFeeMatch = path.match(/^\/api\/orders\/(\d+)\/delivery-fee$/);
      if (deliveryFeeMatch && method === "PUT") {
        try {
          const data = await request.json();
          const fee = Number(data.delivery_fee);
          if (!Number.isFinite(fee) || fee < 0 || fee > 1000 || Math.round(fee * 100) !== fee * 100) {
            return json({ error: "مصاريف التوصيل يجب أن تكون بين 0 و1000 درهم وبحد أقصى منزلتين عشريتين" }, 400);
          }
          const branch = await getDefaultBranch(env.DB);
          if (!branch) return json({ error: "لا يوجد فرع نشط" }, 404);
          const orderId = Number(deliveryFeeMatch[1]);
          const order = await env.DB.prepare(
            "SELECT id, subtotal, delivery_fee, total, status, delivery_method FROM orders WHERE id = ? AND branch_id = ? LIMIT 1"
          ).bind(orderId, branch.id).first();
          if (!order) return json({ error: "الطلب غير موجود" }, 404);
          if (["completed", "cancelled"].includes(order.status)) return json({ error: "لا يمكن تعديل رسوم طلب مكتمل أو ملغى" }, 409);
          if (order.delivery_method === "pickup" && fee !== 0) return json({ error: "طلب الاستلام من المتجر لا يقبل رسوم توصيل" }, 400);
          const oldFee = Number(order.delivery_fee || 0);
          const subtotal = Number(order.subtotal || 0);
          const newTotal = Math.round((subtotal + fee) * 100) / 100;
          const result = await env.DB.prepare(
            "UPDATE orders SET delivery_fee = ?, total = ? WHERE id = ? AND branch_id = ? AND status NOT IN ('completed', 'cancelled') AND delivery_fee = ?"
          ).bind(fee, newTotal, orderId, branch.id, oldFee).run();
          if (!Number(result.meta?.changes || 0)) return json({ error: "تغير الطلب في الوقت نفسه. حدّث القائمة وحاول مجدداً." }, 409);
          await writeAdminAudit(env.DB, authenticatedAdmin?.admin_user_id, "order.delivery_fee_changed", "order", orderId, {
            old_delivery_fee: oldFee, new_delivery_fee: fee, old_total: Number(order.total || 0), new_total: newTotal
          });
          return json({ success: true, delivery_fee: fee, total: newTotal });
        } catch {
          return json({ error: "تعذر تعديل رسوم التوصيل" }, 500);
        }
      }

      // استقبال طلبات الزبائن دون تسجيل دخول الإدارة
      if (path === "/api/orders" && method === "POST") {
        if (request.headers.get("Origin") !== url.origin) {
          return json({ error: "طلب غير مسموح" }, 403);
        }

        let createdOrderId = null;

        try {
          const data = await request.json();

          const customerName = typeof data.customer_name === "string"
            ? data.customer_name.trim()
            : "";

          const phone = typeof data.phone === "string"
            ? data.phone.trim()
            : "";

          const address = typeof data.address === "string"
            ? data.address.trim()
            : "";

          const notes = typeof data.notes === "string"
            ? data.notes.trim()
            : "";

          const deliveryMethod = data.delivery_method;

          if (
            customerName.length < 2 ||
            customerName.length > 100 ||
            phone.length < 6 ||
            phone.length > 30 ||
            !["delivery", "pickup"].includes(deliveryMethod) ||
            (deliveryMethod === "delivery" &&
              (address.length < 5 || address.length > 300)) ||
            notes.length > 500 ||
            !Array.isArray(data.items) ||
            data.items.length < 1 ||
            data.items.length > 50
          ) {
            return json({ error: "يرجى التحقق من معلومات الطلب" }, 400);
          }

          const branch = await getDefaultBranch(env.DB);

          if (!branch) {
            return json({ error: "لا يوجد فرع متاح حالياً" }, 400);
          }

          const quantities = new Map();

          for (const item of data.items) {
            const productId = Number(item.product_id);
            const quantity = Number(item.quantity);

            if (
              !Number.isInteger(productId) ||
              productId <= 0 ||
              !Number.isInteger(quantity) ||
              quantity <= 0 ||
              quantity > 99
            ) {
              return json({ error: "بيانات المنتجات غير صحيحة" }, 400);
            }

            quantities.set(
              productId,
              (quantities.get(productId) || 0) + quantity
            );

            if (quantities.get(productId) > 99) {
              return json({ error: "الكمية المطلوبة كبيرة جداً" }, 400);
            }
          }

          const orderItems = [];
          let subtotal = 0;

          for (const [productId, quantity] of quantities) {
            const product = await env.DB.prepare(`
              SELECT
                p.id,
                p.name,
                p.variant_label,
                p.description,
                bp.price,
                bp.stock_quantity,
                bp.is_available,
                bp.is_offer,
                bp.offer_price,
                bp.offer_ends_at
              FROM products p
              JOIN branch_products bp
                ON bp.product_id = p.id
              WHERE p.id = ?
                AND bp.branch_id = ?
              LIMIT 1
            `).bind(productId, branch.id).first();

            if (!product) {
              return json({
                error: "أحد المنتجات لم يعد متاحاً"
              }, 409);
            }

            if (String(product.description || "").includes("[SEVEN_DEMO_TEMP]")) {
              return json({ error: "هذا منتج تجريبي مخصص للمعاينة ولا يمكن طلبه." }, 409);
            }

            if (
              Number(product.is_available) !== 1 ||
              Number(product.stock_quantity) < quantity
            ) {
              return json({
                error: `الكمية غير متوفرة للمنتج: ${product.name}`
              }, 409);
            }

            let unitPrice = Number(product.price);

            const offerActive =
              Number(product.is_offer) === 1 &&
              Number(product.offer_price) > 0 &&
              Number(product.offer_price) < unitPrice &&
              (
                !product.offer_ends_at ||
                new Date(product.offer_ends_at).getTime() > Date.now()
              );

            if (offerActive) {
              unitPrice = Number(product.offer_price);
            }

            const lineTotal = Math.round(
              unitPrice * quantity * 100
            ) / 100;

            subtotal = Math.round(
              (subtotal + lineTotal) * 100
            ) / 100;

            orderItems.push({
              product_id: product.id,
              product_name: product.variant_label
                ? product.name + " - " + product.variant_label
                : product.name,
              unit_price: unitPrice,
              quantity,
              line_total: lineTotal
            });
          }

          const orderNumber =
            "SM-" +
            Date.now() +
            "-" +
            crypto.randomUUID().slice(0, 6).toUpperCase();

          const deliveryFee = 0;
          const total = Math.round(
            (subtotal + deliveryFee) * 100
          ) / 100;

          const orderResult = await env.DB.prepare(`
            INSERT INTO orders (
              order_number,
              branch_id,
              customer_name,
              phone,
              address,
              delivery_method,
              notes,
              subtotal,
              delivery_fee,
              total
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).bind(
            orderNumber,
            branch.id,
            customerName,
            phone,
            deliveryMethod === "delivery" ? address : "",
            deliveryMethod,
            notes,
            subtotal,
            deliveryFee,
            total
          ).run();

          createdOrderId = orderResult.meta.last_row_id;

          const statements = [];

          for (const item of orderItems) {
            statements.push(
              env.DB.prepare(`
                UPDATE branch_products
                SET stock_quantity = stock_quantity - ?
                WHERE branch_id = ?
                  AND product_id = ?
                  AND is_available = 1
                  AND stock_quantity >= ?
              `).bind(
                item.quantity,
                branch.id,
                item.product_id,
                item.quantity
              )
            );

            statements.push(
              env.DB.prepare(`
                INSERT INTO order_items (
                  order_id,
                  product_id,
                  product_name,
                  unit_price,
                  quantity,
                  line_total
                )
                VALUES (?, ?, ?, ?, ?, ?)
              `).bind(
                createdOrderId,
                item.product_id,
                item.product_name,
                item.unit_price,
                item.quantity,
                item.line_total
              )
            );
          }

          const results = await env.DB.batch(statements);

          const successfulUpdates = [];

          for (let i = 0; i < orderItems.length; i++) {
            if (results[i * 2].meta.changes === 1) {
              successfulUpdates.push(orderItems[i]);
            }
          }

          if (successfulUpdates.length !== orderItems.length) {
            const rollbackStatements = successfulUpdates.map(item =>
              env.DB.prepare(`
                UPDATE branch_products
                SET stock_quantity = stock_quantity + ?
                WHERE branch_id = ? AND product_id = ?
              `).bind(
                item.quantity,
                branch.id,
                item.product_id
              )
            );

            rollbackStatements.push(
              env.DB.prepare(
                "DELETE FROM orders WHERE id = ?"
              ).bind(createdOrderId)
            );

            await env.DB.batch(rollbackStatements);
            createdOrderId = null;

            return json({
              error: "تغير المخزون أثناء الطلب. يرجى المحاولة من جديد"
            }, 409);
          }

          return json({
            success: true,
            message: "تم إرسال طلبك بنجاح",
            order_number: orderNumber,
            total,
            status: "new"
          }, 201);

        } catch {
          if (createdOrderId !== null) {
            try {
              await env.DB.prepare(
                "DELETE FROM order_items WHERE order_id = ?"
              ).bind(createdOrderId).run();

              await env.DB.prepare(
                "DELETE FROM orders WHERE id = ?"
              ).bind(createdOrderId).run();
            } catch {
              // لا نكشف تفاصيل الخطأ للزبون
            }
          }

          return json({
            error: "تعذر إرسال الطلب حالياً. حاول مرة أخرى"
          }, 500);
        }
      }

      // All remaining state-changing API routes are same-origin; authorization was checked above.
      if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
        if (request.headers.get("Origin") !== url.origin) return json({ error: "طلب غير مسموح" }, 403);

        try {
          const clubPointsMatch = path.match(/^\/api\/club\/members\/(\d+)\/(points|redeem|handover)$/);
          if (clubPointsMatch && method === "POST") {
            await ensureClubTables(env.DB);
            const memberId = Number(clubPointsMatch[1]);
            const action = clubPointsMatch[2];
            const data = await request.json();
            const branch = await getDefaultBranch(env.DB);
            if (!branch) return json({ error: "لا يوجد فرع نشط" }, 404);
            const member = await env.DB.prepare(
              "SELECT id, points_balance FROM club_members WHERE id = ? AND is_active = 1"
            ).bind(memberId).first();
            if (!member) return json({ error: "العضو غير موجود أو غير نشط" }, 404);

            if (action === "points" || action === "redeem") {
              const points = Number(data.points);
              const reason = typeof data.reason === "string" ? data.reason.trim() : "";
              if (!Number.isInteger(points) || points === 0 || Math.abs(points) > 100000 || reason.length < 3 || reason.length > 240) {
                return json({ error: "أدخل عدداً صحيحاً من النقاط وسبباً واضحاً (3 إلى 240 حرفاً)" }, 400);
              }
              const delta = action === "redeem" ? -Math.abs(points) : points;
              if (action === "redeem" && points <= 0) return json({ error: "عدد نقاط الاستبدال يجب أن يكون موجباً" }, 400);
              const before = Number(member.points_balance || 0);
              const after = before + delta;
              if (after < 0) return json({ error: "رصيد العضو لا يكفي لهذه العملية" }, 409);
              const reference = (action === "redeem" ? "RDM-" : "ADJ-") + crypto.randomUUID().replace(/-/g, "").slice(0, 20).toUpperCase();
              const earned = delta > 0 ? delta : 0;
              const redeemed = delta < 0 ? -delta : 0;
              const type = action === "redeem" ? "redemption" : "manual_adjustment";
              const statements = [
                env.DB.prepare(
                  "INSERT INTO club_transactions (member_id, branch_id, invoice_ref, amount_cents, points_earned, points_redeemed, transaction_type, staff_name, note) " +
                  "SELECT id, ?, ?, 0, ?, ?, ?, ?, ? FROM club_members WHERE id = ? AND is_active = 1 AND points_balance = ? AND points_balance + ? >= 0"
                ).bind(branch.id, reference, earned, redeemed, type, authenticatedAdmin.display_name, reason, memberId, before, delta),
                env.DB.prepare(
                  "UPDATE club_members SET points_balance = points_balance + ? WHERE id = ? AND is_active = 1 AND points_balance = ? AND points_balance + ? >= 0"
                ).bind(delta, memberId, before, delta)
              ];
              const results = await env.DB.batch(statements);
              if (!Number(results[0]?.meta?.changes || 0)) return json({ error: "تعذر تنفيذ العملية؛ حدّث رصيد العضو وحاول مجدداً" }, 409);
              await writeAdminAudit(env.DB, authenticatedAdmin.admin_user_id, action === "redeem" ? "club.points_redeemed" : "club.points_adjusted", "club_member", memberId, {
                before, after, delta, reason, reference
              });
              return json({ success: true, points_before: before, points_after: after, points_delta: delta });
            }

            const rewardName = typeof data.reward_name === "string" ? data.reward_name.trim() : "";
            const recipientName = typeof data.recipient_name === "string" ? data.recipient_name.trim() : "";
            const note = typeof data.note === "string" ? data.note.trim() : "";
            if (rewardName.length < 2 || rewardName.length > 120 || recipientName.length < 2 || recipientName.length > 80 || note.length > 240) {
              return json({ error: "أدخل اسم المكافأة واسم المستلم بشكل صحيح" }, 400);
            }
            const reference = "GFT-" + crypto.randomUUID().replace(/-/g, "").slice(0, 20).toUpperCase();
            await env.DB.prepare(
              "INSERT INTO club_transactions (member_id, branch_id, invoice_ref, amount_cents, points_earned, points_redeemed, transaction_type, staff_name, note) VALUES (?, ?, ?, 0, 0, 0, 'reward_handover', ?, ?)"
            ).bind(memberId, branch.id, reference, authenticatedAdmin.display_name, "المكافأة: " + rewardName + " | المستلم: " + recipientName + (note ? " | ملاحظة: " + note : "")).run();
            await writeAdminAudit(env.DB, authenticatedAdmin.admin_user_id, "club.reward_handed_over", "club_member", memberId, {
              reward_name: rewardName, recipient_name: recipientName, reference
            });
            return json({ success: true, reference, handed_over_at: new Date().toISOString() }, 201);
          }

          if (path === "/api/club/members" && method === "POST") {
            await ensureClubTables(env.DB);
            const data = await request.json();
            const firstName = typeof data.first_name === "string" ? data.first_name.trim() : "";
            const phone = typeof data.phone === "string" ? data.phone.replace(/[\s-]/g, "") : "";
            if (firstName.length < 2 || firstName.length > 60 || phone.length < 8 || phone.length > 20) return json({ error: "تحقق من الاسم الأول ورقم الهاتف" }, 400);
            const membershipNo = "SC-" + crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase();
            try {
              const result = await env.DB.prepare("INSERT INTO club_members (membership_no,first_name,phone,show_leaderboard) VALUES (?,?,?,?)").bind(membershipNo,firstName,phone,data.show_leaderboard === true ? 1 : 0).run();
              await writeAdminAudit(env.DB, authenticatedAdmin?.admin_user_id, "club.member_created", "club_member", result.meta.last_row_id, { membership_no: membershipNo });
              return json({ success:true, id:result.meta.last_row_id, membership_no:membershipNo }, 201);
            } catch { return json({ error: "رقم الهاتف مسجل من قبل أو تعذر إنشاء العضوية" }, 409); }
          }

          if (path === "/api/club/purchases" && method === "POST") {
            await ensureClubTables(env.DB);
            const data = await request.json();
            const memberId = Number(data.member_id);
            const branchId = Number(data.branch_id);
            const amount = Number(data.amount);
            const invoiceRef = typeof data.invoice_ref === "string" ? data.invoice_ref.trim() : "";
            const staffName = typeof data.staff_name === "string" ? data.staff_name.trim() : "";
            if (!Number.isInteger(memberId) || memberId <= 0 || !Number.isInteger(branchId) || branchId <= 0 || !Number.isFinite(amount) || amount <= 0 || amount > 1000000 || invoiceRef.length < 2 || invoiceRef.length > 80 || staffName.length < 2 || staffName.length > 80) return json({ error: "تحقق من العضو والفرع والمبلغ ورقم الفاتورة واسم العامل" }, 400);
            const member = await env.DB.prepare("SELECT id FROM club_members WHERE id=? AND is_active=1").bind(memberId).first();
            const branch = await env.DB.prepare("SELECT id FROM branches WHERE id=? AND is_active=1").bind(branchId).first();
            if (!member || !branch) return json({ error: "العضو أو الفرع غير موجود" }, 404);
            const amountCents = Math.round(amount * 100);
            const points = Math.floor(amountCents / 1000);
            try {
              await env.DB.batch([
                env.DB.prepare("INSERT INTO club_transactions (member_id,branch_id,invoice_ref,amount_cents,points_earned,transaction_type,staff_name) VALUES (?,?,?,?,?,'purchase',?)").bind(memberId,branchId,invoiceRef,amountCents,points,staffName),
                env.DB.prepare("UPDATE club_members SET points_balance=points_balance+?, lifetime_earned=lifetime_earned+? WHERE id=?").bind(points,points,memberId)
              ]);
              await writeAdminAudit(env.DB, authenticatedAdmin?.admin_user_id, "club.purchase_recorded", "club_member", memberId, { branch_id: branchId, invoice_ref: invoiceRef, amount_cents: amountCents, points_earned: points });
              return json({ success:true, points_earned:points, amount:amount, message:"تم تسجيل الشراء وإضافة النقاط" }, 201);
            } catch { return json({ error: "رقم الفاتورة مستخدم من قبل أو تعذر تسجيل العملية" }, 409); }
          }

          // تحديث حالة الطلب
          const orderStatusMatch = path.match(
            /^\/api\/orders\/(\d+)\/status$/
          );

          if (orderStatusMatch && method === "PUT") {
            const data = await request.json();

            const allowedStatuses = [
              "new",
              "preparing",
              "ready_for_pickup",
              "out_for_delivery",
              "completed",
              "cancelled"
            ];

            if (!data || !allowedStatuses.includes(data.status)) {
              return json({ error: "حالة الطلب غير صحيحة" }, 400);
            }

            const branch = await getDefaultBranch(env.DB);

            if (!branch) {
              return json({ error: "لا يوجد فرع نشط" }, 404);
            }

            const orderId = Number(orderStatusMatch[1]);
            const order = await env.DB.prepare(`
              SELECT id, status
              FROM orders
              WHERE id = ? AND branch_id = ?
              LIMIT 1
            `).bind(orderId, branch.id).first();

            if (!order) {
              return json({ error: "الطلب غير موجود" }, 404);
            }

            if (order.status === "cancelled" || order.status === "completed") {
              return json({
                error: "لا يمكن تغيير حالة طلب مكتمل أو ملغى"
              }, 409);
            }

            if (data.status === "cancelled") {
              const { results: items } = await env.DB.prepare(`
                SELECT product_id, quantity
                FROM order_items
                WHERE order_id = ?
              `).bind(orderId).all();

              const statements = [
                env.DB.prepare(`
                  UPDATE orders
                  SET status = 'cancelling'
                  WHERE id = ?
                    AND branch_id = ?
                    AND status IN ('new', 'preparing', 'ready_for_pickup', 'out_for_delivery')
                `).bind(orderId, branch.id)
              ];

              for (const item of items) {
                statements.push(env.DB.prepare(`
                  UPDATE branch_products
                  SET stock_quantity = stock_quantity + ?
                  WHERE branch_id = ?
                    AND product_id = ?
                    AND EXISTS (
                      SELECT 1 FROM orders
                      WHERE id = ? AND status = 'cancelling'
                    )
                `).bind(
                  Number(item.quantity),
                  branch.id,
                  Number(item.product_id),
                  orderId
                ));
              }

              statements.push(env.DB.prepare(`
                UPDATE orders
                SET status = 'cancelled'
                WHERE id = ? AND branch_id = ? AND status = 'cancelling'
              `).bind(orderId, branch.id));

              const results = await env.DB.batch(statements);

              if (!results[0]?.meta?.changes) {
                return json({
                  error: "تعذر إلغاء الطلب؛ ربما تم تحديثه بالفعل"
                }, 409);
              }

              await writeAdminAudit(env.DB, authenticatedAdmin?.admin_user_id, "order.status_changed", "order", orderId, { from: order.status, to: "cancelled" });
              return json({ success: true, status: "cancelled" });
            }

            const result = await env.DB.prepare(`
              UPDATE orders
              SET status = ?
              WHERE id = ?
                AND branch_id = ?
                AND status NOT IN ('completed', 'cancelled')
            `).bind(
              data.status,
              orderId,
              branch.id
            ).run();

            if (!result.meta.changes) {
              return json({ error: "تعذر تحديث حالة الطلب" }, 409);
            }

            await writeAdminAudit(env.DB, authenticatedAdmin?.admin_user_id, "order.status_changed", "order", orderId, { from: order.status, to: data.status });
            return json({ success: true, status: data.status });
          }

          // إنشاء وحذف مجموعة المعاينة التجريبية حصراً
          if (path === "/api/demo-products" && method === "POST") {
            const branch = await getDefaultBranch(env.DB);
            if (!branch) return json({ error: "لا يوجد فرع نشط" }, 404);
            const existing = await env.DB.prepare(
              "SELECT COUNT(*) AS count FROM products WHERE description LIKE ?"
            ).bind("%[SEVEN_DEMO_TEMP]%").first();
            if (Number(existing?.count || 0) > 0) {
              return json({ error: "المنتجات التجريبية موجودة بالفعل. احذف المجموعة الحالية أولاً." }, 409);
            }
            const samples = [
              { name:"عصير متنوع", category:"drinks", description:"مجموعة تجريبية من نكهات العصير", variants:[["برتقال",4.5],["تفاح",4.5],["مانجو",5]] },
              { name:"جل الاستحمام", category:"personal", description:"روائح وأشكال مختلفة للمعاينة", variants:[["ألوفيرا",18],["فراولة",18],["جوز الهند",20]] },
              { name:"شيبس", category:"sweets", description:"نكهات تجريبية", variants:[["ملح",3],["جبن",3.5]] },
              { name:"شوكولاتة", category:"sweets", description:"أحجام تجريبية", variants:[["صغيرة",5],["كبيرة",10]] },
              { name:"صلصة الطماطم", category:"canned", description:"عبوة تجريبية", price:6 },
              { name:"مربى", category:"grocery", description:"نكهات تجريبية", variants:[["فراولة",12],["مشمش",12]] },
              { name:"صابون", category:"personal", description:"أنواع تجريبية", variants:[["لطيف",5],["مرطب",6],["معطر",5.5]] },
              { name:"قهوة", category:"grocery", description:"عبوة تجريبية", price:25 },
              { name:"شامبو أطفال", category:"baby", description:"منتجات عناية تجريبية", variants:[["لطيف",22],["للرضع",24]] },
              { name:"منظف أرضيات", category:"cleaning", description:"روائح تجريبية", variants:[["ليمون",14],["لافندر",14]] }
            ];
            const createdIds = [];
            for (const item of samples) {
              const parent = await env.DB.prepare(
                "INSERT INTO products (name, price, category, image, description, parent_product_id, variant_label) VALUES (?, 0, ?, '', ?, NULL, '')"
              ).bind(item.name, item.category, item.description + " [SEVEN_DEMO_TEMP]").run();
              const parentId = Number(parent.meta.last_row_id);
              createdIds.push(parentId);
              if (item.variants) {
                for (const variant of item.variants) {
                  const child = await env.DB.prepare(
                    "INSERT INTO products (name, price, category, image, description, parent_product_id, variant_label) VALUES (?, 0, ?, '', ?, ?, ?)"
                  ).bind(item.name, item.category, item.description + " [SEVEN_DEMO_TEMP]", parentId, variant[0]).run();
                  const childId = Number(child.meta.last_row_id);
                  await env.DB.prepare(
                    "INSERT INTO branch_products (branch_id, product_id, price, stock_quantity, is_available) VALUES (?, ?, ?, 20, 1)"
                  ).bind(branch.id, childId, variant[1]).run();
                }
              } else {
                await env.DB.prepare(
                  "INSERT INTO branch_products (branch_id, product_id, price, stock_quantity, is_available) VALUES (?, ?, ?, 20, 1)"
                ).bind(branch.id, parentId, item.price).run();
              }
            }
            return json({ success:true, products_created:createdIds.length, branch_id:branch.id }, 201);
          }

          if (path === "/api/demo-products" && method === "DELETE") {
            const demoRows = await env.DB.prepare(
              "SELECT id FROM products WHERE description LIKE ?"
            ).bind("%[SEVEN_DEMO_TEMP]%").all();
            const ids = demoRows.results.map(row => Number(row.id));
            if (!ids.length) return json({ success:true, deleted:0 });
            for (const id of ids) {
              const used = await env.DB.prepare(
                "SELECT id FROM order_items WHERE product_id = ? LIMIT 1"
              ).bind(id).first();
              if (used) return json({ error:"لا يمكن حذف المجموعة لأن أحد منتجاتها مرتبط بطلب سابق." }, 409);
            }
            const placeholders = ids.map(() => "?").join(",");
            await env.DB.prepare("DELETE FROM branch_products WHERE product_id IN (" + placeholders + ")").bind(...ids).run();
            await env.DB.prepare("DELETE FROM products WHERE id IN (" + placeholders + ")").bind(...ids).run();
            return json({ success:true, deleted:ids.length });
          }

          // إضافة منتج جديد
          if (path === "/api/products" && method === "POST") {
            const data = await request.json();

            if (!validProduct(data)) {
              return json({ error: "بيانات المنتج غير صحيحة" }, 400);
            }

            const requestedBranchId = Number(data.branch_id);
            const branch = Number.isInteger(requestedBranchId) && requestedBranchId > 0
              ? await env.DB.prepare(
                  "SELECT id, name FROM branches WHERE id = ? AND is_active = 1"
                ).bind(requestedBranchId).first()
              : await getDefaultBranch(env.DB);

            if (!branch) {
              return json({ error: "الفرع المحدد غير موجود أو غير نشط" }, 400);
            }

            const result = await env.DB.prepare(`
              INSERT INTO products (name, price, category, subcategory, image, description, display_areas)
              VALUES (?, ?, ?, ?, ?, ?, ?)
            `).bind(
              data.name.trim(),
              data.price,
              data.category.trim(),
              String(data.subcategory || "").trim(),
              data.image || "",
              data.description || "",
              JSON.stringify(data.display_areas || [])
            ).run();

            const productId = result.meta.last_row_id;

            await env.DB.prepare(`
              INSERT INTO branch_products
                (branch_id, product_id, price, stock_quantity, is_available)
              VALUES (?, ?, ?, ?, 1)
              ON CONFLICT(branch_id, product_id)
              DO UPDATE SET
                price = excluded.price,
                stock_quantity = excluded.stock_quantity
            `).bind(
              branch.id,
              productId,
              data.price,
              Number(data.stock || 0)
            ).run();

            return json({
              success: true,
              id: productId,
              branch_id: branch.id
            }, 201);
          }

          // إنشاء منتج رئيسي مع أنواعه وأسعار ومخزون مستقل لكل نوع
          if (path === "/api/product-groups" && method === "POST") {
            const data = await request.json();
            const variants = Array.isArray(data.variants) ? data.variants : [];
            const name = typeof data.name === "string" ? data.name.trim() : "";
            const category = typeof data.category === "string" ? data.category.trim() : "";
            if (!name || name.length > 150 || !category || category.length > 60 ||
                (data.display_areas !== undefined && (
                  !Array.isArray(data.display_areas) ||
                  data.display_areas.length > 4 ||
                  !data.display_areas.every(area => ["kids_corner","school_corner","birthday_corner","personal_care_corner"].includes(area))
                )) ||
                variants.length < 2 || variants.length > 40) {
              return json({ error: "أدخل اسم المنتج والقسم ونوعين على الأقل" }, 400);
            }
            for (const variant of variants) {
              const label = typeof variant.label === "string" ? variant.label.trim() : "";
              const price = Number(variant.price);
              const stock = Number(variant.stock);
              if (!label || label.length > 100 || !Number.isFinite(price) || price < 0 ||
                  !Number.isInteger(stock) || stock < 0 ||
                  (variant.image !== undefined && typeof variant.image !== "string")) {
                return json({ error: "تحقق من اسم كل نوع وسعره ومخزونه" }, 400);
              }
            }
            const requestedBranchId = Number(data.branch_id);
            const branch = Number.isInteger(requestedBranchId) && requestedBranchId > 0
              ? await env.DB.prepare("SELECT id FROM branches WHERE id = ? AND is_active = 1").bind(requestedBranchId).first()
              : await getDefaultBranch(env.DB);
            if (!branch) return json({ error: "الفرع المحدد غير موجود أو غير نشط" }, 400);

            const parentResult = await env.DB.prepare(`
              INSERT INTO products (name, price, category, subcategory, image, description, parent_product_id, variant_label, display_areas)
              VALUES (?, 0, ?, ?, ?, ?, NULL, '', ?)
            `).bind(name, category, String(data.subcategory || "").trim(), data.image || "", data.description || "", JSON.stringify(data.display_areas || [])).run();
            const parentId = Number(parentResult.meta.last_row_id);
            const childStatements = variants.map(variant => env.DB.prepare(`
              INSERT INTO products (name, price, category, subcategory, image, description, parent_product_id, variant_label)
              VALUES (?, 0, ?, ?, ?, ?, ?, ?)
            `).bind(name, category, String(data.subcategory || "").trim(), variant.image || data.image || "", data.description || "", parentId, variant.label.trim()));
            await env.DB.batch(childStatements);
            const children = await env.DB.prepare(
              "SELECT id FROM products WHERE parent_product_id = ? ORDER BY id"
            ).bind(parentId).all();
            const stockStatements = children.results.map((child, index) => env.DB.prepare(`
              INSERT INTO branch_products (branch_id, product_id, price, stock_quantity, is_available)
              VALUES (?, ?, ?, ?, 1)
            `).bind(branch.id, Number(child.id), Number(variants[index].price), Number(variants[index].stock)));
            await env.DB.batch(stockStatements);
            return json({ success: true, id: parentId, variants_count: children.results.length }, 201);
          }

          // تعديل بيانات المنتج الأساسية
          const productMatch = path.match(/^\/api\/products\/(\d+)$/);

          if (productMatch && method === "PUT") {
            const data = await request.json();

            if (!validProduct(data)) {
              return json({ error: "بيانات المنتج غير صحيحة" }, 400);
            }

            const productId = Number(productMatch[1]);
            const requestedBranchId = Number(data.branch_id);
            const branch = Number.isInteger(requestedBranchId) && requestedBranchId > 0
              ? await env.DB.prepare("SELECT id FROM branches WHERE id = ? AND is_active = 1").bind(requestedBranchId).first()
              : await getDefaultBranch(env.DB);

            if (!branch) {
              return json({ error: "الفرع المحدد غير موجود أو غير نشط" }, 400);
            }

            const existing = await env.DB.prepare(
              "SELECT id FROM products WHERE id = ?"
            ).bind(productId).first();

            if (!existing) {
              return json({ error: "المنتج غير موجود" }, 404);
            }

            await env.DB.prepare(`
              UPDATE products
              SET name = ?, category = ?, subcategory = ?, image = ?, description = ?, variant_label = ?, display_areas = ?
              WHERE id = ?
            `).bind(
              data.name.trim(),
              data.category.trim(),
              String(data.subcategory || "").trim(),
              data.image || "",
              data.description || "",
              data.variant_label || "",
              JSON.stringify(data.display_areas || []),
              productId
            ).run();

            await env.DB.prepare(`
              INSERT INTO branch_products
                (branch_id, product_id, price, stock_quantity, is_available)
              VALUES (?, ?, ?, 0, 1)
              ON CONFLICT(branch_id, product_id)
              DO UPDATE SET price = excluded.price
            `).bind(branch.id, productId, data.price).run();

            return json({ success: true });
          }

          // حذف منتج بالكامل مع حماية الطلبات السابقة
          if (productMatch && method === "DELETE") {
            const productId = Number(productMatch[1]);

            const usedInOrders = await env.DB.prepare(`
              SELECT id
              FROM order_items
              WHERE product_id = ?
              LIMIT 1
            `).bind(productId).first();

            if (usedInOrders) {
              return json({
                error: "لا يمكن حذف منتج مرتبط بطلب سابق. يمكنك إخفاؤه من الفرع بدلاً من حذفه."
              }, 409);
            }

            await env.DB.prepare(
              "DELETE FROM branch_products WHERE product_id = ?"
            ).bind(productId).run();

            await env.DB.prepare(
              "DELETE FROM products WHERE id = ?"
            ).bind(productId).run();

            return json({ success: true });
          }

          // إضافة منتج إلى فرع أو تحديثه
          if (path === "/api/branch-products" && method === "POST") {
            const data = await request.json();

            if (!validBranchProduct(data)) {
              return json({ error: "بيانات المنتج والفرع غير صحيحة" }, 400);
            }

            const offer = validOfferData({
              ...data,
              price: data.price
            });

            if (!offer.valid) {
              return json({ error: "بيانات العرض غير صحيحة" }, 400);
            }

            const result = await env.DB.prepare(`
              INSERT INTO branch_products (
                branch_id,
                product_id,
                price,
                stock_quantity,
                is_available,
                is_offer,
                offer_price,
                offer_ends_at,
                is_new_featured
              )
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
              ON CONFLICT(branch_id, product_id)
              DO UPDATE SET
                price = excluded.price,
                stock_quantity = excluded.stock_quantity,
                is_available = excluded.is_available,
                is_offer = excluded.is_offer,
                offer_price = excluded.offer_price,
                offer_ends_at = excluded.offer_ends_at,
                is_new_featured = excluded.is_new_featured
            `).bind(
              Number(data.branch_id),
              Number(data.product_id),
              data.price,
              Number(data.stock_quantity),
              data.is_available === undefined
                ? 1
                : Number(Boolean(data.is_available)),
              offer.is_offer,
              offer.offer_price,
              offer.offer_ends_at,
              offer.is_new_featured
            ).run();

            return json({ success: true, changes: result.meta.changes });
          }

          // تعديل السعر والمخزون والعروض
          const branchProductMatch = path.match(
            /^\/api\/branch-products\/(\d+)$/
          );

          if (branchProductMatch && method === "PUT") {
            const data = await request.json();

            if (
              !data ||
              typeof data.price !== "number" ||
              !Number.isFinite(data.price) ||
              data.price < 0 ||
              !Number.isInteger(Number(data.stock_quantity)) ||
              Number(data.stock_quantity) < 0 ||
              ![0, 1, true, false].includes(data.is_available)
            ) {
              return json({ error: "بيانات السعر أو المخزون غير صحيحة" }, 400);
            }

            const offer = validOfferData(data);

            if (!offer.valid) {
              return json({
                error: "تحقق من سعر العرض وتاريخ انتهائه"
              }, 400);
            }

            const result = await env.DB.prepare(`
              UPDATE branch_products
              SET
                price = ?,
                stock_quantity = ?,
                is_available = ?,
                is_offer = ?,
                offer_price = ?,
                offer_ends_at = ?,
                is_new_featured = ?
              WHERE id = ?
            `).bind(
              data.price,
              Number(data.stock_quantity),
              Number(Boolean(data.is_available)),
              offer.is_offer,
              offer.offer_price,
              offer.offer_ends_at,
              offer.is_new_featured,
              Number(branchProductMatch[1])
            ).run();

            if (!result.meta.changes) {
              return json({ error: "المنتج غير موجود في هذا الفرع" }, 404);
            }

            return json({ success: true });
          }

          // إزالة منتج من فرع دون حذف المنتج المركزي
          if (branchProductMatch && method === "DELETE") {
            await env.DB.prepare(
              "DELETE FROM branch_products WHERE id = ?"
            ).bind(Number(branchProductMatch[1])).run();

            return json({ success: true });
          }

          return json({ error: "المسار غير موجود" }, 404);
        } catch {
          return json({
            error: "حدث خطأ أثناء تنفيذ العملية"
          }, 500);
        }
      }

      return json({ error: "المسار غير موجود" }, 404);
    }

    return env.ASSETS.fetch(request);
  }
};
