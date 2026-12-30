
async function ensureCustomerAccountsSchema(db) {
  await db.prepare(`CREATE TABLE IF NOT EXISTS customers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    phone TEXT NOT NULL UNIQUE,
    pin_salt TEXT NOT NULL,
    pin_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','suspended')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`).run();
  await db.prepare(`CREATE TABLE IF NOT EXISTS customer_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(customer_id) REFERENCES customers(id)
  )`).run();
  await db.prepare(`CREATE TABLE IF NOT EXISTS customer_account_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER,
    phone TEXT NOT NULL,
    request_type TEXT NOT NULL CHECK(request_type IN ('profile','pin_reset')),
    payload TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
    reviewed_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(customer_id) REFERENCES customers(id)
  )`).run();
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_customer_requests_status ON customer_account_requests(status, created_at)").run();
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_customer_sessions_customer ON customer_sessions(customer_id, expires_at)").run();
  try { await db.prepare("ALTER TABLE orders ADD COLUMN customer_id INTEGER").run(); } catch {}
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_orders_customer_id ON orders(customer_id)").run();
  await db.prepare("CREATE TABLE IF NOT EXISTS customer_login_attempts (id INTEGER PRIMARY KEY AUTOINCREMENT, phone_hash TEXT NOT NULL, succeeded INTEGER NOT NULL DEFAULT 0, attempted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_customer_login_attempts_phone_time ON customer_login_attempts(phone_hash, attempted_at)").run();
}
async function hashCustomerPin(pin, salt) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(pin), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({name:"PBKDF2",salt:new TextEncoder().encode(salt),iterations:150000,hash:"SHA-256"},key,256);
  return Array.from(new Uint8Array(bits), b => b.toString(16).padStart(2,"0")).join("");
}
async function getCustomerSession(request, db) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)seven_customer_session=([^;]+)/);
  if (!match) return null;
  try {
    const token = decodeURIComponent(match[1]);
    const tokenHash = await sha256Hex(token);
    return await db.prepare(`SELECT s.id AS session_id, c.id, c.full_name, c.phone
      FROM customer_sessions s JOIN customers c ON c.id=s.customer_id
      WHERE s.token_hash=? AND s.revoked_at IS NULL AND s.expires_at > CURRENT_TIMESTAMP AND c.status='approved' LIMIT 1`).bind(tokenHash).first();
  } catch { return null; }
}
function clearCustomerCookie() {
  return "seven_customer_session=; HttpOnly; Secure; SameSite=Lax; Path=/api; Max-Age=0";
}

async function ensureFeedbackSchema(db) {
  await db.prepare("CREATE TABLE IF NOT EXISTS app_feedback (id INTEGER PRIMARY KEY AUTOINCREMENT, rating INTEGER NOT NULL, category TEXT NOT NULL DEFAULT 'general', message TEXT NOT NULL, contact TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
}


async function ensureClubTables(db) {
  await db.prepare("CREATE TABLE IF NOT EXISTS club_members (id INTEGER PRIMARY KEY AUTOINCREMENT, membership_no TEXT NOT NULL UNIQUE, first_name TEXT NOT NULL, phone TEXT NOT NULL UNIQUE, points_balance INTEGER NOT NULL DEFAULT 0, lifetime_earned INTEGER NOT NULL DEFAULT 0, show_leaderboard INTEGER NOT NULL DEFAULT 0, is_active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
  await db.prepare("CREATE TABLE IF NOT EXISTS club_transactions (id INTEGER PRIMARY KEY AUTOINCREMENT, member_id INTEGER NOT NULL, branch_id INTEGER NOT NULL, invoice_ref TEXT NOT NULL, amount_cents INTEGER NOT NULL DEFAULT 0, points_earned INTEGER NOT NULL DEFAULT 0, points_redeemed INTEGER NOT NULL DEFAULT 0, transaction_type TEXT NOT NULL DEFAULT 'purchase', staff_name TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(member_id) REFERENCES club_members(id), FOREIGN KEY(branch_id) REFERENCES branches(id), UNIQUE(branch_id, invoice_ref))").run();
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_club_transactions_member_date ON club_transactions(member_id, created_at)").run();
}
const SESSION_COOKIE = "seven_admin_session";
const SESSION_DURATION = 10 * 60;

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

async function getSigningKey(password) {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function createSession(password) {
  const payload = {
    exp: Math.floor(Date.now() / 1000) + SESSION_DURATION,
    nonce: toBase64Url(crypto.getRandomValues(new Uint8Array(16)))
  };

  const encoded = toBase64Url(
    new TextEncoder().encode(JSON.stringify(payload))
  );

  const key = await getSigningKey(password);
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(encoded)
  );

  return encoded + "." + toBase64Url(new Uint8Array(signature));
}

async function verifySession(request, password) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)seven_admin_session=([^;]+)/);
  if (!match) return false;

  try {
    const parts = match[1].split(".");
    if (parts.length !== 2) return false;

    const key = await getSigningKey(password);
    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      fromBase64Url(parts[1]),
      new TextEncoder().encode(parts[0])
    );

    if (!valid) return false;

    const payload = JSON.parse(
      new TextDecoder().decode(fromBase64Url(parts[0]))
    );

    return payload.exp > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

function clearSessionCookie() {
  return `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=0`;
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
  try { await db.prepare("ALTER TABLE product_categories ADD COLUMN image_url TEXT NOT NULL DEFAULT ''").run(); } catch {}
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_product_categories_parent ON product_categories(parent_name)").run();
  await db.prepare("INSERT OR IGNORE INTO product_categories (name, parent_name) SELECT DISTINCT trim(category), '' FROM products WHERE trim(COALESCE(category, '')) <> ''").run();
  await db.prepare("INSERT OR IGNORE INTO product_categories (name, parent_name) SELECT DISTINCT trim(subcategory), trim(category) FROM products WHERE trim(COALESCE(subcategory, '')) <> '' AND trim(COALESCE(category, '')) <> ''").run();

  // Seed the starter catalog once. Later owner edits and deletions remain permanent.
  await db.prepare("CREATE TABLE IF NOT EXISTS product_category_seed_versions (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
  const seedVersion = "starter-catalog-2026-12";
  const seedApplied = await db.prepare("SELECT version FROM product_category_seed_versions WHERE version = ?").bind(seedVersion).first();
  if (!seedApplied) {
  const starterCategories = [
    ["مواد غذائية", ""],
    ["مواد تنظيف", ""],
    ["العناية الشخصية", ""],
    ["منتجات الأطفال", ""],
    ["مشروبات", ""],
    ["مستلزمات المنزل والتغليف", ""],
    ["النظافة النسائية", ""],
    ["التوابل والأعشاب", "مواد غذائية"],
    ["أتاي", "مواد غذائية"],
    ["القهوة", "مواد غذائية"],
    ["السكر", "مواد غذائية"],
    ["العجائن والكسكس", "مواد غذائية"],
    ["الزيوت", "مواد غذائية"],
    ["الصلصات", "مواد غذائية"],
    ["المربى والعسل", "مواد غذائية"],
    ["المعلبات", "مواد غذائية"],
    ["الحليب ومشتقاته", "مواد غذائية"],
    ["البسكويت والحلويات", "مواد غذائية"],
    ["المثلجات", "مواد غذائية"],
    ["الصابون السائل", "مواد تنظيف"],
    ["الصابون المعجون", "مواد تنظيف"],
    ["الصابون الغبرة", "مواد تنظيف"],
    ["الصابون البلدي", "مواد تنظيف"],
    ["صابون اليدين", "مواد تنظيف"],
    ["مسحوق الغسيل العادي", "مواد تنظيف"],
    ["مسحوق الغسيل الأوتوماتيك", "مواد تنظيف"],
    ["منظفات الأرضيات (سانيكروة)", "مواد تنظيف"],
    ["منظفات الشحوم والسيارات", "مواد تنظيف"],
    ["منظفات متعددة الاستعمال", "مواد تنظيف"],
    ["أدوات التنظيف", "مواد تنظيف"],
    ["أكياس الأزبال", "مواد تنظيف"],
    ["الشامبو", "العناية الشخصية"],
    ["جل الدوش", "العناية الشخصية"],
    ["صابون الاستحمام", "العناية الشخصية"],
    ["معجون الأسنان", "العناية الشخصية"],
    ["العطور", "العناية الشخصية"],
    ["الحفاضات", "منتجات الأطفال"],
    ["مناديل الأطفال", "منتجات الأطفال"],
    ["مستلزمات الرضع", "منتجات الأطفال"],
    ["شامبو الأطفال", "منتجات الأطفال"],
    ["المياه", "مشروبات"],
    ["العصائر", "مشروبات"],
    ["المشروبات الغازية", "مشروبات"],
    ["مشروبات الطاقة", "مشروبات"],
    ["الألمنيوم", "مستلزمات المنزل والتغليف"],
    ["السيلوفان", "مستلزمات المنزل والتغليف"],
    ["المناديل والكلينيكس", "مستلزمات المنزل والتغليف"],
    ["الفوط الصحية (Always)", "النظافة النسائية"]
  ];

    for (const [name, parentName] of starterCategories) {
      await db.prepare("INSERT OR IGNORE INTO product_categories (name, parent_name) VALUES (?, ?)").bind(name, parentName).run();
    }
    await db.prepare("INSERT OR IGNORE INTO product_category_seed_versions (version) VALUES (?)").bind(seedVersion).run();
  }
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



    if (path.startsWith("/api/customer/")) {
      if (method !== "GET" && request.headers.get("Origin") !== url.origin) return json({error:"طلب غير مسموح"},403);
      try {
        await ensureCustomerAccountsSchema(env.DB);
        if (path === "/api/customer/register" && method === "POST") {
          const data = await request.json();
          const fullName = typeof data.full_name === "string" ? data.full_name.trim().slice(0,80) : "";
          const phone = typeof data.phone === "string" ? data.phone.replace(/[\s()-]/g,"").slice(0,20) : "";
          const pin = typeof data.pin === "string" ? data.pin : "";
          if (fullName.length < 2 || !/^\+?[0-9]{8,15}$/.test(phone) || !/^\d{6,12}$/.test(pin)) return json({error:"أدخل اسماً صحيحاً ورقم هاتف صالحاً ورمزاً من 6 إلى 12 رقماً."},400);
          const phoneHash = await sha256Hex(phone);
          await env.DB.prepare("DELETE FROM customer_login_attempts WHERE attempted_at < datetime('now','-1 day')").run();
          const attempts = await env.DB.prepare("SELECT COUNT(*) AS count FROM customer_login_attempts WHERE phone_hash=? AND attempted_at >= datetime('now','-15 minutes')").bind(phoneHash).first();
          if (Number(attempts?.count || 0) >= 5) return json({error:"طلبات كثيرة لهذا الرقم. حاول بعد 15 دقيقة."},429);
          const existing = await env.DB.prepare("SELECT id,status FROM customers WHERE phone=?").bind(phone).first();
          if (existing) {
            await env.DB.prepare("INSERT INTO customer_login_attempts(phone_hash,succeeded) VALUES(?,0)").bind(phoneHash).run();
            return json({error:existing.status==="pending"?"طلب حسابك ينتظر موافقة المتجر.":"هذا الرقم مسجل بالفعل. حاول تسجيل الدخول أو تواصل مع المتجر."},409);
          }
          const salt = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
          const pinHash = await hashCustomerPin(pin,salt);
          await env.DB.prepare("INSERT INTO customers(full_name,phone,pin_salt,pin_hash,status) VALUES(?,?,?,?,'pending')").bind(fullName,phone,salt,pinHash).run();
          return json({success:true,status:"pending",message:"تم إرسال طلب إنشاء الحساب إلى المتجر للموافقة."},201);
        }
        if (path === "/api/customer/login" && method === "POST") {
          const data = await request.json();
          const phone = typeof data.phone === "string" ? data.phone.replace(/[\s()-]/g,"").slice(0,20) : "";
          const pin = typeof data.pin === "string" ? data.pin : "";
          const phoneHash = await sha256Hex(phone);
          await env.DB.prepare("DELETE FROM customer_login_attempts WHERE attempted_at < datetime('now','-1 day')").run();
          const attempts = await env.DB.prepare("SELECT COUNT(*) AS count FROM customer_login_attempts WHERE phone_hash=? AND succeeded=0 AND attempted_at >= datetime('now','-15 minutes')").bind(phoneHash).first();
          if (Number(attempts?.count || 0) >= 8) return json({error:"محاولات كثيرة. حاول بعد 15 دقيقة."},429);
          const validPhone = /^\+?[0-9]{8,15}$/.test(phone);
          const validPin = /^\d{6,12}$/.test(pin);
          if (!validPhone || !validPin) {
            if (validPhone) await env.DB.prepare("INSERT INTO customer_login_attempts(phone_hash,succeeded) VALUES(?,0)").bind(phoneHash).run();
            return json({error:"رقم الهاتف أو الرمز السري غير صحيح."},401);
          }
          const customer = await env.DB.prepare("SELECT id,full_name,phone,pin_salt,pin_hash,status FROM customers WHERE phone=?").bind(phone).first();
          if (!customer) {
            await env.DB.prepare("INSERT INTO customer_login_attempts(phone_hash,succeeded) VALUES(?,0)").bind(phoneHash).run();
            return json({error:"رقم الهاتف أو الرمز السري غير صحيح."},401);
          }
          if (customer.status !== "approved") return json({error:customer.status==="pending"?"حسابك ينتظر موافقة المتجر.":"الحساب غير مفعل. تواصل مع المتجر."},403);
          const candidate = await hashCustomerPin(pin,customer.pin_salt);
          if (candidate !== customer.pin_hash) { await env.DB.prepare("INSERT INTO customer_login_attempts(phone_hash,succeeded) VALUES(?,0)").bind(phoneHash).run(); return json({error:"رقم الهاتف أو الرمز السري غير صحيح."},401); }
          await env.DB.prepare("DELETE FROM customer_login_attempts WHERE phone_hash=?").bind(phoneHash).run();
          const token = toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
          const tokenHash = await sha256Hex(token);
          await env.DB.prepare("INSERT INTO customer_sessions(customer_id,token_hash,expires_at) VALUES(?,?,datetime('now','+30 days'))").bind(customer.id,tokenHash).run();
          return json({success:true,customer:{id:customer.id,full_name:customer.full_name,phone:customer.phone}},200,{ "Set-Cookie":"seven_customer_session="+token+"; HttpOnly; Secure; SameSite=Lax; Path=/api; Max-Age=2592000" });
        }
        if (path === "/api/customer/session" && method === "GET") {
          const customer = await getCustomerSession(request,env.DB);
          if (!customer) return json({authenticated:false},401);
          return json({authenticated:true,customer:{id:customer.id,full_name:customer.full_name,phone:customer.phone}});
        }
        if (path === "/api/customer/logout" && method === "POST") {
          const customer = await getCustomerSession(request,env.DB);
          if (customer) await env.DB.prepare("UPDATE customer_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE id=?").bind(customer.session_id).run();
          return json({success:true},200,{"Set-Cookie":clearCustomerCookie()});
        }
        if (path === "/api/customer/profile" && method === "POST") {
          const customer = await getCustomerSession(request,env.DB);
          if (!customer) return json({error:"سجل الدخول أولاً."},401);
          const data = await request.json();
          const fullName = typeof data.full_name === "string" ? data.full_name.trim().slice(0,80) : "";
          if (fullName.length < 2) return json({error:"الاسم غير صالح."},400);
          const pending = await env.DB.prepare("SELECT id FROM customer_account_requests WHERE customer_id=? AND request_type='profile' AND status='pending' LIMIT 1").bind(customer.id).first();
          if (pending) return json({error:"لديك طلب تعديل ينتظر مراجعة المتجر."},409);
          await env.DB.prepare("INSERT INTO customer_account_requests(customer_id,phone,request_type,payload) VALUES(?,?,'profile',?)").bind(customer.id,customer.phone,JSON.stringify({full_name:fullName})).run();
          return json({success:true,message:"تم إرسال تعديل الاسم إلى المتجر للمراجعة."},201);
        }

        if (path === "/api/customer/orders" && method === "GET") {
          const customer = await getCustomerSession(request,env.DB);
          if (!customer) return json({error:"سجل الدخول أولاً."},401);
          const rows = await env.DB.prepare("SELECT id,order_number,delivery_method,status,subtotal,delivery_fee,total,created_at FROM orders WHERE customer_id=? OR (customer_id IS NULL AND phone=?) ORDER BY id DESC LIMIT 50").bind(customer.id,customer.phone).all();
          const orders = rows.results || [];
          for (const order of orders) {
            const items = await env.DB.prepare("SELECT product_name,quantity,line_total FROM order_items WHERE order_id=?").bind(order.id).all();
            order.items = items.results || [];
          }
          return json({orders});
        }
        if (path === "/api/customer/change-pin" && method === "POST") {
          const customer = await getCustomerSession(request,env.DB);
          if (!customer) return json({error:"سجل الدخول أولاً."},401);
          const data = await request.json();
          const currentPin = typeof data.current_pin==="string"?data.current_pin:"";
          const newPin = typeof data.new_pin==="string"?data.new_pin:"";
          const record = await env.DB.prepare("SELECT pin_salt,pin_hash FROM customers WHERE id=?").bind(customer.id).first();
          if (!record || !/^\d{6,12}$/.test(currentPin) || !/^\d{6,12}$/.test(newPin)) return json({error:"أدخل الرمز الحالي والجديد، من 6 إلى 12 رقماً."},400);
          const currentHash = await hashCustomerPin(currentPin,record.pin_salt);
          if (currentHash !== record.pin_hash) return json({error:"الرمز السري الحالي غير صحيح."},403);
          const salt=toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
          const hash=await hashCustomerPin(newPin,salt);
          await env.DB.prepare("UPDATE customers SET pin_salt=?,pin_hash=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(salt,hash,customer.id).run();
          await env.DB.prepare("UPDATE customer_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE customer_id=? AND id<>? AND revoked_at IS NULL").bind(customer.id,customer.session_id).run();
          return json({success:true,message:"تم تغيير الرمز السري بنجاح. تم إنهاء الجلسات الأخرى."});
        }
        if (path === "/api/customer/forgot-pin" && method === "POST") {
          const data = await request.json();
          const phone = typeof data.phone === "string" ? data.phone.replace(/[\s()-]/g,"").slice(0,20) : "";
          if (!/^\+?[0-9]{8,15}$/.test(phone)) return json({error:"أدخل رقم هاتف صالحاً."},400);
          const phoneHash = await sha256Hex(phone);
          await env.DB.prepare("DELETE FROM customer_login_attempts WHERE attempted_at < datetime('now','-1 day')").run();
          const attempts = await env.DB.prepare("SELECT COUNT(*) AS count FROM customer_login_attempts WHERE phone_hash=? AND attempted_at >= datetime('now','-15 minutes')").bind(phoneHash).first();
          if (Number(attempts?.count || 0) >= 5) return json({error:"طلبات كثيرة لهذا الرقم. حاول بعد 15 دقيقة."},429);
          await env.DB.prepare("INSERT INTO customer_login_attempts(phone_hash,succeeded) VALUES(?,0)").bind(phoneHash).run();
          const customer = await env.DB.prepare("SELECT id FROM customers WHERE phone=? AND status='approved'").bind(phone).first();
          if (!customer) return json({success:true,message:"إذا كان الرقم مرتبطاً بحساب فعال فسيصل طلبك إلى المتجر."},202);
          const pending = await env.DB.prepare("SELECT id FROM customer_account_requests WHERE customer_id=? AND request_type='pin_reset' AND status='pending' LIMIT 1").bind(customer.id).first();
          if (!pending) await env.DB.prepare("INSERT INTO customer_account_requests(customer_id,phone,request_type,payload) VALUES(?,?,'pin_reset','{}')").bind(customer.id,phone).run();
          return json({success:true,message:"تم إرسال طلب استرجاع الرمز إلى المتجر."},202);
        }
      } catch (error) {
        return json({error:"تعذر تنفيذ العملية حالياً. حاول مرة أخرى."},500);
      }
    }

    if (path === "/api/ads/public" && method === "GET") {
      try {
        await ensureAdsSchema(env.DB);
        const rows = await env.DB.prepare("SELECT id, title, description, image_url, link_url, duration_seconds FROM store_ads WHERE is_active = 1 ORDER BY sort_order ASC, id DESC LIMIT 12").all();
        return json(rows.results || [], 200, { "Cache-Control": "public, max-age=30, stale-while-revalidate=60" });
      } catch {
        return json({ error: "تعذر تحميل الإعلانات" }, 500);
      }
    }

    if (path === "/api/feedback" && method === "POST") {
      if (request.headers.get("Origin") !== url.origin) return json({ error: "طلب غير مسموح" }, 403);
      try {
        await ensureFeedbackSchema(env.DB);
        const data = await request.json();
        const rating = Number(data.rating);
        const category = typeof data.category === "string" ? data.category.trim().slice(0, 40) : "تقييم عام";
        const message = typeof data.message === "string" ? data.message.trim() : "";
        const contact = typeof data.contact === "string" ? data.contact.trim().slice(0, 80) : "";
        if (!Number.isInteger(rating) || rating < 1 || rating > 5 || message.length < 5 || message.length > 1500) return json({ error: "اختر تقييماً واكتب ملاحظة من 5 إلى 1500 حرف." }, 400);
        await env.DB.prepare("INSERT INTO app_feedback (rating, category, message, contact) VALUES (?, ?, ?, ?)").bind(rating, category, message, contact).run();
        return json({ success: true, message: "شكراً لمشاركتنا رأيك." });
      } catch { return json({ error: "تعذر إرسال الملاحظة حالياً." }, 500); }
    }
    if (path === "/api/order-tracking" && method === "POST") {
      if (request.headers.get("Origin") !== url.origin) {
        return json({ error: "طلب غير مسموح" }, 403);
      }
      try {
        const data = await request.json();
        const orderNumber = typeof data.order_number === "string"
          ? data.order_number.trim().toUpperCase().slice(0, 80)
          : "";
        const phone = typeof data.phone === "string"
          ? data.phone.trim().slice(0, 30)
          : "";
        if (!/^SM-[A-Z0-9-]{8,75}$/.test(orderNumber) || phone.length < 6 || phone.length > 30) {
          return json({ error: "تحقق من رقم الطلب ورقم الهاتف." }, 400);
        }
        const order = await env.DB.prepare(`
          SELECT order_number, status, delivery_method, created_at
          FROM orders
          WHERE order_number = ? AND phone = ?
          LIMIT 1
        `).bind(orderNumber, phone).first();
        if (!order) {
          return json({ error: "لم نعثر على طلب بهذه البيانات. تحقق من الرقمين وحاول مجدداً." }, 404);
        }
        return json({
          success: true,
          order_number: order.order_number,
          status: order.status,
          delivery_method: order.delivery_method,
          created_at: order.created_at
        });
      } catch {
        return json({ error: "تعذر التحقق من الطلب حالياً. حاول مرة أخرى." }, 500);
      }
    }

    if (path.startsWith("/api/")) {
      // Public storefront APIs must remain available even if an admin secret
      // is absent from a preview deployment. Admin endpoints still require
      // a valid signed session, and the login route checks configuration.
      await ensureAdsSchema(env.DB);
      await ensureProductGroupingSchema(env.DB);
      await ensureCategorySchema(env.DB);


      if (path === "/api/customer-accounts" && method === "GET") {
        await ensureCustomerAccountsSchema(env.DB);
        if (!(await verifySession(request,env.ADMIN_PASSWORD))) return json({error:"يجب تسجيل الدخول أولاً"},401);
        const accounts = await env.DB.prepare("SELECT id,full_name,phone,status,created_at FROM customers ORDER BY id DESC LIMIT 300").all();
        const requests = await env.DB.prepare("SELECT id,customer_id,phone,request_type,payload,status,created_at FROM customer_account_requests WHERE status='pending' ORDER BY id DESC LIMIT 300").all();
        return json({accounts:accounts.results||[],requests:requests.results||[]});
      }
      const customerRequestMatch = path.match(/^\/api\/customer-account-requests\/(\d+)$/);
      if (customerRequestMatch && method === "PUT") {
        if (!(await verifySession(request,env.ADMIN_PASSWORD))) return json({error:"هذه العملية متاحة للمدير فقط"},403);
        const requestId = Number(customerRequestMatch[1]);
        const data = await request.json();
        const action = String(data.action||"");
        const item = await env.DB.prepare("SELECT * FROM customer_account_requests WHERE id=? AND status='pending'").bind(requestId).first();
        if (item) {
          if (action === "reject") {
            await env.DB.prepare("UPDATE customer_account_requests SET status='rejected',reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'").bind(requestId).run();
            return json({success:true});
          }
          if (action === "approve" && item.request_type === "profile") {
            let payload={}; try { payload=JSON.parse(item.payload||"{}"); } catch {}
            const name=typeof payload.full_name==="string"?payload.full_name.trim().slice(0,80):"";
            if(name.length<2) return json({error:"بيانات التعديل غير صالحة."},400);
            await env.DB.batch([
              env.DB.prepare("UPDATE customers SET full_name=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(name,item.customer_id),
              env.DB.prepare("UPDATE customer_account_requests SET status='approved',reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'").bind(requestId)
            ]);
            return json({success:true});
          }
          if (action === "approve" && item.request_type === "pin_reset") {
            const pin=typeof data.new_pin==="string"?data.new_pin:"";
            if(!/^\d{6,12}$/.test(pin)) return json({error:"أدخل رمزاً جديداً من 6 إلى 12 رقماً."},400);
            const salt=toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
            const hash=await hashCustomerPin(pin,salt);
            await env.DB.batch([
              env.DB.prepare("UPDATE customers SET pin_salt=?,pin_hash=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(salt,hash,item.customer_id),
              env.DB.prepare("UPDATE customer_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE customer_id=? AND revoked_at IS NULL").bind(item.customer_id),
              env.DB.prepare("UPDATE customer_account_requests SET status='approved',reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'").bind(requestId)
            ]);
            return json({success:true,message:"تم تعيين الرمز الجديد وإنهاء الجلسات السابقة."});
          }
          return json({error:"الإجراء لا يطابق نوع الطلب."},400);
        }
        return json({error:"طلب المراجعة غير موجود أو تمت معالجته مسبقاً."},404);
      }
      const customerAccountMatch = path.match(/^\/api\/customer-accounts\/(\d+)$/);
      if (customerAccountMatch && method === "PUT") {
        await ensureCustomerAccountsSchema(env.DB);
        if (!(await verifySession(request,env.ADMIN_PASSWORD))) return json({error:"هذه العملية متاحة للمدير فقط"},403);
        const accountId=Number(customerAccountMatch[1]);
        const data=await request.json();
        const action=String(data.action||"");
        if (action === "approve" || action === "reject") {
          const result=await env.DB.prepare("UPDATE customers SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'").bind(action==="approve"?"approved":"rejected",accountId).run();
          if (!result.meta?.changes) return json({error:"الحساب غير موجود أو تمت مراجعته مسبقاً."},404);
          return json({success:true});
        }
        if (action !== "edit") return json({error:"إجراء غير معروف."},400);
        const name=typeof data.full_name==="string"?data.full_name.trim().slice(0,80):"";
        const phone=typeof data.phone==="string"?data.phone.replace(/[\s()-]/g,"").slice(0,20):"";
        if(name.length<2 || !/^\+?[0-9]{8,15}$/.test(phone)) return json({error:"الاسم أو الهاتف غير صالح."},400);
        try {
          const current=await env.DB.prepare("SELECT phone FROM customers WHERE id=?").bind(accountId).first();
          if(!current) return json({error:"الحساب غير موجود."},404);
          await env.DB.batch([
            env.DB.prepare("UPDATE customers SET full_name=?,phone=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(name,phone,accountId),
            env.DB.prepare("UPDATE orders SET customer_id=? WHERE customer_id IS NULL AND phone=?").bind(accountId,current.phone)
          ]);
          return json({success:true});
        } catch { return json({error:"تعذر تعديل الحساب. قد يكون رقم الهاتف مستخدماً."},409); }
      }

      if (path === "/api/session" && method === "GET") {
        if (!(await verifySession(request, env.ADMIN_PASSWORD))) {
          return json({ authenticated: false }, 401);
        }
        const token = await createSession(env.ADMIN_PASSWORD);
        return json(
          { authenticated: true },
          200,
          {
            "Set-Cookie": SESSION_COOKIE + "=" + token + "; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=" + SESSION_DURATION
          }
        );
      }

      if (path === "/api/login" && method === "POST") {
        if (!env.ADMIN_PASSWORD) {
          return json({ error: "إعداد كلمة مرور الإدارة غير موجود" }, 500);
        }
        if (request.headers.get("Origin") !== url.origin) {
          return json({ error: "طلب غير مسموح" }, 403);
        }

        try {
          // Rate-limit failed admin logins per client IP without storing raw IP addresses.
          await env.DB.prepare(`
            CREATE TABLE IF NOT EXISTS admin_login_attempts (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ip_hash TEXT NOT NULL,
              succeeded INTEGER NOT NULL DEFAULT 0,
              attempted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
          `).run();
          await env.DB.prepare(
            "DELETE FROM admin_login_attempts WHERE attempted_at < datetime('now', '-1 day')"
          ).run();

          const clientIp = request.headers.get("CF-Connecting-IP") || "";
          const ipHash = await sha256Hex(clientIp || "unknown-client");
          const recentFailures = await env.DB.prepare(`
            SELECT COUNT(*) AS total
            FROM admin_login_attempts
            WHERE ip_hash = ?
              AND succeeded = 0
              AND attempted_at > datetime('now', '-15 minutes')
          `).bind(ipHash).first();

          if (Number(recentFailures?.total || 0) >= 8) {
            return json(
              { error: "محاولات كثيرة. انتظر 15 دقيقة ثم حاول مجدداً." },
              429,
              { "Retry-After": "900" }
            );
          }

          const body = await request.json();
          const supplied = new TextEncoder().encode(
            typeof body.password === "string" ? body.password : ""
          );
          const expected = new TextEncoder().encode(env.ADMIN_PASSWORD);

          const [a, b] = await Promise.all([
            crypto.subtle.digest("SHA-256", supplied),
            crypto.subtle.digest("SHA-256", expected)
          ]);

          const x = new Uint8Array(a);
          const y = new Uint8Array(b);
          let difference = 0;

          for (let i = 0; i < x.length; i++) {
            difference |= x[i] ^ y[i];
          }

          const succeeded = difference === 0 ? 1 : 0;
          await env.DB.prepare(
            "INSERT INTO admin_login_attempts (ip_hash, succeeded) VALUES (?, ?)"
          ).bind(ipHash, succeeded).run();

          if (!succeeded) {
            return json({ error: "كلمة المرور غير صحيحة" }, 401);
          }

          const token = await createSession(env.ADMIN_PASSWORD);

          return json(
            { success: true, message: "تم تسجيل الدخول" },
            200,
            {
              "Set-Cookie": `${SESSION_COOKIE}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=${SESSION_DURATION}`
            }
          );
        } catch {
          return json({ error: "تعذر تسجيل الدخول" }, 400);
        }
      }

      if (path === "/api/logout" && method === "POST") {
        if (request.headers.get("Origin") !== url.origin) {
          return json({ error: "طلب غير مسموح" }, 403);
        }

        return json(
          { success: true },
          200,
          { "Set-Cookie": clearSessionCookie() }
        );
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

      // فحص آمن لهيكلة قاعدة بيانات POS دون إجراء أي تعديل
      if (path === "/api/pos/schema-status" && method === "GET") {
        if (!(await verifySession(request, env.ADMIN_PASSWORD))) {
          return json({ error: "يجب تسجيل الدخول بحساب المدير" }, 401);
        }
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
        if (!(await verifySession(request, env.ADMIN_PASSWORD))) {
          return json({ error: "يجب تسجيل الدخول بحساب المدير" }, 401);
        }
        try {
          if (path === "/api/pos/employees" && method === "GET") {
            const branchId = Number(url.searchParams.get("branch_id") || 0);
            if (!Number.isInteger(branchId) || branchId <= 0) return json({ error: "رقم الفرع غير صحيح" }, 400);
            const rows = await env.DB.prepare(
              "SELECT id, branch_id, username, display_name, role, is_active, created_at FROM pos_employees WHERE branch_id = ? ORDER BY display_name"
            ).bind(branchId).all();
            return json(rows.results);
          }
          if (path === "/api/pos/employees" && method === "POST") {
            const data = await request.json();
            const branchId = Number(data.branch_id);
            const username = typeof data.username === "string" ? data.username.trim().toLowerCase() : "";
            const displayName = typeof data.display_name === "string" ? data.display_name.trim() : "";
            const pin = typeof data.pin === "string" ? data.pin : "";
            const role = data.role === "branch_manager" ? "branch_manager" : "cashier";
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
            await env.DB.prepare(
              "INSERT INTO pos_employees (branch_id, username, display_name, pin_hash) VALUES (?, ?, ?, ?)"
            ).bind(branchId, username, displayName, credentials.salt + ":" + credentials.hash).run();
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
        if (!(await verifySession(request, env.ADMIN_PASSWORD))) {
          return json({ error: "يجب تسجيل الدخول بحساب المدير" }, 401);
        }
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
        if (!(await verifySession(request, env.ADMIN_PASSWORD))) {
          return json({ error: "يجب تسجيل الدخول أولاً" }, 401);
        }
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
        if (!(await verifySession(request, env.ADMIN_PASSWORD))) return json({ error: "يجب تسجيل الدخول أولاً" }, 401);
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
        if (!(await verifySession(request, env.ADMIN_PASSWORD))) {
          return json({ error: "يجب تسجيل الدخول أولاً" }, 401);
        }
        try {
          if (path === "/api/categories" && method === "GET") {
            const rows = await env.DB.prepare("SELECT id, name, parent_name, image_url FROM product_categories ORDER BY CASE WHEN parent_name = '' THEN 0 ELSE 1 END, parent_name, name").all();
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
            const current = await env.DB.prepare("SELECT id, name, parent_name FROM product_categories WHERE id = ?").bind(id).first();
            if (!current) return json({ error: "القسم غير موجود" }, 404);
            if (Object.prototype.hasOwnProperty.call(data, "image_url")) {
              const imageUrl = typeof data.image_url === "string" ? data.image_url.trim() : "";
              if (imageUrl.length > 2000 || (imageUrl && !/^https:\/\//i.test(imageUrl))) return json({ error: "رابط الصورة غير صالح" }, 400);
              if (current.parent_name !== "") return json({ error: "يمكن تعيين صورة للقسم الرئيسي فقط" }, 400);
              await env.DB.prepare("UPDATE product_categories SET image_url = ? WHERE id = ?").bind(imageUrl, id).run();
              return json({ success: true, image_url: imageUrl });
            }
            const name = typeof data.name === "string" ? data.name.trim() : "";
            if (!name || name.length > 60) return json({ error: "اسم القسم مطلوب ولا يتجاوز 60 حرفاً" }, 400);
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
              AND (? = '' OR lower(trim(p.category)) = lower(trim(?)))
              AND (? = '' OR lower(trim(p.subcategory)) = lower(trim(?)))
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
              SELECT MIN(trim(p.category)) AS category, COUNT(*) AS total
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
              GROUP BY lower(trim(p.category))
            `).bind(activeBranchId, activeBranchId).all();

            const subcategoryResult = await env.DB.prepare(`
              SELECT c.name AS subcategory,
                COUNT(CASE WHEN
                  (bp.is_available = 1 AND bp.stock_quantity > 0)
                  OR EXISTS (
                    SELECT 1 FROM products child JOIN branch_products cbp ON cbp.product_id = child.id
                    WHERE child.parent_product_id = p.id
                      AND cbp.branch_id = COALESCE(?, (SELECT id FROM branches WHERE is_active = 1 ORDER BY id LIMIT 1))
                      AND cbp.is_available = 1 AND cbp.stock_quantity > 0
                  )
                THEN p.id END) AS total
              FROM product_categories c
              LEFT JOIN products p ON p.parent_product_id IS NULL
                AND lower(trim(p.category)) = lower(trim(c.parent_name))
                AND lower(trim(p.subcategory)) = lower(trim(c.name))
              LEFT JOIN branch_products bp ON bp.product_id = p.id
                AND bp.branch_id = COALESCE(?, (SELECT id FROM branches WHERE is_active = 1 ORDER BY id LIMIT 1))
              WHERE lower(trim(c.parent_name)) = lower(trim(?))
              GROUP BY c.id, c.name
              ORDER BY c.name
            `).bind(activeBranchId, activeBranchId, category).all();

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
              category_images: Object.fromEntries((await env.DB.prepare("SELECT name, image_url FROM product_categories WHERE parent_name = '' AND image_url <> ''").all()).results.map(row => [row.name, row.image_url])),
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

      // منتجات الفرع للإدارة — خاصة بالمدير
      if (path === "/api/branch-products" && method === "GET") {
        if (!(await verifySession(request, env.ADMIN_PASSWORD))) {
          return json({ error: "يجب تسجيل الدخول أولاً" }, 401);
        }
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
        if (!(await verifySession(request, env.ADMIN_PASSWORD))) return json({ error: "يجب تسجيل الدخول أولاً" }, 401);
        try {
          await ensureClubTables(env.DB);
          if (path === "/api/club/summary") {
            const a = await env.DB.prepare("SELECT COUNT(*) AS members_count, COALESCE(SUM(points_balance),0) AS points_balance, COALESCE(SUM(lifetime_earned),0) AS lifetime_earned FROM club_members WHERE is_active = 1").first();
            const d = new Date(); d.setUTCDate(1); d.setUTCHours(0,0,0,0);
            const m = await env.DB.prepare("SELECT COUNT(*) AS purchases_count, COALESCE(SUM(amount_cents),0) AS sales_cents, COALESCE(SUM(points_earned),0) AS points_this_month FROM club_transactions WHERE transaction_type = 'purchase' AND date(created_at) >= date('now','start of month')").first();
            return json({ members_count:Number(a.members_count||0), points_balance:Number(a.points_balance||0), lifetime_earned:Number(a.lifetime_earned||0), purchases_count:Number(m.purchases_count||0), sales_this_month:Number(m.sales_cents||0)/100, points_this_month:Number(m.points_this_month||0) });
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
      if (path === "/api/feedback" && method === "GET") {
        if (!(await verifySession(request, env.ADMIN_PASSWORD))) return json({ error: "يجب تسجيل الدخول أولاً" }, 401);
        try { await ensureFeedbackSchema(env.DB); const rows = await env.DB.prepare("SELECT id, rating, category, message, contact, created_at FROM app_feedback ORDER BY id DESC LIMIT 200").all(); return json(rows.results || []); }
        catch { return json({ error: "تعذر تحميل ملاحظات الزبائن" }, 500); }
      }
      // عرض الطلبات النشطة والمؤرشفة للمدير فقط
      if (
        (path === "/api/orders" || path === "/api/orders/archived") &&
        method === "GET"
      ) {
        if (!(await verifySession(request, env.ADMIN_PASSWORD))) {
          return json({ error: "يجب تسجيل الدخول أولاً" }, 401);
        }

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
              SELECT product_name, unit_price, quantity, line_total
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
        if (!(await verifySession(request, env.ADMIN_PASSWORD))) {
          return json({ error: "هذه العملية متاحة للمدير فقط" }, 403);
        }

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
          return json({ success: true, archived: false });
        } catch {
          return json({ error: "تعذر تنفيذ عملية الأرشفة" }, 500);
        }
      }

      // استقبال طلبات الزبائن دون تسجيل دخول الإدارة
      if (path === "/api/orders" && method === "POST") {
        if (request.headers.get("Origin") !== url.origin) {
          return json({ error: "طلب غير مسموح" }, 403);
        }

        let createdOrderId = null;

        try {
          await ensureCustomerAccountsSchema(env.DB);
          const customerSession = await getCustomerSession(request,env.DB);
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
          const deliveryLatitude = Number(data.delivery_latitude);
          const deliveryLongitude = Number(data.delivery_longitude);

          if (
            customerName.length < 2 ||
            customerName.length > 100 ||
            phone.length < 6 ||
            phone.length > 30 ||
            !["delivery", "pickup"].includes(deliveryMethod) ||
            (deliveryMethod === "delivery" &&
              (address.length < 5 || address.length > 300 ||
                data.delivery_latitude === null || data.delivery_latitude === undefined ||
                data.delivery_longitude === null || data.delivery_longitude === undefined ||
                !Number.isFinite(deliveryLatitude) || deliveryLatitude < -90 || deliveryLatitude > 90 ||
                !Number.isFinite(deliveryLongitude) || deliveryLongitude < -180 || deliveryLongitude > 180)) ||
            notes.length > 500 ||
            !Array.isArray(data.items) ||
            data.items.length < 1 ||
            data.items.length > 50
          ) {
            return json({ error: "يرجى التحقق من معلومات الطلب" }, 400);
          }

          let calculatedDeliveryFee = 0;
          if (deliveryMethod === "delivery") {
            const storeLatitude = 35.7398702;
            const storeLongitude = -5.8047499;
            const radians = value => value * Math.PI / 180;
            const dLat = radians(deliveryLatitude - storeLatitude);
            const dLon = radians(deliveryLongitude - storeLongitude);
            const a = Math.sin(dLat / 2) ** 2 +
              Math.cos(radians(storeLatitude)) * Math.cos(radians(deliveryLatitude)) *
              Math.sin(dLon / 2) ** 2;
            const distanceKm = 6371 * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
            if (distanceKm > 5) {
              return json({ error: "عنوان التوصيل خارج نطاق التوصيل (5 كم). يمكنك اختيار الاستلام من المتجر." }, 400);
            }
            calculatedDeliveryFee = distanceKm <= 2 ? 15 : 20;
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

          const deliveryFee = calculatedDeliveryFee;
          const total = Math.round(
            (subtotal + deliveryFee) * 100
          ) / 100;

          const orderResult = await env.DB.prepare(`
            INSERT INTO orders (
              order_number, branch_id, customer_name, phone, address, delivery_method, notes,
              subtotal, delivery_fee, total, customer_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).bind(
            orderNumber, branch.id, customerName, phone,
            deliveryMethod === "delivery" ? address : "",
            deliveryMethod, notes, subtotal, deliveryFee, total,
            customerSession?.id || null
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
            delivery_fee: deliveryFee,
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

      // جميع عمليات التعديل تحتاج إلى تسجيل دخول
      if (["POST", "PUT", "DELETE"].includes(method)) {
        if (request.headers.get("Origin") !== url.origin) {
          return json({ error: "طلب غير مسموح" }, 403);
        }

        if (!(await verifySession(request, env.ADMIN_PASSWORD))) {
          return json({ error: "يجب تسجيل الدخول أولاً" }, 401);
        }

        try {
          if (path === "/api/club/members" && method === "POST") {
            await ensureClubTables(env.DB);
            const data = await request.json();
            const firstName = typeof data.first_name === "string" ? data.first_name.trim() : "";
            const phone = typeof data.phone === "string" ? data.phone.replace(/[\s-]/g, "") : "";
            if (firstName.length < 2 || firstName.length > 60 || phone.length < 8 || phone.length > 20) return json({ error: "تحقق من الاسم الأول ورقم الهاتف" }, 400);
            const membershipNo = "SC-" + crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase();
            try {
              const result = await env.DB.prepare("INSERT INTO club_members (membership_no,first_name,phone,show_leaderboard) VALUES (?,?,?,?)").bind(membershipNo,firstName,phone,data.show_leaderboard === true ? 1 : 0).run();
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
