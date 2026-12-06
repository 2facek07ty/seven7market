
const SESSION_COOKIE = "seven_admin_session";
const SESSION_DURATION = 8 * 60 * 60;

function json(data, status = 200, headers = {}) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
      ...headers
    }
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
    (data.description === undefined || typeof data.description === "string");
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (path.startsWith("/api/")) {
      if (!env.ADMIN_PASSWORD) {
        return json({ error: "إعداد كلمة مرور الإدارة غير موجود" }, 500);
      }

      if (path === "/api/login" && method === "POST") {
        if (request.headers.get("Origin") !== url.origin) {
          return json({ error: "طلب غير مسموح" }, 403);
        }

        try {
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
          for (let i = 0; i < x.length; i++) difference |= x[i] ^ y[i];

          if (difference !== 0) {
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

      if (path === "/api/products" && method === "GET") {
        try {
          const { results } = await env.DB.prepare(
            "SELECT id, name, price, category, image, description FROM products ORDER BY id DESC"
          ).all();

          return json(results);
        } catch {
          return json({ error: "تعذر قراءة المنتجات" }, 500);
        }
      }

      if (
        method === "POST" ||
        method === "PUT" ||
        method === "DELETE"
      ) {
        if (request.headers.get("Origin") !== url.origin) {
          return json({ error: "طلب غير مسموح" }, 403);
        }

        if (!(await verifySession(request, env.ADMIN_PASSWORD))) {
          return json({ error: "يجب تسجيل الدخول أولاً" }, 401);
        }

        try {
          if (path === "/api/products" && method === "POST") {
            const data = await request.json();

            if (!validProduct(data)) {
              return json({ error: "بيانات المنتج غير صحيحة" }, 400);
            }

            const result = await env.DB.prepare(
              `INSERT INTO products (name, price, category, image, description)
               VALUES (?, ?, ?, ?, ?)`
            ).bind(
              data.name.trim(),
              data.price,
              data.category.trim(),
              data.image || "",
              data.description || ""
            ).run();

            return json({
              success: true,
              id: result.meta.last_row_id
            }, 201);
          }

          const match = path.match(/^\/api\/products\/(\d+)$/);

          if (match && method === "PUT") {
            const data = await request.json();

            if (!validProduct(data)) {
              return json({ error: "بيانات المنتج غير صحيحة" }, 400);
            }

            await env.DB.prepare(
              `UPDATE products
               SET name = ?, price = ?, category = ?, image = ?, description = ?
               WHERE id = ?`
            ).bind(
              data.name.trim(),
              data.price,
              data.category.trim(),
              data.image || "",
              data.description || "",
              Number(match[1])
            ).run();

            return json({ success: true });
          }

          if (match && method === "DELETE") {
            await env.DB.prepare(
              "DELETE FROM products WHERE id = ?"
            ).bind(Number(match[1])).run();

            return json({ success: true });
          }

          return json({ error: "المسار غير موجود" }, 404);
        } catch {
          return json({ error: "حدث خطأ أثناء تنفيذ العملية" }, 500);
        }
      }

      return json({ error: "المسار غير موجود" }, 404);
    }

    return env.ASSETS.fetch(request);
  }
};
