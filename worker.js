
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/products" && request.method === "GET") {
      try {
        const { results } = await env.DB.prepare(
          "SELECT id, name, price, category, image, description FROM products ORDER BY id DESC"
        ).all();

        return Response.json(results, {
          headers: { "Cache-Control": "no-store" }
        });
      } catch (error) {
        return Response.json(
          { error: "تعذر قراءة المنتجات من قاعدة البيانات" },
          { status: 500 }
        );
      }
    }

    return env.ASSETS.fetch(request);
  }
};
