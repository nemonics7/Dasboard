export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const slug = url.pathname.replace(/^\/+|\/+$/g, "");

    // Dashboard home ya static files ke liye
    if (!slug || slug === "index.html" || slug.includes(".")) {
      return env.ASSETS.fetch(request);
    }

    const supabaseUrl = env.SUPABASE_URL;
    const supabaseKey = env.SUPABASE_ANON_KEY;
    if (!supabaseUrl || !supabaseKey) {
      return new Response("Missing Supabase env vars", { status: 500 });
    }

    const res = await fetch(
      `${supabaseUrl}/rest/v1/links?slug=eq.${encodeURIComponent(slug)}&select=id,destination_url`,
      {
        headers: {
          apikey: supabaseKey,
          Authorization: `Bearer ${supabaseKey}`,
        },
      }
    );
    const data = await res.json();
    if (!data || !data.length) {
      return new Response("Link not found", { status: 404 });
    }

    const link = data[0];
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const ua = request.headers.get("User-Agent") || "unknown";
    const hashBuf = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(`${ip}|${ua}|${slug}`)
    );
    const visitorHash = [...new Uint8Array(hashBuf)]
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");

    ctx.waitUntil(
      fetch(`${supabaseUrl}/rest/v1/rpc/record_click`, {
        method: "POST",
        headers: {
          apikey: supabaseKey,
          Authorization: `Bearer ${supabaseKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ p_link_id: link.id, p_visitor_hash: visitorHash }),
      })
    );

    return Response.redirect(link.destination_url, 302);
  },
};
