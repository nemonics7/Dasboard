export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const slug = url.pathname.replace(/^\/+|\/+$/g, "");

    // Dashboard home ya static files ke liye
    if (!slug || slug === "index.html" || slug.includes(".")) {
      if (env.ASSETS && typeof env.ASSETS.fetch === "function") {
        return env.ASSETS.fetch(request);
      }
      return new Response(
        "Static assets binding (ASSETS) is not configured on this Worker.",
        { status: 500 }
      );
    }

    const supabaseUrl = (env.SUPABASE_URL || "").trim().replace(/\/+$/, "");
    const supabaseKey = (env.SUPABASE_ANON_KEY || "").trim();
    if (!supabaseUrl || !supabaseKey) {
      return new Response(
        JSON.stringify(
          {
            error: "Missing Supabase env vars",
            hasUrl: Boolean(supabaseUrl),
            hasKey: Boolean(supabaseKey),
            envKeys: Object.keys(env || {}),
          },
          null,
          2
        ),
        {
          status: 500,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        }
      );
    }

    let res;
    try {
      res = await fetch(
        `${supabaseUrl}/rest/v1/links?slug=eq.${encodeURIComponent(slug)}&select=id,destination_url`,
        {
          headers: {
            apikey: supabaseKey,
            Authorization: `Bearer ${supabaseKey}`,
          },
        }
      );
    } catch (err) {
      return new Response(`Supabase request failed: ${err.message}`, { status: 500 });
    }

    if (!res.ok) {
      const errText = await res.text();
      return new Response(`Supabase error (${res.status}): ${errText}`, { status: 500 });
    }

    const data = await res.json();
    if (!Array.isArray(data) || !data.length) {
      return new Response("Link not found", { status: 404 });
    }

    const link = data[0];
    if (!link.destination_url) {
      return new Response("Destination URL missing", { status: 500 });
    }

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
      }).catch(() => {})
    );

    return Response.redirect(link.destination_url, 302);
  },
};
