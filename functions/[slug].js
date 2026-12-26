export async function onRequest(context) {
  const { params, env, request } = context;
  const slug = params.slug;

  // Agar root ya static files hon toh normal serve karein
  if (!slug || slug.includes('.')) {
    return env.ASSETS.fetch(request);
  }

  const supabaseUrl = env.SUPABASE_URL;
  const supabaseKey = env.SUPABASE_ANON_KEY;

  if (!supabaseUrl || !supabaseKey) {
    return new Response("Supabase env variables missing.", { status: 500 });
  }

  // 1. Slug ke basis par link fetch karein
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

  if (!data || data.length === 0) {
    return new Response("Link not found (404)", { status: 404 });
  }

  const link = data[0];

  // 2. Visitor ka anonymous hash banayein (IP + User-Agent)
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const ua = request.headers.get("User-Agent") || "unknown";
  const encoder = new TextEncoder();
  const hashBuffer = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(`${ip}|${ua}|${slug}`)
  );
  const visitorHash = Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  // 3. Supabase function call karke click record karein (background mein)
  context.waitUntil(
    fetch(`${supabaseUrl}/rest/v1/rpc/record_click`, {
      method: "POST",
      headers: {
        apikey: supabaseKey,
        Authorization: `Bearer ${supabaseKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        p_link_id: link.id,
        p_visitor_hash: visitorHash,
      }),
    })
  );

  // 4. 302 Redirect (taaki destination change karne par browser cache na kare)
  return Response.redirect(link.destination_url, 302);
}
