const RESERVED_SLUGS = new Set(["login", "dashboard", "logout", "index.html"]);

function parseCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  const match = cookieHeader.match(new RegExp(`(?:^|;\\s*)${name}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : null;
}

async function signToken(secret) {
  const data = new TextEncoder().encode("nemonics_auth:" + secret);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(hash)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function escapeHtml(str = "") {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderLoginPage(errorMsg = "") {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Nemonics — Login</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="min-h-screen flex items-center justify-center p-5 bg-[#f6fbf8] text-[#0f2419]">
  <form method="POST" action="/login" class="w-full max-w-sm bg-white/95 border border-emerald-200 rounded-2xl p-6 shadow-xl space-y-4">
    <div class="flex items-center gap-3">
      <div class="w-10 h-10 rounded-xl grid place-items-center text-white font-extrabold" style="background:linear-gradient(135deg,#059669,#10b981);">N</div>
      <div>
        <h1 class="text-lg font-extrabold text-emerald-950">Nemonics</h1>
        <p class="text-xs text-emerald-800/65">Sign in to open /dashboard</p>
      </div>
    </div>
    ${errorMsg ? `<p class="text-xs font-semibold text-rose-600 bg-rose-50 border border-rose-200 rounded-xl px-3 py-2">${escapeHtml(errorMsg)}</p>` : ""}
    <input
      type="password"
      name="password"
      required
      autofocus
      placeholder="Enter admin password"
      class="w-full px-3.5 py-2.5 text-sm bg-emerald-50/60 border border-emerald-200 rounded-xl focus:outline-none focus:border-emerald-500"
    />
    <button type="submit" class="w-full py-2.5 text-white font-bold text-sm rounded-xl shadow-md hover:brightness-105 transition" style="background:linear-gradient(135deg,#059669,#10b981);">
      Unlock Dashboard
    </button>
  </form>
</body>
</html>`;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const slug = path.replace(/^\/+/, "");

    const adminPass = (env.ADMIN_PASSWORD || "").trim();
    const expectedToken = adminPass ? await signToken(adminPass) : "";
    const userToken = parseCookie(request.headers.get("Cookie"), "nemonics_session");
    const isAuthed = Boolean(expectedToken && userToken === expectedToken);

    // 1. Root "/" -> redirect to /dashboard (if authed) or /login
    if (path === "/") {
      return Response.redirect(new URL(isAuthed ? "/dashboard" : "/login", url.origin), 302);
    }

    // 2. GET /login
    if (path === "/login" && request.method === "GET") {
      if (isAuthed) {
        return Response.redirect(new URL("/dashboard", url.origin), 302);
      }
      return new Response(renderLoginPage(), {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }

    // 3. POST /login -> verify ADMIN_PASSWORD & set HttpOnly cookie
    if (path === "/login" && request.method === "POST") {
      if (!adminPass) {
        return new Response("ADMIN_PASSWORD secret is not configured", { status: 500 });
      }
      const formData = await request.formData();
      const inputPass = String(formData.get("password") || "");

      if (inputPass === adminPass) {
        return new Response(null, {
          status: 302,
          headers: {
            Location: "/dashboard",
            "Set-Cookie": `nemonics_session=${expectedToken}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`,
          },
        });
      }

      return new Response(renderLoginPage("Invalid password. Try again."), {
        status: 401,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }

    // 4. /logout -> clear cookie & redirect to /login
    if (path === "/logout") {
      return new Response(null, {
        status: 302,
        headers: {
          Location: "/login",
          "Set-Cookie": "nemonics_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
        },
      });
    }

    // 5. Protected /dashboard (and direct /index.html)
    if (path === "/dashboard" || path === "/index.html") {
      if (!isAuthed) {
        return Response.redirect(new URL("/login", url.origin), 302);
      }
      if (env.ASSETS && typeof env.ASSETS.fetch === "function") {
        const assetUrl = new URL("/index.html", url.origin);
        return env.ASSETS.fetch(new Request(assetUrl.toString(), request));
      }
      return new Response("Static assets binding (ASSETS) is not configured.", { status: 500 });
    }

    // 6. Other static files (e.g. /favicon.ico, /logo.png)
    if (slug.includes(".") && !RESERVED_SLUGS.has(slug)) {
      if (env.ASSETS && typeof env.ASSETS.fetch === "function") {
        return env.ASSETS.fetch(request);
      }
    }

    // 7. Public short link redirect + click tracking
    const supabaseUrl = (env.SUPABASE_URL || "").trim().replace(/\/+$/, "");
    const supabaseKey = (env.SUPABASE_ANON_KEY || "").trim();
    if (!supabaseUrl || !supabaseKey) {
      return new Response("Missing Supabase env vars", { status: 500 });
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

    let redirectTarget = link.destination_url.trim();
    if (!/^https?:\/\//i.test(redirectTarget)) {
      redirectTarget = `https://${redirectTarget}`;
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

    return Response.redirect(redirectTarget, 302);
  },
};
