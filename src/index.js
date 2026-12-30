const RESERVED_SLUGS = new Set([
  "login",
  "dashboard",
  "logout",
  "api",
  "index.html",
  "favicon.ico",
  "robots.txt",
]);

function parseCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  const match = cookieHeader.match(new RegExp(`(?:^|;\\s*)${name}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : null;
}

async function sha256(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function createSessionToken(payload, secret) {
  const encoded = btoa(JSON.stringify(payload));
  const sig = await sha256(`${encoded}.${secret}`);
  return `${encoded}.${sig}`;
}

async function verifySessionToken(token, secret) {
  if (!token || !token.includes(".")) return null;
  const [encoded, sig] = token.split(".");
  const expectedSig = await sha256(`${encoded}.${secret}`);
  if (sig !== expectedSig) return null;
  try {
    return JSON.parse(atob(encoded));
  } catch {
    return null;
  }
}

function escapeHtml(str = "") {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function jsonRes(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });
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
  <form method="POST" action="/" class="w-full max-w-sm bg-white/95 border border-emerald-200 rounded-2xl p-6 shadow-xl space-y-4">
    <div class="flex items-center gap-3">
      <div class="w-10 h-10 rounded-xl grid place-items-center text-white font-extrabold" style="background:linear-gradient(135deg,#059669,#10b981);">N</div>
      <div>
        <h1 class="text-lg font-extrabold text-emerald-950">Nemonics</h1>
        <p class="text-xs text-emerald-800/65">Sign in with Gmail & password</p>
      </div>
    </div>
    ${errorMsg ? `<p class="text-xs font-semibold text-rose-600 bg-rose-50 border border-rose-200 rounded-xl px-3 py-2">${escapeHtml(errorMsg)}</p>` : ""}
    <div class="space-y-2.5">
      <input
        type="email"
        name="email"
        required
        aria-label="Gmail address"
        placeholder="name@gmail.com"
        class="w-full px-3.5 py-2.5 text-sm bg-emerald-50/60 border border-emerald-200 rounded-xl focus:outline-none focus:border-emerald-500"
      />
      <input
        type="password"
        name="password"
        required
        aria-label="Password"
        placeholder="Enter password"
        class="w-full px-3.5 py-2.5 text-sm bg-emerald-50/60 border border-emerald-200 rounded-xl focus:outline-none focus:border-emerald-500"
      />
    </div>
    <button type="submit" class="w-full py-2.5 text-white font-bold text-sm rounded-xl shadow-md hover:brightness-105 transition" style="background:linear-gradient(135deg,#059669,#10b981);">
      Sign In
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

    const supabaseUrl = (env.SUPABASE_URL || "").trim().replace(/\/+$/, "");
    const supabaseKey = (env.SUPABASE_ANON_KEY || "").trim();
    const adminEmail = (env.ADMIN_EMAIL || "admin@gmail.com").trim().toLowerCase();
    const adminPass = (env.ADMIN_PASSWORD || "").trim();
    const sessionSecret = (env.SESSION_SECRET || adminPass || "nemonics-secret").trim();

    const rawCookie = parseCookie(request.headers.get("Cookie"), "nemonics_session");
    const session = await verifySessionToken(rawCookie, sessionSecret);

    // 1. GET "/" -> Login page (or redirect to role dashboard if already authed)
    if (path === "/" && request.method === "GET") {
      if (session?.role === "admin") {
        return Response.redirect(new URL("/dashboard", url.origin), 302);
      }
      if (session?.role === "user") {
        return Response.redirect(new URL("/dashboard/user", url.origin), 302);
      }
      return new Response(renderLoginPage(), {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }

    // 2. POST "/" (or "/login") -> Verify Admin OR User via Gmail + password
    if ((path === "/" || path === "/login") && request.method === "POST") {
      const formData = await request.formData();
      const inputEmail = String(formData.get("email") || "").trim().toLowerCase();
      const inputPass = String(formData.get("password") || "");

      if (adminPass && inputEmail === adminEmail && inputPass === adminPass) {
        const token = await createSessionToken({ email: adminEmail, role: "admin" }, sessionSecret);
        return new Response(null, {
          status: 302,
          headers: {
            Location: "/dashboard",
            "Set-Cookie": `nemonics_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`,
          },
        });
      }

      if (supabaseUrl && supabaseKey && inputEmail && inputPass) {
        const passHash = await sha256(inputPass);
        const userRes = await fetch(
          `${supabaseUrl}/rest/v1/users?email=eq.${encodeURIComponent(inputEmail)}&password_hash=eq.${encodeURIComponent(passHash)}&select=id,email`,
          {
            headers: { apikey: supabaseKey, Authorization: `Bearer ${supabaseKey}` },
          }
        );
        if (userRes.ok) {
          const users = await userRes.json();
          if (Array.isArray(users) && users.length > 0) {
            const token = await createSessionToken({ email: users[0].email, role: "user" }, sessionSecret);
            return new Response(null, {
              status: 302,
              headers: {
                Location: "/dashboard/user",
                "Set-Cookie": `nemonics_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`,
              },
            });
          }
        }
      }

      return new Response(renderLoginPage("Invalid Gmail or password."), {
        status: 401,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }

    // 3. GET "/login" -> redirect to "/"
    if (path === "/login" && request.method === "GET") {
      return Response.redirect(new URL("/", url.origin), 302);
    }

    // 4. "/logout" -> Clear cookie & redirect directly to "/"
    if (path === "/logout") {
      return new Response(null, {
        status: 302,
        headers: {
          Location: "/",
          "Set-Cookie": "nemonics_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
        },
      });
    }

    // 5. Session info API
    if (path === "/api/me") {
      if (!session) return jsonRes({ error: "Unauthorized" }, 401);
      return jsonRes({ email: session.email, role: session.role });
    }

    // 6. Admin-only API: List / Create / Delete Users
    if (path === "/api/users") {
      if (!session || session.role !== "admin") {
        return jsonRes({ error: "Admin access required" }, 403);
      }
      if (!supabaseUrl || !supabaseKey) {
        return jsonRes({ error: "Missing Supabase env vars" }, 500);
      }

      if (request.method === "GET") {
        const res = await fetch(
          `${supabaseUrl}/rest/v1/users?select=id,email,created_at&order=created_at.desc`,
          { headers: { apikey: supabaseKey, Authorization: `Bearer ${supabaseKey}` } }
        );
        return jsonRes(await res.json(), res.status);
      }

      if (request.method === "POST") {
        const body = await request.json();
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        if (!email || !email.includes("@") || password.length < 4) {
          return jsonRes({ error: "Valid Gmail and min 4-char password required." }, 400);
        }
        if (email === adminEmail) {
          return jsonRes({ error: "Cannot overwrite admin Gmail." }, 400);
        }
        const password_hash = await sha256(password);
        const res = await fetch(`${supabaseUrl}/rest/v1/users`, {
          method: "POST",
          headers: {
            apikey: supabaseKey,
            Authorization: `Bearer ${supabaseKey}`,
            "Content-Type": "application/json",
            Prefer: "return=representation",
          },
          body: JSON.stringify({ email, password_hash }),
        });
        return jsonRes(await res.json(), res.status);
      }

      if (request.method === "DELETE") {
        const id = url.searchParams.get("id");
        if (!id) return jsonRes({ error: "Missing user id" }, 400);
        const res = await fetch(`${supabaseUrl}/rest/v1/users?id=eq.${encodeURIComponent(id)}`, {
          method: "DELETE",
          headers: { apikey: supabaseKey, Authorization: `Bearer ${supabaseKey}` },
        });
        return jsonRes({ deleted: res.ok }, res.ok ? 200 : 500);
      }
    }

    // 7. Protected Admin Dashboard: /dashboard
    if (path === "/dashboard" || path === "/index.html") {
      if (!session) return Response.redirect(new URL("/", url.origin), 302);
      if (session.role !== "admin") return Response.redirect(new URL("/dashboard/user", url.origin), 302);
      if (env.ASSETS && typeof env.ASSETS.fetch === "function") {
        return env.ASSETS.fetch(new Request(new URL("/index.html", url.origin).toString(), request));
      }
      return new Response("Static assets binding (ASSETS) is not configured.", { status: 500 });
    }

    // 8. Protected User Dashboard: /dashboard/user
    if (path === "/dashboard/user") {
      if (!session) return Response.redirect(new URL("/", url.origin), 302);
      if (env.ASSETS && typeof env.ASSETS.fetch === "function") {
        return env.ASSETS.fetch(new Request(new URL("/index.html", url.origin).toString(), request));
      }
      return new Response("Static assets binding (ASSETS) is not configured.", { status: 500 });
    }

    // 9. Static assets
    if (slug.includes(".") && !RESERVED_SLUGS.has(slug)) {
      if (env.ASSETS && typeof env.ASSETS.fetch === "function") {
        return env.ASSETS.fetch(request);
      }
    }

    // 10. Public short link redirect + click tracking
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
    const visitorHash = await sha256(`${ip}|${ua}|${slug}`);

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
