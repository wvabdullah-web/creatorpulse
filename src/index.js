const json = (data, status = 200) =>
  Response.json(data, { status });

const encoder = new TextEncoder();

function toHex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex) {
  return new Uint8Array(
    hex.match(/.{2}/g).map(byte => parseInt(byte, 16))
  );
}

async function sha256(value) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(value)
  );
  return toHex(new Uint8Array(hash));
}

async function hashPassword(password, saltHex) {
  const salt = saltHex
    ? fromHex(saltHex)
    : crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: 310000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return {
    salt: toHex(salt),
    hash: toHex(new Uint8Array(bits))
  };
}

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";
  const item = cookies.split(";").find(c =>
    c.trim().startsWith(name + "=")
  );
  return item ? item.trim().slice(name.length + 1) : null;
}

function sessionCookie(token) {
  return `cp_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`;
}

function clearSessionCookie() {
  return "cp_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0";
}

async function createSession(env, userId) {
  const token = toHex(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = await sha256(token);
  const expires = new Date(Date.now() + 7 * 86400000).toISOString();

  await env.DB.prepare(`
    INSERT INTO sessions (id, user_id, token_hash, expires_at)
    VALUES (?, ?, ?, ?)
  `).bind(crypto.randomUUID(), userId, tokenHash, expires).run();

  return token;
}

async function getUser(request, env) {
  const token = getCookie(request, "cp_session");
  if (!token) return null;

  const tokenHash = await sha256(token);

  const result = await env.DB.prepare(`
    SELECT users.id, users.email, users.email_verified
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ?
      AND sessions.expires_at > ?
      AND users.email_verified = 1
  `).bind(tokenHash, new Date().toISOString()).first();

  return result || null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname.startsWith("/api/")) {
      try {
        if (url.pathname === "/api/health") {
          await env.DB.prepare("SELECT 1").first();

          return json({
            status: "ok",
            app: "CreatorPulse",
            database: "connected"
          });
        }

        if (url.method !== "POST" && url.pathname !== "/api/me") {
          return json({ error: "Method not allowed" }, 405);
        }

        if (url.pathname === "/api/signup") {
          const body = await request.json();
          const email = String(body.email || "").trim().toLowerCase();
          const password = String(body.password || "");

          if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
            return json({ error: "Valid email required" }, 400);
          }

          if (password.length < 12) {
            return json({
              error: "Password must be at least 12 characters"
            }, 400);
          }

          const existing = await env.DB.prepare(
            "SELECT id FROM users WHERE email = ?"
          ).bind(email).first();

          if (existing) {
            return json({ error: "Account could not be created" }, 400);
          }

          const id = crypto.randomUUID();
          const result = await hashPassword(password);

          await env.DB.prepare(`
            INSERT INTO users
              (id, email, password_hash, email_verified)
            VALUES (?, ?, ?, 0)
          `).bind(
            id,
            email,
            `pbkdf2$310000$${result.salt}$${result.hash}`
          ).run();

          return json({
            status: "created",
            message: "Account created. Email verification setup is still pending."
          }, 201);
        }

        if (url.pathname === "/api/login") {
          const body = await request.json();
          const email = String(body.email || "").trim().toLowerCase();
          const password = String(body.password || "");

          const user = await env.DB.prepare(
            "SELECT id, password_hash, email_verified FROM users WHERE email = ?"
          ).bind(email).first();

          if (!user || !user.password_hash) {
            return json({ error: "Invalid email or password" }, 401);
          }

          if (user.email_verified !== 1) {
            return json({
              error: "Please verify your email before logging in"
            }, 403);
          }

          const parts = user.password_hash.split("$");
          if (parts.length !== 4 || parts[0] !== "pbkdf2") {
            return json({ error: "Invalid email or password" }, 401);
          }

          const result = await hashPassword(password, parts[2]);

          if (result.hash !== parts[3]) {
            return json({ error: "Invalid email or password" }, 401);
          }

          const token = await createSession(env, user.id);

          return new Response(JSON.stringify({
            status: "ok",
            message: "Login successful"
          }), {
            headers: {
              "Content-Type": "application/json",
              "Set-Cookie": sessionCookie(token)
            }
          });
        }

        if (url.pathname === "/api/me") {
          const user = await getUser(request, env);

          if (!user) {
            return json({ error: "Not logged in" }, 401);
          }

          return json({
            id: user.id,
            email: user.email,
            email_verified: true
          });
        }

        if (url.pathname === "/api/logout") {
          const token = getCookie(request, "cp_session");

          if (token) {
            await env.DB.prepare(
              "DELETE FROM sessions WHERE token_hash = ?"
            ).bind(await sha256(token)).run();
          }

          return new Response(JSON.stringify({ status: "ok" }), {
            headers: {
              "Content-Type": "application/json",
              "Set-Cookie": clearSessionCookie()
            }
          });
        }

        return json({ error: "API route not found" }, 404);
      } catch (error) {
        return json({ error: "Something went wrong" }, 500);
      }
    }

    return env.ASSETS.fetch(request);
  }
};
