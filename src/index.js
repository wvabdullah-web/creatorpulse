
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

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function fromBase64url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function sha256(value) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(value)
  );
  return new Uint8Array(hash);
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

function clearGoogleCookies() {
  return [
    "cp_google_state=; HttpOnly; Secure; SameSite=Lax; Path=/auth/google; Max-Age=0",
    "cp_google_nonce=; HttpOnly; Secure; SameSite=Lax; Path=/auth/google; Max-Age=0",
    "cp_google_verifier=; HttpOnly; Secure; SameSite=Lax; Path=/auth/google; Max-Age=0"
  ];
}

async function createSession(env, userId) {
  const token = toHex(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = toHex(await sha256(token));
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

  const tokenHash = toHex(await sha256(token));

  return await env.DB.prepare(`
    SELECT users.id, users.email, users.email_verified
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ?
      AND sessions.expires_at > ?
      AND users.email_verified = 1
  `).bind(tokenHash, new Date().toISOString()).first();
}

async function verifyGoogleIdToken(idToken, expectedClientId, expectedNonce) {
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new Error("Invalid ID token");

  const header = JSON.parse(
    new TextDecoder().decode(fromBase64url(parts[0]))
  );

  const payload = JSON.parse(
    new TextDecoder().decode(fromBase64url(parts[1]))
  );

  if (header.alg !== "RS256" || !header.kid) {
    throw new Error("Invalid token algorithm");
  }

  const keysResponse = await fetch(
    "https://www.googleapis.com/oauth2/v3/certs"
  );

  if (!keysResponse.ok) {
    throw new Error("Could not retrieve Google signing keys");
  }

  const keyData = await keysResponse.json();
  const jwk = keyData.keys.find(key => key.kid === header.kid);

  if (!jwk) throw new Error("Google signing key not found");

  const publicKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["verify"]
  );

  const signatureValid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    fromBase64url(parts[2]),
    encoder.encode(parts[0] + "." + parts[1])
  );

  if (!signatureValid) throw new Error("Invalid Google signature");

  const now = Math.floor(Date.now() / 1000);

  const validIssuer =
    payload.iss === "https://accounts.google.com" ||
    payload.iss === "accounts.google.com";

  if (
    !validIssuer ||
    payload.aud !== expectedClientId ||
    !payload.sub ||
    !payload.email ||
    payload.email_verified !== true ||
    payload.nonce !== expectedNonce ||
    Number(payload.exp) <= now ||
    Number(payload.iat) > now + 60
  ) {
    throw new Error("Google account verification failed");
  }

  return payload;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Start Google login
    if (url.pathname === "/auth/google") {
      if (request.method !== "GET") {
        return json({ error: "Method not allowed" }, 405);
      }

      if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
        return json({ error: "Google login is not configured" }, 500);
      }

      const state = base64url(
        crypto.getRandomValues(new Uint8Array(32))
      );

      const nonce = base64url(
        crypto.getRandomValues(new Uint8Array(32))
      );

      const verifier = base64url(
        crypto.getRandomValues(new Uint8Array(32))
      );

      const challenge = base64url(await sha256(verifier));

      const redirectUri = url.origin + "/auth/google/callback";

      const googleUrl = new URL(
        "https://accounts.google.com/o/oauth2/v2/auth"
      );

      googleUrl.searchParams.set("client_id", env.GOOGLE_CLIENT_ID);
      googleUrl.searchParams.set("redirect_uri", redirectUri);
      googleUrl.searchParams.set("response_type", "code");
      googleUrl.searchParams.set("scope", "openid email profile");
      googleUrl.searchParams.set("state", state);
      googleUrl.searchParams.set("nonce", nonce);
      googleUrl.searchParams.set("code_challenge", challenge);
      googleUrl.searchParams.set("code_challenge_method", "S256");
      googleUrl.searchParams.set("prompt", "select_account");

      const headers = new Headers({
        "Location": googleUrl.toString(),
        "Cache-Control": "no-store"
      });

      headers.append(
        "Set-Cookie",
        `cp_google_state=${state}; HttpOnly; Secure; SameSite=Lax; Path=/auth/google; Max-Age=600`
      );

      headers.append(
        "Set-Cookie",
        `cp_google_nonce=${nonce}; HttpOnly; Secure; SameSite=Lax; Path=/auth/google; Max-Age=600`
      );

      headers.append(
        "Set-Cookie",
        `cp_google_verifier=${verifier}; HttpOnly; Secure; SameSite=Lax; Path=/auth/google; Max-Age=600`
      );

      return new Response(null, { status: 302, headers });
    }

    // Google callback
    if (url.pathname === "/auth/google/callback") {
      if (request.method !== "GET") {
        return json({ error: "Method not allowed" }, 405);
      }

      const stateCookie = getCookie(request, "cp_google_state");
      const nonceCookie = getCookie(request, "cp_google_nonce");
      const verifierCookie = getCookie(request, "cp_google_verifier");

      const state = url.searchParams.get("state");
      const code = url.searchParams.get("code");

      const clearCookies = clearGoogleCookies();

      if (
        !stateCookie ||
        !state ||
        stateCookie !== state ||
        !nonceCookie ||
        !verifierCookie ||
        !code
      ) {
        const headers = new Headers({
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store"
        });

        clearCookies.forEach(cookie =>
          headers.append("Set-Cookie", cookie)
        );

        return new Response(
          "Google login could not be completed. Please try again.",
          { status: 400, headers }
        );
      }

      let stage = "token_exchange";

      try {
        const redirectUri = url.origin + "/auth/google/callback";

        const tokenResponse = await fetch(
          "https://oauth2.googleapis.com/token",
          {
            method: "POST",
            headers: {
              "Content-Type": "application/x-www-form-urlencoded"
            },
            body: new URLSearchParams({
              code,
              client_id: env.GOOGLE_CLIENT_ID,
              client_secret: env.GOOGLE_CLIENT_SECRET,
              redirect_uri: redirectUri,
              grant_type: "authorization_code",
              code_verifier: verifierCookie
            })
          }
        );

        if (!tokenResponse.ok) {
          throw new Error("Google token exchange rejected");
        }

        const tokens = await tokenResponse.json();

        if (!tokens.id_token) {
          throw new Error("Google did not return an ID token");
        }

        stage = "google_token_verification";

        const identity = await verifyGoogleIdToken(
          tokens.id_token,
          env.GOOGLE_CLIENT_ID,
          nonceCookie
        );

        const email = String(identity.email).trim().toLowerCase();

        stage = "database_user_lookup";

        let user = await env.DB.prepare(
          "SELECT id FROM users WHERE email = ?"
        ).bind(email).first();

        if (user) {
          await env.DB.prepare(
            "UPDATE users SET email_verified = 1 WHERE id = ?"
          ).bind(user.id).run();
        } else {
          const userId = crypto.randomUUID();

          const randomPassword = toHex(
            crypto.getRandomValues(new Uint8Array(32))
          );

          const passwordResult = await hashPassword(randomPassword);

          await env.DB.prepare(`
            INSERT INTO users (id, email, password_hash, email_verified)
            VALUES (?, ?, ?, 1)
          `).bind(
            userId,
            email,
            `pbkdf2$310000$${passwordResult.salt}$${passwordResult.hash}`
          ).run();

          user = { id: userId };
        }

        stage = "session_creation";

        const sessionToken = await createSession(env, user.id);

        const headers = new Headers({
          "Location": "/",
          "Cache-Control": "no-store"
        });

        headers.append("Set-Cookie", sessionCookie(sessionToken));

        clearCookies.forEach(cookie =>
          headers.append("Set-Cookie", cookie)
        );

        return new Response(null, { status: 302, headers });

      } catch (error) {
        console.error("CreatorPulse Google login failed:", stage, error);

        const headers = new Headers({
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store"
        });

        clearCookies.forEach(cookie =>
          headers.append("Set-Cookie", cookie)
        );

        return new Response(
          "Google login failed at stage: " + stage +
          ". Please share this stage with support.",
          { status: 400, headers }
        );
      }
    }

    // API routes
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

        if (
          request.method !== "POST" &&
          url.pathname !== "/api/me"
        ) {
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
            return json({
              error: "Account could not be created"
            }, 400);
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
            return json({
              error: "Invalid email or password"
            }, 401);
          }

          if (user.email_verified !== 1) {
            return json({
              error: "Please verify your email before logging in"
            }, 403);
          }

          const parts = user.password_hash.split("$");

          if (parts.length !== 4 || parts[0] !== "pbkdf2") {
            return json({
              error: "Invalid email or password"
            }, 401);
          }

          const result = await hashPassword(password, parts[2]);

          if (result.hash !== parts[3]) {
            return json({
              error: "Invalid email or password"
            }, 401);
          }

          const token = await createSession(env, user.id);

          const headers = new Headers({
            "Content-Type": "application/json"
          });

          headers.append("Set-Cookie", sessionCookie(token));

          return new Response(JSON.stringify({
            status: "ok",
            message: "Login successful"
          }), { headers });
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
            ).bind(toHex(await sha256(token))).run();
          }

          const headers = new Headers({
            "Content-Type": "application/json"
          });

          headers.append("Set-Cookie", clearSessionCookie());

          return new Response(
            JSON.stringify({ status: "ok" }),
            { headers }
          );
        }

        return json({ error: "API route not found" }, 404);

      } catch (error) {
        console.error("CreatorPulse API error:", error);
        return json({ error: "Something went wrong" }, 500);
      }
    }

    return env.ASSETS.fetch(request);
  }
};
