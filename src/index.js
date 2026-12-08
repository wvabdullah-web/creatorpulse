
const json = (data, status = 200, headers = {}) =>
  Response.json(data, { status, headers });

const encoder = new TextEncoder();

function toHex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex) {
  return new Uint8Array(hex.match(/.{2}/g).map(x => parseInt(x, 16)));
}

function base64url(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function sha256(value) {
  const hash = await crypto.subtle.digest("SHA-256", encoder.encode(value));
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
    { name: "PBKDF2", salt, iterations: 310000, hash: "SHA-256" },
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
  const item = cookies.split(";").find(c => c.trim().startsWith(name + "="));
  return item ? item.trim().slice(name.length + 1) : null;
}

function sessionCookie(token) {
  return `cp_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`;
}

function clearSessionCookie() {
  return "cp_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0";
}

function googleCookieHeaders() {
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

  await env.DB.prepare(
    "INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)"
  ).bind(crypto.randomUUID(), userId, tokenHash, expires).run();

  return token;
}

async function getUser(request, env) {
  const token = getCookie(request, "cp_session");
  if (!token) return null;

  const tokenHash = toHex(await sha256(token));

  return env.DB.prepare(`
    SELECT users.id, users.email, users.email_verified
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ?
      AND sessions.expires_at > ?
      AND users.email_verified = 1
  `).bind(tokenHash, new Date().toISOString()).first();
}

// SEND VERIFICATION EMAIL
async function sendVerificationEmail(env, email, token, origin) {
  if (!env.RESEND_API_KEY) {
    throw new Error("Resend API key is missing");
  }

  const verifyUrl =
    `${origin}/auth/verify?token=${encodeURIComponent(token)}`;

  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${env.RESEND_API_KEY}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      from: "CreatorPulse <onboarding@resend.dev>",
      to: [email],
      subject: "Verify your CreatorPulse account",
      html: `
        <div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;padding:30px;color:#172033">
          <h1 style="color:#2563eb">CreatorPulse</h1>
          <h2>Verify your email address</h2>
          <p>Thanks for creating your CreatorPulse account.</p>
          <p>Please verify your email address by clicking the button below.</p>
          <p style="margin:30px 0">
            <a href="${verifyUrl}"
              style="background:#2563eb;color:white;padding:14px 24px;text-decoration:none;border-radius:8px;font-weight:bold">
              Verify Email
            </a>
          </p>
          <p>This link expires in 24 hours.</p>
          <p>If you did not create this account, you can ignore this email.</p>
          <p style="color:#64748b;font-size:13px">CreatorPulse — Analyze. Optimize. Grow.</p>
        </div>
      `
    })
  });

  if (!response.ok) {
    const details = await response.text();
    console.error("Resend email error:", details);
    throw new Error("Verification email could not be sent");
  }
}

// GOOGLE ID TOKEN VERIFICATION
async function verifyGoogleIdToken(idToken, clientId, expectedNonce) {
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

  const response = await fetch("https://www.googleapis.com/oauth2/v3/certs");
  if (!response.ok) throw new Error("Google signing keys unavailable");

  const keys = await response.json();
  const jwk = keys.keys.find(k => k.kid === header.kid);
  if (!jwk) throw new Error("Google signing key not found");

  const publicKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );

  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    fromBase64url(parts[2]),
    encoder.encode(parts[0] + "." + parts[1])
  );

  const now = Math.floor(Date.now() / 1000);

  const issuer =
    payload.iss === "https://accounts.google.com" ||
    payload.iss === "accounts.google.com";

  if (
    !valid ||
    !issuer ||
    payload.aud !== clientId ||
    !payload.sub ||
    !payload.email ||
    payload.email_verified !== true ||
    payload.nonce !== expectedNonce ||
    Number(payload.exp) <= now ||
    Number(payload.iat) > now + 60
  ) {
    throw new Error("Google identity verification failed");
  }

  return payload;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // EMAIL VERIFICATION LINK
    if (url.pathname === "/auth/verify") {
      if (request.method !== "GET") {
        return new Response("Method not allowed", { status: 405 });
      }

      const token = url.searchParams.get("token");

      if (!token || token.length > 200) {
        return new Response("Invalid verification link.", { status: 400 });
      }

      try {
        const tokenHash = toHex(await sha256(token));

        const record = await env.DB.prepare(`
          SELECT id, user_id
          FROM email_verification_tokens
          WHERE token_hash = ? AND expires_at > ?
        `).bind(tokenHash, new Date().toISOString()).first();

        if (!record) {
          return new Response(
            "This verification link is invalid or has expired. Please try again.",
            { status: 400 }
          );
        }

        await env.DB.prepare(
          "UPDATE users SET email_verified = 1 WHERE id = ?"
        ).bind(record.user_id).run();

        await env.DB.prepare(
          "DELETE FROM email_verification_tokens WHERE user_id = ?"
        ).bind(record.user_id).run();

        return Response.redirect(url.origin + "/login.html?verified=1", 302);

      } catch (error) {
        console.error("Email verification error:", error);
        return new Response("Verification could not be completed. Please try again.", {
          status: 500
        });
      }
    }

    // GOOGLE LOGIN START
    if (url.pathname === "/auth/google") {
      if (request.method !== "GET") {
        return json({ error: "Method not allowed" }, 405);
      }

      if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET || !env.DB) {
        return json({ error: "Google login configuration missing" }, 500);
      }

      const state = base64url(crypto.getRandomValues(new Uint8Array(32)));
      const nonce = base64url(crypto.getRandomValues(new Uint8Array(32)));
      const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
      const challenge = base64url(await sha256(verifier));

      const redirectUri = url.origin + "/auth/google/callback";
      const googleUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");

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
        Location: googleUrl.toString(),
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

    // GOOGLE LOGIN CALLBACK
    if (url.pathname === "/auth/google/callback") {
      if (request.method !== "GET") {
        return json({ error: "Method not allowed" }, 405);
      }

      const stateCookie = getCookie(request, "cp_google_state");
      const nonceCookie = getCookie(request, "cp_google_nonce");
      const verifierCookie = getCookie(request, "cp_google_verifier");
      const state = url.searchParams.get("state");
      const code = url.searchParams.get("code");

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

        googleCookieHeaders().forEach(c => headers.append("Set-Cookie", c));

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
        if (!tokens.id_token) throw new Error("Google ID token missing");

        stage = "google_token_verification";

        const identity = await verifyGoogleIdToken(
          tokens.id_token,
          env.GOOGLE_CLIENT_ID,
          nonceCookie
        );

        const email = String(identity.email).trim().toLowerCase();

        stage = "database_connection";
        if (!env.DB) throw new Error("D1 binding missing");
        await env.DB.prepare("SELECT 1 AS connected").first();

        stage = "database_user_lookup";

        let user = await env.DB.prepare(
          "SELECT id FROM users WHERE email = ?"
        ).bind(email).first();

        if (user) {
          stage = "database_user_update";

          await env.DB.prepare(
            "UPDATE users SET email_verified = 1 WHERE id = ?"
          ).bind(user.id).run();

        } else {
          stage = "database_user_insert";

          const userId = crypto.randomUUID();
          const googleOnlyPassword = "google$" + crypto.randomUUID();

          await env.DB.prepare(`
            INSERT INTO users (id, email, password_hash, email_verified)
            VALUES (?, ?, ?, 1)
          `).bind(userId, email, googleOnlyPassword).run();

          user = { id: userId };
        }

        stage = "session_creation";
        const sessionToken = await createSession(env, user.id);

        const headers = new Headers({
          Location: "/dashboard.html",
          "Cache-Control": "no-store"
        });

        headers.append("Set-Cookie", sessionCookie(sessionToken));
        googleCookieHeaders().forEach(c => headers.append("Set-Cookie", c));

        return new Response(null, { status: 302, headers });

      } catch (error) {
        console.error(
          "CreatorPulse Google login failed:",
          stage,
          error?.message || String(error)
        );

        const headers = new Headers({
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store"
        });

        googleCookieHeaders().forEach(c => headers.append("Set-Cookie", c));

        return new Response(
          "Google login failed at stage: " + stage +
          ". Please try again and share this stage with support.",
          { status: 400, headers }
        );
      }
    }

    // API ROUTES
    if (url.pathname.startsWith("/api/")) {
      try {
        if (url.pathname === "/api/health" && request.method === "GET") {
          await env.DB.prepare("SELECT 1").first();

          return json({
            status: "ok",
            app: "CreatorPulse",
            database: "connected"
          });
        }

        if (url.pathname === "/api/me" && request.method === "GET") {
          const user = await getUser(request, env);

          if (!user) return json({ error: "Not logged in" }, 401);

          return json({
            id: user.id,
            email: user.email,
            email_verified: true
          });
        }

        // YOUTUBE KEYWORD SUGGESTIONS
        if (url.pathname === "/api/keywords" && request.method === "GET") {
          const user = await getUser(request, env);
          if (!user) return json({ error: "Not logged in" }, 401);

          const query = (url.searchParams.get("q") || "").trim();
          if (!query || query.length > 100) {
            return json({ error: "Enter a keyword between 1 and 100 characters." }, 400);
          }

          const suggestionsUrl = new URL("https://suggestqueries.google.com/complete/search");
          suggestionsUrl.searchParams.set("client", "firefox");
          suggestionsUrl.searchParams.set("ds", "yt");
          suggestionsUrl.searchParams.set("q", query);

          const suggestionsResponse = await fetch(suggestionsUrl.toString(), {
            headers: { "Accept": "application/json" }
          });

          if (!suggestionsResponse.ok) {
            console.error("YouTube suggestions service returned:", suggestionsResponse.status);
            return json({ error: "Suggestions service is temporarily unavailable." }, 502);
          }

          const suggestionsData = await suggestionsResponse.json();
          const keywords = Array.isArray(suggestionsData?.[1])
            ? suggestionsData[1]
                .filter(item => typeof item === "string")
                .slice(0, 20)
            : [];

          return json({ keywords }, 200, {
            "Cache-Control": "private, max-age=300"
          });
        }

        // CREATORPULSE AI COPILOT
        if (url.pathname === "/api/ai-chat" && request.method === "POST") {
          const user = await getUser(request, env);
          if (!user) return json({ error: "Please log in first." }, 401);

          if (!env.AI) {
            return json({ error: "AI service is not connected yet." }, 503);
          }

          const body = await request.json();

          if (!Array.isArray(body.messages)) {
            return json({ error: "Chat messages are required." }, 400);
          }

          const messages = body.messages
            .filter(message =>
              message &&
              ["user", "assistant"].includes(message.role) &&
              typeof message.content === "string"
            )
            .slice(-8)
            .map(message => ({
              role: message.role,
              content: message.content.trim().slice(0, 1500)
            }))
            .filter(message => message.content.length > 0);

          if (
            messages.length === 0 ||
            messages[messages.length - 1].role !== "user"
          ) {
            return json({ error: "Please enter a message." }, 400);
          }

          const systemPrompt = `
You are CreatorPulse AI Copilot, a helpful assistant for YouTube creators.
Help users with channel growth, video ideas, keyword research, titles,
descriptions, scripts, thumbnails, audience engagement and content strategy.
Give clear, practical and honest advice.
Do not claim to have accessed a YouTube channel or analytics unless the user
has actually provided that information.
Do not invent channel statistics, keyword volumes, rankings or trends.
When useful, explain that suggestions are estimates and need checking.
Keep answers friendly, professional and easy to understand.
`;

          try {
            const result = await env.AI.run(
              "@cf/google/gemma-4-26b-a4b-it",
              {
                messages: [
                  { role: "system", content: systemPrompt },
                  ...messages
                ],
                max_tokens: 450,
                chat_template_kwargs: {
                  enable_thinking: false
                }
              }
            );

            const answer =
              (typeof result?.choices?.[0]?.message?.content === "string"
                ? result.choices[0].message.content
                : null) ||
              (typeof result?.response === "string"
                ? result.response
                : null);

            if (!answer || !answer.trim()) {
              console.error(
                "Workers AI returned no text. Response keys:",
                result && typeof result === "object"
                  ? Object.keys(result)
                  : typeof result
              );

              return json({
                error: "AI returned an empty reply. Please try again."
              }, 502);
            }

            return json({
              status: "ok",
              reply: answer.trim()
            }, 200, {
              "Cache-Control": "no-store"
            });

          } catch (aiError) {
            console.error(
              "CreatorPulse Workers AI error:",
              aiError?.message || String(aiError)
            );

            return json({
              error: "AI service failed to generate a reply. Please try again later."
            }, 502);
          }
        }

        if (request.method !== "POST") {
          return json({ error: "Method not allowed" }, 405);
        }

        // SIGNUP + SEND VERIFICATION EMAIL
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

          if (!env.RESEND_API_KEY) {
            return json({
              error: "Email service is not configured yet."
            }, 503);
          }

          const existing = await env.DB.prepare(
            "SELECT id, email_verified FROM users WHERE email = ?"
          ).bind(email).first();

          if (existing) {
            if (existing.email_verified === 1) {
              return json({
                error: "An account with this email already exists. Please log in."
              }, 409);
            }

            await env.DB.prepare(
              "DELETE FROM users WHERE id = ?"
            ).bind(existing.id).run();
          }

          const id = crypto.randomUUID();
          const passwordResult = await hashPassword(password);

          await env.DB.prepare(`
            INSERT INTO users (id, email, password_hash, email_verified)
            VALUES (?, ?, ?, 0)
          `).bind(
            id,
            email,
            `pbkdf2$310000$${passwordResult.salt}$${passwordResult.hash}`
          ).run();

          const verificationToken =
            toHex(crypto.getRandomValues(new Uint8Array(32)));

          const tokenHash = toHex(await sha256(verificationToken));
          const expires = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

          await env.DB.prepare(`
            INSERT INTO email_verification_tokens
            (id, user_id, token_hash, expires_at)
            VALUES (?, ?, ?, ?)
          `).bind(
            crypto.randomUUID(),
            id,
            tokenHash,
            expires
          ).run();

          try {
            await sendVerificationEmail(
              env,
              email,
              verificationToken,
              url.origin
            );
          } catch (error) {
            console.error("Verification email failed:", error);

            await env.DB.prepare(
              "DELETE FROM users WHERE id = ?"
            ).bind(id).run();

            return json({
              error: "We could not send the verification email. Please try again later."
            }, 502);
          }

          return json({
            status: "created",
            message: "Account created! Please check your email and click the verification link before logging in."
          }, 201);
        }

        // EMAIL + PASSWORD LOGIN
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
              error: "Please verify your email before logging in."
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

          const headers = new Headers({
            "Content-Type": "application/json"
          });

          headers.append("Set-Cookie", sessionCookie(token));

          return new Response(
            JSON.stringify({
              status: "ok",
              message: "Login successful"
            }),
            { headers }
          );
        }

        // LOGOUT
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
        console.error(
          "CreatorPulse API error:",
          error?.message || String(error)
        );

        return json({ error: "Something went wrong" }, 500);
      }
    }

    return env.ASSETS.fetch(request);
  }
};
