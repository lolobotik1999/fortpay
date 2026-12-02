function decodeBase64Url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}

function encodeBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";
  const item = cookies.split(";").map(v => v.trim())
    .find(v => v.startsWith(name + "="));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : null;
}

async function sign(payload, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign(
    "HMAC", key, new TextEncoder().encode(payload)
  );
  return encodeBase64Url(new Uint8Array(signature));
}

export async function onRequestGet({ request, env }) {
  const fail = (message, status = 400) =>
    new Response(message, { status });

  try {
    const { TELEGRAM_CLIENT_ID, TELEGRAM_CLIENT_SECRET,
      TELEGRAM_REDIRECT_URI, SESSION_SECRET } = env;

    if (!TELEGRAM_CLIENT_ID || !TELEGRAM_CLIENT_SECRET ||
        !TELEGRAM_REDIRECT_URI || !SESSION_SECRET) {
      return fail("Server configuration is incomplete", 500);
    }

    const url = new URL(request.url);
    const code = url.searchParams.get("code");
    const returnedState = url.searchParams.get("state");
    const oauthCookie = getCookie(request, "tg_oauth");

    if (!code || !returnedState || !oauthCookie) {
      return fail("Missing authorization data");
    }

    const saved = JSON.parse(
      new TextDecoder().decode(decodeBase64Url(oauthCookie))
    );

    if (saved.state !== returnedState) {
      return fail("Invalid login state");
    }

    const credentials = btoa(
      `${TELEGRAM_CLIENT_ID}:${TELEGRAM_CLIENT_SECRET}`
    );

    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: TELEGRAM_REDIRECT_URI,
      client_id: TELEGRAM_CLIENT_ID,
      code_verifier: saved.verifier
    });

    const tokenResponse = await fetch("https://oauth.telegram.org/token", {
      method: "POST",
      headers: {
        Authorization: `Basic ${credentials}`,
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body
    });

    if (!tokenResponse.ok) return fail("Telegram token exchange failed", 401);

    const tokens = await tokenResponse.json();
    if (!tokens.id_token) return fail("Missing ID token", 401);

    const parts = tokens.id_token.split(".");
    if (parts.length !== 3) return fail("Invalid ID token", 401);

    const header = JSON.parse(
      new TextDecoder().decode(decodeBase64Url(parts[0]))
    );
    const claims = JSON.parse(
      new TextDecoder().decode(decodeBase64Url(parts[1]))
    );

    if (header.alg !== "RS256" || !header.kid) {
      return fail("Unsupported token signature", 401);
    }

    const jwksResponse = await fetch(
      "https://oauth.telegram.org/.well-known/jwks.json"
    );
    if (!jwksResponse.ok) return fail("Could not verify Telegram", 502);

    const jwks = await jwksResponse.json();
    const jwk = jwks.keys.find(k => k.kid === header.kid);
    if (!jwk) return fail("Unknown signing key", 401);

    const publicKey = await crypto.subtle.importKey(
      "jwk", jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false, ["verify"]
    );

    const valid = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      publicKey,
      decodeBase64Url(parts[2]),
      new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
    );

    const now = Math.floor(Date.now() / 1000);
    const audience = Array.isArray(claims.aud)
      ? claims.aud.includes(String(TELEGRAM_CLIENT_ID))
      : String(claims.aud) === String(TELEGRAM_CLIENT_ID);

    if (!valid || claims.iss !== "https://oauth.telegram.org" ||
        !audience || !claims.sub || !claims.exp || claims.exp <= now ||
        claims.iat > now + 60 || claims.nonce !== saved.nonce) {
      return fail("Invalid Telegram identity", 401);
    }

    const session = {
      id: String(claims.sub),
      name: claims.name || "",
      username: claims.preferred_username || "",
      picture: claims.picture || "",
      exp: now + 604800
    };

    const payload = encodeBase64Url(
      new TextEncoder().encode(JSON.stringify(session))
    );
    const signature = await sign(payload, SESSION_SECRET);

    const headers = new Headers({ Location: "/" });
    headers.append("Set-Cookie",
      `fortpay_session=${payload}.${signature}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`);
    headers.append("Set-Cookie",
      "tg_oauth=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0");
// Уведомление администратору о входе через Telegram
if (env.TELEGRAM_BOT_TOKEN && env.ADMIN_TELEGRAM_ID) {
  console.log("BOT TOKEN EXISTS:", Boolean(env.TELEGRAM_BOT_TOKEN));
console.log("ADMIN ID EXISTS:", Boolean(env.ADMIN_TELEGRAM_ID));
console.log("ADMIN ID:", env.ADMIN_TELEGRAM_ID || "MISSING");
  const text = [
    "🟢 Новая регистрация / вход FORTPAY",
    "",
    `Имя: ${session.name || "Не указано"}`,
    `Username: ${session.username ? "@" + session.username : "Не указан"}`,
    `Telegram ID: ${session.id}`,
    `Дата: ${new Date().toLocaleString("ru-RU", {
      timeZone: "Europe/Riga"
    })}`
  ].join("\n");

  try {
    const tgResponse = await fetch(
      `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          chat_id: env.ADMIN_TELEGRAM_ID,
          text
        })
      }
    );

    const result = await tgResponse.json();

    if (!tgResponse.ok || !result.ok) {
      console.error("Telegram notification error:", result);
    } else {
      console.log("Telegram notification sent successfully");
      await fetch(
  `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`,
  {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      chat_id: env.ADMIN_TELEGRAM_ID,
      text: "🧪 FORTPAY: функция авторизации дошла до отправки уведомления"
    })
  }
);
    }
  } catch (error) {
    console.error("Telegram notification request failed:", error);
  }
} else {
  console.error("Missing TELEGRAM_BOT_TOKEN or ADMIN_TELEGRAM_ID");
}
    return new Response(null, { status: 302, headers });
  } catch {
    return fail("Login could not be completed", 500);
  }
}
