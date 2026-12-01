
import {
  createPublicKey,
  verify,
  createHmac,
  timingSafeEqual
} from "node:crypto";

function getCookie(request, name) {
  const cookies = request.headers.get("cookie") || "";
  const item = cookies.split(";").map(v => v.trim())
    .find(v => v.startsWith(name + "="));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : null;
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

export default async (request) => {
  const clientId = process.env.TELEGRAM_CLIENT_ID;
  const clientSecret = process.env.TELEGRAM_CLIENT_SECRET;
  const redirectUri = process.env.TELEGRAM_REDIRECT_URI;
  const sessionSecret = process.env.SESSION_SECRET;

  const fail = (message, status = 400) =>
    new Response(message, { status });

  try {
    if (!clientId || !clientSecret || !redirectUri || !sessionSecret) {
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
      Buffer.from(oauthCookie, "base64url").toString()
    );

    if (!safeEqual(saved.state, returnedState)) {
      return fail("Invalid login state");
    }

    const credentials = Buffer.from(
      `${clientId}:${clientSecret}`
    ).toString("base64");

    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: saved.verifier
    });

    const tokenResponse = await fetch(
      "https://oauth.telegram.org/token",
      {
        method: "POST",
        headers: {
          Authorization: `Basic ${credentials}`,
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body
      }
    );

    if (!tokenResponse.ok) {
      return fail("Telegram token exchange failed", 401);
    }

    const tokens = await tokenResponse.json();
    if (!tokens.id_token) return fail("Missing ID token", 401);

    const parts = tokens.id_token.split(".");
    if (parts.length !== 3) return fail("Invalid ID token", 401);

    const header = JSON.parse(
      Buffer.from(parts[0], "base64url").toString()
    );
    const claims = JSON.parse(
      Buffer.from(parts[1], "base64url").toString()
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

    const publicKey = createPublicKey({ key: jwk, format: "jwk" });

    const validSignature = verify(
      "RSA-SHA256",
      Buffer.from(`${parts[0]}.${parts[1]}`),
      publicKey,
      Buffer.from(parts[2], "base64url")
    );

    if (!validSignature) return fail("Invalid token signature", 401);

    const now = Math.floor(Date.now() / 1000);
    const audience = Array.isArray(claims.aud)
      ? claims.aud.includes(String(clientId))
      : String(claims.aud) === String(clientId);

    if (
      claims.iss !== "https://oauth.telegram.org" ||
      !audience ||
      !claims.sub ||
      !claims.exp ||
      claims.exp <= now ||
      claims.iat > now + 60 ||
      claims.nonce !== saved.nonce
    ) {
      return fail("Invalid Telegram identity", 401);
    }

    const session = {
      id: String(claims.sub),
      name: claims.name || "",
      username: claims.preferred_username || "",
      picture: claims.picture || "",
      exp: now + 604800
    };

    const payload = Buffer.from(
      JSON.stringify(session)
    ).toString("base64url");

    const signature = createHmac("sha256", sessionSecret)
      .update(payload)
      .digest("base64url");

    const headers = new Headers({
      Location: "/"
    });

    headers.append(
      "Set-Cookie",
      `fortpay_session=${payload}.${signature}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`
    );
    headers.append(
      "Set-Cookie",
      "tg_oauth=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
    );

    return new Response(null, {
      status: 302,
      headers
    });
  } catch {
    return fail("Login could not be completed", 500);
  }
};
