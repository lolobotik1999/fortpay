function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomValue() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return base64url(bytes);
}

export async function onRequestGet({ request, env }) {
  const clientId = env.TELEGRAM_CLIENT_ID;
  const redirectUri = env.TELEGRAM_REDIRECT_URI;

  if (!clientId || !redirectUri) {
    return new Response("Telegram login is not configured", { status: 500 });
  }

  const state = randomValue();
  const nonce = randomValue();
  const verifier = randomValue();

  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier)
  );
  const challenge = base64url(new Uint8Array(digest));

  const data = base64url(
    new TextEncoder().encode(JSON.stringify({ state, nonce, verifier }))
  );

  const url = new URL("https://oauth.telegram.org/auth");
  url.searchParams.set("client_id", clientId);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "openid profile");
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");

  return new Response(null, {
    status: 302,
    headers: {
      Location: url.toString(),
      "Set-Cookie": `tg_oauth=${data}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`
    }
  });
}