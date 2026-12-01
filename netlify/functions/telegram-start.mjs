
import { randomBytes, createHash } from "node:crypto";

export default async () => {
  const clientId = process.env.TELEGRAM_CLIENT_ID;
  const redirectUri = process.env.TELEGRAM_REDIRECT_URI;

  if (!clientId || !redirectUri) {
    return new Response("Telegram login is not configured", {
      status: 500
    });
  }

  const state = randomBytes(32).toString("base64url");
  const nonce = randomBytes(32).toString("base64url");
  const verifier = randomBytes(32).toString("base64url");

  const challenge = createHash("sha256")
    .update(verifier)
    .digest("base64url");

  const data = Buffer.from(JSON.stringify({
    state,
    nonce,
    verifier
  })).toString("base64url");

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
};
