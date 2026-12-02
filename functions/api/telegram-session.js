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
  const cookies = request.headers.get("Cookie") || "";
  const item = cookies.split(";").map(v => v.trim())
    .find(v => v.startsWith("fortpay_session="));

  if (!item || !env.SESSION_SECRET) {
    return Response.json({ loggedIn: false }, { status: 401 });
  }

  try {
    const value = decodeURIComponent(item.slice("fortpay_session=".length));
    const [payload, signature] = value.split(".");

    if (!payload || !signature) throw new Error("Invalid session");

    const expected = await sign(payload, env.SESSION_SECRET);

    if (signature !== expected) throw new Error("Invalid signature");

    const session = JSON.parse(
      new TextDecoder().decode(decodeBase64Url(payload))
    );

    if (!session.exp || session.exp <= Math.floor(Date.now() / 1000)) {
      throw new Error("Session expired");
    }

    return Response.json({
      loggedIn: true,
      user: {
        id: session.id,
        name: session.name,
        username: session.username,
        picture: session.picture
      }
    });
  } catch {
    return Response.json({ loggedIn: false }, { status: 401 });
  }
}