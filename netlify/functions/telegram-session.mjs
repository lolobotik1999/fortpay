
import { createHmac, timingSafeEqual } from "node:crypto";

export default async (request) => {
  const cookies = request.headers.get("cookie") || "";
  const item = cookies.split(";").map(v => v.trim())
    .find(v => v.startsWith("fortpay_session="));

  if (!item) {
    return Response.json({ loggedIn: false }, { status: 401 });
  }

  try {
    const value = decodeURIComponent(
      item.slice("fortpay_session=".length)
    );

    const [payload, signature] = value.split(".");
    const secret = process.env.SESSION_SECRET;

    if (!payload || !signature || !secret) {
      throw new Error("Invalid session");
    }

    const expected = createHmac("sha256", secret)
      .update(payload)
      .digest("base64url");

    const a = Buffer.from(signature);
    const b = Buffer.from(expected);

    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      throw new Error("Invalid signature");
    }

    const session = JSON.parse(
      Buffer.from(payload, "base64url").toString()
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
};
