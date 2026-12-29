// Mail ingest bridge Worker: Cloudflare MX port 25 -> this Email
// Routing handler -> HTTPS POST to our ingest service (via tunnel ->
// nginx loopback device -> mail container) -> LMTP injection.
//
// Authentication: HMAC-SHA256 over "<timestamp>.<raw>" with the
// MAIL_INGEST_SECRET secret binding. The secret value is set from the
// local vault suite (`secret-vault run`) by the deploy script; it is
// never stored in this repository. On ingest failure the message is
// forwarded to FALLBACK_ADDRESS (a verified Email Routing
// destination) so mail is not lost; with no fallback configured the
// message is rejected instead.

const MAX_CLOCK_SKEW_SECONDS = 300;

export async function computeSignatureHex(secret, timestamp, rawBytes) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const payload = new Uint8Array(timestamp.length + 1 + rawBytes.length);
  payload.set(new TextEncoder().encode(String(timestamp)), 0);
  payload[timestamp.length] = 0x2e; // "."
  payload.set(rawBytes, timestamp.length + 1);
  const signature = await crypto.subtle.sign("HMAC", key, payload);
  return [...new Uint8Array(signature)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function recipientAccepted(env, to) {
  const domain = (env.ALLOWED_DOMAIN || "rooty.id").toLowerCase();
  const local = to.slice(0, -(domain.length + 1));
  return (
    to.endsWith("@" + domain) &&
    /^[a-z0-9][a-z0-9._-]*$/.test(local) &&
    !local.includes("..")
  );
}

export async function handleEmail(message, env, _ctx, fetchImpl = fetch) {
  const to = (message.to || "").toLowerCase();
  if (!recipientAccepted(env, to)) {
    message.setReject("recipient not found");
    return;
  }
  const maxBytes = Number(env.MAX_BYTES || 20 * 1024 * 1024);
  if (message.rawSize > maxBytes) {
    message.setReject("message too large for mail ingest bridge");
    return;
  }

  const fallback = async () => {
    if (env.FALLBACK_ADDRESS) {
      await message.forward(env.FALLBACK_ADDRESS);
    } else {
      message.setReject("mail ingest unavailable");
    }
  };

  try {
    const rawBytes = new Uint8Array(
      await new Response(message.raw).arrayBuffer(),
    );
    if (rawBytes.length > maxBytes) {
      message.setReject("message too large for mail ingest bridge");
      return;
    }
    const timestamp = String(Math.floor(Date.now() / 1000));
    const signature = await computeSignatureHex(
      env.MAIL_INGEST_SECRET,
      timestamp,
      rawBytes,
    );
    const response = await fetchImpl(env.INGEST_URL, {
      method: "POST",
      headers: {
        "Content-Type": "message/rfc822",
        "X-Envelope-From": message.from || "",
        "X-Envelope-To": message.to || "",
        "X-Ingest-Timestamp": timestamp,
        "X-Ingest-Signature": signature,
      },
      body: rawBytes,
    });
    if (response.ok) return;
    if (response.status === 550) {
      // Permanent refusal from the local store (unknown account):
      // propagate it instead of falling back, so the sender gets 550.
      message.setReject("recipient not found");
      return;
    }
    await fallback();
  } catch (err) {
    console.error("mail-ingest-bridge primary path failed:", String(err));
    await fallback();
  }
}

export { MAX_CLOCK_SKEW_SECONDS };

export default {
  email: handleEmail,
};
