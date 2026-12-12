import { isOrigin, parseRelayedPush, type RelayRefusal } from "@ember/protocol";
import { jsonBodyOf } from "../bodies";
import type { Env } from "../env";
import { bearerTokenOf, isSecretToken, isToken } from "../secrets";
import { apns, ApnsFailure, MESSAGE_TTL_SECONDS, sendToApns } from "./apns";

// The push relay: a deployment that has the ircX apps' APNs key sends pushes for Embers that don't, so
// the key never leaves whoever owns the apps. Each Ember it relays for has a key of its own
// (APNS_RELAY_KEYS), for the one origin the apps know that Ember by. A device's APNs token is the same
// at every server its app is signed in to, and the app opens the server a push names, so a key sends
// only pushes that name its own origin: no Ember can push as another. The relay writes each push itself
// from what it's handed, as it writes its own, so a sender chooses neither its topic nor anything else
// APNs reads, and it keeps and logs nothing a push says.

export const RELAY_OFF = "This Ember relays no pushes";
export const RELAY_KEY_REFUSED = "The relay key isn't the one for this origin";

const refusal = (status: number, reason: string) => Response.json({ reason } satisfies RelayRefusal, { status });

/**
 * The key each origin was given, as APNS_RELAY_KEYS says: none when it's unset, or when it isn't a JSON
 * object from origins, as the apps write them, to keys shaped as tokens are (secrets.ts), which is
 * logged. Nothing limits how often a key is tried, so a key is as long as a token.
 */
function relayKeys(env: Env): Map<string, string> {
  const written = env.APNS_RELAY_KEYS?.trim();
  if (!written) return new Map();
  try {
    const keys: unknown = JSON.parse(written);
    if (typeof keys === "object" && keys !== null && !Array.isArray(keys)) {
      const entries = Object.entries(keys);
      if (entries.every((entry): entry is [string, string] => isOrigin(entry[0]) && typeof entry[1] === "string" && isSecretToken(entry[1]))) return new Map(entries);
    }
  } catch {
    // Not JSON: logged below, as what isn't an object of keys is.
  }
  console.error("The push relay is off: APNS_RELAY_KEYS isn't a JSON object from each origin, in lower case with nothing after it, to its key, 64 hexadecimal digits");
  return new Map();
}

/**
 * `POST /push-relay`, `RelayedPush`, with the sender's relay key as its bearer token: sends the push
 * to APNs with this deployment's key and answers 200, or why it didn't (`RelayRefusal`): 404 when this
 * Ember relays for nobody or has no APNs key of its own, 422 for what doesn't parse, 401 for a key that
 * isn't the one given to the origin the push names, 410 for a device APNs says is gone, which the sender
 * forgets, and 502 with APNs's reason for anything else it refuses. APNs keeps the push no longer than it
 * keeps this deployment's own. `send` stands in for `fetch` in tests.
 */
export async function relayPush(request: Request, env: Env, send: typeof fetch = fetch): Promise<Response> {
  const keys = relayKeys(env);
  const service = keys.size > 0 ? await apns(env) : null;
  if (!service?.on || !("keys" in service)) return refusal(404, RELAY_OFF);
  const pushed = parseRelayedPush(await jsonBodyOf(request));
  if (typeof pushed === "string") return refusal(422, pushed);
  const { origin, path, ...about } = pushed.data;
  const key = keys.get(origin);
  if (key === undefined || !(await isToken(bearerTokenOf(request), key))) return refusal(401, RELAY_KEY_REFUSED);
  try {
    await sendToApns(
      {
        payload: { title: pushed.title, body: pushed.body, path },
        about: about.roomId === undefined ? undefined : { ...about, roomId: about.roomId },
        device: { token: pushed.token, environment: pushed.environment, origin },
        expiration: Math.min(pushed.expiration, Math.floor(Date.now() / 1000) + MESSAGE_TTL_SECONDS),
      },
      service.keys,
      send,
    );
  } catch (error) {
    if (!(error instanceof ApnsFailure)) throw error;
    if (!error.gone) console.error(`Error in APNs delivery relayed for ${origin}: ${error.message}`);
    return refusal(error.gone ? 410 : 502, error.message);
  }
  return Response.json({});
}
