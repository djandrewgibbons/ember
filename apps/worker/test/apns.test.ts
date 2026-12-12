import { env, exports } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fromBase64, urlsafeDecode64 } from "../src/encoding";
import type { Env } from "../src/env";
import {
  apns,
  APNS_RELAY_SETTINGS_MISSING,
  APNS_SETTINGS_MISSING,
  apnsBody,
  INVALID_APNS_KEY,
  INVALID_APNS_RELAY_URL,
  MAX_APNS_PAYLOAD_BYTES,
  PROVIDER_TOKEN_SECONDS,
  providerToken,
  sendDevicePushes,
  sendTestDevicePush,
  type ApnsKeys,
} from "../src/push/apns";
import { INVITATION_TTL_SECONDS, type PushPayload } from "../src/push/payload";
import { RELAY_KEY_REFUSED, RELAY_OFF, relayPush } from "../src/push/relay";
import type { DeviceDelivery, InvitationPush, MessagePush } from "../src/workspace-store";
import { origin } from "./support";

// A push to an ircX device as APNs takes it: signed with a provider token from the deployment's key,
// sent to the host its token is for, and what APNs answers. device-tokens.test.ts checks who gets one.

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const suite = env as unknown as Env;

/** The suite's APNs keys. */
async function keys(): Promise<ApnsKeys> {
  const service = await apns(suite);
  if (!service.on || !("keys" in service)) throw new Error("APNs push isn't on with the suite's key");
  return service.keys;
}

/** The suite's APNs key's public half, which verifies its provider tokens. */
async function publicKey(): Promise<CryptoKey> {
  const der = fromBase64(suite.APNS_PRIVATE_KEY!.replace(/-----(BEGIN|END) [A-Z ]+-----/g, "").replace(/\s+/g, ""))!;
  const jwk = (await crypto.subtle.exportKey("jwk", await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]))) as JsonWebKey;
  return crypto.subtle.importKey("jwk", { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
}

/** A provider token's header and claims, and whether the suite's key signed it. */
async function read(token: string) {
  const [header, claims, signature] = token.split(".") as [string, string, string];
  const signed = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, await publicKey(), urlsafeDecode64(signature)!, encoder.encode(`${header}.${claims}`));
  const json = (part: string) => JSON.parse(decoder.decode(urlsafeDecode64(part)!)) as Record<string, unknown>;
  return { header: json(header), claims: json(claims), signed };
}

/** Stands in for APNs, answering each push with what `answer` says, and keeps what was sent. */
function apnsStandIn(answer: (url: string, sent: number) => Response = () => new Response(null, { status: 200 })) {
  const send = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => answer(String(input), send.mock.calls.length));
  return { send: send as unknown as typeof fetch, sent: send.mock.calls as Array<[string, RequestInit]> };
}

const headersOf = (init: RequestInit) => init.headers as Record<string, string>;

const device = (deviceId: number, environment: DeviceDelivery["environment"] = "production"): DeviceDelivery => ({
  deviceId,
  token: deviceId.toString(16).padStart(64, "0"),
  environment,
  origin: "https://irc.example.com",
  userId: "ada",
  platform: "ios",
});

const PAYLOAD: PushPayload = { title: "Designers", body: "David: Hi", path: "/rooms/designers" };

const messagePush = (...devices: DeviceDelivery[]): MessagePush => ({
  payload: PAYLOAD,
  about: { roomId: "designers", messageId: "0b7d4d4e-5f3c-4b8e-9e1f-2a6c1d0e9f11" },
  deliveries: [],
  devices,
});

const always = async () => true;

afterEach(() => vi.restoreAllMocks());

describe("APNs settings", () => {
  it("is on with the suite's key, id, team and topic, and off, saying why, when any is missing or the key doesn't read", async () => {
    expect((await keys()).topic).toBe("ai.dxnd.ircX");
    vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.spyOn(console, "error").mockImplementation(() => {});
    expect(await apns({ ...suite, APNS_TOPIC: " " })).toEqual({ on: false, reason: APNS_SETTINGS_MISSING });
    expect(await apns({ ...suite, APNS_KEY_ID: undefined })).toEqual({ on: false, reason: APNS_SETTINGS_MISSING });
    expect(await apns({ ...suite, APNS_PRIVATE_KEY: "not a key" })).toEqual({ on: false, reason: INVALID_APNS_KEY });
  });

  it("reads a key whose lines were written as \\n, or run together without its PEM lines", async () => {
    const escaped = suite.APNS_PRIVATE_KEY!.replace(/\n/g, "\\n");
    expect((await apns({ ...suite, APNS_PRIVATE_KEY: escaped })).on).toBe(true);
    const bare = suite.APNS_PRIVATE_KEY!.replace(/-----(BEGIN|END) [A-Z ]+-----/g, "").replace(/\s+/g, "");
    expect((await apns({ ...suite, APNS_PRIVATE_KEY: bare })).on).toBe(true);
  });
});

describe("Provider tokens", () => {
  it("signs an ES256 token naming the key and the team, as of now, with the deployment's key", async () => {
    const token = await providerToken(await keys(), 1_800_000_000);
    expect(await read(token)).toEqual({ header: { alg: "ES256", kid: "TESTKEY123" }, claims: { iss: "TESTTEAM12", iat: 1_800_000_000 }, signed: true });
  });

  it(`uses one token for ${PROVIDER_TOKEN_SECONDS / 60} minutes, under APNs's hour, and makes another after`, async () => {
    const given = await keys();
    const first = await providerToken(given, 1_900_000_000);
    expect(await providerToken(given, 1_900_000_000 + PROVIDER_TOKEN_SECONDS - 1)).toBe(first);
    const next = await providerToken(given, 1_900_000_000 + PROVIDER_TOKEN_SECONDS);
    expect(next).not.toBe(first);
    expect((await read(next)).claims).toEqual({ iss: "TESTTEAM12", iat: 1_900_000_000 + PROVIDER_TOKEN_SECONDS });
  });
});

describe("What a push to a device says", () => {
  it("is an alert with the default sound, grouped by its room, carrying the server's origin, the page and the room and message, and no badge", () => {
    const about = { roomId: "designers", messageId: "m2", parentId: "m1" };
    expect(JSON.parse(apnsBody({ ...PAYLOAD, path: "/rooms/designers/threads/m1/@m2" }, about, "https://irc.example.com"))).toEqual({
      aps: { alert: { title: "Designers", body: "David: Hi" }, sound: "default", "thread-id": "designers" },
      origin: "https://irc.example.com",
      path: "/rooms/designers/threads/m1/@m2",
      roomId: "designers",
      messageId: "m2",
      parentId: "m1",
    });
    expect(JSON.parse(apnsBody(PAYLOAD, undefined, "https://irc.example.com"))).toEqual({
      aps: { alert: { title: "Designers", body: "David: Hi" }, sound: "default" },
      origin: "https://irc.example.com",
      path: "/rooms/designers",
    });
  });

  it(`cuts the text short, with an ellipsis, so the push takes no more than APNs's ${MAX_APNS_PAYLOAD_BYTES} bytes`, () => {
    const origin = `https://${"o".repeat(240)}.example`;
    const body = apnsBody({ title: "t".repeat(256), body: "é".repeat(2000), path: "/rooms/designers" }, { roomId: "designers", messageId: crypto.randomUUID() }, origin);
    expect(encoder.encode(body).length).toBeLessThanOrEqual(MAX_APNS_PAYLOAD_BYTES);
    expect(encoder.encode(body).length).toBeGreaterThan(MAX_APNS_PAYLOAD_BYTES - 4);
    expect((JSON.parse(body) as { aps: { alert: { body: string } } }).aps.alert.body).toMatch(/^é+…$/);
  });
});

describe("Sending to devices", () => {
  it("posts each push to the host its token is for, signed for the deployment's topic, as an urgent alert kept four weeks, replacing a copy of the same message", async () => {
    vi.useFakeTimers({ now: new Date("2026-11-19T12:00:00Z"), toFake: ["Date"] });
    const { send, sent } = apnsStandIn();
    await sendDevicePushes(suite, [messagePush(device(1), device(2, "development"))], always, send);
    expect(sent.map(([url]) => url)).toEqual([`https://api.push.apple.com/3/device/${device(1).token}`, `https://api.sandbox.push.apple.com/3/device/${device(2).token}`]);
    const [[, init]] = sent as [[string, RequestInit]];
    const { authorization, ...headers } = headersOf(init);
    expect(headers).toEqual({
      "apns-topic": "ai.dxnd.ircX",
      "apns-push-type": "alert",
      "apns-priority": "10",
      "apns-expiration": String(Date.parse("2026-11-19T12:00:00Z") / 1000 + 28 * 24 * 60 * 60),
      "apns-collapse-id": "0b7d4d4e-5f3c-4b8e-9e1f-2a6c1d0e9f11",
      "content-type": "application/json",
    });
    expect(init.method).toBe("POST");
    const { claims, signed } = await read(authorization!.replace(/^bearer /, ""));
    expect({ claims, signed }).toEqual({ claims: { iss: "TESTTEAM12", iat: Date.parse("2026-11-19T12:00:00Z") / 1000 }, signed: true });
    expect(JSON.parse(init.body as string)).toEqual(JSON.parse(apnsBody(PAYLOAD, messagePush().about, "https://irc.example.com")));
    vi.useRealTimers();
  });

  it("has APNs keep an invitation's push as long as the invitation says, a minute", async () => {
    const { send, sent } = apnsStandIn();
    const invitation: InvitationPush = { payload: PAYLOAD, about: { roomId: "designers" }, deliveries: [], devices: [device(1)], ttl: INVITATION_TTL_SECONDS };
    const before = Math.floor(Date.now() / 1000);
    await sendDevicePushes(suite, [invitation], always, send);
    const expiration = Number(headersOf(sent[0]![1])["apns-expiration"]);
    expect(expiration - before).toBeGreaterThanOrEqual(INVITATION_TTL_SECONDS);
    expect(expiration - before).toBeLessThanOrEqual(INVITATION_TTL_SECONDS + 1);
    expect(headersOf(sent[0]![1])["apns-collapse-id"]).toBeUndefined();
  });

  it("answers the devices to forget: those APNs says are unregistered, or whose tokens are bad or for another app", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const answers: Record<string, Response> = {
      [device(1).token]: Response.json({ reason: "Unregistered", timestamp: 1 }, { status: 410 }),
      [device(2).token]: Response.json({ reason: "BadDeviceToken" }, { status: 400 }),
      [device(3).token]: Response.json({ reason: "DeviceTokenNotForTopic" }, { status: 400 }),
      [device(4).token]: Response.json({ reason: "PayloadTooLarge" }, { status: 413 }),
      [device(5).token]: Response.json({ reason: "TooManyRequests" }, { status: 429 }),
      [device(6).token]: new Response("down", { status: 503, statusText: "Service Unavailable" }),
      [device(7).token]: Response.json({ reason: "BadTopic" }, { status: 400 }),
    };
    const { send } = apnsStandIn((url) => answers[url.split("/").at(-1)!]!);
    const gone = await sendDevicePushes(suite, [messagePush(...[1, 2, 3, 4, 5, 6, 7].map((id) => device(id)))], always, send);
    expect(gone.sort()).toEqual([1, 2, 3]);
  });

  it("logs any other refusal with APNs's reason, and tries nothing again", async () => {
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const { send, sent } = apnsStandIn(() => Response.json({ reason: "TooManyRequests" }, { status: 429 }));
    expect(await sendDevicePushes(suite, [messagePush(device(1))], always, send)).toEqual([]);
    expect(sent).toHaveLength(1);
    expect(errors).toHaveBeenCalledWith("Error in APNs delivery: TooManyRequests host: api.push.apple.com, status: 429");
  });

  it("sends a push once more with a new provider token when APNs says its token expired, and only once", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const expired = () => Response.json({ reason: "ExpiredProviderToken" }, { status: 403 });
    const { send, sent } = apnsStandIn((_, n) => (n === 1 ? expired() : new Response(null, { status: 200 })));
    await sendDevicePushes(suite, [messagePush(device(1))], always, send);
    expect(sent).toHaveLength(2);
    expect(headersOf(sent[1]![1]).authorization).not.toBe(headersOf(sent[0]![1]).authorization);

    const again = apnsStandIn(expired);
    expect(await sendDevicePushes(suite, [messagePush(device(1))], always, again.send)).toEqual([]);
    expect(again.sent).toHaveLength(2);
  });

  it("asks whether each device may still have its push as its turn comes, sending none it's told no or can't be told about", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const { send, sent } = apnsStandIn();
    const pushable = async (id: number) => {
      if (id === 3) throw new Error("Workspace unreachable");
      return id === 1;
    };
    await sendDevicePushes(suite, [messagePush(device(1), device(2), device(3))], pushable, send);
    expect(sent.map(([url]) => url)).toEqual([`https://api.push.apple.com/3/device/${device(1).token}`]);
  });

  it("sends nothing while APNs push is off", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const { send, sent } = apnsStandIn();
    expect(await sendDevicePushes({ ...suite, APNS_KEY_ID: "" }, [messagePush(device(1))], always, send)).toEqual([]);
    expect(sent).toEqual([]);
    await expect(sendTestDevicePush({ ...suite, APNS_KEY_ID: "" }, PAYLOAD, device(1), send)).rejects.toThrow(`APNs push is off: ${APNS_SETTINGS_MISSING}`);
  });

  it("throws APNs's reason for a test push it refuses", async () => {
    const { send } = apnsStandIn(() => Response.json({ reason: "BadDeviceToken" }, { status: 400 }));
    await expect(sendTestDevicePush(suite, PAYLOAD, device(1), send)).rejects.toThrow("BadDeviceToken host: api.push.apple.com, status: 400");
  });
});

// An Ember without the apps' APNs key, which pushes through one that has it: the suite's, as the relay.

const RELAY_KEY = "5".repeat(64);
const ORIGIN = "https://irc.example.com";
/** The suite's Ember, relaying for the Ember at `ORIGIN`. */
const relay = { ...suite, APNS_RELAY_KEYS: JSON.stringify({ [ORIGIN]: RELAY_KEY, "https://other.example.com": "6".repeat(64) }) } as Env;
/** That Ember: no APNs key of its own, and the relay's address and its key. */
const relayed = (key = RELAY_KEY) =>
  ({ ...suite, APNS_KEY_ID: "", APNS_TEAM_ID: "", APNS_PRIVATE_KEY: "", APNS_TOPIC: "", APNS_RELAY_URL: "https://relay.example.com/", APNS_RELAY_KEY: key }) as Env;

/** Stands in for the network between an Ember and its relay, which sends to `apnsSend`, and keeps what the relay was sent. */
function relayStandIn(apnsSend: typeof fetch, relaying: Env = relay) {
  const send = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => relayPush(new Request(String(input), init), relaying, apnsSend));
  return { send: send as unknown as typeof fetch, sent: send.mock.calls as unknown as Array<[string, RequestInit]> };
}

describe("Pushing through a relay", () => {
  it("is on with the relay's address and a key, for an Ember with no APNs settings of its own, which come first when it has any", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.spyOn(console, "error").mockImplementation(() => {});
    expect(await apns(relayed())).toEqual({ on: true, relay: { url: "https://relay.example.com", key: RELAY_KEY } });
    expect(await apns({ ...relayed(), APNS_RELAY_KEY: " " })).toEqual({ on: false, reason: APNS_RELAY_SETTINGS_MISSING });
    expect(await apns({ ...relayed(), APNS_RELAY_URL: "http://relay.example.com" })).toEqual({ on: false, reason: INVALID_APNS_RELAY_URL });
    expect(await apns({ ...relayed(), APNS_RELAY_URL: "relay.example.com" })).toEqual({ on: false, reason: INVALID_APNS_RELAY_URL });
    expect(await apns({ ...suite, APNS_RELAY_URL: "https://relay.example.com", APNS_RELAY_KEY: RELAY_KEY })).toHaveProperty("keys");
    expect(await apns({ ...relayed(), APNS_TOPIC: "ai.dxnd.ircX" })).toEqual({ on: false, reason: APNS_SETTINGS_MISSING });
  });

  it("hands each push to the relay with its key, which sends it to APNs as its own, signed with the relay's key for the relay's topic", async () => {
    vi.useFakeTimers({ now: new Date("2026-11-19T12:00:00Z"), toFake: ["Date"] });
    const apple = apnsStandIn();
    const { send, sent } = relayStandIn(apple.send);
    expect(await sendDevicePushes(relayed(), [messagePush(device(1), device(2, "development"))], always, send)).toEqual([]);
    const [[url, init]] = sent as [[string, RequestInit]];
    expect(url).toBe("https://relay.example.com/push-relay");
    expect(headersOf(init)).toEqual({ authorization: `Bearer ${RELAY_KEY}`, "content-type": "application/json" });
    expect(JSON.parse(init.body as string)).toEqual({
      token: device(1).token,
      environment: "production",
      title: PAYLOAD.title,
      body: PAYLOAD.body,
      data: { origin: ORIGIN, path: PAYLOAD.path, ...messagePush().about },
      expiration: Date.parse("2026-11-19T12:00:00Z") / 1000 + 28 * 24 * 60 * 60,
    });
    expect(apple.sent.map(([to]) => to)).toEqual([`https://api.push.apple.com/3/device/${device(1).token}`, `https://api.sandbox.push.apple.com/3/device/${device(2).token}`]);
    const [[, pushed]] = apple.sent as [[string, RequestInit]];
    const { authorization, ...headers } = headersOf(pushed);
    expect(headers).toEqual({
      "apns-topic": "ai.dxnd.ircX",
      "apns-push-type": "alert",
      "apns-priority": "10",
      "apns-expiration": String(Date.parse("2026-11-19T12:00:00Z") / 1000 + 28 * 24 * 60 * 60),
      "apns-collapse-id": messagePush().about!.messageId,
      "content-type": "application/json",
    });
    expect((await read(authorization!.replace(/^bearer /, ""))).signed).toBe(true);
    expect(JSON.parse(pushed.body as string)).toEqual(JSON.parse(apnsBody(PAYLOAD, messagePush().about, ORIGIN)));
    vi.useRealTimers();
  });

  it("has APNs keep a relayed push no longer than the relay keeps its own, and an invitation's a minute", async () => {
    vi.useFakeTimers({ now: new Date("2026-11-19T12:00:00Z"), toFake: ["Date"] });
    const now = Date.parse("2026-11-19T12:00:00Z") / 1000;
    const apple = apnsStandIn();
    const invitation: InvitationPush = { ...messagePush(device(1)), ttl: INVITATION_TTL_SECONDS };
    await sendDevicePushes(relayed(), [invitation], always, relayStandIn(apple.send).send);
    const body = { token: device(1).token, environment: "production", title: "Designers", body: "Hi", data: { origin: ORIGIN, path: "/" }, expiration: now + 10 * 365 * 24 * 60 * 60 };
    const answer = await relayPush(new Request("https://relay.example.com/push-relay", { method: "POST", headers: { Authorization: `Bearer ${RELAY_KEY}` }, body: JSON.stringify(body) }), relay, apple.send);
    expect(answer.status).toBe(200);
    expect(apple.sent.map(([, init]) => headersOf(init)["apns-expiration"])).toEqual([String(now + INVITATION_TTL_SECONDS), String(now + 28 * 24 * 60 * 60)]);
    vi.useRealTimers();
  });

  it("forgets the devices the relay says APNs says are gone, and logs APNs's reason for any other it refuses", async () => {
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const answers: Record<string, () => Response> = {
      [device(1).token]: () => Response.json({ reason: "Unregistered", timestamp: 1 }, { status: 410 }),
      [device(2).token]: () => Response.json({ reason: "BadDeviceToken" }, { status: 400 }),
      [device(3).token]: () => Response.json({ reason: "TooManyRequests" }, { status: 429 }),
    };
    const apple = apnsStandIn((url) => answers[url.split("/").at(-1)!]!());
    const gone = await sendDevicePushes(relayed(), [messagePush(device(1), device(2), device(3))], always, relayStandIn(apple.send).send);
    expect(gone.sort()).toEqual([1, 2]);
    expect(errors).toHaveBeenCalledWith("Error in APNs delivery: TooManyRequests host: api.push.apple.com, status: 429 relay: relay.example.com, status: 502");
    await expect(sendTestDevicePush(relayed(), PAYLOAD, device(2), relayStandIn(apple.send).send)).rejects.toThrow("BadDeviceToken host: api.push.apple.com, status: 400 relay: relay.example.com, status: 410");
  });

  it("sends nothing for a key that isn't the one given to the origin a push names, and forgets no device over it", async () => {
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const apple = apnsStandIn();
    const refused = `Error in APNs delivery: ${RELAY_KEY_REFUSED} relay: relay.example.com, status: 401`;
    // Another Ember's key, though the relay knows it, and a key it never gave.
    for (const key of ["6".repeat(64), "7".repeat(64)]) {
      expect(await sendDevicePushes(relayed(key), [messagePush(device(1))], always, relayStandIn(apple.send).send)).toEqual([]);
      expect(errors).toHaveBeenLastCalledWith(refused);
    }
    // An origin the relay gave no key, as a device that knows the Ember by another address names.
    const elsewhere = { ...device(1), origin: "https://elsewhere.example.com" };
    expect(await sendDevicePushes(relayed(), [messagePush(elsewhere)], always, relayStandIn(apple.send).send)).toEqual([]);
    expect(errors).toHaveBeenLastCalledWith(refused);
    expect(apple.sent).toEqual([]);
  });

  it("relays nothing without keys to relay for, or without an APNs key of its own, and refuses what doesn't parse", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.spyOn(console, "error").mockImplementation(() => {});
    const apple = apnsStandIn();
    const body = { token: device(1).token, environment: "production", title: "Designers", body: "Hi", data: { origin: ORIGIN, path: "/rooms/designers" }, expiration: 1 };
    const post = (relaying: Env, sent: unknown = body) =>
      relayPush(new Request("https://relay.example.com/push-relay", { method: "POST", headers: { Authorization: `Bearer ${RELAY_KEY}` }, body: JSON.stringify(sent) }), relaying, apple.send);
    const answered = async (response: Response) => [response.status, await response.json()];
    expect(await answered(await post(suite))).toEqual([404, { reason: RELAY_OFF }]);
    expect(await answered(await post({ ...relay, APNS_RELAY_KEYS: "[]" }))).toEqual([404, { reason: RELAY_OFF }]);
    expect(await answered(await post({ ...relay, APNS_RELAY_KEYS: "{" }))).toEqual([404, { reason: RELAY_OFF }]);
    // A key shorter than a token, and an origin the apps wouldn't write, which no push would name.
    for (const keys of [{ [ORIGIN]: "short" }, { [ORIGIN]: RELAY_KEY, "https://Chat.example.com": RELAY_KEY }, { [ORIGIN]: RELAY_KEY, "https://chat.example.com/": RELAY_KEY }]) {
      expect(await answered(await post({ ...relay, APNS_RELAY_KEYS: JSON.stringify(keys) }))).toEqual([404, { reason: RELAY_OFF }]);
    }
    expect(await answered(await post({ ...relay, APNS_KEY_ID: "" }))).toEqual([404, { reason: RELAY_OFF }]);
    // An Ember that pushes through a relay itself relays for nobody.
    expect(await answered(await post({ ...relayed(), APNS_RELAY_KEYS: relay.APNS_RELAY_KEYS }))).toEqual([404, { reason: RELAY_OFF }]);
    for (const wrong of [null, { ...body, token: "abc" }, { ...body, environment: "staging" }, { ...body, title: 1 }, { ...body, data: { ...body.data, origin: "irc.example.com" } }, { ...body, data: { ...body.data, path: "rooms" } }, { ...body, data: { ...body.data, messageId: "m1" } }, { ...body, expiration: 1.5 }]) {
      expect((await post(relay, wrong)).status).toBe(422);
    }
    expect(apple.sent).toEqual([]);
    expect((await post(relay)).status).toBe(200);
  });

  it("answers at its own address, outside the API, a request that comes from no page and carries no session", async () => {
    const response = await exports.default.fetch(`${origin}/push-relay`, { method: "POST", headers: { Authorization: `Bearer ${RELAY_KEY}` }, body: "{}" });
    expect([response.status, await response.json()]).toEqual([404, { reason: RELAY_OFF }]);
  });
});
