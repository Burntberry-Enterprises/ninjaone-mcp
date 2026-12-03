/**
 * The one-time `npm run auth` consent flow: loopback listener, state check,
 * PKCE, code exchange. `fetch` is stubbed; the callback is a real HTTP request.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { createHash } from "node:crypto";
import http from "node:http";
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { login } from "../auth.js";

let dir: string;
let storePath: string;
let fetchMock: ReturnType<typeof vi.fn>;

const get = (url: string) =>
  new Promise<number>((resolve, reject) => {
    http.get(url, (res) => {
      res.resume();
      res.on("end", () => resolve(res.statusCode ?? 0));
    }).on("error", reject);
  });

function start() {
  let onUrl: (url: URL) => void = () => {};
  const printed = new Promise<URL>((resolve) => (onUrl = resolve));
  const lines: string[] = [];
  const done = login({
    clientId: "cid",
    clientSecret: "csecret",
    baseUrl: "https://app.ninjarmm.com",
    storePath,
    scope: "monitoring management offline_access",
    port: 0,
    print: (line) => {
      lines.push(line);
      const match = /https:\/\/\S+/.exec(line);
      if (match) onUrl(new URL(match[0]));
    },
  });
  done.catch(() => {});
  return { printed, done, lines };
}

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "ninjaone-mcp-auth-"));
  storePath = join(dir, "token.json");
  fetchMock = vi.fn(async () =>
    new Response(JSON.stringify({ access_token: "acc-1", refresh_token: "ref-1", expires_in: 3600 }))
  );
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(async () => {
  vi.unstubAllGlobals();
  await rm(dir, { recursive: true, force: true });
});

describe("npm run auth", () => {
  it("prints the authorize URL, accepts the callback, exchanges with the PKCE verifier and writes the store", async () => {
    const { printed, done, lines } = start();
    const url = await printed;
    const redirect = new URL(url.searchParams.get("redirect_uri")!);

    expect(url.pathname).toBe("/ws/oauth/authorize");
    expect(redirect.hostname).toBe("127.0.0.1");
    expect(redirect.pathname).toBe("/callback");
    expect(url.searchParams.get("scope")).toBe("monitoring management offline_access");
    expect(url.searchParams.get("state")!.length).toBeGreaterThanOrEqual(16);

    const state = url.searchParams.get("state")!;
    expect(await get(`${redirect.href}?code=the-code&state=${state}`)).toBe(200);
    await done;

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [tokenUrl, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const form = new URLSearchParams(String(init.body));
    expect(tokenUrl).toBe("https://app.ninjarmm.com/ws/oauth/token");
    expect(form.get("grant_type")).toBe("authorization_code");
    expect(form.get("code")).toBe("the-code");
    expect(form.get("redirect_uri")).toBe(redirect.href);
    expect(createHash("sha256").update(form.get("code_verifier")!).digest("base64url")).toBe(
      url.searchParams.get("code_challenge")
    );

    expect(JSON.parse(await readFile(storePath, "utf8"))).toMatchObject({
      refresh_token: "ref-1",
      client_id: "cid",
      client_secret: "csecret",
    });
    expect((await stat(storePath)).mode & 0o777).toBe(0o600);
    expect(lines.join("\n")).not.toMatch(/acc-1|ref-1|csecret|the-code/);
  });

  it("answers 400 to a callback with the wrong state or path and keeps waiting", async () => {
    const { printed, done } = start();
    const url = await printed;
    const redirect = url.searchParams.get("redirect_uri")!;
    const state = url.searchParams.get("state")!;

    expect(await get(`${redirect}?code=evil&state=not-${state}`)).toBe(400);
    expect(await get(`${redirect}?code=evil`)).toBe(400);
    expect(await get(`${redirect.replace("/callback", "/other")}?code=evil&state=${state}`)).toBe(400);
    expect(fetchMock).not.toHaveBeenCalled();

    expect(await get(`${redirect}?code=good&state=${state}`)).toBe(200);
    await done;
    const form = new URLSearchParams(String((fetchMock.mock.calls[0] as [string, RequestInit])[1].body));
    expect(form.get("code")).toBe("good");
  });

  it("fails without exchanging or writing when consent is refused", async () => {
    const { printed, done } = start();
    const url = await printed;
    const state = url.searchParams.get("state")!;
    await get(`${url.searchParams.get("redirect_uri")}?error=access_denied&state=${state}`);

    await expect(done).rejects.toThrow(/refused/);
    expect(fetchMock).not.toHaveBeenCalled();
    await expect(stat(storePath)).rejects.toThrow();
  });

  it("binds loopback only", async () => {
    const { printed, done } = start();
    const url = await printed;
    const redirect = new URL(url.searchParams.get("redirect_uri")!);
    const state = url.searchParams.get("state")!;
    // The same port on a non-loopback local address must not answer.
    const { networkInterfaces } = await import("node:os");
    const external = Object.values(networkInterfaces())
      .flat()
      .find((i) => i && i.family === "IPv4" && !i.internal)?.address;
    if (external) {
      await expect(get(`http://${external}:${redirect.port}/callback?state=${state}`)).rejects.toThrow();
    }
    await get(`${redirect.href}?error=x&state=${state}`);
    await expect(done).rejects.toThrow();
  });
});
