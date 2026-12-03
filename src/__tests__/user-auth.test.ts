/**
 * Technician (user-context) login mode: token store, refresh with rotation,
 * and the seam into the real SDK client. `fetch` is stubbed; the SDK is real.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { chmod, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  authorizeUrl,
  createUserTokenProvider,
  enableUserAuth,
  exchangeCode,
  isUserAuthRequested,
  tokenStorePath,
  writeTokenStore,
} from "../utils/user-auth.js";
import {
  clearClient,
  createClientDirect,
  getClient,
  getCredentials,
  runWithCredentials,
  setUserTokenProvider,
} from "../utils/client.js";
import { startHttpTransport } from "../index.js";

const BASE = "https://app.ninjarmm.com";
const originalEnv = process.env;
let dir: string;
let storePath: string;
let fetchMock: ReturnType<typeof vi.fn>;

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

const cfg = () => ({ clientId: "cid", clientSecret: "csecret", baseUrl: BASE, storePath });

const store = (access: string, refresh: string, expiresInMs: number) =>
  writeTokenStore(storePath, {
    access_token: access,
    refresh_token: refresh,
    expires_at: Date.now() + expiresInMs,
  });

const readStore = async () => JSON.parse(await readFile(storePath, "utf8"));

/** Calls made to the OAuth token endpoint, as [url, form] pairs. */
const tokenCalls = () =>
  fetchMock.mock.calls
    .filter(([url]) => String(url).includes("/oauth/token"))
    .map(([url, init]) => ({
      url: String(url),
      form: new URLSearchParams(String((init as RequestInit).body)),
    }));

const bearerOf = (call: unknown[]) =>
  ((call[1] as RequestInit).headers as Record<string, string>)["Authorization"];

beforeEach(async () => {
  process.env = { ...originalEnv, LOG_LEVEL: "debug" };
  dir = await mkdtemp(join(tmpdir(), "ninjaone-mcp-"));
  storePath = join(dir, "cfg", "token.json");
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
  clearClient();
  setUserTokenProvider(null);
});

afterEach(async () => {
  process.env = originalEnv;
  vi.unstubAllGlobals();
  setUserTokenProvider(null);
  await chmod(join(dir, "cfg"), 0o700).catch(() => {});
  await rm(dir, { recursive: true, force: true });
});

describe("mode selection", () => {
  it("is off unless NINJAONE_AUTH=user", () => {
    expect(isUserAuthRequested({})).toBe(false);
    expect(isUserAuthRequested({ NINJAONE_AUTH: "" })).toBe(false);
    expect(isUserAuthRequested({ NINJAONE_AUTH: "client" })).toBe(false);
    expect(isUserAuthRequested({ NINJAONE_AUTH: " User " })).toBe(true);
  });

  it("defaults the store under ~/.config and honours NINJAONE_TOKEN_STORE", () => {
    expect(tokenStorePath({})).toMatch(/\/\.config\/ninjaone-mcp\/token\.json$/);
    expect(tokenStorePath({ NINJAONE_TOKEN_STORE: "/x/t.json" })).toBe("/x/t.json");
  });
});

describe("token store", () => {
  it("creates the file 0600 in a 0700 directory under a permissive umask", async () => {
    const previous = process.umask(0);
    try {
      await store("a", "r", 1000);
    } finally {
      process.umask(previous);
    }
    expect((await stat(storePath)).mode & 0o777).toBe(0o600);
    expect((await stat(join(dir, "cfg"))).mode & 0o777).toBe(0o700);
  });

  it("lands 0600 even over a stale wider temp file, and leaves no temp behind", async () => {
    await store("a", "r", 1000);
    await writeFile(`${storePath}.${process.pid}.tmp`, "stale", { mode: 0o644 });
    await chmod(`${storePath}.${process.pid}.tmp`, 0o644);
    await store("a2", "r2", 1000);
    expect((await stat(storePath)).mode & 0o777).toBe(0o600);
    expect((await readStore()).refresh_token).toBe("r2");
    await expect(stat(`${storePath}.${process.pid}.tmp`)).rejects.toThrow();
  });
});

describe("authorization-code exchange", () => {
  it("builds the authorize URL with PKCE S256 and state", () => {
    const url = new URL(
      authorizeUrl(BASE, {
        clientId: "cid",
        redirectUri: "http://127.0.0.1:8765/callback",
        scope: "monitoring management offline_access",
        challenge: "chal",
        state: "st",
      })
    );
    expect(url.origin + url.pathname).toBe(`${BASE}/ws/oauth/authorize`);
    expect(Object.fromEntries(url.searchParams)).toEqual({
      response_type: "code",
      client_id: "cid",
      redirect_uri: "http://127.0.0.1:8765/callback",
      scope: "monitoring management offline_access",
      code_challenge: "chal",
      code_challenge_method: "S256",
      state: "st",
    });
  });

  it("exchanges the code at /ws/oauth/token and writes the store", async () => {
    fetchMock.mockResolvedValue(
      json(200, { access_token: "acc-1", refresh_token: "ref-1", expires_in: 3600 })
    );
    await exchangeCode(cfg(), {
      code: "the-code",
      verifier: "the-verifier",
      redirectUri: "http://127.0.0.1:8765/callback",
    });

    const [call] = tokenCalls();
    expect(call.url).toBe(`${BASE}/ws/oauth/token`);
    expect(Object.fromEntries(call.form)).toEqual({
      grant_type: "authorization_code",
      client_id: "cid",
      client_secret: "csecret",
      code: "the-code",
      code_verifier: "the-verifier",
      redirect_uri: "http://127.0.0.1:8765/callback",
    });
    const saved = await readStore();
    expect(saved.access_token).toBe("acc-1");
    expect(saved.refresh_token).toBe("ref-1");
    expect(saved.expires_at).toBeGreaterThan(Date.now() + 3500_000);
    expect(saved.expires_at).toBeLessThanOrEqual(Date.now() + 3600_000);
  });

  it("writes nothing when the response carries no refresh token", async () => {
    fetchMock.mockResolvedValue(json(200, { access_token: "acc-1", expires_in: 3600 }));
    await expect(
      exchangeCode(cfg(), { code: "c", verifier: "v", redirectUri: "http://127.0.0.1:1/callback" })
    ).rejects.toThrow(/malformed/);
    await expect(stat(storePath)).rejects.toThrow();
  });
});

describe("runtime token provider", () => {
  it("serves a fresh stored access token without calling NinjaOne", async () => {
    await store("acc-fresh", "ref-1", 3600_000);
    expect(await createUserTokenProvider(cfg()).getToken()).toBe("acc-fresh");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("refreshes a token inside the 60 s expiry skew, sending the stored refresh token", async () => {
    await store("acc-old", "ref-1", 30_000);
    fetchMock.mockResolvedValue(
      json(200, { access_token: "acc-2", refresh_token: "ref-2", expires_in: 3600 })
    );
    expect(await createUserTokenProvider(cfg()).getToken()).toBe("acc-2");

    const [call] = tokenCalls();
    expect(call.url).toBe(`${BASE}/ws/oauth/token`);
    expect(Object.fromEntries(call.form)).toEqual({
      grant_type: "refresh_token",
      client_id: "cid",
      client_secret: "csecret",
      refresh_token: "ref-1",
    });
    expect(await readStore()).toMatchObject({ access_token: "acc-2", refresh_token: "ref-2" });
  });

  it("does not hand out the new access token when the rotation cannot be persisted", async () => {
    await store("acc-old", "ref-1", 0);
    await chmod(join(dir, "cfg"), 0o500);
    fetchMock.mockResolvedValue(
      json(200, { access_token: "acc-2", refresh_token: "ref-2", expires_in: 3600 })
    );
    await expect(createUserTokenProvider(cfg()).getToken()).rejects.toThrow(/EACCES|EPERM/);
  });

  it("makes one refresh for concurrent callers", async () => {
    await store("acc-old", "ref-1", 0);
    fetchMock.mockImplementation(
      () =>
        new Promise((resolve) =>
          setTimeout(
            () =>
              resolve(json(200, { access_token: "acc-2", refresh_token: "ref-2", expires_in: 3600 })),
            20
          )
        )
    );
    const provider = createUserTokenProvider(cfg());
    const tokens = await Promise.all([
      provider.getToken(),
      provider.getToken(),
      provider.refreshToken(),
      provider.getToken(),
    ]);
    expect(tokens).toEqual(["acc-2", "acc-2", "acc-2", "acc-2"]);
    expect(tokenCalls()).toHaveLength(1);
    // And the cached token is reused afterwards.
    expect(await provider.getToken()).toBe("acc-2");
    expect(tokenCalls()).toHaveLength(1);
  });

  it.each(["invalid_token", "invalid_grant"])(
    "fails closed on a rejected refresh (%s) and tells the operator to rerun auth",
    async (code) => {
      await store("acc-old", "ref-dead", 0);
      fetchMock.mockImplementation(async () => json(400, { error: code, secret: "leak-me" }));
      const provider = createUserTokenProvider(cfg());

      const error = await provider.getToken().catch((e: Error) => e);
      expect(error).toBeInstanceOf(Error);
      expect((error as Error).message).toMatch(/npm run auth/);
      expect((error as Error).message).not.toMatch(/ref-dead|acc-old|leak-me|csecret/);
      expect(await readStore()).toMatchObject({ access_token: "acc-old", refresh_token: "ref-dead" });

      // Not latched: after a new login lands in the store the same provider recovers.
      await store("acc-new", "ref-new", 3600_000);
      expect(await provider.getToken()).toBe("acc-new");
    }
  );

  it("reports a 5xx as a failure without advising a new login", async () => {
    await store("acc-old", "ref-1", 0);
    fetchMock.mockResolvedValue(json(503, { error: "invalid_token" }));
    const error = await createUserTokenProvider(cfg())
      .getToken()
      .catch((e: Error) => e);
    expect((error as Error).message).toMatch(/HTTP 503/);
    expect((error as Error).message).not.toMatch(/npm run auth/);
  });

  it("rejects a refresh response without a rotated refresh token and keeps the store", async () => {
    await store("acc-old", "ref-1", 0);
    fetchMock.mockResolvedValue(json(200, { access_token: "acc-2", expires_in: 3600 }));
    await expect(createUserTokenProvider(cfg()).getToken()).rejects.toThrow(/malformed/);
    expect((await readStore()).refresh_token).toBe("ref-1");
  });

  it("fails closed with the auth command when there is no store", async () => {
    await expect(createUserTokenProvider(cfg()).getToken()).rejects.toThrow(/npm run auth/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("fails closed on a store that is not a token record", async () => {
    await store("a", "r", 1000);
    await writeFile(storePath, JSON.stringify({ access_token: "a" }));
    await expect(createUserTokenProvider(cfg()).getToken()).rejects.toThrow(/npm run auth/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("never logs a token value", async () => {
    const logged: string[] = [];
    for (const method of ["error", "log", "warn", "info", "debug"] as const) {
      vi.spyOn(console, method).mockImplementation((...args: unknown[]) => {
        logged.push(args.join(" "));
      });
    }
    await store("acc-old", "ref-1", 0);
    fetchMock.mockResolvedValueOnce(
      json(200, { access_token: "acc-2", refresh_token: "ref-2", expires_in: 0 })
    );
    fetchMock.mockResolvedValueOnce(json(400, { error: "invalid_token" }));
    const provider = createUserTokenProvider(cfg());
    await provider.getToken();
    await provider.getToken().catch(() => {});
    expect(tokenCalls()).toHaveLength(2);
    expect(logged.join("\n")).not.toMatch(/acc-old|acc-2|ref-1|ref-2|csecret/);
  });
});

describe("SDK seam (real @wyre-ai/node-ninjaone)", () => {
  const userEnv = () => {
    process.env.NINJAONE_AUTH = "user";
    process.env.NINJAONE_CLIENT_ID = "cid";
    process.env.NINJAONE_CLIENT_SECRET = "csecret";
    process.env.NINJAONE_TOKEN_STORE = storePath;
    delete process.env.NINJAONE_REGION;
    delete process.env.NINJAONE_SCOPES;
  };

  /** Token endpoint answers a rotation; every API path answers per `api`. */
  const route = (api: (bearer: string) => Response | Promise<Response>) =>
    fetchMock.mockImplementation(async (url: string, init: RequestInit) => {
      if (String(url).includes("/oauth/token")) {
        const form = new URLSearchParams(String(init.body));
        if (form.get("grant_type") === "client_credentials") {
          return json(200, { access_token: "app-token", token_type: "Bearer", expires_in: 3600 });
        }
        return json(200, { access_token: "acc-2", refresh_token: "ref-2", expires_in: 3600 });
      }
      return api(bearerOf([url, init]));
    });

  it("sends the technician token on API calls and never mints an app token", async () => {
    userEnv();
    await store("acc-user", "ref-1", 3600_000);
    route(() => json(200, []));
    await enableUserAuth();

    await (await getClient()).organizations.list({ pageSize: 1 });

    expect(tokenCalls()).toHaveLength(0);
    const apiCalls = fetchMock.mock.calls.filter(([url]) => String(url).includes("/v2/"));
    expect(apiCalls).toHaveLength(1);
    expect(bearerOf(apiCalls[0])).toBe("Bearer acc-user");
  });

  it("has the rotated refresh token on disk before the new access token is used", async () => {
    userEnv();
    await store("acc-old", "ref-1", 0);
    let onDiskAtUse: { refresh_token: string } | undefined;
    route(async (bearer) => {
      expect(bearer).toBe("Bearer acc-2");
      onDiskAtUse = await readStore();
      return json(200, []);
    });
    await enableUserAuth();

    await (await getClient()).organizations.list({ pageSize: 1 });

    expect(onDiskAtUse?.refresh_token).toBe("ref-2");
    expect(tokenCalls().map((c) => c.form.get("grant_type"))).toEqual(["refresh_token"]);
  });

  it("refreshes through the store on a 401 and retries with the new token", async () => {
    userEnv();
    await store("acc-revoked", "ref-1", 3600_000);
    const seen: string[] = [];
    route((bearer) => {
      seen.push(bearer);
      return bearer === "Bearer acc-2" ? json(200, []) : json(401, { error: "unauthorized" });
    });
    await enableUserAuth();

    await (await getClient()).organizations.list({ pageSize: 1 });

    expect(seen).toEqual(["Bearer acc-revoked", "Bearer acc-2"]);
    expect(tokenCalls().map((c) => c.form.get("grant_type"))).toEqual(["refresh_token"]);
  });

  it("uses the technician token for the one-off client scripts_run builds", async () => {
    userEnv();
    await store("acc-user", "ref-1", 3600_000);
    route(() => json(200, []));
    await enableUserAuth();

    const client = await createClientDirect({ ...getCredentials()!, scopes: ["control"] });
    await client.organizations.list({ pageSize: 1 });

    expect(tokenCalls()).toHaveLength(0);
    expect(bearerOf(fetchMock.mock.calls[0])).toBe("Bearer acc-user");
  });

  it("never serves the technician token to request-scoped (gateway/Worker) credentials", async () => {
    userEnv();
    await store("acc-user", "ref-1", 3600_000);
    route(() => json(200, []));
    await enableUserAuth();

    const scoped = { ...getCredentials()!, clientId: "tenant-id", clientSecret: "tenant-secret" };
    await runWithCredentials(scoped, async () => {
      await (await getClient()).organizations.list({ pageSize: 1 });
    });

    const [token] = tokenCalls();
    expect(token.form.get("grant_type")).toBe("client_credentials");
    expect(token.form.get("client_id")).toBe("tenant-id");
    const api = fetchMock.mock.calls.find(([url]) => String(url).includes("/v2/"))!;
    expect(bearerOf(api)).toBe("Bearer app-token");
  });

  it("requires the client id and secret in user mode", async () => {
    userEnv();
    delete process.env.NINJAONE_CLIENT_SECRET;
    await expect(enableUserAuth()).rejects.toThrow(/NINJAONE_CLIENT_SECRET/);
  });

  it("leaves the default mode on client credentials", async () => {
    userEnv();
    delete process.env.NINJAONE_AUTH;
    await store("acc-user", "ref-1", 3600_000);
    route(() => json(200, []));

    await (await getClient()).organizations.list({ pageSize: 1 });

    const [token] = tokenCalls();
    expect(token.url).toBe(`${BASE}/oauth/token`);
    expect(Object.fromEntries(token.form)).toEqual({
      grant_type: "client_credentials",
      client_id: "cid",
      client_secret: "csecret",
      scope: "monitoring management",
    });
    const api = fetchMock.mock.calls.find(([url]) => String(url).includes("/v2/"))!;
    expect(bearerOf(api)).toBe("Bearer app-token");
  });
});

describe("HTTP transport", () => {
  it("refuses to start with NINJAONE_AUTH=user, before listening or reading credentials", async () => {
    process.env.NINJAONE_AUTH = "user";
    process.env.CONDUIT_S2S_SECRET = "0123456789abcdef0123456789abcdef";
    process.env.AUTH_MODE = "env";
    process.env.MCP_HTTP_PORT = "0";
    await expect(startHttpTransport()).rejects.toThrow(/NINJAONE_AUTH=user.*stdio/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("refuses in gateway mode too", async () => {
    process.env.NINJAONE_AUTH = "user";
    process.env.CONDUIT_S2S_SECRET = "0123456789abcdef0123456789abcdef";
    process.env.AUTH_MODE = "gateway";
    process.env.MCP_HTTP_PORT = "0";
    await expect(startHttpTransport()).rejects.toThrow(/NINJAONE_AUTH=user.*stdio/);
  });
});
