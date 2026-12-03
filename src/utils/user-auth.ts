/**
 * Technician (user-context) login for stdio: NINJAONE_AUTH=user.
 *
 * NinjaOne refuses some writes (ticket create/comment) to a client-credentials
 * token with 403 `user_context_required`. This module holds an
 * authorization-code token instead: `npm run auth` writes the store, and the
 * provider here refreshes it. Refresh tokens rotate (each use returns a new
 * one and burns the old), so the store is the single source of truth and the
 * rotation is written before the new access token is handed out.
 *
 * Not imported by client.ts, so the Worker bundle never pulls in node:fs.
 */
import { chmod, mkdir, open, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import {
  getClient,
  getCredentials,
  setStoredAppCredentials,
  setUserTokenProvider,
  type UserTokenProvider,
} from "./client.js";

const AUTHORIZE_PATH = "/ws/oauth/authorize";
const TOKEN_PATH = "/ws/oauth/token";
const EXPIRY_SKEW_MS = 60_000;
const REQUEST_TIMEOUT_MS = 15_000;
// Longer than a holder can take (one request plus file writes), so a lock this
// old belongs to a process that died.
const LOCK_STALE_MS = 30_000;
const LOCK_POLL_MS = 50;
const RERUN = "Run `npm run auth` in the ninjaone-mcp checkout to log in again.";

type Env = Record<string, string | undefined>;

/** Throws on any value other than unset/blank or `user`, so a typo cannot
 * quietly run on client credentials. */
export function isUserAuthRequested(env: Env = process.env): boolean {
  const value = env.NINJAONE_AUTH?.trim().toLowerCase();
  if (!value) return false;
  if (value !== "user") {
    throw new Error('NINJAONE_AUTH must be unset or "user"; refusing to start with another value.');
  }
  return true;
}

export function tokenStorePath(env: Env = process.env): string {
  return env.NINJAONE_TOKEN_STORE?.trim() || join(homedir(), ".config", "ninjaone-mcp", "token.json");
}

export interface StoredTokens {
  access_token: string;
  refresh_token: string;
  /** Epoch milliseconds. */
  expires_at: number;
  /** The API app, saved by `npm run auth` so the server needs no secret in its environment. */
  client_id?: string;
  client_secret?: string;
}

interface AppCredentials {
  clientId: string;
  clientSecret: string;
}

export interface UserAuthConfig extends AppCredentials {
  baseUrl: string;
  storePath: string;
}

class LoginRejected extends Error {}

/** Atomic (temp + rename), 0600 in a directory created 0700. chmod on the
 * file, because writeFile's mode is ignored when the temp file already exists. */
export async function writeTokenStore(path: string, tokens: StoredTokens): Promise<void> {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const tmp = `${path}.${process.pid}.tmp`;
  await writeFile(tmp, JSON.stringify(tokens), { mode: 0o600 });
  await chmod(tmp, 0o600);
  await rename(tmp, path);
}

/** Cross-process mutex for refreshes: several stdio servers share one store,
 * and a refresh token can be spent once. */
async function withStoreLock<T>(storePath: string, fn: () => Promise<T>): Promise<T> {
  const lock = `${storePath}.lock`;
  for (;;) {
    try {
      await (await open(lock, "wx", 0o600)).close();
      break;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT") {
        await readTokenStore(storePath); // no store directory: say so
      }
      if (code !== "EEXIST") {
        throw error;
      }
      const age = Date.now() - (await stat(lock).then((s) => s.mtimeMs, () => Date.now()));
      if (age > LOCK_STALE_MS) {
        await rm(lock, { force: true });
      } else {
        await new Promise((resolve) => setTimeout(resolve, LOCK_POLL_MS));
      }
    }
  }
  try {
    return await fn();
  } finally {
    await rm(lock, { force: true });
  }
}

async function readTokenStore(path: string): Promise<StoredTokens> {
  let parsed: Partial<StoredTokens> | null;
  try {
    parsed = JSON.parse(await readFile(path, "utf8")) as Partial<StoredTokens> | null;
  } catch {
    throw new Error(`No readable technician token store at ${path}. ${RERUN}`);
  }
  if (
    typeof parsed?.access_token !== "string" ||
    typeof parsed.refresh_token !== "string" ||
    parsed.refresh_token === "" ||
    typeof parsed.expires_at !== "number"
  ) {
    throw new Error(`The technician token store at ${path} is not a token record. ${RERUN}`);
  }
  return parsed as StoredTokens;
}

/** POST the token endpoint. Error messages carry the HTTP status and the OAuth
 * error code only -- never a request or response body. */
async function requestTokens(
  baseUrl: string,
  app: AppCredentials,
  grant: Record<string, string>
): Promise<StoredTokens> {
  const response = await fetch(`${baseUrl}${TOKEN_PATH}`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      ...grant,
      client_id: app.clientId,
      client_secret: app.clientSecret,
    }).toString(),
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  if (!response.ok) {
    const code = await response
      .json()
      .then((body) => (body as { error?: unknown } | null)?.error)
      .catch(() => undefined);
    // NinjaOne answers 400 invalid_token for a dead refresh token.
    if (response.status < 500 && (code === "invalid_grant" || code === "invalid_token")) {
      throw new LoginRejected(`NinjaOne rejected the technician login (${code}). ${RERUN}`);
    }
    throw new Error(`NinjaOne token request failed: HTTP ${response.status}`);
  }
  const data = (await response.json()) as Record<string, unknown> | null;
  if (
    typeof data?.access_token !== "string" ||
    data.access_token === "" ||
    typeof data.refresh_token !== "string" ||
    data.refresh_token === "" ||
    typeof data.expires_in !== "number"
  ) {
    throw new Error("NinjaOne token response was malformed (no access/refresh token or expiry).");
  }
  return {
    access_token: data.access_token,
    refresh_token: data.refresh_token,
    expires_at: Date.now() + data.expires_in * 1000,
  };
}

export function authorizeUrl(
  baseUrl: string,
  p: { clientId: string; redirectUri: string; scope: string; challenge: string; state: string }
): string {
  const query = new URLSearchParams({
    response_type: "code",
    client_id: p.clientId,
    redirect_uri: p.redirectUri,
    scope: p.scope,
    code_challenge: p.challenge,
    code_challenge_method: "S256",
    state: p.state,
  });
  return `${baseUrl}${AUTHORIZE_PATH}?${query.toString()}`;
}

export async function exchangeCode(
  cfg: UserAuthConfig,
  input: { code: string; verifier: string; redirectUri: string }
): Promise<void> {
  const tokens = await requestTokens(cfg.baseUrl, cfg, {
    grant_type: "authorization_code",
    code: input.code,
    code_verifier: input.verifier,
    redirect_uri: input.redirectUri,
  });
  // Under the lock, so a running server's refresh cannot land on top of the new login.
  await mkdir(dirname(cfg.storePath), { recursive: true, mode: 0o700 });
  await withStoreLock(cfg.storePath, () =>
    writeTokenStore(cfg.storePath, {
      ...tokens,
      client_id: cfg.clientId,
      client_secret: cfg.clientSecret,
    })
  );
}

/** `clientId`/`clientSecret` omitted means "use the pair saved in the store". */
export function createUserTokenProvider(
  cfg: Pick<UserAuthConfig, "baseUrl" | "storePath"> & Partial<AppCredentials>
): UserTokenProvider {
  let cached: StoredTokens | undefined;
  let pending: Promise<string> | undefined;
  const fresh = (t: StoredTokens) => t.expires_at > Date.now() + EXPIRY_SKEW_MS;

  const refresh = (stored: StoredTokens): Promise<StoredTokens> => {
    const clientId = cfg.clientId ?? stored.client_id;
    const clientSecret = cfg.clientSecret ?? stored.client_secret;
    if (!clientId || !clientSecret) {
      throw new Error(`The technician token store has no client id and secret. ${RERUN}`);
    }
    return requestTokens(
      cfg.baseUrl,
      { clientId, clientSecret },
      { grant_type: "refresh_token", refresh_token: stored.refresh_token }
    );
  };

  // `rejected` is the access token NinjaOne just answered 401 to, if any.
  // The store is re-read under the lock: another process, or a new
  // `npm run auth`, may already have rotated it.
  const load = (force: boolean, rejected: string | undefined): Promise<string> =>
    withStoreLock(cfg.storePath, async () => {
      const spent = (t: StoredTokens) =>
        !fresh(t) || (force && (rejected === undefined || t.access_token === rejected));
      let stored = await readTokenStore(cfg.storePath);
      if (spent(stored)) {
        let next: StoredTokens | undefined;
        try {
          next = await refresh(stored);
        } catch (error) {
          // A different refresh token on disk means another holder won the
          // race; follow it instead of asking for a new login.
          const current = error instanceof LoginRejected && (await readTokenStore(cfg.storePath));
          if (!current || current.refresh_token === stored.refresh_token) throw error;
          stored = current;
          next = spent(current) ? await refresh(current) : undefined;
        }
        if (next) {
          stored = { ...stored, ...next };
          // Persist before use: the old refresh token is already burned.
          await writeTokenStore(cfg.storePath, stored);
        }
      }
      cached = stored;
      return stored.access_token;
    });
  const single = (force: boolean, rejected?: string): Promise<string> =>
    (pending ??= load(force, rejected).finally(() => {
      pending = undefined;
    }));

  return {
    getToken: async () => (cached && fresh(cached) ? cached.access_token : single(false)),
    refreshToken: async () => {
      const rejected = cached?.access_token;
      cached = undefined;
      return single(true, rejected);
    },
  };
}

/** stdio startup only. Throws rather than leave the server on the app token.
 * The API app's id and secret come from the environment, else from the store. */
export async function enableUserAuth(): Promise<void> {
  const storePath = tokenStorePath();
  const clientId = process.env.NINJAONE_CLIENT_ID || undefined;
  const clientSecret = process.env.NINJAONE_CLIENT_SECRET || undefined;
  if (!clientId || !clientSecret) {
    const stored = await readTokenStore(storePath);
    const app = {
      clientId: clientId ?? stored.client_id,
      clientSecret: clientSecret ?? stored.client_secret,
    };
    if (!app.clientId || !app.clientSecret) {
      throw new Error(
        `NINJAONE_AUTH=user: no client id and secret in the environment or in ${storePath}. ${RERUN}`
      );
    }
    setStoredAppCredentials(app as AppCredentials);
  }
  const creds = getCredentials();
  if (!creds) {
    throw new Error("NINJAONE_AUTH=user: could not resolve credentials.");
  }
  setUserTokenProvider(
    createUserTokenProvider({ baseUrl: creds.baseUrl, storePath, clientId, clientSecret })
  );
  // Builds the client now, so an SDK without the expected internals stops startup.
  await getClient();
}
