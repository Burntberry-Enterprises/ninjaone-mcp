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
import { chmod, mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import {
  getClient,
  getCredentials,
  setUserTokenProvider,
  type UserTokenProvider,
} from "./client.js";

const AUTHORIZE_PATH = "/ws/oauth/authorize";
const TOKEN_PATH = "/ws/oauth/token";
const EXPIRY_SKEW_MS = 60_000;
const RERUN = "Run `npm run auth` in the ninjaone-mcp checkout to log in again.";

type Env = Record<string, string | undefined>;

export function isUserAuthRequested(env: Env = process.env): boolean {
  return env.NINJAONE_AUTH?.trim().toLowerCase() === "user";
}

export function tokenStorePath(env: Env = process.env): string {
  return env.NINJAONE_TOKEN_STORE?.trim() || join(homedir(), ".config", "ninjaone-mcp", "token.json");
}

export interface StoredTokens {
  access_token: string;
  refresh_token: string;
  /** Epoch milliseconds. */
  expires_at: number;
}

export interface UserAuthConfig {
  clientId: string;
  clientSecret: string;
  baseUrl: string;
  storePath: string;
}

/** Atomic (temp + rename), 0600 in a directory created 0700. chmod on the
 * file, because writeFile's mode is ignored when the temp file already exists. */
export async function writeTokenStore(path: string, tokens: StoredTokens): Promise<void> {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const tmp = `${path}.${process.pid}.tmp`;
  await writeFile(tmp, JSON.stringify(tokens), { mode: 0o600 });
  await chmod(tmp, 0o600);
  await rename(tmp, path);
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
  cfg: UserAuthConfig,
  grant: Record<string, string>
): Promise<StoredTokens> {
  const response = await fetch(`${cfg.baseUrl}${TOKEN_PATH}`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      ...grant,
      client_id: cfg.clientId,
      client_secret: cfg.clientSecret,
    }).toString(),
  });
  if (!response.ok) {
    const code = await response
      .json()
      .then((body) => (body as { error?: unknown } | null)?.error)
      .catch(() => undefined);
    // NinjaOne answers 400 invalid_token for a dead refresh token.
    if (response.status < 500 && (code === "invalid_grant" || code === "invalid_token")) {
      throw new Error(`NinjaOne rejected the technician login (${code}). ${RERUN}`);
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
  const tokens = await requestTokens(cfg, {
    grant_type: "authorization_code",
    code: input.code,
    code_verifier: input.verifier,
    redirect_uri: input.redirectUri,
  });
  await writeTokenStore(cfg.storePath, tokens);
}

export function createUserTokenProvider(cfg: UserAuthConfig): UserTokenProvider {
  let cached: StoredTokens | undefined;
  let pending: Promise<string> | undefined;
  const fresh = (t: StoredTokens) => t.expires_at > Date.now() + EXPIRY_SKEW_MS;

  // The store is re-read on every miss: another process, or a new
  // `npm run auth`, may have rotated it since this one last looked.
  const load = async (force: boolean): Promise<string> => {
    let tokens = await readTokenStore(cfg.storePath);
    if (force || !fresh(tokens)) {
      tokens = await requestTokens(cfg, {
        grant_type: "refresh_token",
        refresh_token: tokens.refresh_token,
      });
      // Persist before use: the old refresh token is already burned.
      await writeTokenStore(cfg.storePath, tokens);
    }
    cached = tokens;
    return tokens.access_token;
  };
  const single = (force: boolean): Promise<string> =>
    (pending ??= load(force).finally(() => {
      pending = undefined;
    }));

  return {
    getToken: async () => (cached && fresh(cached) ? cached.access_token : single(false)),
    refreshToken: async () => {
      cached = undefined;
      return single(true);
    },
  };
}

/** stdio startup only. Throws rather than leave the server on the app token. */
export async function enableUserAuth(): Promise<void> {
  const creds = getCredentials();
  if (!creds) {
    throw new Error(
      "NINJAONE_AUTH=user requires NINJAONE_CLIENT_ID and NINJAONE_CLIENT_SECRET."
    );
  }
  setUserTokenProvider(
    createUserTokenProvider({
      clientId: creds.clientId,
      clientSecret: creds.clientSecret,
      baseUrl: creds.baseUrl,
      storePath: tokenStorePath(),
    })
  );
  // Builds the client now, so an SDK without the expected internals stops startup.
  await getClient();
}
