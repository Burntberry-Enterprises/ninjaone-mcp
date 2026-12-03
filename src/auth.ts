#!/usr/bin/env node
/**
 * One-time technician login for NINJAONE_AUTH=user (`npm run auth`).
 *
 * Listens on 127.0.0.1, prints the NinjaOne authorize URL, exchanges the code
 * the browser brings back and writes the token store. NinjaOne rejects
 * http://localhost redirect URIs and accepts the IPv4 literal.
 */
import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { getCredentials } from "./utils/client.js";
import {
  authorizeUrl,
  exchangeCode,
  tokenStorePath,
  type UserAuthConfig,
} from "./utils/user-auth.js";

const TIMEOUT_MS = 5 * 60_000;

export async function login(
  opts: UserAuthConfig & { scope: string; port: number; print: (line: string) => void }
): Promise<void> {
  const verifier = randomBytes(32).toString("base64url");
  const state = randomBytes(16).toString("base64url");

  let settle!: { resolve: (code: string) => void; reject: (error: Error) => void };
  const code = new Promise<string>((resolve, reject) => (settle = { resolve, reject }));
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? "", "http://127.0.0.1");
    const got = url.searchParams.get("code");
    const refused = url.searchParams.has("error");
    if (
      url.pathname !== "/callback" ||
      url.searchParams.get("state") !== state ||
      (!refused && !got)
    ) {
      res.writeHead(400).end("Not a valid consent callback.");
      return;
    }
    // connection: close, or a keep-alive socket keeps the listener alive after close().
    res.writeHead(200, { "content-type": "text/plain; charset=utf-8", connection: "close" });
    res.end(refused ? "Consent was refused." : "Consent received. Return to the terminal.");
    if (refused || !got) settle.reject(new Error("consent refused in the browser"));
    else settle.resolve(got);
  });
  const timer = setTimeout(
    () => settle.reject(new Error("no consent callback within 5 minutes")),
    TIMEOUT_MS
  );

  try {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(opts.port, "127.0.0.1", resolve);
    });
    const redirectUri = `http://127.0.0.1:${(server.address() as AddressInfo).port}/callback`;
    opts.print("Open this URL in a browser and approve as the technician (waiting 5 minutes):");
    opts.print(
      authorizeUrl(opts.baseUrl, {
        clientId: opts.clientId,
        redirectUri,
        scope: opts.scope,
        challenge: createHash("sha256").update(verifier).digest("base64url"),
        state,
      })
    );
    await exchangeCode(opts, { code: await code, verifier, redirectUri });
    opts.print(`Technician login saved to ${opts.storePath}`);
  } finally {
    clearTimeout(timer);
    server.close();
  }
}

async function main(): Promise<void> {
  const creds = getCredentials();
  if (!creds) {
    throw new Error("Set NINJAONE_CLIENT_ID and NINJAONE_CLIENT_SECRET (and NINJAONE_REGION).");
  }
  const port = Number(process.env.NINJAONE_AUTH_PORT?.trim() || 8765);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("NINJAONE_AUTH_PORT must be a port number.");
  }
  await login({
    clientId: creds.clientId,
    clientSecret: creds.clientSecret,
    baseUrl: creds.baseUrl,
    storePath: tokenStorePath(),
    scope: [...(creds.scopes ?? ["monitoring", "management"]), "offline_access"].join(" "),
    port,
    print: (line) => console.log(line),
  });
}

if (process.env.VITEST !== "true") {
  main().catch((error: unknown) => {
    console.error(`FAILED: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  });
}
