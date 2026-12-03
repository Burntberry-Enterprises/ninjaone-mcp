/**
 * The script-run safety layers still apply under NINJAONE_AUTH=user.
 * Real client.ts, real scripts handler, real SDK; `fetch` is stubbed.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { mockElicitConfirmation } = vi.hoisted(() => ({ mockElicitConfirmation: vi.fn() }));
vi.mock("../utils/elicitation.js", () => ({ elicitConfirmation: mockElicitConfirmation }));

import { scriptsHandler } from "../domains/scripts.js";
import { clearClient, setUserTokenProvider } from "../utils/client.js";
import { enableUserAuth, writeTokenStore } from "../utils/user-auth.js";
import { runWithScriptCaller } from "../utils/script-caller.js";

const originalEnv = process.env;
let dir: string;
let fetchMock: ReturnType<typeof vi.fn>;
const run = () =>
  scriptsHandler.handleCall("ninjaone_scripts_run", { device_id: 101, type: "SCRIPT", id: 1234 });

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "ninjaone-mcp-scripts-"));
  process.env = {
    ...originalEnv,
    NINJAONE_AUTH: "user",
    NINJAONE_CLIENT_ID: "cid",
    NINJAONE_CLIENT_SECRET: "csecret",
    NINJAONE_TOKEN_STORE: join(dir, "token.json"),
  };
  delete process.env.NINJAONE_ALLOWED_SCRIPT_IDS;
  delete process.env.NINJAONE_SCOPES;
  await writeTokenStore(join(dir, "token.json"), {
    access_token: "acc-user",
    refresh_token: "ref-1",
    expires_at: Date.now() + 3600_000,
  });
  fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  vi.spyOn(console, "error").mockImplementation(() => {});
  mockElicitConfirmation.mockResolvedValue({ status: "accepted", confirm: true });
  clearClient();
  await enableUserAuth();
});

afterEach(async () => {
  process.env = originalEnv;
  vi.unstubAllGlobals();
  setUserTokenProvider(null);
  await rm(dir, { recursive: true, force: true });
});

describe("ninjaone_scripts_run under NINJAONE_AUTH=user", () => {
  it("runs an allow-listed script with the technician token (positive control)", async () => {
    process.env.NINJAONE_ALLOWED_SCRIPT_IDS = "SCRIPT:1234";

    const result = await run();

    expect(result.isError).toBeUndefined();
    expect(mockElicitConfirmation).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toContain("/device/101/script/run");
    expect((init.headers as Record<string, string>)["Authorization"]).toBe("Bearer acc-user");
  });

  it.each([
    ["an unset allowlist", undefined],
    ["an allowlist naming another script", "SCRIPT:9999"],
  ])("refuses with %s, before confirmation or any request", async (_label, allowlist) => {
    if (allowlist) process.env.NINJAONE_ALLOWED_SCRIPT_IDS = allowlist;

    const result = await run();

    expect(result.isError).toBe(true);
    expect(result.content[0]?.text).toContain("not on this org's approved-scripts list");
    expect(mockElicitConfirmation).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("still refuses an unauthenticated caller", async () => {
    process.env.NINJAONE_ALLOWED_SCRIPT_IDS = "SCRIPT:1234";

    const result = await runWithScriptCaller({ effect: "deny", reason: "unauthenticated" }, run);

    expect(result.isError).toBe(true);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("still refuses when confirmation is declined", async () => {
    process.env.NINJAONE_ALLOWED_SCRIPT_IDS = "SCRIPT:1234";
    mockElicitConfirmation.mockResolvedValue({ status: "declined" });

    const result = await run();

    expect(result.content[0]?.text).toContain("was not confirmed");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
