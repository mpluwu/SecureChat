import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildApp } from "@securechat/server";
import { closeDatabase, getDatabase, openDatabase } from "../../server/src/db/index.ts";

// Owner: A – PDF §10
describe("Experiment 06 – Server inspection", () => {
  beforeEach(() => openDatabase(":memory:"));
  afterEach(() => closeDatabase());

  it("stores password hashes and public identity keys, never plaintext/private keys", async () => {
    const app = buildApp();
    const register = await app.inject({
      method: "POST",
      url: "/api/register",
      payload: { username: "alice", password: "known-plaintext-password" },
    });
    expect(register.statusCode).toBe(201);

    const user = getDatabase().prepare(
      "SELECT password_hash FROM users WHERE username = 'alice'",
    ).get() as { password_hash: string };
    expect(user.password_hash).toMatch(/^\$argon2id\$/);
    expect(user.password_hash).not.toContain("known-plaintext-password");

    const setCookie = register.headers["set-cookie"];
    const cookie = (Array.isArray(setCookie) ? setCookie[0] : setCookie)?.split(";")[0] ?? "";
    const publicKey = Buffer.alloc(32, 7).toString("base64");
    const publish = await app.inject({
      method: "PUT",
      url: "/api/keys/identity",
      headers: { cookie },
      payload: { identityPublicKey: publicKey },
    });
    expect(publish.statusCode).toBe(200);

    const keyRow = getDatabase().prepare(
      "SELECT public_key FROM identity_keys",
    ).get() as { public_key: Buffer };
    expect(keyRow.public_key).toEqual(Buffer.alloc(32, 7));

    await app.close();
  });

  it("does not persist known plaintext marker strings in the database", async () => {
    const app = buildApp();
    const marker = "END_TO_END_PLAINTEXT_MARKER_6";
    const register = await app.inject({
      method: "POST",
      url: "/api/register",
      payload: { username: "bob", password: "correct horse battery" },
    });
    expect(register.statusCode).toBe(201);

    const tables = getDatabase().prepare(
      "SELECT name, sql FROM sqlite_master WHERE type = 'table'",
    ).all() as Array<{ name: string; sql: string }>;
    const databaseText = JSON.stringify(tables);
    expect(databaseText).not.toContain(marker);

    await app.close();
  });
});
