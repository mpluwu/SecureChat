import { createRequire } from "node:module";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.ts";
import { closeDatabase, getDatabase, openDatabase } from "../src/db/index.ts";
import { hashSessionToken } from "../src/middleware/session.ts";
import { config } from "../src/config.ts";
import { isUsernameOnline } from "../src/ws/relay.ts";

interface TestWebSocket {
  readyState: number;
  once(event: "open", listener: () => void): this;
  once(event: "error", listener: (error: Error) => void): this;
  once(event: "close", listener: () => void): this;
  send(data: string): void;
  close(): void;
  terminate(): void;
}

interface TestWebSocketConstructor {
  new (url: string, options: { headers: Record<string, string> }): TestWebSocket;
}

const WebSocket = createRequire(import.meta.url)("ws") as TestWebSocketConstructor;

function cookieHeader(setCookie: string | string[] | undefined): string {
  const value = Array.isArray(setCookie) ? setCookie[0] : setCookie;
  return value?.split(";")[0] ?? "";
}

async function buildAuthApp() {
  openDatabase(":memory:");
  return buildApp();
}

describe("authentication", () => {
  beforeEach(() => {
    openDatabase(":memory:");
  });

  afterEach(() => {
    closeDatabase();
  });

  it("registers a user and creates an Argon2id password hash", async () => {
    const app = await buildAuthApp();

    const response = await app.inject({
      method: "POST",
      url: "/api/register",
      payload: { username: "alice", password: "correct horse battery" },
    });

    expect(response.statusCode).toBe(201);
    expect(response.json()).toEqual({ user: { username: "alice" } });

    const user = getDatabase().prepare(
      "SELECT password_hash FROM users WHERE username = ?",
    ).get("alice") as { password_hash: string };

    expect(user.password_hash).toMatch(/^\$argon2id\$/);

    await app.close();
  });

  it("rejects duplicate usernames", async () => {
    const app = await buildAuthApp();
    const payload = { username: "alice", password: "correct horse battery" };

    await app.inject({ method: "POST", url: "/api/register", payload });
    const duplicate = await app.inject({
      method: "POST",
      url: "/api/register",
      payload: { ...payload, username: "ALICE" },
    });

    expect(duplicate.statusCode).toBe(409);
    expect(duplicate.json().error.code).toBe("conflict");

    await app.close();
  });

  it("logs in with a valid password and /api/me accepts the session", async () => {
    const app = await buildAuthApp();
    await app.inject({
      method: "POST",
      url: "/api/register",
      payload: { username: "alice", password: "correct horse battery" },
    });

    const login = await app.inject({
      method: "POST",
      url: "/api/login",
      payload: { username: "ALICE", password: "correct horse battery" },
    });

    expect(login.statusCode).toBe(200);
    expect(login.json()).toEqual({ user: { username: "alice" } });
    const cookie = cookieHeader(login.headers["set-cookie"]);
    expect(cookie).toContain(`${config.sessionCookie.name}=`);

    const me = await app.inject({
      method: "GET",
      url: "/api/me",
      headers: { cookie },
    });

    expect(me.statusCode).toBe(200);
    expect(me.json()).toEqual({ user: { username: "alice" } });

    await app.close();
  });

  it("rejects an invalid password", async () => {
    const app = await buildAuthApp();
    await app.inject({
      method: "POST",
      url: "/api/register",
      payload: { username: "alice", password: "correct horse battery" },
    });

    const login = await app.inject({
      method: "POST",
      url: "/api/login",
      payload: { username: "alice", password: "wrong password value" },
    });

    expect(login.statusCode).toBe(401);

    await app.close();
  });

  it("logout invalidates the session", async () => {
    const app = await buildAuthApp();
    await app.inject({
      method: "POST",
      url: "/api/register",
      payload: { username: "alice", password: "correct horse battery" },
    });
    const login = await app.inject({
      method: "POST",
      url: "/api/login",
      payload: { username: "alice", password: "correct horse battery" },
    });
    const cookie = cookieHeader(login.headers["set-cookie"]);

    const logout = await app.inject({
      method: "POST",
      url: "/api/logout",
      headers: { cookie },
    });
    expect(logout.statusCode).toBe(200);

    const me = await app.inject({
      method: "GET",
      url: "/api/me",
      headers: { cookie },
    });
    expect(me.statusCode).toBe(401);

    await app.close();
  });

  it("logout closes only WebSockets authenticated by that session", async () => {
    const app = await buildAuthApp();
    const registration = await app.inject({
      method: "POST",
      url: "/api/register",
      payload: { username: "alice", password: "correct horse battery" },
    });
    const originalCookie = cookieHeader(registration.headers["set-cookie"]);
    const secondLogin = await app.inject({
      method: "POST",
      url: "/api/login",
      payload: { username: "alice", password: "correct horse battery" },
    });
    const secondCookie = cookieHeader(secondLogin.headers["set-cookie"]);

    const address = (await app.listen({ port: 0, host: "127.0.0.1" }))
      .replace(/^http/, "ws");
    const originalSocket = await connectSocket(address, originalCookie);
    const secondSocket = await connectSocket(address, secondCookie);
    const secondSocketClosed = new Promise<void>((resolve) => {
      secondSocket.once("close", () => resolve());
    });

    const logout = await app.inject({
      method: "POST",
      url: "/api/logout",
      headers: { cookie: secondCookie },
    });

    async function connectSocket(address: string, cookie: string): Promise<TestWebSocket> {
      const socket = new WebSocket(`${address}/ws`, { headers: { cookie } });
      await new Promise<void>((resolve, reject) => {
        socket.once("open", resolve);
        socket.once("error", reject);
      });
      return socket;
    }
    expect(logout.statusCode).toBe(200);
    await secondSocketClosed;
    expect(secondSocket.readyState).toBe(3);
    expect(originalSocket.readyState).toBe(1);
    expect(isUsernameOnline("alice")).toBe(true);

    const originalSocketClosed = new Promise<void>((resolve) => {
      originalSocket.once("close", () => resolve());
    });
    await app.inject({
      method: "POST",
      url: "/api/logout",
      headers: { cookie: originalCookie },
    });
    await originalSocketClosed;
    expect(isUsernameOnline("alice")).toBe(false);

    await app.close();
  });

  it("rate limits repeated login attempts", async () => {
    const app = await buildAuthApp();
    await app.inject({
      method: "POST",
      url: "/api/register",
      payload: { username: "alice", password: "correct horse battery" },
    });

    let lastStatus = 0;
    for (let attempt = 0; attempt <= config.loginRateLimit.max; attempt++) {
      const response = await app.inject({
        method: "POST",
        url: "/api/login",
        payload: { username: "alice", password: "wrong password value" },
      });
      lastStatus = response.statusCode;
    }

    expect(lastStatus).toBe(429);

    await app.close();
  });

  it("stores only session-token hashes", async () => {
    const app = await buildAuthApp();
    const register = await app.inject({
      method: "POST",
      url: "/api/register",
      payload: { username: "alice", password: "correct horse battery" },
    });
    const cookie = cookieHeader(register.headers["set-cookie"]);
    const token = cookie.slice(cookie.indexOf("=") + 1);
    const session = getDatabase().prepare(
      "SELECT id FROM sessions LIMIT 1",
    ).get() as { id: string };

    expect(session.id).toBe(hashSessionToken(token));
    expect(session.id).not.toBe(token);

    await app.close();
  });
});
