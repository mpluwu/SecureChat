import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createRequire } from "node:module";
import { buildApp } from "@securechat/server";
import { closeDatabase, getDatabase, openDatabase } from "../../server/src/db/index.ts";

interface TestWebSocket {
  once(event: "open", listener: () => void): this;
  once(event: "error", listener: (error: Error) => void): this;
  once(event: "message", listener: (data: { toString(): string }) => void): this;
  once(event: "close", listener: () => void): this;
  send(data: string): void;
  close(): void;
  terminate(): void;
}

interface TestWebSocketConstructor {
  new (url: string, options: { headers: Record<string, string> }): TestWebSocket;
}

const WebSocket = createRequire(import.meta.url)("ws") as TestWebSocketConstructor;

// Owner: A – PDF §10 (buildApp with app.inject and authenticated WebSocket clients)
describe("Experiment 05 – Unauthorized access", () => {
  beforeEach(() => openDatabase(":memory:"));
  afterEach(() => closeDatabase());

  async function register(app: Awaited<ReturnType<typeof buildApp>>, username: string) {
    const response = await app.inject({
      method: "POST",
      url: "/api/register",
      payload: { username, password: "correct horse battery" },
    });
    expect(response.statusCode).toBe(201);
    const setCookie = response.headers["set-cookie"];
    const cookie = (Array.isArray(setCookie) ? setCookie[0] : setCookie)?.split(";")[0] ?? "";
    return cookie;
  }

  function chatMessage(conversationId: string, senderId: string, receiverId: string) {
    return {
      type: "chat_message",
      conversationId,
      from: "mallory",
      payload: {
        header: {
          version: "SecureChat-v1",
          conversationId,
          sessionId: Buffer.alloc(16, 1).toString("base64"),
          senderId,
          receiverId,
          ratchetPublicKey: Buffer.alloc(32, 2).toString("base64"),
          previousChainLength: 0,
          messageNumber: 0,
        },
        ciphertext: Buffer.from("opaque-ciphertext").toString("base64"),
      },
    };
  }

  function closeSocket(socket: {
    once(event: "close", listener: () => void): unknown;
    close(): void;
  }) {
    return new Promise<void>((resolve) => {
      socket.once("close", () => resolve());
      socket.close();
    });
  }

  async function connectSocket(address: string, cookie: string): Promise<TestWebSocket> {
    const socket = new WebSocket(`${address}/ws`, { headers: { cookie } });
    await new Promise<void>((resolve, reject) => {
      socket.once("open", resolve);
      socket.once("error", reject);
    });
    return socket;
  }

  it("rejects a third user and unauthenticated access to a conversation", async () => {
    const app = buildApp();
    const aliceCookie = await register(app, "alice");
    const bobCookie = await register(app, "bob");
    const charlieCookie = await register(app, "charlie");

    const conversation = await app.inject({
      method: "POST",
      url: "/api/conversations",
      headers: { cookie: aliceCookie },
      payload: { username: "bob" },
    });
    const conversationId = conversation.json().conversationId as string;

    const address = (await app.listen({ port: 0, host: "127.0.0.1" }))
      .replace(/^http/, "ws");
    const charlieSocket = await connectSocket(address, charlieCookie);
    const errorMessage = new Promise<string>((resolve) => {
      charlieSocket.once("message", (raw) => resolve(raw.toString()));
    });
    charlieSocket.send(JSON.stringify(chatMessage(conversationId, "alice", "bob")));
    expect(JSON.parse(await errorMessage)).toMatchObject({
      type: "error",
      code: "forbidden",
    });
    const storedMessages = getDatabase().prepare(
      "SELECT COUNT(*) AS count FROM messages",
    ).get() as { count: number };
    expect(storedMessages.count).toBe(0);

    const thirdParty = await app.inject({
      method: "GET",
      url: `/api/conversations/${conversationId}/messages`,
      headers: { cookie: charlieCookie },
    });
    expect(thirdParty.statusCode).toBe(403);

    const unauthenticated = await app.inject({
      method: "GET",
      url: `/api/conversations/${conversationId}/messages`,
    });
    expect(unauthenticated.statusCode).toBe(401);

    const bobCookieIsValid = await app.inject({
      method: "GET",
      url: `/api/conversations/${conversationId}/messages`,
      headers: { cookie: bobCookie },
    });
    expect(bobCookieIsValid.statusCode).toBe(200);

    charlieSocket.terminate();
    await app.close();
  });

  it("ignores client-supplied sender identity and derives it from the session", async () => {
    const app = buildApp();
    const aliceCookie = await register(app, "alice");
    const bobCookie = await register(app, "bob");

    const conversation = await app.inject({
      method: "POST",
      url: "/api/conversations",
      headers: { cookie: aliceCookie },
      payload: { username: "bob" },
    });
    const conversationId = conversation.json().conversationId as string;

    const address = (await app.listen({ port: 0, host: "127.0.0.1" }))
      .replace(/^http/, "ws");
    const aliceSocket = await connectSocket(address, aliceCookie);
    const bobSocket = await connectSocket(address, bobCookie);
    const delivered = new Promise<string>((resolve) => {
      bobSocket.once("message", (raw) => resolve(raw.toString()));
    });
    aliceSocket.send(JSON.stringify(chatMessage(conversationId, "alice", "bob")));

    expect(JSON.parse(await delivered)).toMatchObject({
      type: "chat_message",
      from: "alice",
    });
    const stored = getDatabase().prepare(`
      SELECT u.username AS sender
      FROM messages m JOIN users u ON u.id = m.sender_id
    `).get() as { sender: string };
    expect(stored.sender).toBe("alice");

    await Promise.all([closeSocket(aliceSocket), closeSocket(bobSocket)]);
    await app.close();
  });

  it("logout invalidates the session", async () => {
    const app = buildApp();
    const cookie = await register(app, "alice");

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

});
