import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createRequire } from "node:module";
import { generateIdentityKeyPair } from "@securechat/crypto-core";
import { buildApp } from "@securechat/server";
import { closeDatabase, getDatabase, openDatabase } from "../../server/src/db/index.ts";
import { buildAssociatedData, encodeHeader, openMessage, sealMessage } from "../../crypto-core/src/packet.ts";

interface TestWebSocket {
  once(event: "open", listener: () => void): this;
  once(event: "error", listener: (error: Error) => void): this;
  once(event: "message", listener: (data: { toString(): string }) => void): this;
  once(event: "close", listener: () => void): this;
  send(data: string): void;
  close(): void;
}

interface TestWebSocketConstructor {
  new (url: string, options: { headers: Record<string, string> }): TestWebSocket;
}

const WebSocket = createRequire(import.meta.url)("ws") as TestWebSocketConstructor;

// Owner: A – PDF §10
describe("Experiment 06 – Server inspection", () => {
  beforeEach(() => openDatabase(":memory:"));
  afterEach(() => closeDatabase());

  function closeSocket(socket: {
    once(event: "close", listener: () => void): unknown;
    close(): void;
  }): Promise<void> {
    return new Promise((resolve) => {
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

  it("stores encrypted message bytes and public keys, not plaintext or private keys", async () => {
    const app = buildApp();
    const aliceRegister = await app.inject({
      method: "POST",
      url: "/api/register",
      payload: { username: "alice", password: "known-plaintext-password" },
    });
    const bobRegister = await app.inject({
      method: "POST",
      url: "/api/register",
      payload: { username: "bob", password: "correct horse battery" },
    });
    expect(aliceRegister.statusCode).toBe(201);
    expect(bobRegister.statusCode).toBe(201);

    const cookie = (aliceRegister.headers["set-cookie"] as string).split(";")[0]!;
    const aliceKeyPair = generateIdentityKeyPair();
    const privateKeyBase64 = Buffer.from(aliceKeyPair.privateKey).toString("base64");
    const publicKeyBase64 = Buffer.from(aliceKeyPair.publicKey).toString("base64");
    const publishKey = await app.inject({
      method: "PUT",
      url: "/api/keys/identity",
      headers: { cookie },
      payload: { identityPublicKey: publicKeyBase64 },
    });
    expect(publishKey.statusCode).toBe(200);

    const conversationResponse = await app.inject({
      method: "POST",
      url: "/api/conversations",
      headers: { cookie },
      payload: { username: "bob" },
    });
    const conversationId = conversationResponse.json().conversationId as string;

    const marker = "PLAINTEXT_MARKER_MUST_NOT_REACH_SERVER_06";
    const messageKey = new Uint8Array(32).fill(9);
    const sessionId = new Uint8Array(16).fill(3);
    const ratchetPublicKey = new Uint8Array(32).fill(5);
    const headerBytes = encodeHeader({ dhPublic: ratchetPublicKey, pn: 0, n: 0 });
    const associatedData = buildAssociatedData(new Uint8Array(32).fill(7), headerBytes);
    const encrypted = await sealMessage(
      messageKey,
      new TextEncoder().encode(marker),
      associatedData,
    );
    const ciphertext = Buffer.concat([
      Buffer.from(encrypted.nonce),
      Buffer.from(encrypted.ciphertext),
    ]);

    const bobCookie = (bobRegister.headers["set-cookie"] as string).split(";")[0]!;
    const address = (await app.listen({ port: 0, host: "127.0.0.1" }))
      .replace(/^http/, "ws");
    const aliceSocket = await connectSocket(address, cookie);
    const bobSocket = await connectSocket(address, bobCookie);
    const delivered = new Promise<string>((resolve) => {
      bobSocket.once("message", (raw) => resolve(raw.toString()));
    });
    aliceSocket.send(JSON.stringify({
      type: "chat_message",
      conversationId,
      payload: {
        header: {
          version: "SecureChat-v1",
          conversationId,
          sessionId: Buffer.from(sessionId).toString("base64"),
          senderId: "alice",
          receiverId: "bob",
          ratchetPublicKey: Buffer.from(ratchetPublicKey).toString("base64"),
          previousChainLength: 0,
          messageNumber: 0,
        },
        ciphertext: ciphertext.toString("base64"),
      },
    }));
    expect(JSON.parse(await delivered)).toMatchObject({
      type: "chat_message",
      from: "alice",
    });

    const userRows = getDatabase().prepare("SELECT * FROM users").all();
    const sessionRows = getDatabase().prepare("SELECT * FROM sessions").all();
    const keyRows = getDatabase().prepare("SELECT * FROM identity_keys").all() as
      Array<{ user_id: number; public_key: Buffer; updated_at: number }>;
    const conversationRows = getDatabase().prepare("SELECT * FROM conversations").all();
    const messageRows = getDatabase().prepare(
      "SELECT * FROM messages",
    ).all() as Array<{ header: string; ciphertext: Buffer }>;

    expect(messageRows).toHaveLength(1);
    expect(keyRows[0]?.public_key.toString("base64")).toBe(publicKeyBase64);
    const persistedServerData = JSON.stringify({
      userRows,
      sessionRows,
      keyRows,
      conversationRows,
      messageRows,
    });
    expect(persistedServerData).not.toContain(marker);
    expect(persistedServerData).not.toContain(privateKeyBase64);
    const storedCiphertext = messageRows[0]!.ciphertext;
    const plaintext = await openMessage(
      messageKey,
      storedCiphertext.subarray(0, 12),
      storedCiphertext.subarray(12),
      associatedData,
    );
    expect(new TextDecoder().decode(plaintext)).toBe(marker);
    aliceKeyPair.privateKey.fill(0);
    messageKey.fill(0);

    await Promise.all([closeSocket(aliceSocket), closeSocket(bobSocket)]);
    await app.close();
  });
});
