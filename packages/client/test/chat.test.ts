import { describe, expect, it, vi } from "vitest";
import { fromBase64, toBase64 } from "@securechat/crypto-core";
import type { ClientToServer, ServerToClient } from "@securechat/protocol";
import type { DecryptionErrorEvent } from "../src/pages/Chat.tsx";
import { ChatService } from "../src/session/ChatService.ts";
import type { ChatMessage } from "../src/session/SessionManager.ts";

/**
 * Chat page adapter: encryption, wire format and rejection of changed messages.
 * The fake relay sends every message to both users, like packages/server does.
 */
const CONV = "conv-1";
const settle = () => new Promise((resolve) => setTimeout(resolve, 20));

async function setup() {
  const keys = new Map<string, string>();
  const users: ChatService[] = [];
  const chats: ChatMessage[] = []; // every relayed chat message, as seen by the server
  let tamper: (m: ChatMessage) => ChatMessage = (m) => m;

  const make = (id: string) => {
    const errors: DecryptionErrorEvent[] = [];
    const chat = new ChatService({
      selfId: id,
      send: (m: ClientToServer) => {
        let message = { ...m, from: id } as ServerToClient;
        if (message.type === "chat_message") {
          chats.push(message);
          message = tamper(structuredClone(message));
        }
        queueMicrotask(() => users.forEach((u) => u.sessions.handleServerMessage(message)));
      },
      publishIdentityKey: async (key) => void keys.set(id, key),
      fetchIdentityKey: async (username) => keys.get(username)!,
      onChange: () => undefined,
      onWarning: () => undefined,
    });
    chat.onDecryptionError(CONV, (e) => errors.push(e));
    users.push(chat);
    return { chat, errors };
  };
  const alice = make("alice");
  const bob = make("bob");
  await alice.chat.sessions.publishKey();
  await bob.chat.sessions.publishKey();
  await alice.chat.sessions.loadPeer("bob");
  await bob.chat.sessions.loadPeer("alice");
  alice.chat.sessions.markVerified("bob", bob.chat.sessions.ownPublicKey);
  bob.chat.sessions.markVerified("alice", alice.chat.sessions.ownPublicKey);
  await alice.chat.startSession(CONV, "bob");
  await settle();

  const texts = (u: typeof alice) => u.chat.getMessages(CONV).map((m) => `${m.senderId}: ${m.text}`);
  const say = async (u: typeof alice, to: string, text: string) => {
    await u.chat.sendEncryptedMessage(CONV, to, text);
    await settle();
  };
  return { alice, bob, chats, texts, say, setTamper: (t: typeof tamper) => (tamper = t) };
}

const flip = (base64: string, index = 0) => {
  const bytes = fromBase64(base64);
  bytes[index] = bytes[index]! ^ 1;
  return toBase64(bytes);
};

describe("chat messages", () => {
  it("both users see the conversation, the server sees no plaintext", async () => {
    const { alice, bob, chats, texts, say } = await setup();
    expect(alice.chat.getHandshakeStatus(CONV)).toBe("established");
    await say(alice, "bob", "merhaba ğüşiöç 👋");
    await say(bob, "alice", "selam");
    await say(alice, "bob", "iki");
    const expected = ["alice: merhaba ğüşiöç 👋", "bob: selam", "alice: iki"];
    expect(texts(alice)).toEqual(expected);
    expect(texts(bob)).toEqual(expected);
    expect(chats).toHaveLength(3);
    expect(JSON.stringify(chats)).not.toContain("selam");
    expect([...alice.errors, ...bob.errors]).toEqual([]);
  });

  it("rejects a change in every wire field and still accepts the next message", async () => {
    const changes: Record<string, (m: ChatMessage) => void> = {
      version: (m) => (m.payload.header.version = "SecureChat-v0"),
      conversationId: (m) => (m.payload.header.conversationId = "conv-2"),
      sessionId: (m) => (m.payload.header.sessionId = flip(m.payload.header.sessionId)),
      senderId: (m) => (m.payload.header.senderId = "mallory"),
      receiverId: (m) => (m.payload.header.receiverId = "mallory"),
      ratchetPublicKey: (m) => (m.payload.header.ratchetPublicKey = flip(m.payload.header.ratchetPublicKey)),
      previousChainLength: (m) => (m.payload.header.previousChainLength += 1),
      messageNumber: (m) => (m.payload.header.messageNumber += 1),
      nonce: (m) => (m.payload.ciphertext = flip(m.payload.ciphertext)),
      ciphertext: (m) => (m.payload.ciphertext = flip(m.payload.ciphertext, 12)),
      "not base64": (m) => (m.payload.ciphertext = "???"),
    };
    for (const [name, change] of Object.entries(changes)) {
      const { alice, bob, chats, texts, say, setTamper } = await setup();
      await say(alice, "bob", "first");
      setTamper((m) => (change(m), m));
      await say(alice, "bob", "second");
      expect(texts(bob), name).toEqual(["alice: first"]);
      expect(bob.errors, name).toHaveLength(1);

      // The relay now delivers the original packet: the rejected copy changed nothing.
      bob.chat.sessions.handleServerMessage(chats[1]!);
      await settle();
      expect(texts(bob), name).toEqual(["alice: first", "alice: second"]);
    }
  });

  it("rejects a replayed message", async () => {
    const { alice, bob, chats, texts, say } = await setup();
    await say(alice, "bob", "once");
    bob.chat.sessions.handleServerMessage(chats[0]!);
    await settle();
    expect(texts(bob)).toEqual(["alice: once"]);
    expect(bob.errors).toHaveLength(1);
  });

  it("explains that the user who started the session sends first", async () => {
    const { alice, bob, texts, say } = await setup();
    await expect(say(bob, "alice", "too early")).rejects.toThrow("alice started this session");
    await say(alice, "bob", "hi");
    await say(bob, "alice", "now it works");
    expect(texts(alice)).toEqual(["alice: hi", "bob: now it works"]);
  });

  it("does not send without a verified session, and forgets messages on logout", async () => {
    const { alice, bob, say } = await setup();
    await expect(alice.chat.sendEncryptedMessage("other", "bob", "x")).rejects.toThrow();
    await say(alice, "bob", "hello");
    bob.chat.close();
    expect(bob.chat.getMessages(CONV)).toEqual([]);
    await expect(bob.chat.sendEncryptedMessage(CONV, "alice", "x")).rejects.toThrow();
  });

  it("reports each handshake status once", async () => {
    const { alice } = await setup();
    const seen = vi.fn();
    alice.chat.onHandshakeStatusChange(CONV, seen);
    await alice.chat.startSession(CONV, "bob");
    await settle();
    expect(seen.mock.calls.flat()).toEqual(["pending", "established"]);
  });
});
