/**
 * Owners: B + C – connects the chat page (C: pages/Chat.tsx) to SessionManager (B) and the ratchet (C).
 *
 * Sending:   text -> ratchet.encrypt() -> binary packet -> JSON payload for the WebSocket
 * Receiving: JSON payload -> binary packet -> ratchet.decrypt() -> text
 *
 * Wire format: the JSON header repeats the packet header (ratchet key, PN, N) in readable form and
 * adds version, conversation, session, sender and receiver. `ciphertext` is nonce || ciphertext || tag.
 * The receiver builds the binary packet from these JSON values, so changing ratchet key, PN, N, nonce
 * or ciphertext makes AES-GCM fail. The other header fields must be equal to the values of the local
 * session, which are also part of the associated data (see ratchetInit.ts).
 *
 * Decrypted messages are kept in memory only and are gone after logout or reload.
 */
import {
  HEADER_LEN,
  PROTOCOL_VERSION,
  StateError,
  concatBytes,
  constantTimeEqual,
  decodePacket,
  encodePacketHeader,
  fromBase64,
  fromUtf8,
  toBase64,
  utf8,
} from "@securechat/crypto-core";
import type { DoubleRatchet } from "@securechat/crypto-core";
import type { ChatMessagePayload } from "@securechat/protocol";
import type {
  ChatSessionAdapter,
  DecryptedChatMessage,
  DecryptionErrorEvent,
  HandshakeStatus,
  PeerKeyStatus,
} from "../pages/Chat.tsx";
import type { HandshakeWarning } from "./HandshakeManager.ts";
import { SessionManager } from "./SessionManager.ts";
import type { ChatMessage, SessionManagerOptions } from "./SessionManager.ts";

type Listener<T> = (value: T) => void;

/** Small helper: listeners grouped by conversation id or peer id. */
class Listeners<T> {
  private readonly byKey = new Map<string, Set<Listener<T>>>();

  add(key: string, listener: Listener<T>): () => void {
    const set = this.byKey.get(key) ?? new Set();
    set.add(listener);
    this.byKey.set(key, set);
    return () => {
      set.delete(listener);
    };
  }

  emit(key: string, value: T): void {
    for (const listener of [...(this.byKey.get(key) ?? [])]) listener(value);
  }

  keys(): string[] {
    return [...this.byKey.keys()];
  }
}

export class ChatService implements ChatSessionAdapter {
  readonly sessions: SessionManager;
  private readonly opts: SessionManagerOptions;
  private readonly messages = new Map<string, DecryptedChatMessage[]>(); // conversationId -> messages
  private readonly failed = new Set<string>(); // conversations whose last handshake failed
  private nextId = 1;

  private readonly incoming = new Listeners<DecryptedChatMessage>();
  private readonly errors = new Listeners<DecryptionErrorEvent>();
  private readonly handshakeChanges = new Listeners<HandshakeStatus>();
  private readonly keyChanges = new Listeners<PeerKeyStatus>();
  private readonly lastHandshake = new Map<string, HandshakeStatus>();
  private readonly lastKey = new Map<string, PeerKeyStatus>();

  constructor(opts: Omit<SessionManagerOptions, "onChatMessage">) {
    this.opts = opts;
    this.sessions = new SessionManager({
      ...opts,
      onChange: () => {
        this.notify();
        opts.onChange();
      },
      onWarning: (warning) => {
        this.rememberFailure(warning);
        opts.onWarning(warning);
      },
      onChatMessage: (message, ratchet) => void this.receive(message, ratchet),
    });
  }

  /** User pressed "Start handshake". */
  async startSession(conversationId: string, peerId: string): Promise<boolean> {
    this.failed.delete(conversationId);
    return this.sessions.startSession(conversationId, peerId);
  }

  /** Logout: forget keys, sessions and decrypted messages. */
  close(): void {
    this.sessions.close();
    this.messages.clear();
    this.failed.clear();
  }

  // ---- ChatSessionAdapter (used by pages/Chat.tsx) ------------------------------------------------

  getHandshakeStatus(conversationId: string): HandshakeStatus {
    switch (this.sessions.sessionStatus(conversationId)) {
      case "connecting":
        return "pending";
      case "established":
        return "established";
      case "stopped":
        return "cancelled";
      case "none":
        return this.failed.has(conversationId) ? "failed" : "idle";
    }
  }

  getPeerKeyStatus(peerId: string): PeerKeyStatus {
    return this.sessions.peerStatus(peerId);
  }

  getMessages(conversationId: string): DecryptedChatMessage[] {
    return [...(this.messages.get(conversationId) ?? [])];
  }

  async sendEncryptedMessage(conversationId: string, peerId: string, plaintext: string): Promise<DecryptedChatMessage> {
    const session = this.sessions.getSession(conversationId);
    if (!session || this.sessions.peerStatus(peerId) !== "verified") {
      throw new Error("there is no verified session with this user");
    }

    const packet = await (await session.ratchet).encrypt(utf8(plaintext)).catch((error: unknown) => {
      // PDF §7: the initiator sends first. The responder gets its sending chain with that message.
      if (error instanceof StateError && error.message === "no sending chain") {
        throw new Error(`${peerId} started this session and has to send the first message`);
      }
      throw error;
    });
    const { header } = decodePacket(packet);
    this.opts.send({
      type: "chat_message",
      conversationId,
      payload: {
        header: {
          version: PROTOCOL_VERSION,
          conversationId,
          sessionId: toBase64(session.sessionId),
          senderId: this.opts.selfId,
          receiverId: peerId,
          ratchetPublicKey: toBase64(header.dhPublic),
          previousChainLength: header.pn,
          messageNumber: header.n,
        },
        ciphertext: toBase64(packet.slice(HEADER_LEN)),
      },
    });
    return this.store(conversationId, this.opts.selfId, "outgoing", plaintext);
  }

  onIncomingMessage(conversationId: string, cb: Listener<DecryptedChatMessage>): () => void {
    return this.incoming.add(conversationId, cb);
  }

  onDecryptionError(conversationId: string, cb: Listener<DecryptionErrorEvent>): () => void {
    return this.errors.add(conversationId, cb);
  }

  onHandshakeStatusChange(conversationId: string, cb: Listener<HandshakeStatus>): () => void {
    this.lastHandshake.set(conversationId, this.getHandshakeStatus(conversationId));
    return this.handshakeChanges.add(conversationId, cb);
  }

  onPeerKeyStatusChange(peerId: string, cb: Listener<PeerKeyStatus>): () => void {
    this.lastKey.set(peerId, this.getPeerKeyStatus(peerId));
    return this.keyChanges.add(peerId, cb);
  }

  // ---- receiving ----------------------------------------------------------------------------------

  private async receive(message: ChatMessage, ratchet: Promise<DoubleRatchet>): Promise<void> {
    const { conversationId, from, payload } = message;
    try {
      const packet = this.toPacket(conversationId, from, payload);
      const text = fromUtf8(await (await ratchet).decrypt(packet));
      this.incoming.emit(conversationId, this.store(conversationId, from, "incoming", text));
    } catch (error) {
      // Nothing is shown and the ratchet state is unchanged (commit only after authentication).
      this.errors.emit(conversationId, {
        conversationId,
        reason: error instanceof Error ? error.message : "message failed authentication",
        timestamp: Date.now(),
        messageNumber: payload?.header?.messageNumber,
      });
    }
  }

  /** Checks the JSON header against the local session and rebuilds the binary packet. */
  private toPacket(conversationId: string, from: string, payload: ChatMessagePayload): Uint8Array {
    const session = this.sessions.getSession(conversationId);
    const h = payload.header;
    if (
      !session ||
      h.version !== PROTOCOL_VERSION ||
      h.conversationId !== conversationId ||
      h.senderId !== from ||
      h.receiverId !== this.opts.selfId ||
      !constantTimeEqual(fromBase64(h.sessionId), session.sessionId)
    ) {
      throw new Error("message does not belong to this session");
    }
    const header = encodePacketHeader({
      dhPublic: fromBase64(h.ratchetPublicKey),
      pn: h.previousChainLength,
      n: h.messageNumber,
    });
    return concatBytes(header, fromBase64(payload.ciphertext));
  }

  // ---- helpers --------------------------------------------------------------------------------------

  private store(
    conversationId: string,
    senderId: string,
    direction: DecryptedChatMessage["direction"],
    text: string,
  ): DecryptedChatMessage {
    const message = { id: String(this.nextId++), conversationId, senderId, direction, text, timestamp: Date.now() };
    this.messages.set(conversationId, [...(this.messages.get(conversationId) ?? []), message]);
    return message;
  }

  private rememberFailure(warning: HandshakeWarning): void {
    if (warning.conversationId !== "") this.failed.add(warning.conversationId);
  }

  /** Tell the chat page about status changes, once per change. */
  private notify(): void {
    for (const conversationId of this.handshakeChanges.keys()) {
      const status = this.getHandshakeStatus(conversationId);
      if (status === "established") this.failed.delete(conversationId);
      if (this.lastHandshake.get(conversationId) === status) continue;
      this.lastHandshake.set(conversationId, status);
      this.handshakeChanges.emit(conversationId, status);
    }
    for (const peerId of this.keyChanges.keys()) {
      const status = this.getPeerKeyStatus(peerId);
      if (this.lastKey.get(peerId) === status) continue;
      this.lastKey.set(peerId, status);
      this.keyChanges.emit(peerId, status);
    }
  }
}
