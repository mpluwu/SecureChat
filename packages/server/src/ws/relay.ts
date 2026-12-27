/**
 * Owner: A
 * Authenticated WebSocket relay and encrypted chat-message storage.
 */
import type { FastifyPluginAsync } from "fastify";
import type { ClientToServer, ServerToClient } from "@securechat/protocol";
import { config } from "../config.ts";
import { getDatabase } from "../db/index.ts";
import { hashSessionToken, requireSession } from "../middleware/session.ts";

interface RelaySocket {
  readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  on(event: "close", listener: () => void): unknown;
  on(event: "message", listener: (raw: unknown) => void): unknown;
}

const connections = new Map<string, Set<RelaySocket>>();
const sessionIds = new WeakMap<RelaySocket, string>();
const socketUsers = new WeakMap<RelaySocket, string>();
const revokedSockets = new WeakSet<RelaySocket>();
const OPEN = 1;

function addConnection(username: string, socket: RelaySocket): void {
  const sockets = connections.get(username) ?? new Set<RelaySocket>();
  sockets.add(socket);
  connections.set(username, sockets);
}

function removeConnection(username: string, socket: RelaySocket): boolean {
  const sockets = connections.get(username);
  if (!sockets) return false;
  sockets.delete(socket);
  if (sockets.size === 0) connections.delete(username);
  return true;
}

export function isUsernameOnline(username: string): boolean {
  return (connections.get(username)?.size ?? 0) > 0;
}

function broadcast(message: ServerToClient): void {
  const json = JSON.stringify(message);
  for (const sockets of connections.values()) {
    for (const socket of sockets) {
      if (socket.readyState === OPEN) socket.send(json);
    }
  }
}

export function broadcastIdentityKeyChanged(username: string): void {
  broadcast({ type: "identity_key_changed", username });
}

export function disconnectSessionConnections(sessionId: string): void {
  for (const [username, sockets] of connections) {
    for (const socket of [...sockets]) {
      if (sessionIds.get(socket) !== sessionId) continue;
      disconnectSocket(username, socket, "Session logged out");
    }
  }
}

function disconnectSocket(username: string, socket: RelaySocket, reason: string): void {
  revokedSockets.add(socket);
  if (removeConnection(username, socket) && !isUsernameOnline(username)) {
    broadcast({ type: "presence", username, online: false });
  }
  socket.close(1008, reason);
}

export const registerRelayRoutes: FastifyPluginAsync = async (app) => {
  app.get(
    "/ws",
    { websocket: true, preHandler: requireSession },
    (socket, request) => {
      const username = request.authenticatedUser!.username;
      const sessionToken = request.cookies[config.sessionCookie.name];
      if (!sessionToken) {
        socket.close(1008, "Session is no longer valid");
        return;
      }
      sessionIds.set(socket, hashSessionToken(sessionToken));
      socketUsers.set(socket, username);
      addConnection(username, socket);
      broadcast({ type: "presence", username, online: true });

      socket.on("close", () => {
        const removed = removeConnection(username, socket);
        if (removed && !isUsernameOnline(username)) {
          broadcast({ type: "presence", username, online: false });
        }
      });

      socket.on("message", (raw: unknown) => {
        if (revokedSockets.has(socket)) return;
        void handleMessage(socket, username, raw);
      });
    },
  );
};

async function handleMessage(
  socket: RelaySocket,
  from: string,
  raw: unknown,
): Promise<void> {
  const sessionId = sessionIds.get(socket);
  const activeSession = sessionId && getDatabase().prepare(`
    SELECT 1
    FROM sessions
    WHERE id = ? AND expires_at > ?
  `).get(sessionId, Date.now());
  if (!activeSession) {
    const username = socketUsers.get(socket);
    if (username) disconnectSocket(username, socket, "Session is no longer valid");
    else socket.close(1008, "Session is no longer valid");
    return;
  }

  let message: ClientToServer;
  try {
    message = JSON.parse(rawToString(raw)) as ClientToServer;
  } catch {
    sendError(socket, "invalid_message", "Message must be valid JSON");
    return;
  }

  if (
    !message
    || typeof message !== "object"
    || !("type" in message)
    || !["handshake_init", "handshake_response", "handshake_finish", "chat_message"].includes(message.type)
    || typeof message.conversationId !== "string"
    || typeof message.payload !== "object"
    || message.payload === null
  ) {
    sendError(socket, "invalid_message", "Unsupported or malformed message");
    return;
  }

  if (!validPayload(message)) {
    sendError(socket, "invalid_message", "Malformed WebSocket payload");
    return;
  }

  const conversation = getDatabase().prepare(`
    SELECT c.id, a.username AS user_a, b.username AS user_b
    FROM conversations c
    JOIN users a ON a.id = c.user_a
    JOIN users b ON b.id = c.user_b
    WHERE c.id = ? AND (a.username = ? OR b.username = ?)
  `).get(message.conversationId, from, from) as
    | { id: string; user_a: string; user_b: string }
    | undefined;

  if (!conversation) {
    sendError(socket, "forbidden", "Conversation access denied");
    return;
  }

  const peer = conversation.user_a === from
    ? conversation.user_b
    : conversation.user_a;

  if (
    message.type === "handshake_init"
    && (
      message.payload.initiatorId !== from
      || message.payload.responderId !== peer
    )
  ) {
    sendError(socket, "invalid_message", "Handshake identities do not match the conversation");
    return;
  }

  if (message.type === "chat_message") {
    const header = message.payload?.header;
    if (
      !header
      || header.conversationId !== message.conversationId
      || header.senderId !== from
      || header.receiverId !== peer
      || typeof header.sessionId !== "string"
      || typeof header.ratchetPublicKey !== "string"
      || typeof header.previousChainLength !== "number"
      || typeof header.messageNumber !== "number"
      || typeof message.payload.ciphertext !== "string"
    ) {
      sendError(socket, "invalid_message", "Invalid chat message");
      return;
    }

    const ciphertext = decodeBase64(message.payload.ciphertext);
    if (!ciphertext) {
      sendError(socket, "invalid_message", "ciphertext is invalid base64");
      return;
    }
    if (ciphertext.length === 0) {
      sendError(socket, "invalid_message", "ciphertext is empty");
      return;
    }

    const sender = getDatabase().prepare(
      "SELECT id FROM users WHERE username = ?",
    ).get(from) as { id: number };

    getDatabase().prepare(`
      INSERT INTO messages
        (conversation_id, sender_id, header, ciphertext, created_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(
      message.conversationId,
      sender.id,
      JSON.stringify(header),
      ciphertext,
      Date.now(),
    );
  }

  const relayed = { ...message, from } as ServerToClient;
  for (const username of [from, peer]) {
    const sockets = connections.get(username);
    if (!sockets) continue;
    for (const peerSocket of sockets) {
      if (peerSocket.readyState === OPEN) {
        peerSocket.send(JSON.stringify(relayed));
      }
    }
  }
}

function sendError(socket: RelaySocket, code: string, message: string): void {
  if (socket.readyState === OPEN) {
    const error: ServerToClient = { type: "error", code, message };
    socket.send(JSON.stringify(error));
  }
}

function validPayload(message: ClientToServer): boolean {
  switch (message.type) {
    case "handshake_init":
      return typeof message.payload.version === "string"
        && typeof message.payload.algorithms === "object"
        && message.payload.algorithms !== null
        && decodeBase64(message.payload.sessionId) !== undefined
        && typeof message.payload.initiatorId === "string"
        && typeof message.payload.responderId === "string"
        && decodeBase64(message.payload.initiatorEphemeralPublicKey) !== undefined
        && decodeBase64(message.payload.initiatorNonce) !== undefined;
    case "handshake_response":
      return decodeBase64(message.payload.sessionId) !== undefined
        && decodeBase64(message.payload.responderEphemeralPublicKey) !== undefined
        && decodeBase64(message.payload.responderNonce) !== undefined
        && decodeBase64(message.payload.responderSignature) !== undefined
        && decodeBase64(message.payload.responderConfirmation) !== undefined;
    case "handshake_finish":
      return decodeBase64(message.payload.sessionId) !== undefined
        && decodeBase64(message.payload.initiatorSignature) !== undefined
        && decodeBase64(message.payload.initiatorConfirmation) !== undefined;
    case "chat_message":
      return typeof message.payload.header === "object"
        && message.payload.header !== null
        && typeof message.payload.header.version === "string"
        && typeof message.payload.header.conversationId === "string"
        && decodeBase64(message.payload.header.sessionId) !== undefined
        && typeof message.payload.header.senderId === "string"
        && typeof message.payload.header.receiverId === "string"
        && decodeBase64(message.payload.header.ratchetPublicKey) !== undefined
        && typeof message.payload.header.previousChainLength === "number"
        && typeof message.payload.header.messageNumber === "number"
        && decodeBase64(message.payload.ciphertext) !== undefined;
  }
}

function rawToString(raw: unknown): string {
  if (Buffer.isBuffer(raw)) return raw.toString("utf8");
  if (raw instanceof ArrayBuffer) return Buffer.from(raw).toString("utf8");
  if (Array.isArray(raw)) {
    return Buffer.concat(raw as Buffer[]).toString("utf8");
  }
  return String(raw);
}

function decodeBase64(value: string): Buffer | undefined {
  if (typeof value !== "string") return undefined;
  if (value.length === 0 || value.length % 4 !== 0) return undefined;
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value)) return undefined;
  const decoded = Buffer.from(value, "base64");
  return decoded.toString("base64") === value ? decoded : undefined;
}
