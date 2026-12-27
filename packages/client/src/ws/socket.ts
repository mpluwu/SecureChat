/**
 * Owner: A
 * WebSocket connection to /ws, with typed send/receive.
 * Base64 conversion belongs at this network boundary.
 */
import type { ClientToServer, ServerToClient } from "@securechat/protocol";

export type SocketListener = (message: ServerToClient) => void;

export function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function fromBase64(value: string): Uint8Array {
  const binary = atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

export class SecureChatSocket {
  readonly socket: WebSocket;

  constructor(url = defaultWebSocketUrl()) {
    this.socket = new WebSocket(url);
  }

  get readyState(): number {
    return this.socket.readyState;
  }

  waitUntilOpen(): Promise<void> {
    if (this.socket.readyState === WebSocket.OPEN) return Promise.resolve();
    if (this.socket.readyState !== WebSocket.CONNECTING) {
      return Promise.reject(new Error("WebSocket is not connecting"));
    }

    return new Promise((resolve, reject) => {
      const cleanup = () => {
        this.socket.removeEventListener("open", handleOpen);
        this.socket.removeEventListener("error", handleError);
        this.socket.removeEventListener("close", handleClose);
      };
      const handleOpen = () => {
        cleanup();
        resolve();
      };
      const handleError = () => {
        cleanup();
        reject(new Error("WebSocket connection failed"));
      };
      const handleClose = () => {
        cleanup();
        reject(new Error("WebSocket closed before connecting"));
      };

      this.socket.addEventListener("open", handleOpen, { once: true });
      this.socket.addEventListener("error", handleError, { once: true });
      this.socket.addEventListener("close", handleClose, { once: true });
    });
  }

  onMessage(listener: SocketListener): void {
    this.socket.addEventListener("message", (event) => {
      try {
        listener(JSON.parse(String(event.data)) as ServerToClient);
      } catch {
        listener({
          type: "error",
          code: "invalid_message",
          message: "Server message was not valid JSON",
        });
      }
    });
  }

  send(message: ClientToServer): void {
    if (this.socket.readyState !== WebSocket.OPEN) {
      throw new Error("WebSocket is not open");
    }
    this.socket.send(JSON.stringify(message));
  }

  close(): void {
    this.socket.close();
  }
}

export const createSecureChatSocket = (url?: string): SecureChatSocket =>
  new SecureChatSocket(url);

function defaultWebSocketUrl(): string {
  const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${protocol}//${window.location.host}/ws`;
}
