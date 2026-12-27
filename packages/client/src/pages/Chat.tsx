// Owner: C – message list + input. Shows plaintext only after successful decryption.
// Uses components from B (Fingerprint, VerifyBadge, KeyChangeWarning) in the header.
import {
  type CSSProperties,
  type FormEvent,
  useEffect,
  useRef,
  useState,
} from "react";

/* ------------------------------------------------------------------ *
 * TODO: Replace these placeholder types & stubs with real imports:   *
 *   - VerifyBadge      from "../components/VerifyBadge"              *
 *   - KeyChangeWarning from "../components/KeyChangeWarning"         *
 *   - SessionManager   (and its real event/method signatures)        *
 * ------------------------------------------------------------------ */

export type PeerKeyStatus = "unverified" | "verified" | "key-changed";

export type HandshakeStatus =
  | "idle"
  | "pending"
  | "established"
  | "failed"
  | "cancelled";

export interface DecryptedChatMessage {
  id: string;
  conversationId: string;
  senderId: string;
  direction: "outgoing" | "incoming";
  text: string;
  timestamp: number;
}

export interface DecryptionErrorEvent {
  conversationId: string;
  reason: string;
  timestamp: number;
  messageNumber?: number;
}

/**
 * Minimal adapter interface around your real SessionManager.
 * Map your SessionManager's actual methods/events onto these inside the parent
 * or update the calls directly below.
 */
export interface ChatSessionAdapter {
  getHandshakeStatus(conversationId: string, peerId: string): HandshakeStatus;
  getPeerKeyStatus(peerId: string): PeerKeyStatus;
  getMessages(conversationId: string): DecryptedChatMessage[];
  sendEncryptedMessage(
    conversationId: string,
    peerId: string,
    plaintext: string,
  ): Promise<DecryptedChatMessage>;
  onIncomingMessage(
    conversationId: string,
    cb: (msg: DecryptedChatMessage) => void,
  ): () => void;
  onDecryptionError(
    conversationId: string,
    cb: (err: DecryptionErrorEvent) => void,
  ): () => void;
  onHandshakeStatusChange(
    conversationId: string,
    cb: (status: HandshakeStatus) => void,
  ): () => void;
  onPeerKeyStatusChange(
    peerId: string,
    cb: (status: PeerKeyStatus) => void,
  ): () => void;
}

// Placeholder components — swap out for B's real imports
function VerifyBadge({ status }: { status: PeerKeyStatus }) {
  const palette: Record<PeerKeyStatus, { bg: string; fg: string; label: string }> = {
    verified: { bg: "#e6f4ea", fg: "#137333", label: "Verified" },
    unverified: { bg: "#fef7e0", fg: "#b06000", label: "Unverified key" },
    "key-changed": { bg: "#fce8e6", fg: "#c5221f", label: "Key changed" },
  };
  const { bg, fg, label } = palette[status];
  return (
    <span
      style={{
        display: "inline-flex",
        alignItems: "center",
        padding: "2px 10px",
        borderRadius: 999,
        fontSize: 12,
        fontWeight: 600,
        backgroundColor: bg,
        color: fg,
      }}
    >
      {label}
    </span>
  );
}

function KeyChangeWarning({
  peerId,
  onOpenVerify,
}: {
  peerId: string;
  onOpenVerify?: () => void;
}) {
  return (
    <div
      role="alert"
      style={{
        display: "flex",
        justifyContent: "space-between",
        alignItems: "center",
        gap: 12,
        padding: "10px 14px",
        backgroundColor: "#fce8e6",
        borderBottom: "1px solid #f5c2c0",
        color: "#a50e0e",
        fontSize: 13,
      }}
    >
      <span>
        <strong>Security warning:</strong> {peerId}&apos;s identity key changed.
        Verification has been cleared and messaging is paused until you re-verify
        the fingerprint out of band.
      </span>
      {onOpenVerify && (
        <button type="button" onClick={onOpenVerify} style={styles.secondaryBtn}>
          Verify key
        </button>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ *
 * Chat page                                                          *
 * ------------------------------------------------------------------ */

export interface ChatProps {
  conversationId: string;
  currentUserId: string;
  peerId: string;
  sessionManager: ChatSessionAdapter;
  onOpenVerify?: () => void;
  onStartHandshake?: () => void;
}

interface SecurityAlert {
  id: string;
  kind: "decrypt" | "send" | "handshake";
  text: string;
  timestamp: number;
}

function formatTime(ts: number): string {
  return new Date(ts).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
  });
}

function statusLabel(status: HandshakeStatus): string {
  switch (status) {
    case "established":
      return "End-to-end encrypted";
    case "pending":
      return "Completing handshake…";
    case "failed":
      return "Handshake failed";
    case "cancelled":
      return "Handshake cancelled";
    default:
      return "Handshake not started";
  }
}

export function Chat({
  conversationId,
  currentUserId,
  peerId,
  sessionManager,
  onOpenVerify,
  onStartHandshake,
}: ChatProps) {
  const [messages, setMessages] = useState<DecryptedChatMessage[]>(() =>
    sessionManager.getMessages(conversationId),
  );
  const [handshakeStatus, setHandshakeStatus] = useState<HandshakeStatus>(() =>
    sessionManager.getHandshakeStatus(conversationId, peerId),
  );
  const [peerKeyStatus, setPeerKeyStatus] = useState<PeerKeyStatus>(() =>
    sessionManager.getPeerKeyStatus(peerId),
  );
  const [draft, setDraft] = useState("");
  const [isSending, setIsSending] = useState(false);
  const [activeAlert, setActiveAlert] = useState<SecurityAlert | null>(null);

  const bottomRef = useRef<HTMLDivElement | null>(null);

  // Sync state & wire subscriptions whenever the active conversation or peer changes
  useEffect(() => {
    setMessages(sessionManager.getMessages(conversationId));
    setHandshakeStatus(sessionManager.getHandshakeStatus(conversationId, peerId));
    setPeerKeyStatus(sessionManager.getPeerKeyStatus(peerId));
    setActiveAlert(null);
    setDraft("");

    const unsubMsg = sessionManager.onIncomingMessage(conversationId, (msg) => {
      setMessages((prev) =>
        prev.some((m) => m.id === msg.id) ? prev : [...prev, msg],
      );
    });

    const unsubErr = sessionManager.onDecryptionError(conversationId, (err) => {
      const seqInfo =
        err.messageNumber !== undefined ? ` (msg #${err.messageNumber})` : "";
      setActiveAlert({
        id: `dec-${err.timestamp}-${Math.random().toString(36).slice(2, 8)}`,
        kind: "decrypt",
        text: `Incoming message rejected${seqInfo}: ${err.reason}. It may have been tampered with or replayed, and was not added to the chat.`,
        timestamp: err.timestamp,
      });
    });

    const unsubHs = sessionManager.onHandshakeStatusChange(
      conversationId,
      (status) => {
        setHandshakeStatus(status);
        if (status === "failed" || status === "cancelled") {
          setActiveAlert({
            id: `hs-${Date.now()}`,
            kind: "handshake",
            text:
              status === "failed"
                ? "Secure handshake failed. Sending is disabled until a new handshake succeeds."
                : "Handshake was cancelled. Verify the peer key and restart the session.",
            timestamp: Date.now(),
          });
        }
      },
    );

    const unsubKey = sessionManager.onPeerKeyStatusChange(peerId, (status) => {
      setPeerKeyStatus(status);
    });

    return () => {
      unsubMsg();
      unsubErr();
      unsubHs();
      unsubKey();
    };
  }, [conversationId, peerId, sessionManager]);

  // Keep latest message visible
  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages.length]);

  const canSend =
    handshakeStatus === "established" && peerKeyStatus === "verified" && !isSending;

  let disabledReason: string | null = null;
  if (peerKeyStatus === "key-changed") {
    disabledReason = "Sending paused because this peer's identity key changed.";
  } else if (peerKeyStatus === "unverified") {
    disabledReason = "Verify this peer's fingerprint before starting an encrypted session.";
  } else if (handshakeStatus !== "established") {
    disabledReason =
      handshakeStatus === "pending"
        ? "Waiting for the authenticated handshake to complete…"
        : "Complete the handshake before sending messages.";
  }

  async function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const text = draft.trim();
    if (!text || !canSend) return;

    setIsSending(true);
    setActiveAlert(null);

    try {
      const sent = await sessionManager.sendEncryptedMessage(
        conversationId,
        peerId,
        text,
      );
      setMessages((prev) =>
        prev.some((m) => m.id === sent.id) ? prev : [...prev, sent],
      );
      setDraft("");
    } catch (err: unknown) {
      const reason = err instanceof Error ? err.message : String(err);
      // Keep the draft intact so the user does not lose unsent text
      setActiveAlert({
        id: `send-${Date.now()}`,
        kind: "send",
        text: `Message could not be encrypted or sent: ${reason}`,
        timestamp: Date.now(),
      });
    } finally {
      setIsSending(false);
    }
  }

  return (
    <div style={styles.page}>
      {/* Header */}
      <header style={styles.header}>
        <div style={styles.headerLeft}>
          <h2 style={styles.peerTitle}>{peerId}</h2>
          <span style={styles.statusText}>{statusLabel(handshakeStatus)}</span>
        </div>

        <div style={styles.headerRight}>
          <VerifyBadge status={peerKeyStatus} />
          {peerKeyStatus === "unverified" && onOpenVerify && (
            <button type="button" onClick={onOpenVerify} style={styles.secondaryBtn}>
              Verify
            </button>
          )}
          {peerKeyStatus === "verified" &&
            handshakeStatus !== "established" &&
            handshakeStatus !== "pending" &&
            onStartHandshake && (
              <button
                type="button"
                onClick={onStartHandshake}
                style={styles.secondaryBtn}
              >
                Start handshake
              </button>
            )}
        </div>
      </header>

      {/* Key-change banner (fail-closed) */}
      {peerKeyStatus === "key-changed" && (
        <KeyChangeWarning peerId={peerId} onOpenVerify={onOpenVerify} />
      )}

      {/* Decryption / verification / send / handshake error banner */}
      {activeAlert && (
        <div role="alert" style={styles.errorBanner}>
          <span>
            <strong>
              {activeAlert.kind === "decrypt"
                ? "Decryption / verification failed:"
                : activeAlert.kind === "handshake"
                  ? "Session error:"
                  : "Send failed:"}
            </strong>{" "}
            {activeAlert.text}
          </span>
          <button
            type="button"
            onClick={() => setActiveAlert(null)}
            style={styles.dismissBtn}
            aria-label="Dismiss warning"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Active conversation messages */}
      <main style={styles.messageList} aria-live="polite">
        {messages.length === 0 ? (
          <div style={styles.emptyState}>
            {disabledReason ?? "No messages yet. Say hello over your encrypted session."}
          </div>
        ) : (
          messages.map((msg) => {
            const isMine =
              msg.direction === "outgoing" || msg.senderId === currentUserId;
            return (
              <div
                key={msg.id}
                style={{
                  ...styles.bubbleRow,
                  justifyContent: isMine ? "flex-end" : "flex-start",
                }}
              >
                <div
                  style={{
                    ...styles.bubble,
                    ...(isMine ? styles.bubbleOutgoing : styles.bubbleIncoming),
                  }}
                >
                  <div style={styles.bubbleText}>{msg.text}</div>
                  <div
                    style={{
                      ...styles.bubbleMeta,
                      color: isMine ? "rgba(255,255,255,0.8)" : "#5f6368",
                    }}
                  >
                    {formatTime(msg.timestamp)}
                  </div>
                </div>
              </div>
            );
          })
        )}
        <div ref={bottomRef} />
      </main>

      {/* Composer */}
      <footer style={styles.composerWrapper}>
        {disabledReason && <div style={styles.disabledHint}>{disabledReason}</div>}
        <form onSubmit={handleSubmit} style={styles.composerForm}>
          <input
            type="text"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder={
              canSend ? "Write an encrypted message…" : "Messaging unavailable"
            }
            disabled={!canSend}
            autoComplete="off"
            style={{
              ...styles.input,
              backgroundColor: canSend ? "#ffffff" : "#f1f3f4",
              cursor: canSend ? "text" : "not-allowed",
            }}
          />
          <button
            type="submit"
            disabled={!canSend || draft.trim().length === 0}
            style={{
              ...styles.sendBtn,
              opacity: !canSend || draft.trim().length === 0 ? 0.5 : 1,
              cursor:
                !canSend || draft.trim().length === 0 ? "not-allowed" : "pointer",
            }}
          >
            {isSending ? "Sending…" : "Send"}
          </button>
        </form>
      </footer>
    </div>
  );
}

export default Chat;

/* ------------------------------------------------------------------ *
 * Inline styles (avoids assuming Tailwind or an external CSS file)   *
 * ------------------------------------------------------------------ */

const styles: Record<string, CSSProperties> = {
  page: {
    display: "flex",
    flexDirection: "column",
    height: "100%",
    minHeight: 480,
    backgroundColor: "#f8f9fa",
    fontFamily: "system-ui, -apple-system, sans-serif",
    color: "#202124",
    border: "1px solid #dadce0",
    borderRadius: 8,
    overflow: "hidden",
  },
  header: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    flexWrap: "wrap",
    gap: 12,
    padding: "12px 16px",
    backgroundColor: "#ffffff",
    borderBottom: "1px solid #dadce0",
  },
  headerLeft: {
    display: "flex",
    flexDirection: "column",
    gap: 2,
  },
  headerRight: {
    display: "flex",
    alignItems: "center",
    gap: 8,
  },
  peerTitle: {
    margin: 0,
    fontSize: 16,
    fontWeight: 600,
  },
  statusText: {
    fontSize: 12,
    color: "#5f6368",
  },
  errorBanner: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    gap: 12,
    padding: "10px 14px",
    backgroundColor: "#fff4e5",
    borderBottom: "1px solid #f6d5a8",
    color: "#8a4b00",
    fontSize: 13,
  },
  messageList: {
    flex: 1,
    overflowY: "auto",
    padding: 16,
    display: "flex",
    flexDirection: "column",
    gap: 8,
  },
  emptyState: {
    margin: "auto",
    color: "#5f6368",
    fontSize: 13,
    textAlign: "center",
    maxWidth: 320,
  },
  bubbleRow: {
    display: "flex",
    width: "100%",
  },
  bubble: {
    maxWidth: "70%",
    padding: "8px 12px",
    borderRadius: 12,
    wordBreak: "break-word",
    whiteSpace: "pre-wrap",
    boxShadow: "0 1px 1px rgba(0,0,0,0.06)",
  },
  bubbleOutgoing: {
    backgroundColor: "#1a73e8",
    color: "#ffffff",
    borderBottomRightRadius: 4,
  },
  bubbleIncoming: {
    backgroundColor: "#ffffff",
    color: "#202124",
    border: "1px solid #e0e0e0",
    borderBottomLeftRadius: 4,
  },
  bubbleText: {
    fontSize: 14,
    lineHeight: 1.4,
  },
  bubbleMeta: {
    marginTop: 4,
    fontSize: 11,
    textAlign: "right",
  },
  composerWrapper: {
    padding: "10px 16px 14px",
    backgroundColor: "#ffffff",
    borderTop: "1px solid #dadce0",
  },
  disabledHint: {
    fontSize: 12,
    color: "#b06000",
    marginBottom: 6,
  },
  composerForm: {
    display: "flex",
    gap: 8,
  },
  input: {
    flex: 1,
    padding: "10px 12px",
    fontSize: 14,
    border: "1px solid #dadce0",
    borderRadius: 6,
    outline: "none",
  },
  sendBtn: {
    padding: "10px 18px",
    fontSize: 14,
    fontWeight: 600,
    color: "#ffffff",
    backgroundColor: "#1a73e8",
    border: "none",
    borderRadius: 6,
  },
  secondaryBtn: {
    padding: "6px 10px",
    fontSize: 12,
    fontWeight: 600,
    color: "#1a73e8",
    backgroundColor: "#ffffff",
    border: "1px solid #dadce0",
    borderRadius: 6,
    cursor: "pointer",
  },
  dismissBtn: {
    padding: "4px 8px",
    fontSize: 12,
    backgroundColor: "transparent",
    border: "1px solid #c9924a",
    color: "#8a4b00",
    borderRadius: 4,
    cursor: "pointer",
    flexShrink: 0,
  },
};
