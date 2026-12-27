import { useEffect, useRef, useState } from "react";
import { toHex } from "@securechat/crypto-core";
import { ApiError, fetchIdentityKey, logout, publishIdentityKey } from "./api/client.ts";
import { Login } from "./pages/Login.tsx";
import { Register } from "./pages/Register.tsx";
import { Users } from "./pages/Users.tsx";
import { Chat } from "./pages/Chat.tsx";
import { Fingerprint } from "./components/Fingerprint.tsx";
import { ChatService } from "./session/ChatService.ts";
import { createSecureChatSocket, type SecureChatSocket } from "./ws/socket.ts";

// Minimal screen switching – no router needed for 4 screens.
export type Screen = "login" | "register" | "users" | "chat";

export function App() {
  const [screen, setScreen] = useState<Screen>("login");
  const [username, setUsername] = useState<string>();
  const [selectedConversation, setSelectedConversation] = useState<
    { id: string; peer: string } | undefined
  >();
  const [notice, setNotice] = useState("");
  const [, setSessionRevision] = useState(0);
  const socketRef = useRef<SecureChatSocket | null>(null);
  const chatRef = useRef<ChatService | null>(null);
  const fingerprintRef = useRef<HTMLDivElement | null>(null);
  const [presenceRevision, setPresenceRevision] = useState(0);

  function disconnectClient(): void {
    const socket = socketRef.current;
    const chat = chatRef.current;
    socketRef.current = null;
    chatRef.current = null;
    chat?.close();
    socket?.close();
  }

  async function beginAuthenticatedSession(selfId: string): Promise<void> {
    disconnectClient();
    setUsername(selfId);
    setSelectedConversation(undefined);
    setScreen("users");
    setNotice("Connecting securely…");

    const socket = createSecureChatSocket();
    const chat = new ChatService({
      selfId,
      send: (message) => socket.send(message),
      publishIdentityKey: async (publicKey) => {
        await publishIdentityKey(publicKey);
      },
      fetchIdentityKey: async (peer) => (await fetchIdentityKey(peer)).identityPublicKey,
      onChange: () => setSessionRevision((revision) => revision + 1),
      onWarning: (warning) => setNotice(`${warning.peerId}: ${warning.message}`),
    });
    socketRef.current = socket;
    chatRef.current = chat;
    socket.onMessage((message) => {
      chat.sessions.handleServerMessage(message);
      if (message.type === "presence") setPresenceRevision((revision) => revision + 1); // reload the user list
      if (message.type === "error") setNotice(message.message);
    });
    socket.socket.addEventListener("close", () => {
      if (socketRef.current !== socket) return;
      disconnectClient();
      setUsername(undefined);
      setScreen("login");
      setNotice("The secure connection closed. Please log in again.");
    });

    try {
      await socket.waitUntilOpen();
      if (socketRef.current !== socket) return;
      await chat.sessions.publishKey();
      if (socketRef.current === socket) setNotice("");
    } catch (error) {
      if (socketRef.current !== socket) return;
      disconnectClient();
      setUsername(undefined);
      setScreen("login");
      setNotice(error instanceof ApiError ? error.message : "Could not establish the secure connection");
    }
  }

  async function signOut(): Promise<void> {
    await logout();
    disconnectClient();
    setUsername(undefined);
    setSelectedConversation(undefined);
    setScreen("login");
    setNotice("");
  }

  useEffect(() => () => disconnectClient(), []);

  async function startSession(conversationId: string, peer: string): Promise<void> {
    setNotice("");
    try {
      await chatRef.current?.startSession(conversationId, peer);
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Could not start the secure session");
    }
  }

  /** The user compared the fingerprints outside SecureChat and pressed Verify. */
  function verifyPeer(peer: string, keyOnTheScreen: Uint8Array): void {
    try {
      chatRef.current?.sessions.markVerified(peer, keyOnTheScreen);
      setNotice("");
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Could not verify the key");
    }
  }

  const authenticated = username !== undefined;
  const chat = chatRef.current;
  const peerKey = selectedConversation && chat?.sessions.peerPublicKey(selectedConversation.peer);

  return (
    <main style={{ fontFamily: "system-ui", maxWidth: 720, margin: "2rem auto" }}>
      <h1>SecureChat</h1>
      <nav style={{ display: "flex", gap: 8, marginBottom: 16 }}>
        {(authenticated ? ["users", "chat"] as const : ["login", "register"] as const).map((s) => (
          <button
            key={s}
            onClick={() => setScreen(s)}
            disabled={screen === s || (s === "chat" && !selectedConversation)}
          >
            {s}
          </button>
        ))}
      </nav>
      {screen === "login" && <Login onAuthenticated={beginAuthenticatedSession} />}
      {screen === "register" && <Register onAuthenticated={beginAuthenticatedSession} />}
      {screen === "users" && authenticated && (
        <Users
          key={presenceRevision}
          onLogout={signOut}
          onSelectConversation={(id, peer) => {
            setSelectedConversation({ id, peer });
            setScreen("chat");
            setNotice("");
            void chatRef.current?.sessions.loadPeer(peer).catch((error: unknown) => {
              setNotice(error instanceof ApiError ? error.message : "Could not load peer identity key");
            });
          }}
        />
      )}
      {screen === "chat" && authenticated && selectedConversation && chat && (
        <section>
          <Chat
            conversationId={selectedConversation.id}
            currentUserId={username}
            peerId={selectedConversation.peer}
            sessionManager={chat}
            onOpenVerify={() => fingerprintRef.current?.scrollIntoView({ behavior: "smooth" })}
            onStartHandshake={() => void startSession(selectedConversation.id, selectedConversation.peer)}
          />
          <div ref={fingerprintRef}>
            {peerKey ? (
              <Fingerprint
                key={toHex(peerKey)} // a new key resets the "I compared" checkbox
                selfName={username}
                selfPublicKey={chat.sessions.ownPublicKey}
                peerName={selectedConversation.peer}
                peerPublicKey={peerKey}
                status={chat.sessions.peerStatus(selectedConversation.peer)}
                onVerify={(key) => verifyPeer(selectedConversation.peer, key)}
              />
            ) : (
              <p>{selectedConversation.peer} has no identity key yet. They have to log in first.</p>
            )}
          </div>
        </section>
      )}
      {notice && <p role="status">{notice}</p>}
    </main>
  );
}
