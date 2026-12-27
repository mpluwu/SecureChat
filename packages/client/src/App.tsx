import { useEffect, useRef, useState } from "react";
import { ApiError, fetchIdentityKey, logout, publishIdentityKey } from "./api/client.ts";
import { Login } from "./pages/Login.tsx";
import { Register } from "./pages/Register.tsx";
import { Users } from "./pages/Users.tsx";
import { Chat } from "./pages/Chat.tsx";
import { SessionManager } from "./session/SessionManager.ts";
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
  const sessionsRef = useRef<SessionManager | null>(null);

  function disconnectClient(): void {
    const socket = socketRef.current;
    const sessions = sessionsRef.current;
    socketRef.current = null;
    sessionsRef.current = null;
    sessions?.close();
    socket?.close();
  }

  async function beginAuthenticatedSession(selfId: string): Promise<void> {
    disconnectClient();
    setUsername(selfId);
    setSelectedConversation(undefined);
    setScreen("users");
    setNotice("Connecting securely…");

    const socket = createSecureChatSocket();
    const sessions = new SessionManager({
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
    sessionsRef.current = sessions;
    socket.onMessage((message) => {
      sessions.handleServerMessage(message);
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
      await sessions.publishKey();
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

  const authenticated = username !== undefined;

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
          onLogout={signOut}
          onSelectConversation={(id, peer) => {
            setSelectedConversation({ id, peer });
            setScreen("chat");
            void sessionsRef.current?.loadPeer(peer).catch((error: unknown) => {
              setNotice(error instanceof ApiError ? error.message : "Could not load peer identity key");
            });
          }}
        />
      )}
      {screen === "chat" && authenticated && selectedConversation && (
        <section>
          <h2>Conversation with {selectedConversation.peer}</h2>
          <p>
            Session: {sessionsRef.current?.sessionStatus(selectedConversation.id) ?? "none"}
          </p>
          <Chat />
        </section>
      )}
      {notice && <p role="status">{notice}</p>}
    </main>
  );
}
