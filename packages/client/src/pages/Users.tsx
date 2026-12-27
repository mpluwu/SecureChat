// Owner: A – list registered users, select a peer, logout button.
import { useEffect, useState } from "react";
import { ApiError, createConversation, listUsers, logout } from "../api/client.ts";

export interface UsersProps {
  onSelectConversation?: (conversationId: string, peer: string) => void;
  onLogout?: () => Promise<void>;
}

export function Users({ onSelectConversation, onLogout }: UsersProps = {}) {
  const [users, setUsers] = useState<Array<{ username: string; online: boolean }>>([]);
  const [message, setMessage] = useState("");

  useEffect(() => {
    void listUsers()
      .then((response) => setUsers(response.users))
      .catch((error) => setMessage(error instanceof ApiError ? error.message : "Could not load users"));
  }, []);

  async function select(username: string) {
    setMessage("");
    try {
      const conversation = await createConversation(username);
      onSelectConversation?.(conversation.conversationId, username);
    } catch (error) {
      setMessage(error instanceof ApiError ? error.message : "Could not start conversation");
    }
  }

  async function signOut() {
    try {
      if (onLogout) await onLogout();
      else await logout();
      setMessage("Logged out");
    } catch (error) {
      setMessage(error instanceof ApiError ? error.message : "Logout failed");
    }
  }

  return (
    <section>
      <h2>Users</h2>
      <button onClick={() => void signOut()}>Logout</button>
      <ul>
        {users.map((user) => (
          <li key={user.username}>
            <button onClick={() => void select(user.username)}>
              {user.username} ({user.online ? "online" : "offline"})
            </button>
          </li>
        ))}
      </ul>
      {message && <p>{message}</p>}
    </section>
  );
}
