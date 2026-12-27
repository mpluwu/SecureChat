// Owner: A – username/password form, calls POST /api/login, then generates a fresh identity key (B).
import { useState } from "react";
import { ApiError, login } from "../api/client.ts";

export function Login() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [message, setMessage] = useState("");

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setMessage("");
    try {
      const response = await login({ username, password });
      setMessage(`Logged in as ${response.user.username}`);
      window.dispatchEvent(new CustomEvent("securechat:authenticated", {
        detail: response.user,
      }));
    } catch (error) {
      setMessage(error instanceof ApiError ? error.message : "Login failed");
    }
  }

  return (
    <section>
      <h2>Login</h2>
      <form onSubmit={submit}>
        <label>
          Username
          <input value={username} onChange={(event) => setUsername(event.target.value)} />
        </label>
        <br />
        <label>
          Password
          <input type="password" value={password} onChange={(event) => setPassword(event.target.value)} />
        </label>
        <br />
        <button type="submit">Login</button>
      </form>
      {message && <p>{message}</p>}
    </section>
  );
}
