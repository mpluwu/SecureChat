// Owner: A – registration form, calls POST /api/register.
import { useState } from "react";
import { ApiError, register } from "../api/client.ts";

export interface RegisterProps {
  onAuthenticated?: (username: string) => void | Promise<void>;
}

export function Register({ onAuthenticated }: RegisterProps = {}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [message, setMessage] = useState("");

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setMessage("");
    try {
      const response = await register({ username, password });
      setMessage("Account created");
      await onAuthenticated?.(response.user.username);
    } catch (error) {
      setMessage(error instanceof ApiError ? error.message : "Registration failed");
    }
  }

  return (
    <section>
      <h2>Register</h2>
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
        <button type="submit">Create account</button>
      </form>
      {message && <p>{message}</p>}
    </section>
  );
}
