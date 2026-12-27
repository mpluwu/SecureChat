// Owner: A – registration form, calls POST /api/register.
import { useState } from "react";
import { ApiError, register } from "../api/client.ts";

export function Register() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [message, setMessage] = useState("");

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setMessage("");
    try {
      await register({ username, password });
      setMessage("Account created");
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
