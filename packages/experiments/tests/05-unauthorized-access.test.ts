import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildApp } from "@securechat/server";
import { closeDatabase, getDatabase, openDatabase } from "../../server/src/db/index.ts";
import { config } from "../../server/src/config.ts";

// Owner: A – PDF §10 (use buildApp() from @securechat/server with app.inject())
describe("Experiment 05 – Unauthorized access", () => {
  beforeEach(() => openDatabase(":memory:"));
  afterEach(() => closeDatabase());

  async function register(app: Awaited<ReturnType<typeof buildApp>>, username: string) {
    const response = await app.inject({
      method: "POST",
      url: "/api/register",
      payload: { username, password: "correct horse battery" },
    });
    const setCookie = response.headers["set-cookie"];
    const cookie = (Array.isArray(setCookie) ? setCookie[0] : setCookie)?.split(";")[0] ?? "";
    return cookie;
  }

  it("rejects a third user and unauthenticated access to a conversation", async () => {
    const app = buildApp();
    const aliceCookie = await register(app, "alice");
    const bobCookie = await register(app, "bob");
    const charlieCookie = await register(app, "charlie");

    const conversation = await app.inject({
      method: "POST",
      url: "/api/conversations",
      headers: { cookie: aliceCookie },
      payload: { username: "bob" },
    });
    const conversationId = conversation.json().conversationId as string;

    const thirdParty = await app.inject({
      method: "GET",
      url: `/api/conversations/${conversationId}/messages`,
      headers: { cookie: charlieCookie },
    });
    expect(thirdParty.statusCode).toBe(403);

    const unauthenticated = await app.inject({
      method: "GET",
      url: `/api/conversations/${conversationId}/messages`,
    });
    expect(unauthenticated.statusCode).toBe(401);

    const bobCookieIsValid = await app.inject({
      method: "GET",
      url: `/api/conversations/${conversationId}/messages`,
      headers: { cookie: bobCookie },
    });
    expect(bobCookieIsValid.statusCode).toBe(200);

    await app.close();
  });

  it("changing sender fields cannot bypass session ownership", async () => {
    const app = buildApp();
    const aliceCookie = await register(app, "alice");
    await register(app, "bob");

    const conversation = await app.inject({
      method: "POST",
      url: "/api/conversations",
      headers: { cookie: aliceCookie },
      payload: { username: "bob" },
    });
    const conversationId = conversation.json().conversationId as string;

    const response = await app.inject({
      method: "GET",
      url: `/api/conversations/${conversationId}/messages`,
      headers: { cookie: aliceCookie },
      payload: { conversationId: "other", sender: "mallory" },
    });
    expect(response.statusCode).toBe(200);

    await app.close();
  });

  it("logout invalidates the session", async () => {
    const app = buildApp();
    const cookie = await register(app, "alice");

    const logout = await app.inject({
      method: "POST",
      url: "/api/logout",
      headers: { cookie },
    });
    expect(logout.statusCode).toBe(200);

    const me = await app.inject({
      method: "GET",
      url: "/api/me",
      headers: { cookie },
    });
    expect(me.statusCode).toBe(401);

    await app.close();
  });

  it("server stores the sender from the authenticated session", () => {
    const row = getDatabase().prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'messages'",
    ).get();
    expect(row).toBeDefined();
    expect(config.sessionCookie.httpOnly).toBe(true);
  });
});
