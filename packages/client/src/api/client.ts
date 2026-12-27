/**
 * Owner: A
 * Typed fetch wrappers for the REST API (types from @securechat/protocol).
 * Always send credentials: "same-origin" so the session cookie is included.
 */
import type {
  ConversationMessagesResponse,
  ConversationResponse,
  IdentityKeyResponse,
  LoginRequest,
  LoginResponse,
  LogoutResponse,
  MeResponse,
  PublishIdentityKeyResponse,
  RegisterRequest,
  RegisterResponse,
  UserListResponse,
} from "@securechat/protocol";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

async function apiRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body !== undefined && !headers.has("content-type")) {
    headers.set("content-type", "application/json");
  }

  const response = await fetch(path, {
    ...init,
    headers,
    credentials: "same-origin",
  });

  let body: unknown;
  try {
    body = await response.json();
  } catch {
    body = undefined;
  }

  if (!response.ok) {
    const error = body as { error?: { code?: string; message?: string } } | undefined;
    throw new ApiError(
      response.status,
      error?.error?.code ?? "internal_error",
      error?.error?.message ?? `Request failed (${response.status})`,
    );
  }
  return body as T;
}

export function register(input: RegisterRequest): Promise<RegisterResponse> {
  return apiRequest("/api/register", { method: "POST", body: JSON.stringify(input) });
}

export function login(input: LoginRequest): Promise<LoginResponse> {
  return apiRequest("/api/login", { method: "POST", body: JSON.stringify(input) });
}

export function logout(): Promise<LogoutResponse> {
  return apiRequest("/api/logout", { method: "POST" });
}

export function me(): Promise<MeResponse> {
  return apiRequest("/api/me");
}

export function listUsers(): Promise<UserListResponse> {
  return apiRequest("/api/users");
}

export function publishIdentityKey(publicKeyBase64: string): Promise<PublishIdentityKeyResponse> {
  return apiRequest("/api/keys/identity", {
    method: "PUT",
    body: JSON.stringify({ identityPublicKey: publicKeyBase64 }),
  });
}

export function fetchIdentityKey(username: string): Promise<IdentityKeyResponse> {
  return apiRequest(`/api/keys/identity/${encodeURIComponent(username)}`);
}

export function createConversation(username: string): Promise<ConversationResponse> {
  return apiRequest("/api/conversations", {
    method: "POST",
    body: JSON.stringify({ username }),
  });
}

export function fetchConversationMessages(conversationId: string): Promise<ConversationMessagesResponse> {
  return apiRequest(`/api/conversations/${encodeURIComponent(conversationId)}/messages`);
}
