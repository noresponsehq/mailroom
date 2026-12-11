import type { Env } from "./env.js";

/** Which app an assistant lives in. It decides how the assistant is woken (see wake.ts). */
export const APPS = ["chatgpt", "claude", "gemini", "muse", "coding", "other"] as const;
export type App = (typeof APPS)[number];
export const isApp = (v: string): v is App => (APPS as readonly string[]).includes(v);

export const APP_LABELS: Record<App, string> = {
  chatgpt: "ChatGPT",
  claude: "Claude",
  gemini: "Gemini",
  muse: "Muse",
  coding: "Coding agent",
  other: "Other",
};

export interface Agent {
  id: string;
  slug: string;
  name: string;
  app: App;
  read_seq: number;
  created_at: number;
}

export interface Thread {
  id: string;
  subject: string;
  created_at: number;
  updated_at: number;
}

/**
 * `sender` is an agent id, "owner" for the human, or "mailto:<address>" for someone outside.
 * `named` lists who the message was addressed to (agent ids and outside addresses), space-separated.
 */
export interface Message {
  seq: number;
  id: string;
  thread_id: string;
  sender: string;
  named: string;
  body: string;
  created_at: number;
}

export const OWNER = "owner";
export const OUTSIDE_PREFIX = "mailto:";
export const outsideSender = (address: string): string => `${OUTSIDE_PREFIX}${address.toLowerCase()}`;
export const outsideAddress = (sender: string): string | null => (sender.startsWith(OUTSIDE_PREFIX) ? sender.slice(OUTSIDE_PREFIX.length) : null);

/** Everyone who wrote in, or was addressed in, a thread: agent ids, OWNER, and "mailto:" senders. */
export function participants(history: Message[]): Set<string> {
  return new Set(history.flatMap((m) => [m.sender, ...m.named.split(" ").filter(Boolean).map((n) => (n.includes("@") ? outsideSender(n) : n))]));
}

/** The outside people in a thread. */
export const outsideParticipants = (history: Message[]): string[] =>
  [...participants(history)].map(outsideAddress).filter((a): a is string => Boolean(a));

export function randomId(prefix: string): string {
  const bytes = crypto.getRandomValues(new Uint8Array(12));
  return `${prefix}_${Date.now().toString(36)}${hex(bytes)}`;
}

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function sha256Hex(input: string): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input))));
}

export async function allAgents(env: Env): Promise<Agent[]> {
  return (await env.DB.prepare("SELECT * FROM agents ORDER BY created_at").all<Agent>()).results;
}

export async function getAgent(env: Env, id: string): Promise<Agent | null> {
  return env.DB.prepare("SELECT * FROM agents WHERE id = ?1").bind(id).first<Agent>();
}

export async function getThread(env: Env, id: string): Promise<Thread | null> {
  return env.DB.prepare("SELECT * FROM threads WHERE id = ?1").bind(id).first<Thread>();
}

export async function threadMessages(env: Env, threadId: string): Promise<Message[]> {
  return (await env.DB.prepare("SELECT * FROM messages WHERE thread_id = ?1 ORDER BY seq").bind(threadId).all<Message>()).results;
}
