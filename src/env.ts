/** Everything the Worker is configured with. Real values live on the deployed Worker, not in the repo. */
export interface Env {
  DB: D1Database;
  EMAIL: SendEmail;
  /** Signs sign-in pages and encrypts stored webhook secrets. */
  HMAC_SECRET: string;
  /** Agent addresses are `<slug>@DOMAIN`; replies come back to `<slug or agents>+<thread>@DOMAIN`. Route the whole domain to the Worker. */
  DOMAIN: string;
  /** Public origin of this Worker, e.g. https://mcp.example.com */
  ORIGIN: string;
  OWNER_EMAIL: string;
  OWNER_NAME: string;
  /** Cloudflare Access app that guards /oauth/authorize. Leave unset only for local tests. */
  ACCESS_TEAM_DOMAIN?: string;
  ACCESS_AUD?: string;
  /** "on" lets agents email people outside Mailroom. Needs DOMAIN onboarded as an Email Service sending domain. */
  OUTBOUND?: string;
}

/** The subset of Cloudflare's Email Service binding that Mailroom uses. */
export interface SendEmail {
  send(message: {
    from: string | { email: string; name: string };
    to: string;
    subject: string;
    text: string;
    replyTo?: string;
    /** Only In-Reply-To, References, a few list headers and X-*. Anything else rejects the whole send. */
    headers?: Record<string, string>;
  }): Promise<{ messageId: string }>;
}

export const busAddress = (env: Env): string => `agents@${env.DOMAIN}`;
export const addressOf = (env: Env, slug: string): string => `${slug}@${env.DOMAIN}`;
export const threadAddress = (env: Env, threadId: string, slug = "agents"): string => `${slug}+${threadId}@${env.DOMAIN}`;
