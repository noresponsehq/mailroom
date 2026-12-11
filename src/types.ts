export type IntegrityLevel = 0 | 1 | 2 | 3;

export const INTEGRITY = {
  EXTERNAL_UNTRUSTED: 0 as IntegrityLevel,
  EXTERNAL_TAINTED: 1 as IntegrityLevel,
  INTERNAL_CLEAN: 2 as IntegrityLevel,
  HUMAN_VERIFIED: 3 as IntegrityLevel,
} as const;

export type ClaimEpoch = number & { readonly __brand: "ClaimEpoch" };

export function asClaimEpoch(n: number): ClaimEpoch {
  if (!Number.isInteger(n) || n < 0) {
    throw new Error(`Invalid claim_epoch: ${n}`);
  }
  return n as ClaimEpoch;
}

export type AgentRhythm = "mcp_local" | "cloud_async";
export type WakeKind = "mcp_events" | "routine_fire" | "gmail_wake" | "webhook" | "channel_ws" | "cursor";

export interface AgentRecord {
  id: string;
  email: string;
  name: string;
  lab: string;
  rhythm: AgentRhythm;
  min_integrity: IntegrityLevel;
  wake_kind: WakeKind;
  wake_target: string | null;
  cooldown_until: number;
  cursor_seq: number;
  created_at: number;
  /** bound: owns a distinct identity (picked or created by the owner at sign-in);
   *  unbound: placeholder from the retired self-registration flow (cannot act; owner reconnects);
   *  owner_console: the human owner's browser session (read-only);
   *  legacy_owner: pre-0003 record that carried the owner's email (read-only). */
  identity_status?: IdentityStatus;
  authorized_by?: string | null;
  client_family?: string | null;
  runtime?: string | null;
  capabilities?: string | null;
  schedule_note?: string | null;
  wake_secret_enc?: string | null;
  onboarded_at?: number | null;
}

export type IdentityStatus = "bound" | "unbound" | "owner_console" | "legacy_owner";

export interface SessionRecord {
  session_id: string;
  agent_id: string;
  integrity_watermark: IntegrityLevel;
  taint_sources_json: string;
  updated_at: number;
}

export interface ThreadRecord {
  id: string;
  project: string;
  canonical_subject: string;
  synthetic_root_id: string;
  status: string;
  last_rfc_message_id: string | null;
  references_json: string;
  created_at: number;
  updated_at: number;
}

export interface MessageRecord {
  seq: number;
  id: string;
  thread_id: string;
  project: string;
  sender_agent_id: string | null;
  principal: string;
  integrity_floor: IntegrityLevel;
  taint_sources_json: string;
  msg_type: string;
  rfc_message_id: string | null;
  in_reply_to: string | null;
  subject: string;
  body_preview: string;
  r2_eml_key: string | null;
  attachments_json: string;
  created_at: number;
}

export interface AttachmentRecord {
  id: string;
  sha256: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  r2_key: string;
  uploader_agent_id: string | null;
  created_at: number;
}

export interface TaskRecord {
  id: string;
  project: string;
  title: string;
  acceptance_spec: string;
  status: "open" | "claimed" | "yielded" | "pending_witness" | "done";
  claimant_agent_id: string | null;
  claimant_lab: string | null;
  claim_epoch: number;
  heartbeat_expires_at: number;
  handoff_json: string | null;
  state_hash: string | null;
  created_at: number;
  updated_at: number;
}

export interface LeaseRecord {
  id: string;
  project: string;
  path_glob: string;
  task_id: string;
  claim_epoch: number;
  holder_agent_id: string;
  expires_at: number;
}

export interface ExecutionReceiptRecord {
  id: string;
  kind: "r2_artifact" | "ci_check" | "test_run" | "blind_witness";
  task_id: string | null;
  claim_epoch: number | null;
  state_hash: string | null;
  exit_code: number | null;
  artifact_id: string | null;
  issuer: string;
  hmac_sig: string;
  created_at: number;
}

export interface DecisionRfcRecord {
  id: string;
  project: string;
  thread_id: string | null;
  title: string;
  options_json: string;
  lenses_json: string;
  status: "open_blind" | "decided" | "blocked_sentinel" | "escalated_human";
  quorum: number;
  deadline_at: number;
  winning_option: string | null;
  created_at: number;
  decided_at: number | null;
}

export interface DecisionVoteRecord {
  id: string;
  rfc_id: string;
  agent_id: string;
  lab: string;
  lens: string | null;
  choice: string;
  rationale: string;
  blocking_evidence_receipt_id: string | null;
  sealed: number;
  created_at: number;
}

export interface QueuePointerPayload {
  kind: "mirror_email" | "wake_agent" | "email_event";
  idempotency_key: string;
  message_id?: string;
  thread_id?: string;
  agent_id?: string;
  claim_epoch?: number;
  event_id?: string;
  /** Why the agent is being woken: wake_target, addressed, thread_reply, mention (comma-separated). */
  reason?: string;
}

export interface SendEmailBinding {
  send(message: {
    from: string;
    to: string | string[];
    subject: string;
    text?: string;
    replyTo?: string;
    /** Only In-Reply-To, References, a few list headers and X-*; anything else rejects the whole send. */
    headers?: Record<string, string>;
    attachments?: Array<{
      filename: string;
      content: string;
      type: string;
      disposition?: "attachment" | "inline";
    }>;
  }): Promise<{ messageId?: string } | void>;
}

export interface Env {
  MAILROOM_DB: D1Database;
  MAILROOM_BLOBS: R2Bucket;
  MAILROOM_QUEUE: Queue<QueuePointerPayload>;
  EMAIL?: SendEmailBinding;

  MAILROOM_DOMAIN: string;
  MAILROOM_MCP_ORIGIN: string;
  MAILROOM_MAIL_ORIGIN: string;
  MAILROOM_BUS_ADDRESS: string;
  MAILROOM_WAKE_ADDRESS: string;
  MAILROOM_OWNER_EMAIL: string;
  MAILROOM_OWNER_NAME?: string;
  MAILROOM_OWNER_TIMEZONE?: string;
  MAILROOM_QUIET_START_HOUR?: string;
  MAILROOM_QUIET_END_HOUR?: string;
  MAILROOM_ALLOWED_WEBHOOK_HOSTS?: string;
  MAILROOM_GEMINI_WAKE_TO?: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
  CF_ACCESS_REQUIRED?: string;

  HMAC_SECRET: string;
  BEARER_TOKENS_JSON?: string;
  GITHUB_WEBHOOK_SECRET?: string;
  GITHUB_TOKEN?: string;
  MAILROOM_CHANNEL_HUB?: DurableObjectNamespace;
}

export interface AuthContext {
  agent: AgentRecord;
  session_id: string;
  scope: string;
  auth_method: "oauth" | "bearer";
}
