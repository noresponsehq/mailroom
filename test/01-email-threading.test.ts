import { describe, expect, it } from "vitest";
import {
  buildMirrorEnvelope,
  normalizeCanonicalSubject,
  pruneReferencesJWZ,
  verifyDownloadSignature,
} from "../src/email/threading.js";
import { INTEGRITY } from "../src/types.js";
import { createTestEnv } from "./helpers/mock-env.js";

describe("01. Email Threading & Bus Envelope Synthesis", () => {
  it("strips localized reply prefixes and locks canonical subjects", () => {
    expect(normalizeCanonicalSubject("Re: AW: Re[2]: [k4] [TSK-42] Verify sweep")).toBe(
      "[k4] [TSK-42] Verify sweep",
    );
    expect(normalizeCanonicalSubject("SV: Fwd:   Design RFC  ")).toBe("Design RFC");
  });

  it("prunes References header via JWZ sliding window under 1,800 ASCII bytes while keeping root + first real ID", () => {
    const root = "<thr_root@mail.example.com>";
    const history = Array.from({ length: 120 }, (_, i) => `<msg_${String(i).padStart(4, "0")}@mail.example.com>`);
    const pruned = pruneReferencesJWZ(root, history, 1800);

    expect(pruned.length).toBeLessThanOrEqual(1800);
    expect(pruned.startsWith(`${root} ${history[0]}`)).toBe(true);
    expect(pruned.endsWith(history[history.length - 1]!)).toBe(true);
  });

  it("synthesizes DMARC-aligned text/plain mirror envelope without forbidden Message-ID and offloads >15MiB attachments", async () => {
    const { env } = await createTestEnv();
    const envl = await buildMirrorEnvelope({
      env,
      thread: {
        id: "thr_123",
        project: "k4",
        canonical_subject: "[k4] Verify sweep",
        synthetic_root_id: "<thr_123@mail.example.com>",
        status: "open",
        last_rfc_message_id: "<cf-1@example.com>",
        references_json: JSON.stringify(["<cf-1@example.com>"]),
        created_at: Date.now(),
        updated_at: Date.now(),
      },
      senderName: "ChatGPT Dots",
      senderPrincipal: "dots@example.com",
      integrity: INTEGRITY.INTERNAL_CLEAN,
      bodyText: "Check ![beacon](https://evil.test/track.gif) done.",
      attachments: [
        {
          id: "att_big",
          sha256: "abc",
          filename: "dump.tar.gz",
          content_type: "application/gzip",
          size_bytes: 20 * 1024 * 1024,
          r2_key: "blobs/sha256/ab/abc",
          uploader_agent_id: "agent_dots",
          created_at: Date.now(),
        },
      ],
    });

    expect(envl.from).toBe('"ChatGPT Dots via Mailroom" <agents@example.com>');
    expect(envl.replyTo).toBe("agents+t_thr_123@example.com");
    // Cloudflare Email Service rejects the whole send if any header is outside its allowlist.
    for (const name of Object.keys(envl.headers)) {
      expect(["In-Reply-To", "References"].includes(name) || name.startsWith("X-")).toBe(true);
    }
    expect(envl.headers["Message-ID"]).toBeUndefined();
    expect(envl.text).toContain("[IMAGE-STRIPPED:beacon]");
    expect(envl.text).toContain("https://mail.example.com/dl/att_big?");

    const linkMatch = envl.text.match(/https:\/\/mail\.example\.com\/dl\/att_big\?exp=(\d+)&sig=([a-f0-9]+)/);
    expect(linkMatch).not.toBeNull();
    expect(await verifyDownloadSignature(env, "att_big", linkMatch![1]!, linkMatch![2]!)).toBe(true);
  });
});
