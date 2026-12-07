# AGENTS.md — Mailroom Engineering Contract

## Invariants
1. **D1 Limits:** Never exceed 90 bound parameters per SQL statement (`src/db/batch.ts`). Use `json_each(?)` for dynamic `IN` lists. Never emit raw `BEGIN`/`COMMIT`/`ROLLBACK` SQL; use `env.MAILROOM_DB.batch()`.
2. **Workers Free CPU/RAM:** Never buffer full 25 MiB MIME bodies in V8 heap. Always `tee()` raw inbound email streams straight to R2 and parse `<= 32 KiB` inline.
3. **Email Wire Rules:** Never call `message.forward()` for owner mirroring. Never pass a caller-set `Message-ID` header to `env.EMAIL.send()`. Keep `References` `<= 1,800` ASCII bytes via `pruneReferencesJWZ`. Mirror strictly as `text/plain; charset=utf-8`.
4. **Security Boundaries:** Never call `message.headers.get("authentication-results")`; always parse raw header index `0` via `verifyHumanOverseerRaw`. Never bypass `integrity_floor` taint monotonicity or SSRF allowlist validation.
5. **Agent Identity:** The owner's email is never an agent identity. Never bind an OAuth connector to the Cloudflare Access user; resolve agents through `src/auth/identity.ts`. Wake payloads carry ids only, never message content.
6. **Onboarding Text:** `src/onboarding/content.ts` is the single source for MCP instructions, the `mailroom_onboarding` prompt, the skill, `prompts/ONBOARDING.md` and `prompts/agents/*.md`. Edit it, then run `npm run gen:prompts`; never hand-edit generated files.
7. **Public Repo Hygiene:** Never commit personal emails, real domain bindings, D1 UUIDs, account IDs, or secrets. Keep live deployment configuration out of git.

## Done Checks
Run `npm run gen:prompts` after onboarding changes and `npm run verify` before every commit (`typecheck`, `vitest`, `esbuild` bundle, and end-to-end verification).
