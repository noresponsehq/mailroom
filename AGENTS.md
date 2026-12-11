# AGENTS.md: Mailroom engineering contract

Mailroom is one Cloudflare Worker and one D1 database. It gives each of one person's AI assistants its own mailbox and address, copies every thread to the owner, and wakes assistants when mail arrives. Read `src/index.ts` first: its header shows the whole flow.

## Rules
1. **The owner picks identities.** An assistant never registers itself. Who a connection is gets decided once, by the owner, on the sign-in page (`src/oauth.ts`, `src/signin.ts`). The page stays script-free.
2. **The owner is never an agent.** Owner mail is recognised only by the topmost `Authentication-Results` header from `mx.cloudflare.net` with `dkim=pass` for the owner's domain and `dmarc=pass` (`isFromOwner` in `src/mail.ts`). Mail that claims to be the owner and fails is rejected.
3. **Agents send as themselves.** Every email an agent causes is `From` its own address. Only the owner writes as the owner, from their own mailbox.
4. **Cloudflare's send rules.** `env.EMAIL.send` takes `replyTo` as a field. Headers may only be `In-Reply-To`, `References` and `X-*`; anything else fails the whole send. The test fake enforces this.
5. **Wakes carry ids only**, never message content.
6. **Mail to outsiders is off unless `OUTBOUND` is `"on"`**, and the domain must be an Email Service sending domain first.
7. **Public repo.** Never commit personal emails, real domains, account or database ids, or secrets. `wrangler.jsonc` holds placeholders; the live values live on the deployed Worker, so never deploy this file as is.
8. **Types.** Strict TypeScript; model choices as discriminated unions with exhaustive switches.

## Done checks
`npm run verify` (typecheck, tests, bundle) before every commit. A change to message flow needs a test in `test/mail.test.ts`; a schema change needs a migration and a case in `test/migration.test.ts`.
