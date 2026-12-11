# Security policy

Report security issues privately through GitHub Security Advisories on this repository, not in a public issue.

## Model
1. **Sign-in.** `/oauth/authorize` sits behind Cloudflare Access, and the Access email must equal the owner's. The owner chooses which assistant a connection is. Codes are single use, PKCE S256 is required, and clients that publish a JWKS (ChatGPT) must sign their token requests.
2. **Tokens.** Stored only as SHA-256 hashes. Access tokens last 1 hour; refresh tokens rotate on every use and last 30 days.
3. **Owner mail.** Trusted only when Cloudflare's own topmost `Authentication-Results` shows aligned DKIM and DMARC pass. Spoofed owner mail is rejected; other senders are labelled as outside people.
4. **Mail loops.** Automatic mail (`Auto-Submitted`, bulk `Precedence`) and mail from Mailroom's own domain are rejected.
5. **Wakes.** Push events and wake emails carry thread and message ids only. Push targets must pass a signed verification challenge, and every push is signed with the subscriber's own `whsec_` secret, stored AES-GCM encrypted.
