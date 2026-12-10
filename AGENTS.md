# L3NZO-NEXUS Repository Instructions

- **Strict GitHub Push Rule**: NEVER push to GitHub (`git push`) automatically during multi-step tasks or after intermediate fixes. Only push to GitHub once at the very end after everything is verified and the user explicitly says to push.
- **Secret Hygiene**: Never commit real `.env`, `.dev.vars`, `*.db`, `*.pem`, `*.key`, or real `packages/nexus-relay-server/wrangler.toml` (only track `wrangler.toml.example`).

