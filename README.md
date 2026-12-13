# TholsVault

TholsVault is a private personal digital locker for storing important documents, managing temporary uploads, and sharing selected files through controlled links.

## Current status

**Foundation prototype — not ready for real personal documents.**

Deployment trigger: production branch is configured as `feature/tholsvault-foundation`.

The current dashboard is a UI prototype. Authentication, database access, file storage, encryption, sharing, and expiry enforcement are not implemented yet.

## Architecture

- **Frontend:** React, Vite, TypeScript, Tailwind-ready styling
- **Runtime/API:** Cloudflare Workers using the Cloudflare Vite plugin
- **Database:** Cloudflare D1 (planned)
- **Object storage:** Private Cloudflare R2 bucket (planned)
- **Expiry processing:** Cloudflare Cron Triggers (planned)
- **Bot protection:** Cloudflare Turnstile (planned)

## Local development

Requirements: Node.js 20.19+ or 22.12+, and npm.

```bash
npm install
npm run dev
```

Build and type-check:

```bash
npm run typecheck
npm run build
```

## API health check

The foundation Worker exposes:

```
GET /api/health
```

## Security requirements before production

- Private R2 buckets only; never expose permanent public object URLs.
- Authenticate users and authorize every document operation on the server.
- Encrypt sensitive file contents client-side before upload; do not store encryption keys in D1 or Worker logs.
- Design key recovery carefully: losing the encryption key must not silently make files recoverable by an administrator.
- Use short-lived, revocable application share grants and enforce expiry on every request.
- Temporary files must become inaccessible at their expiry timestamp; scheduled cleanup subsequently removes the R2 object.
- Add rate limiting, audit logging, upload validation, malware-risk controls, backup/recovery testing, and security tests.
- Do not upload real Aadhaar, PAN, financial, or other sensitive documents until these controls have been implemented and independently reviewed.

## Cloudflare resources

No production Cloudflare resources or credentials are configured in this repository yet. D1 and R2 bindings will be added after creating the resources in the correct Cloudflare account.
