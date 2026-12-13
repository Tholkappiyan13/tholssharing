# TholsVault

TholsVault is a private personal digital locker for storing important documents, managing expiring temporary uploads, and sharing selected permanent documents through controlled links.

## Production architecture

- **Frontend:** React, Vite and TypeScript
- **Runtime and API:** Cloudflare Workers with Cloudflare Vite plugin v2
- **Metadata:** Cloudflare D1
- **Encrypted file objects:** Private Cloudflare R2
- **Authentication:** Better Auth with owner-only account setup
- **Encryption:** Browser-side AES-256-GCM encryption with per-file data keys
- **Expiry:** Worker enforcement and scheduled cleanup for temporary files
- **Installable app:** Web app manifest and SVG app icon

## Security model

- Permanent documents are encrypted in the browser before upload.
- The vault key is protected by a passphrase and a separate recovery key.
- Permanent share links carry a random decryption secret in the URL fragment; the secret is not sent to the Worker.
- Temporary files are separate from permanent documents and cannot be shared.
- R2 objects remain private; document access is mediated by authenticated or controlled share endpoints.

Do not treat this project as a substitute for an independently audited high-assurance document-management service. Keep recovery material safe and maintain independent backups.

## Local development

Requirements: Node.js 20.19+ or 22.12+.

```bash
npm install
npm run dev
```

Type-check and build:

```bash
npm run typecheck
npm run build
```

## Cloudflare Workers Builds

The production branch is `main`.

- **Root directory:** `/`
- **Build command:** `npm run build`
- **Deploy command:** `npx cf d1 migrations apply 4b1f369f-fa63-4597-929d-cf0e6cda2a55 && npx cf deploy --prebuilt --mode production`

The Worker uses the existing D1 database binding `DB` and private R2 bucket binding `FILES`. Keep the existing Cloudflare bindings, secrets, migrations and Cron Trigger configuration when changing deployment settings.
