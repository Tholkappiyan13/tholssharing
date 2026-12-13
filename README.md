# TholsVault

A private personal digital document locker with secure file sharing and expiring temporary uploads.

## Planned architecture

- React + Vite + TypeScript frontend
- Cloudflare Workers API and hosting
- Cloudflare D1 for application metadata
- Cloudflare R2 for private file objects
- Cloudflare Cron Triggers for expiry enforcement and cleanup

## Security-first development

This repository is under active development. Do not upload real Aadhaar, PAN, identity, financial, or other sensitive documents until authentication, authorization, encryption, backup/recovery, and sharing controls have been implemented and independently tested.

No production Cloudflare resources or secrets are configured yet.
