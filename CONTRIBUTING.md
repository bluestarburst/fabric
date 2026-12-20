# Contributing

Follow README.md. Use synthetic providers and owner-only configuration outside the checkout. Keep credentials out of Git, issue reports and screenshots.

Run pnpm check, pnpm test, pnpm generate and pnpm build. Review generated schemas and bindings. Stage intended changes and run **node scripts/check-disclosure.mjs** against the Git index. Review staged files manually. Before distribution scan history and built outputs with Gitleaks in redacted mode, review packaged files, binary paths and license notices, and test a clean installation. Never include developer logs or debug symbols.
