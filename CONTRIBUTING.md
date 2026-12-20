# Contributing

Follow README.md. Use synthetic providers and owner-only configuration outside the checkout. Keep credentials out of Git, issue reports and screenshots.

Run pnpm check, pnpm test, pnpm generate and pnpm build. Review generated schemas and bindings. Stage intended changes and run **node scripts/check-disclosure.mjs** against the Git index. Review staged files manually. Before distribution scan history and built outputs with Gitleaks in redacted mode, review packaged files, binary paths and license notices, and test a clean installation. Never include developer logs or debug symbols.

## Release artifact check

Before signing or packaging, run **node scripts/check-disclosure.mjs --artifacts PATH** on each unpacked executable, library and resource. A failure blocks distribution. Use a neutral build root and dependency cache outside personal directories. Rust path remapping alone may leave absolute paths in C dependencies. Build again and recheck. Keep debug symbols and raw logs private. The pattern scan complements manual inspection and a separate redacted secret scan.
