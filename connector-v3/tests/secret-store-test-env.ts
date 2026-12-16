/**
 * Test-suite environment setup, loaded through `node --import` before any test file runs (see the `test` script
 * in `package.json`).
 *
 * The Connector keeps long-lived credentials in the OS credential store (see `src/storage/secret-store.ts`). Unit
 * tests must not touch the developer's real keychain or Secret Service: they are slow, they may prompt, they leak
 * throwaway credentials into a personal keychain, and a headless CI box has no keychain at all. Tests therefore
 * run with the explicit plaintext backend, which is the documented self-hosted fallback, and the credential-store
 * tests inject their own backends instead of going through this env var.
 *
 * Child processes inherit `process.env`, so spawned Connectors (`serve --rpc`, CLI tests) see the same value.
 */
process.env.AA_CONNECTOR_SECRET_BACKEND = process.env.AA_CONNECTOR_SECRET_BACKEND ?? "plaintext";
