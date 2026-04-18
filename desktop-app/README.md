# Dhurandhar Desktop

Desktop shell for the Security Tool v5 workflow.

## Dev

```bash
cd /Users/sociolla/Documents/backend/output_file/Dhurandhar-clean/desktop-app
npm run tauri:dev
```

The app copies the Security Tool v5 frontend into `dist/tools/security_testing_tool_v5.html`
and bundles the Node backend into `src-tauri/resources/dhurandhar-backend`.

Then the Tauri shell launches the bundled UI and starts the Node backend on `http://127.0.0.1:4444`.

## Build

```bash
npm run tauri:build
```

## Cross-Platform Packaging Notes

- macOS launcher support is implemented in Rust and currently expects a bundled Node runtime at `edit-files/dhurandhar-backend/bin/node`.
- Windows launcher support is implemented in Rust and expects a bundled Node runtime at `edit-files/dhurandhar-backend/bin/node.exe`.
- If the bundled runtime is missing, the launcher falls back to a system `node` / `node.exe` on `PATH`. That fallback is acceptable for development, but not for a portable production bundle.

## GitHub Actions Builds

The repository-level workflow at `.github/workflows/desktop-build.yml` is set up to build desktop artifacts on:

- macOS ARM64
- Windows x64

Important constraints:

- The current bundled macOS runtime is `bin/node`, which is an ARM64 Mach-O binary.
- A production Windows build requires `edit-files/dhurandhar-backend/bin/node.exe`.
- The Windows workflow intentionally fails fast if `node.exe` is not present, so CI does not produce a misleading "successful" artifact that cannot run on an end-user machine.
- For the exact platform/runtime matrix, see `CROSS-PLATFORM-BUILDS.md`.

Current limitation: the desktop shell still relies on a Node.js backend instead of a native Rust service.
