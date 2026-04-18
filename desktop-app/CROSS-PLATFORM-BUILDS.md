# Dhurandhar Cross-Platform Build Notes

## Current Build Matrix

- macOS ARM64 via `--target aarch64-apple-darwin`
- Windows x64 via default `windows-latest` GitHub runner build

## Bundled Runtime Requirements

The desktop shell does not embed the backend into Rust. It bundles `edit-files/dhurandhar-backend` and launches `server.js` with a bundled Node runtime when available.

Required runtime binaries:

- macOS ARM64: `edit-files/dhurandhar-backend/bin/node`
- Windows x64: `edit-files/dhurandhar-backend/bin/node.exe`

## Why the Windows Job Fails Fast Without `node.exe`

Without `node.exe`, a Windows artifact may still compile, but the packaged app would depend on a system-installed Node runtime at launch time. That is not a portable production build.

The CI workflow therefore stops early instead of publishing a misleading Windows artifact.

## Current macOS Constraint

The bundled `bin/node` currently present in the repo is an ARM64 Mach-O binary. That matches the configured macOS ARM64 workflow target.

If you later need Intel macOS artifacts, add a matching Intel or universal Node runtime strategy first, then expand the workflow matrix.
