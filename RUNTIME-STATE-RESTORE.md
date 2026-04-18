# Dhurandhar Runtime State Restore Guide

This guide explains how to restore the same Dhurandhar learning memory, knowledge store, and training data on a new laptop.

The runtime state snapshot in this branch is stored at:

- `runtime-state-backup/security-tool/`

That folder contains:

- `learning/memory.json`
- `learning/learning_context.json`
- `knowledge-store/`
- `training-data/scan_training_data.jsonl`

## What This Restores

Restoring this folder brings back:

- learned endpoint memory
- learning context
- saved knowledge-store entries
- training-data snapshot

It does not install dependencies or build the desktop app. It only restores Dhurandhar runtime state.

## Before You Start

1. Clone the repository on the new laptop.
2. Make sure the Dhurandhar app is not running.
3. Use the same branch that contains the backup:
   `runtime-state-backup`

## Restore Path on macOS

Target path:

- `~/Library/Application Support/Dhurandhar/security-tool/`

Steps:

1. Open the cloned repo.
2. Locate:
   `runtime-state-backup/security-tool/`
3. Copy the full `security-tool` folder.
4. Paste it into:
   `~/Library/Application Support/Dhurandhar/`
5. If asked, replace the existing `security-tool` folder.
6. Start Dhurandhar.

## Restore Path on Windows

Target path:

- `%APPDATA%\Dhurandhar\security-tool\`

Typical resolved path:

- `C:\Users\<YOUR_USER>\AppData\Roaming\Dhurandhar\security-tool\`

Steps:

1. Open the cloned repo.
2. Locate:
   `runtime-state-backup/security-tool/`
3. Copy the full `security-tool` folder.
4. Paste it into:
   `%APPDATA%\Dhurandhar\`
5. If asked, replace the existing `security-tool` folder.
6. Start Dhurandhar.

## Recommended Restore Order

1. Clone the repo.
2. Checkout branch:
   `runtime-state-backup`
3. Restore `runtime-state-backup/security-tool/` to the OS app-data path.
4. Switch to the branch you actually want to work from, if different.
5. Start Dhurandhar.

## Validation Checklist

After launch, verify:

- previous learned memory appears present
- knowledge-store entries are available
- previous training-data context exists
- the tool behaves like the old laptop state

## Important Note

This branch contains runtime-state data. If the repository is public, that data is also public.
