# fots-portable

Makes **Flight of the Swallow** completely portable by keeping all saves, settings, and logs inside your game folder.

> **Compatibility:** Tested on **Flight of the Swallow v0.23** (Windows). No guarantee of compatibility with other game versions.

## Install

1. Install **[`fots-modloader`](https://github.com/kiklqq/fots-modloader)** ([Download latest](https://github.com/kiklqq/fots-modloader/releases/latest)) (`FotS_Modded.exe` and `modloader.dll`) into your game folder.
2. Download `portable.dll` from the **[Latest Release](https://github.com/kiklqq/fots-portable/releases/latest)** and place it in `<GameFolder>/Mods/portable.dll`.
3. Launch **`FotS_Modded.exe`** — everything activates automatically before the game reads any saves or settings.

## Features

- **Self-contained game folder:** Keeps saves, logs, caches, and temporary files inside `<GameFolder>/Mods/data/portable/` so nothing is written to `Documents`, `AppData`, or your Windows user profile.
- **Portable game settings:** Stores in-game graphics, audio, and control settings as local files under `Mods/data/portable/registry/` instead of the Windows Registry — ideal for moving the game between PCs or running multiple independent copies.
- **First-run migration helper:** If you already have existing vanilla saves or settings on your PC, a quick popup on launch lets you **Copy**, **Move**, **Ignore**, or **Skip** importing them into your portable folder (set `FOTS_NO_MIGRATION_UI=1` to skip the prompt).

## Building from Source

Requires Rust (stable, `x86_64-pc-windows-msvc`):

```powershell
cargo build --release
# Output: target/release/portable.dll
```

---

*Unofficial project — not affiliated with, endorsed by, or associated with the original creator of Flight of the Swallow.*
