# fots-portable

Portable data redirection and Windows registry virtualization plugin (`portable.dll`) for **Flight of the Swallow**, built on [`fots-modloader`](https://github.com/kiklqq/fots-modloader).

> **Status:** Experimental prototype / proof of concept — not a production-grade project. Expect rough edges, bugs, and breaking changes.
>
> **Compatibility:** Tested on **Flight of the Swallow v0.23**; no guarantee of compatibility with other game versions.
>
> *Unofficial project — not affiliated with, endorsed by, or associated with the original creator of Flight of the Swallow.*

## Installation

1. Install [`fots-modloader`](https://github.com/kiklqq/fots-modloader) ([Download latest](https://github.com/kiklqq/fots-modloader/releases/latest)) (`FotS_Modded.exe` + `modloader.dll`) in your game root.
2. Download `portable.dll` from the **[Latest Release](https://github.com/kiklqq/fots-portable/releases/latest)** and copy it into `<GameRoot>/Mods/portable.dll`.
3. Launch `FotS_Modded.exe` — `portable.dll` initializes early (`load_order = -100`) before Unity opens saves or `PlayerPrefs`.

## Features & How It Works

- **Self-contained storage:** Redirects saves (`My Games\Flight of the Swallow`), Unity logs/caches (`AppData\LocalLow`, `AppData\Local`, `AppData\Roaming`), and temp files into `<GameRoot>/Mods/data/portable/` so nothing leaks into your Windows user profile.
- **Zero-registry `PlayerPrefs`:** Virtualizes `HKCU\Software\MK\Flight of the Swallow` (20 Win32 registry IAT hooks + `UnityPlayer.dll` inline hooks via `fots-modloader`'s shared `HookApi`) into portable `.reg` sidecar files under `Mods/data/portable/registry/`.
- **IL2CPP P/Invoke coverage:** Patches both Win32 IAT entries (21 `kernel32` file/directory hooks) and `GameAssembly.dll`'s static `kKernel32Functions` table so managed `System.IO` calls also stay inside the portable root.
- **Pre-launch migration dialog:** Automatically detects existing vanilla saves or registry keys before hooks activate and offers a one-click Copy / Move / Ignore / Skip pre-launch UI (disable with `FOTS_NO_MIGRATION_UI=1`).

## Building from Source

```powershell
cargo build --release
```

Output DLL: `target/release/portable.dll`.

## License

MIT — Copyright (c) 2026 kiklqq.
