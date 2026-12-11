# GTA VI Rewind

A standalone PS5 background ELF tool for **Grand Theft Auto VI (`PPSA38500`)** that captures live mid-session RAM checkpoints, disk autosaves, and manual save slots with a mobile-friendly web UI on port **`18460`**.

## Key Features

- **Live Mid-Session RAM Rewind:** Automatically tracks `PPSA38500`'s `0x204000` `ASAV` buffers in memory, captures deduplicated rolling checkpoints with real in-game timestamps and mission titles, and rewinds live using a non-stopping x86-64 page-table walk + kernel DMAP writer (zero `ptrace`, zero game freeze) with mandatory 64-byte pre-write verification and one-tap **Undo Rewind**.
- **Disk Autosave & Live Manual Slots (`SLOT 00`–`SLOT 14`):** Captures post-exit `sdimg_sce_sdmemory` backups with smart mission/date auto-naming and watches manual save slots live for safe mid-session hot-swapping, enforcing strict `0600` file permissions and pre-restore undo backups.
- **Pause / Resume Auto-Saves & Smart Alerts:** Pause background autosaves anytime without terminating the service (manual saves, live rewind, and web UI remain active), with always-on PS5 notifications for launch, pause/resume, manual actions, and optional stale-save reminders.
- **Settings Modal & Safe Storage Controls:** Fixed modal overlay with everyday settings (Auto-Save Notifications, Auto-Save Interval, Stale Save Reminder, TV / Controller Layout toggle, optional RAM-only Auto-Prune OFF by default, and USB export of pinned saves) plus a collapsed **Advanced & Diagnostics** section.
- **PS5 Media-Tab Home Shortcut (`GTAR00001`):** Automatically installs on startup (configurable via **Settings → PS5 Home Screen → Auto-Install Media Tile on Startup**; skips `AppInstUtil` completely once `param.json` and `icon0.png` match) using native `sceKernelLoadStartModule` + `sceKernelDlsym` + `sceAppInstUtilTerminate()` with zero startup link dependencies and `last_step` timeout diagnostics, adding a Media-category `deeplinkUri` tile to `http://127.0.0.1:18460/` that keeps GTA VI suspended in RAM.
- **PS5 TV & DualSense UI Mode:** Automatically activates on PS5 WebKit / `127.0.0.1` (and toggleable manually anytime) with 44px+ buttons, protective spacing around Delete, high-contrast neon `:focus-visible` outlines, D-pad / arrow-key spatial navigation, a local LAN URL hint for large ZIP transfers, and a 512×512 PNG logo at `/icon.png`.
- **Zero-RAM Streaming ZIP Export & Checkpoint Importer:** Stream all saves or only Pinned & Manual keepers directly to your browser as a standard `.zip` with readable timestamped filenames (`YYYY-MM-DD_HH-MM-SS[_slotNN]_<MissionOrTag>_<shortHash>.dat`) and `manifest.json`, and import `.zip` backups or standalone `.dat` files back onto the PS5 with automatic `ASAV` validation and conflict handling.

## Quick Start

| Item | Value |
| --- | --- |
| **Web UI URL** | `http://<ps5-ip>:18460` |
| **HTTP Port** | `18460` (single-instance lock with graceful self-replace) |
| **Storage Path** | `/data/gta6_rewind/` |
| **Target Title ID** | `PPSA38500` |

### Install via PS5 Payload Manager

Add this custom repository URL in PS5 Payload Manager:

```text
https://raw.githubusercontent.com/m97khaled/gta6-rewind/main/payloads.json
```

Once launched, open `http://<ps5-ip>:18460` from your phone or PC browser on the same network. Re-launching a newer build automatically stops the previous instance cleanly and binds port `18460`.
