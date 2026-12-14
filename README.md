# Zeno Compta

Professional Windows 10 desktop accounting application (Tauri 2, lightweight).
Arabic (RTL) + French, TND + USD, dark + light mode.

- Fully offline; all data in a local SQLite database on the PC (AppData), attachments in a local folder. Personal data never leaves the PC. No bank credentials (manual entries / CSV statement import).
- Income (all sources), personal vs professional expenses, bank accounts and wallets, issued invoices to clients, received bills (water/electricity/internet/rent) with due reminders and attachments, taxes (estimate/deadlines/documents), reports with CSV export, password lock, encrypted backup/restore (AES-256-GCM + PBKDF2).
- When online: downloads service earnings numbers (Monetag/Whop JSON, one-way, idempotent upsert, manual entries untouched) and self-updates from GitHub Releases (SHA-256 verified before silent NSIS install; local database untouched).
- Normal Windows installer (NSIS setup wizard): desktop shortcut, Start menu entry, uninstall from Windows Settings.

Build: GitHub Actions (`.github/workflows/build.yml`) on Windows runner produces the NSIS installer and publishes it to Releases with a `.sha256` asset.
