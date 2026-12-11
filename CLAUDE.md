# Veryfication

Login system for Kyngdoms servers running with `online-mode=false`. Players register a password
on first join and must log in (or be remembered on their own computer) before entering the world,
so nobody can join under someone else's name. Optionally links a player's verified Mojang account.
**Completely inactive on a server that uses Mojang authentication.**

- Loader: NeoForge, Minecraft 26.1.2, Java 25. Mod ID `veryfication`, package
  `com.github.cerealklla.veryfication`.
- **Standalone:** depends on nothing but NeoForge (the user's explicit choice, 2026-12-02).
- Suite-wide rules: see `C:\Users\benja\Minecraft\CLAUDE.md` ("Suite coding rules").

## Context directory — read this first

`context/` is a **separate private repo** (https://github.com/CerealKlla/veryfication-old-context), not
part of this one — it's listed in `.gitignore` here and must never be committed to this repo. If it's missing, restore it with:

    git clone https://github.com/CerealKlla/veryfication-old-context.git context

Before searching source for architecture, design intent, or "why does this work this way," check `context/` first:

- `context/design-document.md` — authoritative design spec, including the user's original request verbatim.
- `context/decisions.md` — dated decisions + pending work (pruned, not historical).
- `context/classes/` — one short markdown file per implemented class or tightly-related group.

**Keep this system current as you work**, and commit+push `context/` separately from this repo's own commits.

## How it works (short)

- `server.LoginTask` is a NeoForge configuration task: the connection waits in the configuration
  phase (player not in the world) until a correct password or remembered-device token arrives.
- Secrets cross the (unencrypted, offline-mode) connection RSA-sealed with the server's persistent
  key (`<server>/veryfication/server-key.*`) and a single-use nonce. Accounts:
  `<server>/veryfication/accounts.json` (PBKDF2 hashes, device-token hashes, optional Mojang link).
- Client: `client.LoginScreen`, plus the encrypted `~/.veryfication/remembered.dat` (outside the game
  folder on purpose: AutoModpack manages the game folder).
- Admin: `/veryfication list|info|reset|forget <name>`; whitelist: `whitelist|unwhitelist|block|unblock <name>`,
  `requests` (requests also come to the admins' Discord channel, see `context/classes/whitelist.md`).

## Status

Built 2026-12-02; live on Production (offline mode since 2026-12-02) with the Launchyr account
service, pack check, one-time pass and Discord whitelist requests. Pending work: `context/decisions.md`.
