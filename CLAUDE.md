# Veryfication

Login system for Kyngdoms servers running with `online-mode=false`. Players register a password
on first join and must log in (or be remembered on their own computer) before entering the world,
so nobody can join under someone else's name. **Completely inactive on a server that uses Mojang
authentication.**

**Since 2026-12-11 this is a slim relay.** Accounts, the RSA key, early access, the pack list and the
whitelist live in the standalone Veryfication service (private repo `CerealKlla/Veryfication`,
`C:\Dev\Veryfication`; spec in its `context/design-document.md`). This mod keeps the client and
forwards the server side to the service's `/server/v1/` API. See `context/design-document.md`
"Slim relay mod".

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
  phase (player not in the world) until the service accepts the login and the access check.
- Secrets cross the (unencrypted, offline-mode) connection RSA-sealed with the service's key and a
  single-use nonce; this server only forwards the sealed blobs (`server.ServiceClient`, bearer
  secret from `<server>/config/veryfication-service.json`). Service down = join refused.
- `server.PackCheckTask` requires the `mods/*.jar` of the service's signed pack manifest.
- Client: `client.LoginScreen`, plus the encrypted `~/.veryfication/remembered.dat` (outside the game
  folder on purpose).
- Admin: `/veryfication list|requests`, `info|reset|forget|whitelist|unwhitelist|block|unblock <name>`,
  `access <name> [<game> <level>]`, all forwarded to the service. These exist for admins typing in game.
  Tools and sessions outside Minecraft never use them (or RCON) for Veryfication: they use the service's own
  `C:\Dev\Veryfication\tools\admin.ps1` / `early-access.ps1`.

## Status

The account-holding version (f5af206) is live on Production. The slim relay was built 2026-12-11 and
is **not deployed**: it goes out only in the user's coordinated cutover with the service (see
`context/design-document.md` "Slim relay mod"). Pending work: `context/decisions.md`.
