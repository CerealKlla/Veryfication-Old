package com.github.cerealklla.veryfication.command;

import java.text.SimpleDateFormat;
import java.util.Date;

import com.github.cerealklla.veryfication.server.AccountStore;
import com.github.cerealklla.veryfication.server.VeryficationServer;
import com.mojang.brigadier.CommandDispatcher;
import com.mojang.brigadier.arguments.StringArgumentType;

import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.Commands;
import net.minecraft.network.chat.Component;

/**
 * Admin commands (op level: admin). {@code list}, {@code info <name>}, {@code reset <name>} (delete
 * the account so the player registers again, e.g. a forgotten password) and {@code forget <name>}
 * (revoke every remembered computer, so the next login asks for the password).
 */
public final class VeryficationCommands {

    private VeryficationCommands() {
    }

    public static void register(CommandDispatcher<CommandSourceStack> dispatcher) {
        dispatcher.register(Commands.literal("veryfication")
                .requires(Commands.hasPermission(Commands.LEVEL_ADMINS))
                .then(Commands.literal("list").executes(ctx -> list(ctx.getSource())))
                .then(Commands.literal("info")
                        .then(Commands.argument("name", StringArgumentType.word())
                                .executes(ctx -> info(ctx.getSource(), StringArgumentType.getString(ctx, "name")))))
                .then(Commands.literal("reset")
                        .then(Commands.argument("name", StringArgumentType.word())
                                .executes(ctx -> reset(ctx.getSource(), StringArgumentType.getString(ctx, "name")))))
                .then(Commands.literal("forget")
                        .then(Commands.argument("name", StringArgumentType.word())
                                .executes(ctx -> forget(ctx.getSource(), StringArgumentType.getString(ctx, "name")))))
                // Whitelist requests (design-document.md "Whitelist requests by Discord"); also answered
                // from the Discord message's links (whitelist.WhitelistPage).
                .then(Commands.literal("whitelist")
                        .then(Commands.argument("name", StringArgumentType.word())
                                .executes(ctx -> whitelist(ctx.getSource(), StringArgumentType.getString(ctx, "name")))))
                .then(Commands.literal("unwhitelist")
                        .then(Commands.argument("name", StringArgumentType.word())
                                .executes(ctx -> unwhitelist(ctx.getSource(), StringArgumentType.getString(ctx, "name")))))
                .then(Commands.literal("block")
                        .then(Commands.argument("name", StringArgumentType.word())
                                .executes(ctx -> block(ctx.getSource(), StringArgumentType.getString(ctx, "name")))))
                .then(Commands.literal("unblock")
                        .then(Commands.argument("name", StringArgumentType.word())
                                .executes(ctx -> unblock(ctx.getSource(), StringArgumentType.getString(ctx, "name")))))
                .then(Commands.literal("requests").executes(ctx -> requests(ctx.getSource())))
                // Early access to Launchyr games (launchyr.LaunchyrGames): developer, alpha, beta or none.
                .then(Commands.literal("access")
                        .then(Commands.argument("name", StringArgumentType.word())
                                .executes(ctx -> access(ctx.getSource(), StringArgumentType.getString(ctx, "name")))
                                .then(Commands.argument("game", StringArgumentType.word())
                                        .then(Commands.argument("level", StringArgumentType.word())
                                                .executes(ctx -> access(ctx.getSource(), StringArgumentType.getString(ctx, "name"),
                                                        StringArgumentType.getString(ctx, "game"), StringArgumentType.getString(ctx, "level"))))))));
    }

    /** Lists a player's early access to Launchyr games. */
    private static int access(CommandSourceStack source, String name) {
        var games = VeryficationServer.games();
        if (games == null) {
            source.sendFailure(Component.literal("Launchyr games aren't loaded on this server (see the server log)."));
            return 0;
        }
        int count = 0;
        for (var game : games.games()) {
            var level = games.access(name, game.id());
            if (level != null) {
                count++;
                source.sendSuccess(() -> Component.literal("  " + game.id() + ": " + level.id()), false);
            }
        }
        int found = count;
        source.sendSuccess(() -> Component.literal(name + " has early access to " + found + " game(s)."), false);
        return count;
    }

    /** Gives (developer, alpha or beta) or takes away (none) a player's early access to a Launchyr game. */
    private static int access(CommandSourceStack source, String name, String gameId, String levelText) {
        var games = VeryficationServer.games();
        VeryficationServer state = active(source);
        if (games == null || state == null) {
            if (games == null) {
                source.sendFailure(Component.literal("Launchyr games aren't loaded on this server (see the server log)."));
            }
            return 0;
        }
        if (games.game(gameId) == null) {
            source.sendFailure(Component.literal("No Launchyr game " + gameId + ". Games: "
                    + String.join(", ", games.games().stream().map(g -> g.id()).toList()) + "."));
            return 0;
        }
        var level = com.github.cerealklla.veryfication.launchyr.GameLevel.parseAccess(levelText);
        if (level == null && !levelText.equalsIgnoreCase("none")) {
            source.sendFailure(Component.literal("Level must be developer, alpha, beta or none."));
            return 0;
        }
        var account = state.accounts.find(name);
        if (account.isEmpty()) {
            source.sendFailure(Component.literal("No account named " + name + "."));
            return 0;
        }
        String exact = account.get().name;
        try {
            games.setAccess(exact, gameId, level);
        } catch (java.io.IOException e) {
            source.sendFailure(Component.literal("Couldn't save early access: " + e.getMessage()));
            return 0;
        }
        String title = games.game(gameId).title();
        source.sendSuccess(() -> Component.literal(level == null ? exact + " no longer has early access to " + title + "."
                : exact + " now has " + level.id() + " access to " + title + "."), true);
        return 1;
    }

    private static int whitelist(CommandSourceStack source, String name) {
        var outcome = com.github.cerealklla.veryfication.whitelist.WhitelistGate.approve(source.getServer(), name, source.getTextName());
        switch (outcome) {
            case ADDED -> source.sendSuccess(() -> Component.literal("Whitelisted " + name + "."), true);
            case ALREADY -> source.sendSuccess(() -> Component.literal(name + " is already whitelisted."), false);
            case OTHER_CAPITALS -> source.sendFailure(Component.literal("A different capitalisation of " + name
                    + " is already whitelisted. Capitals matter in offline mode -- use the exact name the player joins with."));
            case BAD_NAME -> source.sendFailure(Component.literal("Names are 3-16 letters, numbers or _."));
        }
        return outcome == com.github.cerealklla.veryfication.whitelist.WhitelistGate.Outcome.ADDED
                || outcome == com.github.cerealklla.veryfication.whitelist.WhitelistGate.Outcome.ALREADY ? 1 : 0;
    }

    private static int unwhitelist(CommandSourceStack source, String name) {
        int removed = com.github.cerealklla.veryfication.whitelist.WhitelistGate.unwhitelist(source.getServer(), name);
        if (removed == 0) {
            source.sendFailure(Component.literal(name + " isn't on the whitelist (capitals matter)."));
            return 0;
        }
        source.sendSuccess(() -> Component.literal("Removed " + name + " from the whitelist."), true);
        return 1;
    }

    private static int block(CommandSourceStack source, String name) {
        boolean changed = com.github.cerealklla.veryfication.whitelist.WhitelistGate.block(source.getServer(), name, source.getTextName());
        source.sendSuccess(() -> Component.literal(changed ? "Blocked " + name + " from whitelist requests."
                : name + " was already blocked."), true);
        return 1;
    }

    private static int unblock(CommandSourceStack source, String name) {
        boolean changed = com.github.cerealklla.veryfication.whitelist.WhitelistGate.unblock(source.getServer(), name);
        source.sendSuccess(() -> Component.literal(changed ? "Unblocked " + name + "." : name + " wasn't blocked."), true);
        return changed ? 1 : 0;
    }

    private static int requests(CommandSourceStack source) {
        var store = com.github.cerealklla.veryfication.whitelist.WhitelistGate.requests(source.getServer());
        var pending = store.allPending();
        var blocked = store.allBlocked();
        source.sendSuccess(() -> Component.literal(pending.size() + " waiting whitelist request(s), " + blocked.size() + " blocked name(s)"), false);
        pending.forEach(r -> source.sendSuccess(() -> Component.literal("  waiting: " + r.name + " from " + r.address
                + " since " + date(r.requestedAt)), false));
        blocked.forEach(b -> source.sendSuccess(() -> Component.literal("  blocked: " + b.name + " since " + date(b.blockedAt)), false));
        return pending.size();
    }

    /**
     * The loaded accounts, whether or not the in-game login is on: Launchyr accounts exist on every
     * dedicated server, so admins can manage them on an online-mode server too.
     */
    private static VeryficationServer active(CommandSourceStack source) {
        VeryficationServer state = VeryficationServer.loaded();
        if (state == null) {
            source.sendFailure(Component.literal("Veryfication's accounts aren't loaded on this server (see the server log)."));
        }
        return state;
    }

    private static int list(CommandSourceStack source) {
        VeryficationServer state = active(source);
        if (state == null) {
            return 0;
        }
        var accounts = state.accounts.all();
        source.sendSuccess(() -> Component.literal(accounts.size() + " registered account(s)"), false);
        for (AccountStore.Account a : accounts) {
            source.sendSuccess(() -> Component.literal("  " + a.name + (a.mojang != null ? " (Mojang: " + a.mojang.name + ")" : "")
                    + ", last login " + date(a.lastLoginAt)), false);
        }
        return accounts.size();
    }

    private static int info(CommandSourceStack source, String name) {
        VeryficationServer state = active(source);
        if (state == null) {
            return 0;
        }
        var account = state.accounts.find(name);
        if (account.isEmpty()) {
            source.sendFailure(Component.literal("No account named " + name + "."));
            return 0;
        }
        AccountStore.Account a = account.get();
        long now = System.currentTimeMillis();
        long devices = a.devices.stream().filter(d -> d.expiresAt > now).count();
        source.sendSuccess(() -> Component.literal(a.name + ": registered " + date(a.createdAt) + ", last login "
                + date(a.lastLoginAt) + ", " + devices + " remembered computer(s)"), false);
        source.sendSuccess(() -> Component.literal(a.mojang == null ? "  No Mojang account linked."
                : "  Mojang: " + a.mojang.name + " (" + a.mojang.uuid + "), verified " + date(a.mojang.verifiedAt)), false);
        return 1;
    }

    private static int reset(CommandSourceStack source, String name) {
        VeryficationServer state = active(source);
        if (state == null) {
            return 0;
        }
        if (!state.accounts.delete(name)) {
            source.sendFailure(Component.literal("No account named " + name + "."));
            return 0;
        }
        state.saveQuietly();
        source.sendSuccess(() -> Component.literal("Deleted " + name + "'s login. They'll choose a new password next time they join."), true);
        return 1;
    }

    private static int forget(CommandSourceStack source, String name) {
        VeryficationServer state = active(source);
        if (state == null) {
            return 0;
        }
        int count = state.accounts.forgetDevices(name);
        state.saveQuietly();
        source.sendSuccess(() -> Component.literal("Revoked " + count + " remembered computer(s) for " + name + "."), true);
        return count;
    }

    private static String date(long millis) {
        return millis == 0 ? "never" : new SimpleDateFormat("yyyy-MM-dd HH:mm").format(new Date(millis));
    }
}
