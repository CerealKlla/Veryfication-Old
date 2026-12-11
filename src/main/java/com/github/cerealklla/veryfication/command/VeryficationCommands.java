package com.github.cerealklla.veryfication.command;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.slf4j.Logger;

import com.github.cerealklla.veryfication.server.ServiceClient;
import com.github.cerealklla.veryfication.server.VeryficationServer;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.mojang.brigadier.CommandDispatcher;
import com.mojang.brigadier.arguments.StringArgumentType;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import com.mojang.logging.LogUtils;

import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.Commands;
import net.minecraft.network.chat.Component;
import net.minecraft.server.level.ServerPlayer;

/**
 * {@code /veryfication <command> [args...]} (op level: admin). Since 2026-12-11 every command is
 * forwarded to the Veryfication service ({@code POST /server/v1/admin {command, args, by}}), which
 * holds the accounts, early access and the whitelist; the mod prints the {@code lines} it answers
 * and kicks the {@code kick} names (after {@code unwhitelist} / {@code block}).
 *
 * <p>Commands: {@code list}; {@code info|reset|forget|whitelist|unwhitelist|block|unblock <name>};
 * {@code requests}; {@code access <name> [<game> <developer|alpha|beta|none>]}. The syntax is the
 * same as before, so {@code tools\early-access.ps1} and the admin scripts keep working.
 *
 * <p>The call waits for the answer on the server thread (loopback, at most
 * {@link ServiceClient#TIMEOUT}): RCON only returns output sent while the command runs.
 */
public final class VeryficationCommands {

    private static final Logger LOGGER = LogUtils.getLogger();
    private static final List<String> NO_ARGS = List.of("list", "requests");
    private static final List<String> NAME_ARG = List.of("info", "reset", "forget", "whitelist", "unwhitelist", "block", "unblock");

    private VeryficationCommands() {
    }

    public static void register(CommandDispatcher<CommandSourceStack> dispatcher) {
        LiteralArgumentBuilder<CommandSourceStack> root = Commands.literal("veryfication")
                .requires(Commands.hasPermission(Commands.LEVEL_ADMINS));
        for (String command : NO_ARGS) {
            root.then(Commands.literal(command).executes(ctx -> run(ctx.getSource(), command)));
        }
        for (String command : NAME_ARG) {
            root.then(Commands.literal(command)
                    .then(Commands.argument("name", StringArgumentType.word())
                            .executes(ctx -> run(ctx.getSource(), command, StringArgumentType.getString(ctx, "name")))));
        }
        root.then(Commands.literal("access")
                .then(Commands.argument("name", StringArgumentType.word())
                        .executes(ctx -> run(ctx.getSource(), "access", StringArgumentType.getString(ctx, "name")))
                        .then(Commands.argument("game", StringArgumentType.word())
                                .then(Commands.argument("level", StringArgumentType.word())
                                        .executes(ctx -> run(ctx.getSource(), "access", StringArgumentType.getString(ctx, "name"),
                                                StringArgumentType.getString(ctx, "game"), StringArgumentType.getString(ctx, "level")))))));
        dispatcher.register(root);
    }

    private static int run(CommandSourceStack source, String command, String... args) {
        ServiceClient service = VeryficationServer.service();
        if (service == null) {
            source.sendFailure(Component.literal("Veryfication isn't connected to its service on this server ("
                    + ServiceClient.CONFIG + "; see the server log)."));
            return 0;
        }
        JsonObject body = new JsonObject();
        body.addProperty("command", command);
        JsonArray array = new JsonArray();
        for (String arg : args) {
            array.add(arg);
        }
        body.add("args", array);
        body.addProperty("by", source.getTextName());
        JsonObject out;
        try {
            out = service.post("admin", body).get(ServiceClient.TIMEOUT.toSeconds() + 1, TimeUnit.SECONDS);
        } catch (Exception e) {
            LOGGER.error("Veryfication: /veryfication {} failed: {}", command, e.toString());
            source.sendFailure(Component.literal(ServiceClient.UNAVAILABLE));
            return 0;
        }
        boolean ok = ServiceClient.bool(out, "ok");
        for (String line : strings(out, "lines")) {
            if (ok) {
                source.sendSuccess(() -> Component.literal(line), false);
            } else {
                source.sendFailure(Component.literal(line));
            }
        }
        for (String name : strings(out, "kick")) {
            ServerPlayer player = source.getServer().getPlayerList().getPlayerByName(name);
            if (player != null) {
                player.connection.disconnect(Component.translatable("multiplayer.disconnect.not_whitelisted"));
            }
        }
        return ok ? 1 : 0;
    }

    private static List<String> strings(JsonObject json, String key) {
        List<String> list = new ArrayList<>();
        if (json.has(key) && json.get(key).isJsonArray()) {
            for (JsonElement element : json.getAsJsonArray(key)) {
                list.add(element.getAsString());
            }
        }
        return list;
    }
}
