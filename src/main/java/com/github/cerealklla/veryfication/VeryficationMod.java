package com.github.cerealklla.veryfication;

import org.slf4j.Logger;

import com.github.cerealklla.veryfication.command.VeryficationCommands;
import com.github.cerealklla.veryfication.net.ChallengePayload;
import com.github.cerealklla.veryfication.net.CredentialsPayload;
import com.github.cerealklla.veryfication.net.RememberedLoginPayload;
import com.github.cerealklla.veryfication.net.PassLoginPayload;
import com.github.cerealklla.veryfication.net.PackCheckRequestPayload;
import com.github.cerealklla.veryfication.net.PackHashesPayload;
import com.github.cerealklla.veryfication.server.PackCheckTask;
import com.github.cerealklla.veryfication.server.LoginTask;
import com.github.cerealklla.veryfication.server.VeryficationServer;
import com.mojang.logging.LogUtils;

import net.minecraft.server.MinecraftServer;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.event.lifecycle.FMLCommonSetupEvent;
import net.neoforged.neoforge.common.NeoForge;
import net.neoforged.neoforge.event.RegisterCommandsEvent;
import net.neoforged.neoforge.event.server.ServerStartingEvent;
import net.neoforged.neoforge.event.server.ServerStoppedEvent;
import net.neoforged.neoforge.network.event.RegisterConfigurationTasksEvent;
import net.neoforged.neoforge.network.event.RegisterPayloadHandlersEvent;
import net.neoforged.neoforge.server.ServerLifecycleHooks;

/**
 * Veryfication: logins for servers running with {@code online-mode=false} (see
 * context/design-document.md). Does nothing at all on a server that uses Mojang authentication.
 */
@Mod(VeryficationMod.MODID)
public class VeryficationMod {

    public static final String MODID = "veryfication";
    private static final Logger LOGGER = LogUtils.getLogger();

    public VeryficationMod(IEventBus modEventBus) {
        modEventBus.addListener(this::commonSetup);
        modEventBus.addListener(VeryficationMod::registerPayloads);
        modEventBus.addListener(VeryficationMod::registerConfigurationTasks);
        // Server start, not common setup: online-mode is only known once the server has read
        // server.properties, and this way nothing ever runs (or writes files) on a player's game.
        NeoForge.EVENT_BUS.addListener((ServerStartingEvent event) -> VeryficationServer.ensureStarted(event.getServer()));
        NeoForge.EVENT_BUS.addListener((ServerStoppedEvent event) -> VeryficationServer.stop());
        NeoForge.EVENT_BUS.addListener((RegisterCommandsEvent event) -> VeryficationCommands.register(event.getDispatcher()));
    }

    private void commonSetup(FMLCommonSetupEvent event) {
        LOGGER.info("Veryfication common setup");
    }

    /**
     * Optional channels: an online-mode server, or a client without this mod, is unaffected. On an
     * offline-mode server the login task itself turns away a client that lacks the mod.
     * The client-side handler for {@link ChallengePayload} is registered in {@link VeryficationModClient}.
     */
    private static void registerPayloads(RegisterPayloadHandlersEvent event) {
        var registrar = event.registrar("1").optional();
        registrar.configurationToClient(ChallengePayload.TYPE, ChallengePayload.STREAM_CODEC);
        registrar.configurationToServer(CredentialsPayload.TYPE, CredentialsPayload.STREAM_CODEC, LoginTask::handleCredentials);
        registrar.configurationToServer(RememberedLoginPayload.TYPE, RememberedLoginPayload.STREAM_CODEC, LoginTask::handleRemembered);
        registrar.configurationToServer(PassLoginPayload.TYPE, PassLoginPayload.STREAM_CODEC, LoginTask::handlePass);
        registrar.configurationToClient(PackCheckRequestPayload.TYPE, PackCheckRequestPayload.STREAM_CODEC);
        registrar.configurationToServer(PackHashesPayload.TYPE, PackHashesPayload.STREAM_CODEC, PackCheckTask::handleHashes);
    }

    private static void registerConfigurationTasks(RegisterConfigurationTasksEvent event) {
        MinecraftServer server = ServerLifecycleHooks.getCurrentServer();
        if (server == null || event.getListener().getConnection().isMemoryConnection()) {
            return;
        }
        VeryficationServer.ensureStarted(server);
        // The pack check first: an outdated pack is told so before being asked for a password.
        if (VeryficationServer.service() != null && PackCheckTask.enabled()) {
            event.register(new PackCheckTask(event.getListener(), server, VeryficationServer.service()));
        }
        // Registered even when the service isn't configured: the task then refuses the join.
        if (VeryficationServer.loginActive()) {
            event.register(new LoginTask(event.getListener()));
        }
    }
}
