package com.github.cerealklla.veryfication.server;

import java.nio.file.Path;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;

import org.slf4j.Logger;

import com.github.cerealklla.veryfication.launchyr.LaunchyrAccountService;
import com.github.cerealklla.veryfication.launchyr.LaunchyrAccounts;
import com.github.cerealklla.veryfication.launchyr.LaunchyrPack;
import com.mojang.logging.LogUtils;

import net.minecraft.server.MinecraftServer;
import net.neoforged.fml.ModList;

/**
 * The mod's server-side state, created at server start <b>only</b> when the server is a dedicated
 * server with Mojang authentication turned off ({@code online-mode=false}). While {@link #get()} is
 * null the mod does nothing: no login task, no files, no keys.
 */
public final class VeryficationServer {

    private static final Logger LOGGER = LogUtils.getLogger();
    private static volatile VeryficationServer instance;

    /** One daemon thread, used only for the per-connection login timeout (a single scheduled run each). */
    public static final ScheduledExecutorService TIMERS = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread thread = new Thread(r, "Veryfication timer");
        thread.setDaemon(true);
        return thread;
    });

    public final MinecraftServer server;
    public final AccountStore accounts;
    public final ServerKeys keys;
    public final AttemptGuard guard;
    /** One-time Launchyr passes (in memory). */
    public final com.github.cerealklla.veryfication.launchyr.LaunchyrPasses passes = new com.github.cerealklla.veryfication.launchyr.LaunchyrPasses();

    private VeryficationServer(MinecraftServer server, AccountStore accounts, ServerKeys keys, AttemptGuard guard) {
        this.server = server;
        this.accounts = accounts;
        this.keys = keys;
        this.guard = guard;
    }

    /** The Launchyr account service, on any dedicated server (see {@link LaunchyrAccountService}). */
    private static LaunchyrAccountService launchyrService;

    public static VeryficationServer get() {
        return instance;
    }

    /** Accounts loaded on this server (any dedicated server), whether or not the in-game login is on. */
    private static volatile VeryficationServer loaded;

    /**
     * The loaded accounts, also when the in-game login is off (online-mode=true): Launchyr accounts live
     * here regardless, and admins still need to manage them. Null if not a dedicated server or loading failed.
     */
    public static VeryficationServer loaded() {
        return loaded;
    }

    public static boolean shouldBeActive(MinecraftServer server) {
        return server.isDedicatedServer() && !server.usesAuthentication();
    }

    /**
     * Starts (once per server) if not already started. Called at server start and again from the
     * first incoming connection, because ServerStartingEvent can land after the server already
     * accepts connections -- seen on the Dev Server, 2026-12-02 -- and letting a player through in
     * that gap without a login would defeat the mod.
     */
    public static synchronized void ensureStarted(MinecraftServer server) {
        if (startedFor != server) {
            start(server);
        }
    }

    private static volatile MinecraftServer startedFor;

    private static synchronized void start(MinecraftServer server) {
        startedFor = server;
        instance = null;
        if (!server.isDedicatedServer()) {
            return;
        }
        // Accounts, key and the Launchyr account service run on every dedicated server: Launchyr
        // accounts are needed even where the in-game login is off (online-mode=true, decided 2026-12-02).
        Path dir = server.getServerDirectory().resolve("veryfication");
        AccountStore accounts;
        ServerKeys keys;
        try {
            accounts = AccountStore.load(dir.resolve("accounts.json"));
            keys = ServerKeys.loadOrCreate(dir);
        } catch (Exception e) {
            if (shouldBeActive(server)) {
                // Failing open would let anyone in under any name, so refuse logins instead.
                failed = true;
                LOGGER.error("Veryfication couldn't load its data from {} -- all logins will be refused until fixed.", dir, e);
            } else {
                LOGGER.error("Veryfication couldn't load its data from {} -- Launchyr logins won't work.", dir, e);
            }
            return;
        }
        VeryficationServer state = new VeryficationServer(server, accounts, keys, new AttemptGuard());
        loaded = state;
        launchyrService = LaunchyrAccountService.start(
                new LaunchyrAccounts(accounts, keys, state.guard, state.passes, state::saveQuietly),
                pack = buildPack(server, dir),
                games = loadGames(dir),
                LaunchyrAccountService.portFor(server.getPort()));
        if (launchyrService != null) {
            // The Accept / Deny links in the whitelist-request Discord message open this page.
            launchyrService.addContext(com.github.cerealklla.veryfication.whitelist.WhitelistPage.PATH,
                    new com.github.cerealklla.veryfication.whitelist.WhitelistPage(server));
        }
        if (!shouldBeActive(server)) {
            LOGGER.info("Veryfication in-game login inactive: the server uses Mojang authentication (online-mode=true).");
            return;
        }
        instance = state;
        LOGGER.info("Veryfication active (online-mode=false): {} registered account(s).", accounts.all().size());
    }

    private static volatile com.github.cerealklla.veryfication.launchyr.LaunchyrGames games;

    /** Launchyr's other games and who has early access (null if not loaded; see its log). */
    public static com.github.cerealklla.veryfication.launchyr.LaunchyrGames games() {
        return games;
    }

    private static com.github.cerealklla.veryfication.launchyr.LaunchyrGames loadGames(Path dir) {
        try {
            var loaded = com.github.cerealklla.veryfication.launchyr.LaunchyrGames.load(dir);
            LOGGER.info("Launchyr games: {}.", loaded.games().stream().map(g -> g.id()).toList());
            return loaded;
        } catch (Exception e) {
            LOGGER.error("Veryfication couldn't load its Launchyr games (launchyr-games.json); Launchyr can't install them from this server.", e);
            return null;
        }
    }

    private static volatile LaunchyrPack pack;

    /** This server's signed Launchyr pack, or null (not a dedicated server, or it couldn't be built). */
    public static LaunchyrPack pack() {
        return pack;
    }

    /** The signed pack list Launchyr installs from; null (logged) if it couldn't be built. */
    private static LaunchyrPack buildPack(MinecraftServer server, Path dir) {
        try {
            LaunchyrPack pack = LaunchyrPack.build(server.getServerDirectory(), dir, modVersion("minecraft"), modVersion("neoforge"));
            LOGGER.info("Launchyr pack: {} file(s), signed.", pack.size());
            return pack;
        } catch (Exception e) {
            LOGGER.error("Veryfication couldn't build the Launchyr pack list; Launchyr can't install the pack from this server.", e);
            return null;
        }
    }

    private static String modVersion(String modId) {
        return ModList.get().getModContainerById(modId).orElseThrow().getModInfo().getVersion().toString();
    }

    public static synchronized void stop() {
        pack = null;
        games = null;
        if (launchyrService != null) {
            launchyrService.stop();
            launchyrService = null;
        }
        instance = null;
        loaded = null;
        failed = false;
        startedFor = null;
    }

    private static volatile boolean failed;

    /** True if the mod should be active but its data couldn't be loaded; logins are refused. */
    public static boolean failedToStart() {
        return failed;
    }

    public void saveQuietly() {
        try {
            accounts.save();
        } catch (Exception e) {
            LOGGER.error("Veryfication couldn't save accounts.json", e);
        }
    }
}
