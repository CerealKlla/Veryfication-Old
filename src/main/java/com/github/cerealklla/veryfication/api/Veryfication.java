package com.github.cerealklla.veryfication.api;

import com.github.cerealklla.veryfication.server.VeryficationServer;

/**
 * Public facade for other mods. The Mojang link was removed 2026-12-11 (the user: nothing about a
 * Mojang account is stored); accounts live in the Veryfication service now.
 */
public final class Veryfication {

    private Veryfication() {
    }

    /** True when the server runs with online-mode=false and Veryfication is guarding logins. */
    public static boolean isActive() {
        return VeryficationServer.loginActive();
    }
}
