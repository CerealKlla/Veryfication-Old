package com.github.cerealklla.veryfication.launchyr;

import java.util.Locale;

/**
 * Early access for Launchyr games (design 2026-12-06): a build is alpha, beta or released (from its
 * GitHub release tag), and an account has alpha, beta or no early access per game. Alpha players
 * get every build, beta players beta and released builds, everyone else released builds only.
 * Developer (asked by The Harvyst, 2026-12-11) gets every build too, and the game sees "developer" in
 * the launch pass (e.g. to show developer tools). No build is ever a developer build.
 */
public enum GameLevel {
    DEVELOPER, ALPHA, BETA, RELEASED;

    /** A build's level from its release tag: "-alpha" or "-beta" in it, else released. */
    public static GameLevel ofTag(String tag) {
        String t = tag.toLowerCase(Locale.ROOT);
        return t.contains("-alpha") ? ALPHA : t.contains("-beta") ? BETA : RELEASED;
    }

    /** "developer" / "alpha" / "beta" -> that level; "none" (or anything else) -> null. */
    public static GameLevel parseAccess(String text) {
        return switch (text == null ? "" : text.toLowerCase(Locale.ROOT)) {
            case "developer" -> DEVELOPER;
            case "alpha" -> ALPHA;
            case "beta" -> BETA;
            default -> null;
        };
    }

    /** Whether a player with {@code access} (null = none) may have a build of level {@code build}. */
    public static boolean sees(GameLevel access, GameLevel build) {
        return build.ordinal() >= (access == null ? RELEASED : access).ordinal();
    }

    public String id() {
        return name().toLowerCase(Locale.ROOT);
    }
}
