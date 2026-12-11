package com.github.cerealklla.veryfication;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.github.cerealklla.veryfication.server.PackCheckTask;
import com.google.gson.JsonObject;

class PackCheckTest {

    private static final String A = "aa".repeat(32);
    private static final String B = "bb".repeat(32);
    private static final String C = "cc".repeat(32);

    @Test
    void missingOrChangedModsAreReported() {
        Map<String, String> required = Map.of(A, "kyt-0.1.0.jar", B, "lyfe-0.1.0.jar");
        assertEquals(List.of(), PackCheckTask.missing(required, List.of(A, B, C)), "extra client mods are fine");
        assertEquals(List.of(), PackCheckTask.missing(required, List.of(A.toUpperCase(), B)), "hex case doesn't matter");
        assertEquals(List.of("lyfe-0.1.0.jar"), PackCheckTask.missing(required, List.of(A, C)), "old lyfe build");
        assertEquals(List.of("kyt-0.1.0.jar", "lyfe-0.1.0.jar"), PackCheckTask.missing(required, List.of()));
    }

    @Test
    void requiredModsAreTheModsJarsOfThePackManifest() {
        String manifest = "{\"format\":1,\"files\":["
                + "{\"path\":\"mods/kyt-0.1.0.jar\",\"sha256\":\"" + A.toUpperCase() + "\",\"size\":1},"
                + "{\"path\":\"mods/sub/extra.jar\",\"sha256\":\"" + B + "\",\"size\":1},"
                + "{\"path\":\"kubejs/startup_scripts/a.js\",\"sha256\":\"" + C + "\",\"size\":1},"
                + "{\"path\":\"mods/notes.txt\",\"sha256\":\"" + C + "\",\"size\":1}]}";
        JsonObject answer = new JsonObject();
        answer.addProperty("manifest", Base64.getEncoder().encodeToString(manifest.getBytes(StandardCharsets.UTF_8)));
        answer.addProperty("signature", "");
        answer.addProperty("key", "");
        assertEquals(Map.of(A, "kyt-0.1.0.jar"), PackCheckTask.requiredMods(answer));
    }
}
