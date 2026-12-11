package com.github.cerealklla.veryfication.client;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.Base64;

import com.github.cerealklla.veryfication.crypto.Passwords;
import com.github.cerealklla.veryfication.crypto.Rsa;
import com.github.cerealklla.veryfication.net.ChallengePayload;
import com.github.cerealklla.veryfication.net.CredentialsPayload;

import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.Checkbox;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.input.KeyEvent;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import net.minecraft.util.FormattedCharSequence;
import net.minecraft.util.Util;
import net.neoforged.neoforge.network.handling.IPayloadContext;

/**
 * Register / log in, shown while the connection waits in the configuration phase (the player is
 * not in the world yet). Passwords are masked, never sent in chat, and encrypted with the server's
 * key before they leave this computer. A fresh challenge from the server (after a wrong password,
 * say) replaces this screen with a new one carrying the server's message.
 */
public final class LoginScreen extends Screen {

    private static final int FIELD_WIDTH = 200;

    private final ChallengePayload challenge;
    private final String address;
    private final boolean keyChanged;
    private final IPayloadContext context;
    private final boolean registering;

    private EditBox password;
    private EditBox confirm;
    private Checkbox remember;
    private Button submit;
    private String status;
    private int statusColor;
    private boolean sent;

    public LoginScreen(ChallengePayload challenge, String address, boolean keyChanged, IPayloadContext context) {
        super(Component.literal(challenge.registered() ? "Log in" : "Register"));
        this.challenge = challenge;
        this.address = address;
        this.keyChanged = keyChanged;
        this.context = context;
        this.registering = !challenge.registered();
        this.status = challenge.message();
        this.statusColor = 0xFFFF5555;
    }

    @Override
    protected void init() {
        int x = width / 2 - FIELD_WIDTH / 2;
        int y = height / 2 - 40;

        password = new EditBox(font, x, y, FIELD_WIDTH, 20, Component.literal("Password"));
        password.setHint(Component.literal("Password"));
        password.addFormatter(LoginScreen::mask);
        password.setMaxLength(64);
        addRenderableWidget(password);
        y += 24;

        if (registering) {
            confirm = new EditBox(font, x, y, FIELD_WIDTH, 20, Component.literal("Confirm password"));
            confirm.setHint(Component.literal("Type it again"));
            confirm.addFormatter(LoginScreen::mask);
            confirm.setMaxLength(64);
            addRenderableWidget(confirm);
            y += 24;
        }

        remember = addRenderableWidget(Checkbox.builder(Component.literal("Remember me on this computer"), font)
                .pos(x, y).selected(true).build());
        y += 22;

        submit = addRenderableWidget(Button.builder(Component.literal(registering ? "Register" : "Log in"), b -> submit())
                .bounds(x, y + 4, FIELD_WIDTH / 2 - 2, 20).build());
        addRenderableWidget(Button.builder(Component.literal("Disconnect"), b -> onClose())
                .bounds(x + FIELD_WIDTH / 2 + 2, y + 4, FIELD_WIDTH / 2 - 2, 20).build());
        setInitialFocus(password);
    }

    private static FormattedCharSequence mask(String text, int offset) {
        return FormattedCharSequence.forward("*".repeat(text.length()), Style.EMPTY);
    }

    @Override
    public boolean keyPressed(KeyEvent event) {
        if (event.isConfirmation() && !sent) {
            submit();
            return true;
        }
        return super.keyPressed(event);
    }

    private void submit() {
        if (sent) {
            return;
        }
        String pw = password.getValue();
        if (registering && !pw.equals(confirm.getValue())) {
            showError("The two passwords don't match.");
            return;
        }
        String problem = Passwords.problemWith(pw);
        if (problem != null) {
            showError(problem);
            return;
        }
        sent = true;
        submit.active = false;
        send(pw);
    }

    /**
     * No Mojang link any more (user, 2026-12-11: nothing about a Mojang account is stored), so the
     * payload's mojangName is always empty; the field stays so the payload shape doesn't change.
     */
    private void send(String pw) {
        try {
            PublicKey key = Rsa.publicKey(challenge.serverKey());
            byte[] passwordBlob = Rsa.seal(key, challenge.nonce(), pw.getBytes(StandardCharsets.UTF_8));
            RememberedServers vault = RememberedServers.load();
            RememberedServers.Entry entry = vault.getOrCreate(address);
            entry.keyFingerprint = Rsa.fingerprint(challenge.serverKey());
            entry.accountName = challenge.accountName();
            byte[] tokenBlob = new byte[0];
            if (remember.selected()) {
                byte[] token = Passwords.randomBytes(32);
                tokenBlob = Rsa.seal(key, challenge.nonce(), token);
                entry.token = Base64.getEncoder().encodeToString(token);
            } else {
                entry.token = null;
            }
            vault.save();
            context.reply(new CredentialsPayload(registering, passwordBlob, tokenBlob, ""));
            showStatus("Checking...", 0xFFAAAAAA);
        } catch (Exception e) {
            sent = false;
            submit.active = true;
            showError("Couldn't encrypt your password: " + e.getMessage());
        }
    }

    private void showError(String message) {
        showStatus(message, 0xFFFF5555);
    }

    private void showStatus(String message, int color) {
        status = message;
        statusColor = color;
    }

    @Override
    public void onClose() {
        context.disconnect(Component.literal("Login cancelled."));
    }

    @Override
    public boolean isPauseScreen() {
        return false;
    }

    @Override
    public void extractRenderState(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float partialTick) {
        super.extractRenderState(graphics, mouseX, mouseY, partialTick);
        int center = width / 2;
        int top = height / 2 - 40;
        graphics.centeredText(font, (registering ? "Choose a password for " : "Log in as ") + challenge.accountName(),
                center, top - 44, 0xFFFFFFFF);
        graphics.centeredText(font, registering
                        ? "First time on " + address + ": this password protects your name here."
                        : address, center, top - 32, 0xFFAAAAAA);
        if (keyChanged) {
            graphics.centeredText(font, "Warning: this server's identity changed since your last login.",
                    center, top - 20, 0xFFFF5555);
            graphics.centeredText(font, "If you didn't expect that, don't type your password.", center, top - 10, 0xFFFF5555);
        }
        if (status != null && !status.isEmpty()) {
            int y = submit.getY() + 28;
            graphics.textWithWordWrap(font, Component.literal(status), center - FIELD_WIDTH / 2 - 20, y, FIELD_WIDTH + 40, statusColor);
        }
    }
}
