package com.github.cerealklla.veryfication.launchyr;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

import com.github.cerealklla.veryfication.crypto.Passwords;
import com.github.cerealklla.veryfication.crypto.Rsa;
import com.github.cerealklla.veryfication.server.AccountStore;
import com.github.cerealklla.veryfication.server.AttemptGuard;
import com.github.cerealklla.veryfication.server.ServerKeys;

/**
 * The Launchyr account rules, without any HTTP: {@link LaunchyrAccountService} only turns requests
 * into these calls. Uses the same accounts, server key and lockout as the in-game login, and the same
 * security model: every secret arrives RSA-sealed together with a single-use nonce from
 * {@link #challenge()}, the client makes its own random device token and only its SHA-256 is stored
 * (rotated on every use), and nothing secret is ever sent back -- so plain HTTP is safe.
 */
public final class LaunchyrAccounts {

    public static final Pattern VALID_NAME = Pattern.compile("[A-Za-z0-9_]{3,16}");
    public static final int TOKEN_BYTES = 32;
    static final long NONCE_LIFETIME_MS = 2 * 60 * 1000;
    /** Unanswered challenges kept at most; beyond this the oldest-expiring are dropped first. */
    static final int MAX_OPEN_NONCES = 10_000;

    /** Outcome of a request: {@code name} (the account's exact spelling) on success, else a status + player-facing message. */
    public record Result(int status, String name, String error) {
        static Result ok(String name) {
            return new Result(200, name, null);
        }

        static Result fail(int status, String error) {
            return new Result(status, null, error);
        }
    }

    public record Challenge(byte[] publicKey, byte[] nonce) {
    }

    private static final Base64.Encoder B64 = Base64.getEncoder();

    private final AccountStore accounts;
    private final ServerKeys keys;
    private final AttemptGuard guard;
    /** Registrations per address, so one address can't create accounts without limit. */
    private final AttemptGuard registrations = new AttemptGuard();
    private final Map<String, Long> nonces = new ConcurrentHashMap<>();
    private final Runnable save;
    private final LaunchyrPasses passes;

    public LaunchyrAccounts(AccountStore accounts, ServerKeys keys, AttemptGuard guard, LaunchyrPasses passes, Runnable save) {
        this.passes = passes;
        this.accounts = accounts;
        this.keys = keys;
        this.guard = guard;
        this.save = save;
    }

    public Challenge challenge(long now) {
        if (nonces.size() >= MAX_OPEN_NONCES) {
            nonces.values().removeIf(expiry -> expiry <= now);
            if (nonces.size() >= MAX_OPEN_NONCES) {
                nonces.clear();
            }
        }
        byte[] nonce = Passwords.randomBytes(Rsa.NONCE_BYTES);
        nonces.put(B64.encodeToString(nonce), now + NONCE_LIFETIME_MS);
        return new Challenge(keys.publicX509(), nonce);
    }

    public Result register(String name, byte[] nonce, byte[] sealedPassword, byte[] sealedToken, String ip, long now) {
        if (name == null || !VALID_NAME.matcher(name).matches()) {
            return Result.fail(400, "Names are 3 to 16 letters, numbers or _.");
        }
        if (registrations.lockedFor(ip, ip, now) > 0) {
            return Result.fail(429, "Too many new accounts from your connection. Try again in a few minutes.");
        }
        Opened opened = open(nonce, sealedPassword, sealedToken, now);
        if (opened == null) {
            return Result.fail(400, "That request expired. Please try again.");
        }
        try {
            String password = new String(opened.first, StandardCharsets.UTF_8);
            String problem = Passwords.problemWith(password);
            if (problem != null) {
                return Result.fail(400, problem);
            }
            if (accounts.find(name).isPresent()) {
                return Result.fail(409, "That name is taken. If it's yours, log in instead.");
            }
            byte[] salt = Passwords.newSalt();
            byte[] hash = Passwords.hash(password.toCharArray(), salt, Passwords.ITERATIONS);
            if (!accounts.create(name, salt, hash, Passwords.ITERATIONS, now)) {
                return Result.fail(409, "That name is taken. If it's yours, log in instead.");
            }
            accounts.addDevice(name, Passwords.sha256(opened.second), now);
            accounts.recordLogin(name, now);
            registrations.fail(ip, ip, now);
            save.run();
            return Result.ok(name);
        } finally {
            opened.wipe();
        }
    }

    public Result login(String name, byte[] nonce, byte[] sealedPassword, byte[] sealedToken, String ip, long now) {
        if (name == null || !VALID_NAME.matcher(name).matches()) {
            return Result.fail(401, "Wrong name or password.");
        }
        String nameKey = AccountStore.key(name);
        if (guard.lockedFor(nameKey, ip, now) > 0) {
            return locked();
        }
        Opened opened = open(nonce, sealedPassword, sealedToken, now);
        if (opened == null) {
            return Result.fail(400, "That request expired. Please try again.");
        }
        try {
            Optional<AccountStore.Account> account = accounts.find(name);
            char[] password = new String(opened.first, StandardCharsets.UTF_8).toCharArray();
            boolean ok = account.isPresent() && Passwords.verify(password, AccountStore.salt(account.get()),
                    account.get().iterations, AccountStore.hash(account.get()));
            Arrays.fill(password, '\0');
            if (!ok) {
                return failed(nameKey, ip, now, "Wrong name or password.");
            }
            String exact = account.get().name;
            accounts.addDevice(exact, Passwords.sha256(opened.second), now);
            accounts.recordLogin(exact, now);
            guard.succeed(nameKey, ip);
            save.run();
            return Result.ok(exact);
        } finally {
            opened.wipe();
        }
    }

    /** A saved login on the player's computer: swaps its device token for a new one. */
    public Result resume(String name, byte[] nonce, byte[] sealedOldToken, byte[] sealedNewToken, String ip, long now) {
        if (name == null || !VALID_NAME.matcher(name).matches()) {
            return Result.fail(401, "Please log in again.");
        }
        String nameKey = AccountStore.key(name);
        if (guard.lockedFor(nameKey, ip, now) > 0) {
            return locked();
        }
        Opened opened = open(nonce, sealedOldToken, sealedNewToken, now);
        if (opened == null) {
            return Result.fail(400, "That request expired. Please try again.");
        }
        try {
            Optional<AccountStore.Account> account = accounts.find(name);
            if (account.isEmpty() || !accounts.rotateDevice(account.get().name, Passwords.sha256(opened.first),
                    Passwords.sha256(opened.second), now)) {
                return failed(nameKey, ip, now, "Please log in again.");
            }
            accounts.recordLogin(account.get().name, now);
            guard.succeed(nameKey, ip);
            save.run();
            return Result.ok(account.get().name);
        } finally {
            opened.wipe();
        }
    }

    /**
     * A saved login asking for a one-time game pass: like {@link #resume} (the device token rotates),
     * plus a pass Launchyr made itself, sealed with the same nonce, which the game then uses once
     * instead of the in-game password ({@link LaunchyrPasses}).
     */
    public Result pass(String name, byte[] nonce, byte[] sealedOldToken, byte[] sealedNewToken, byte[] sealedPass,
                       String ip, long now) {
        if (sealedPass == null) {
            return Result.fail(400, "Bad request.");
        }
        byte[] pass;
        try {
            pass = nonce == null ? null : Rsa.open(keys.privateKey(), nonce, sealedPass);
        } catch (GeneralSecurityException e) {
            pass = null;
        }
        if (pass == null || pass.length != LaunchyrPasses.PASS_BYTES) {
            return Result.fail(400, "That request expired. Please try again.");
        }
        try {
            Result result = resume(name, nonce, sealedOldToken, sealedNewToken, ip, now);
            if (result.error() == null) {
                passes.issue(AccountStore.key(result.name()), pass, now);
            }
            return result;
        } finally {
            Arrays.fill(pass, (byte) 0);
        }
    }

    /** {@link #resumeWith}'s answer: the resume's result and, if it succeeded, the opened extra secret. */
    public record Resumed(Result result, byte[] extra) {
    }

    /**
     * A {@link #resume} that also carries one more secret Launchyr made, sealed with the same nonce
     * (e.g. a game download ticket, {@link LaunchyrGames}). The secret must be {@code extraBytes} long.
     */
    public Resumed resumeWith(String name, byte[] nonce, byte[] sealedOldToken, byte[] sealedNewToken, byte[] sealedExtra,
                              int extraBytes, String ip, long now) {
        byte[] extra;
        try {
            extra = nonce == null || sealedExtra == null ? null : Rsa.open(keys.privateKey(), nonce, sealedExtra);
        } catch (GeneralSecurityException e) {
            extra = null;
        }
        if (extra == null || extra.length != extraBytes) {
            return new Resumed(Result.fail(400, "That request expired. Please try again."), null);
        }
        Result result = resume(name, nonce, sealedOldToken, sealedNewToken, ip, now);
        if (result.error() != null) {
            Arrays.fill(extra, (byte) 0);
            return new Resumed(result, null);
        }
        return new Resumed(result, extra);
    }

    /** Signing out on one computer: forgets that computer's device token. */
    public Result logout(String name, byte[] nonce, byte[] sealedToken, long now) {
        Opened opened = name == null ? null : open(nonce, sealedToken, null, now);
        if (opened == null) {
            return Result.fail(400, "That request expired. Please try again.");
        }
        try {
            if (accounts.removeDevice(name, Passwords.sha256(opened.first))) {
                save.run();
            }
            return Result.ok(accounts.find(name).map(a -> a.name).orElse(name));
        } finally {
            opened.wipe();
        }
    }

    private Result failed(String nameKey, String ip, long now, String message) {
        int left = guard.fail(nameKey, ip, now);
        return left == 0 ? locked() : Result.fail(401, message);
    }

    private static Result locked() {
        return Result.fail(429, "Too many wrong attempts. Try again in " + AttemptGuard.LOCK_MS / 60_000 + " minutes.");
    }

    private record Opened(byte[] first, byte[] second) {
        void wipe() {
            Arrays.fill(first, (byte) 0);
            if (second != null) {
                Arrays.fill(second, (byte) 0);
            }
        }
    }

    /**
     * Uses up {@code nonce} (whatever happens next) and opens the sealed values with it. Null if the
     * nonce is unknown or expired or a blob doesn't open; {@code second} may be absent (null blob).
     */
    private Opened open(byte[] nonce, byte[] first, byte[] second, long now) {
        if (nonce == null || first == null) {
            return null;
        }
        Long expiry = nonces.remove(B64.encodeToString(nonce));
        if (expiry == null || expiry <= now) {
            return null;
        }
        try {
            byte[] a = Rsa.open(keys.privateKey(), nonce, first);
            byte[] b = second == null ? null : Rsa.open(keys.privateKey(), nonce, second);
            if (b != null && b.length != TOKEN_BYTES) {
                return null;
            }
            return new Opened(a, b);
        } catch (GeneralSecurityException e) {
            return null;
        }
    }
}
