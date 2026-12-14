package bastion;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.File;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.URL;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Production-Grade Bastion Licensing Runtime (Pure Java, Zero-Dependency).
 *
 * Intercepts plugin startup, verifies Ed25519 cryptographic signatures,
 * validates local claims (product, version, expiry, offline grace periods,
 * server/domain bindings), and performs optional asynchronous online verification.
 *
 * <p>The runtime is <b>fail-closed</b>: an invalid, malformed, expired, or
 * wrong-host license halts plugin startup so the plugin will not load. See
 * {@link #checkOrHalt}.
 *
 * Self-contained in a single monolithic classfile — no inner or anonymous classes.
 */
public final class BastionLicensing {

    // Patched per-build during protection injection:
    // Base64URL-encoded raw/SPKI public key
    public static String PUBLIC_KEY_DATA = "PLACEHOLDER_PUBLIC_KEY_BASE64URL";
    // Base64URL-encoded signed license token: <claims>.<signature>
    public static String LICENSE_TOKEN_DATA = "PLACEHOLDER_LICENSE_TOKEN_DATA";
    // Licensing server URL for online validation
    public static String VALIDATION_URL = "http://localhost:4000";
    // Internal metadata resource paths (can be randomized per-build)
    public static String INTEGRITY_RESOURCE_PATH = "/META-INF/bastion.integrity";
    public static String LICENSE_RESOURCE_PATH = "/META-INF/bastion.lic";
    // Runtime response when the integrity check detects a tampered artifact.
    // Patched per-build from the profile's integrity.onTamper setting. One of:
    // "warn", "restrict_feature", "require_revalidation", "disable_licensing".
    // NEVER destructive — the strongest response only refuses to enable the plugin.
    public static String ON_TAMPER = "PLACEHOLDER_ON_TAMPER";
    public static String REMOTE_HARDENING = "PLACEHOLDER_REMOTE_HARDENING";
    public static String TELEMETRY = "PLACEHOLDER_TELEMETRY";
    public static String REQUIRE_SIGNED_INTEGRITY = "PLACEHOLDER_REQUIRE_SIGNED_INTEGRITY";
    public static String AUTO_RECOVERY = "PLACEHOLDER_AUTO_RECOVERY";
    public static String RECOVERY_LOCAL_HTTP = "PLACEHOLDER_RECOVERY_LOCAL_HTTP";
    public static String RECOVERY_HELPER_PATH = "PLACEHOLDER_RECOVERY_HELPER_PATH";
    public static String RECOVERY_HELPER_KEY = "PLACEHOLDER_RECOVERY_HELPER_KEY";
    public static String RECOVERY_HELPER_CLASS = "PLACEHOLDER_RECOVERY_HELPER_CLASS";

    private static volatile boolean verified = false;
    private static volatile boolean integrityChecked = false;
    private static volatile boolean restricted = false;
    private static volatile String lastError = null;
    private static String installationPublicKey = null;
    private static String installationPrivateKey = null;

    /**
     * Standalone runtime integrity guard — NO licensing required. Injected into a
     * plugin's onEnable when integrity protection is enabled but licensing is off.
     * It verifies only the signed/hashed integrity manifest against the physical
     * jar and, on a mismatch, applies the configured {@link #ON_TAMPER} policy
     * (never destructive). Returns true when the artifact is intact.
     */
    public static boolean checkIntegrityOnly(String pluginName, String pluginVersion) {
        if (integrityChecked) return true;
        synchronized (BastionLicensing.class) {
            if (integrityChecked) return true;
            if (!verifyIntegrity(pluginName)) {
                handleTamper(pluginName, pluginVersion, "");
            }
            integrityChecked = true;
            return true;
        }
    }

    /**
     * True when the artifact was detected as tampered and the configured policy is
     * {@code restrict_feature}: the plugin still enables, but a cooperating plugin
     * may call this to run in a reduced/safe mode. Generic plugins simply continue.
     */
    public static boolean isRestricted() { return restricted; }

    /** Normalise the patched policy, defaulting to the safe require_revalidation. */
    private static String tamperPolicy() {
        String p = ON_TAMPER;
        if (p == null || p.isEmpty() || p.contains("PLACEHOLDER")) return "require_revalidation";
        return p;
    }

    /**
     * Apply the configured on-tamper policy after the runtime integrity check has
     * failed. NEVER destructive: the strongest response ({@code disable_licensing})
     * only refuses to enable the plugin by throwing, which Bukkit turns into a
     * disabled plugin. Public so it can be exercised directly by tests.
     *
     *   warn                → log and continue.
     *   restrict_feature    → set the restricted flag and continue.
     *   require_revalidation→ force online revalidation; halt if it cannot pass.
     *   disable_licensing   → halt (throws IllegalStateException).
     */
    public static void handleTamper(String pluginName, String pluginVersion, String token) {
        reportEvent("integrity_mismatch", pluginVersion, token, "manifest_mismatch");
        reportEvent("tamper_detected", pluginVersion, token, "runtime_integrity");
        if ("true".equalsIgnoreCase(AUTO_RECOVERY)) {
            final String credential = token;
            runAsync("repair", () -> recoverArtifact(pluginName, credential));
            lastError = "Integrity verification failed. Protected functionality has been disabled.";
            logError(pluginName, lastError);
            throw new IllegalStateException("[" + pluginName + "] " + lastError);
        }
        String policy = tamperPolicy();
        if ("warn".equals(policy)) {
            logError(pluginName, "Integrity WARNING: artifact appears modified — continuing (policy=warn).");
            return;
        }
        if ("restrict_feature".equals(policy)) {
            restricted = true;
            logError(pluginName, "Integrity: artifact appears modified — running in RESTRICTED mode (policy=restrict_feature).");
            return;
        }
        if ("require_revalidation".equals(policy)) {
            String onlineErr;
            if (VALIDATION_URL != null && !VALIDATION_URL.isEmpty() && !VALIDATION_URL.contains("PLACEHOLDER")) {
                onlineErr = verifyOnline(pluginVersion, extractLicenseId(token));
            } else {
                onlineErr = "no online validation endpoint configured";
            }
            if (onlineErr != null) {
                lastError = "Integrity check failed and revalidation did not pass: " + onlineErr;
                logError(pluginName, lastError);
                throw new IllegalStateException("[" + pluginName + "] " + lastError);
            }
            logError(pluginName, "Integrity: artifact modified but license revalidated online — continuing (policy=require_revalidation).");
            return;
        }
        // disable_licensing (and any unknown policy): fail closed.
        lastError = "Integrity check failed (tampered artifact)";
        logError(pluginName, lastError);
        throw new IllegalStateException("[" + pluginName + "] " + lastError + "; licensed functionality disabled (policy=disable_licensing).");
    }

    /** Bounded off-thread repair. The original plugin never supplies replacement bytes. */
    private static void recoverArtifact(String pluginName, String token) {
        java.nio.file.Path staged = null;
        String reportJob = null, reportFingerprint = null;
        boolean readyToReport = false;
        try {
            if (token == null || token.isEmpty() || !recoveryTransportAllowed(new URL(VALIDATION_URL))) {
                throw new IllegalStateException("Recovery service is not securely configured");
            }
            java.security.CodeSource cs = BastionLicensing.class.getProtectionDomain().getCodeSource();
            if (cs == null || cs.getLocation() == null) throw new IllegalStateException("Plugin path unavailable");
            File jar = resolveJarFile(cs.getLocation());
            if (jar == null) throw new IllegalStateException("Plugin path unavailable");
            if (jar.getParentFile() != null && ".paper-remapped".equals(jar.getParentFile().getName())) {
                File original = new File(jar.getParentFile().getParentFile(), jar.getName());
                if (original.isFile()) jar = original;
            }
            java.nio.file.Path target = jar.toPath().toAbsolutePath().normalize();
            if (!java.nio.file.Files.isRegularFile(target) || java.nio.file.Files.isSymbolicLink(target)) {
                throw new IllegalStateException("Plugin path unavailable");
            }
            String observed = fileDigest(target);
            loadInstallationKey(target, token);
            resumeRecoveryReports(token);
            String fingerprint = getServerFingerprint();
            reportFingerprint = fingerprint;
            String requestNonce = nonce();
            Map<String, Object> submitted = recoveryRequestWithRetry(token, fingerprint,
                    requestNonce, observed, "");
            String jobId = String.valueOf(submitted.get("jobId"));
            reportJob = jobId;
            String jobNonce = String.valueOf(submitted.get("requestNonce"));
            if (jobId.length() != 36 || jobNonce.length() < 22) {
                throw new IllegalStateException("Recovery request was not accepted");
            }
            Map<String, Object> status = null;
            for (int attempt = 0; attempt < 120; attempt++) {
                if (attempt > 0) Thread.sleep(5000L);
                try {
                    status = recoveryPost("status", token, fingerprint, nonce(), "", jobId);
                } catch (java.io.IOException offline) {
                    continue;
                }
                String state = String.valueOf(status.get("status"));
                if ("ready".equals(state)) break;
                if ("failed".equals(state)) throw new IllegalStateException("Replacement build failed validation");
            }
            if (status == null || !"ready".equals(String.valueOf(status.get("status")))) {
                throw new IllegalStateException("Replacement was not ready within the recovery window");
            }
            String envelope = String.valueOf(status.get("envelope"));
            readyToReport = true;
            String downloadUrl = String.valueOf(status.get("url"));
            Map<String, Object> metadata = verifiedEnvelope(envelope);
            if (!claimText(token, "bid").equals(String.valueOf(metadata.get("sourceBuildId")))
                    || !claimText(token, "pid").equals(String.valueOf(metadata.get("projectId")))
                    || !jobId.equals(String.valueOf(metadata.get("jobId")))
                    || !installationId().equals(String.valueOf(metadata.get("installationFingerprint")))
                    || !jobNonce.equals(String.valueOf(metadata.get("requestNonce")))
                    || !observed.equals(String.valueOf(metadata.get("expectedSourceDigest")))) {
                throw new IllegalStateException("Replacement identity mismatch");
            }
            long now = System.currentTimeMillis() / 1000L;
            long expires = ((Number) metadata.get("expiresAt")).longValue();
            long size = ((Number) metadata.get("sizeBytes")).longValue();
            if (expires <= now || expires > now + 900L || size <= 0 || size > 536870912L) {
                throw new IllegalStateException("Replacement metadata expired or invalid");
            }
            staged = java.nio.file.Files.createTempFile(target.getParent(), "." + nonce().substring(0, 10), ".jar");
            URL download = new URL(downloadUrl);
            if (!recoveryTransportAllowed(download)) {
                throw new IllegalStateException("Replacement transport is not secure");
            }
            HttpURLConnection connection = (HttpURLConnection) download.openConnection();
            connection.setConnectTimeout(8000);
            connection.setReadTimeout(30000);
            connection.setInstanceFollowRedirects(false);
            long received = 0;
            try (InputStream in = connection.getInputStream();
                 java.io.FileOutputStream out = new java.io.FileOutputStream(staged.toFile())) {
                if (connection.getResponseCode() != 200) throw new IllegalStateException("Replacement download refused");
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) != -1) {
                    received += n;
                    if (received > size) throw new IllegalStateException("Replacement size mismatch");
                    out.write(buf, 0, n);
                }
                out.getFD().sync();
            } finally { connection.disconnect(); }
            if (received != size || !fileDigest(staged).equals(String.valueOf(metadata.get("sha256")))) {
                throw new IllegalStateException("Replacement digest mismatch");
            }
            // The helper verifies the same envelope and target digest independently.
            launchRecoveryHelper(target, staged, observed, envelope, token, fingerprint, jobId);
            readyToReport = false;
            staged = null;
            logInfo(pluginName, "A verified replacement is staged. It will activate on the next safe server startup.");
        } catch (Throwable failure) {
            if (readyToReport && reportJob != null && reportFingerprint != null) {
                try { recoveryPost("outcome", token, reportFingerprint, nonce(), "", reportJob, "install_failed"); }
                catch (Exception unavailable) {}
            }
            String reason = failure instanceof IllegalStateException ? failure.getMessage() : null;
            logError(pluginName, "Automatic recovery did not complete: "
                    + (reason == null || reason.length() > 100 ? failure.getClass().getSimpleName() : reason));
        } finally {
            if (staged != null) try { java.nio.file.Files.deleteIfExists(staged); } catch (Exception ignored) {}
        }
    }

    private static String nonce() {
        byte[] bytes = new byte[24];
        new java.security.SecureRandom().nextBytes(bytes);
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static boolean recoveryTransportAllowed(URL url) {
        if (url.getUserInfo() != null || url.getRef() != null) return false;
        return "https".equalsIgnoreCase(url.getProtocol()) || ("true".equals(RECOVERY_LOCAL_HTTP)
                && "http".equalsIgnoreCase(url.getProtocol()) && ("localhost".equalsIgnoreCase(url.getHost())
                || "127.0.0.1".equals(url.getHost()) || "[::1]".equals(url.getHost())));
    }

    private static Map<String, Object> recoveryRequestWithRetry(String token, String fingerprint,
                                                                  String requestNonce, String observed,
                                                                  String jobId) throws Exception {
        java.io.IOException last = null;
        for (int attempt = 0; attempt < 3; attempt++) {
            if (attempt > 0) Thread.sleep(attempt * 2000L);
            try {
                return recoveryPost("request", token, fingerprint, requestNonce, observed, jobId);
            } catch (java.io.IOException offline) {
                last = offline;
            }
        }
        throw last;
    }

    private static String fileDigest(java.nio.file.Path path) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream in = java.nio.file.Files.newInputStream(path)) {
            byte[] b = new byte[8192]; int n;
            while ((n = in.read(b)) != -1) digest.update(b, 0, n);
        }
        StringBuilder hex = new StringBuilder(64);
        for (byte b : digest.digest()) hex.append(String.format("%02x", b));
        return hex.toString();
    }

    private static String claimText(String token, String key) throws Exception {
        int dot = token.indexOf('.');
        if (dot < 0) return "";
        Object value = parseJsonMap(new String(fromBase64Url(token.substring(0, dot)), "UTF-8")).get(key);
        return value == null ? "" : String.valueOf(value);
    }

    private static String installationId() throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(fromBase64Url(installationPublicKey));
        StringBuilder hex = new StringBuilder(64);
        for (byte b : digest) hex.append(String.format("%02x", b));
        return hex.toString();
    }

    private static synchronized void loadInstallationKey(java.nio.file.Path target, String token) throws Exception {
        if (installationPrivateKey != null) return;
        byte[] identity = MessageDigest.getInstance("SHA-256").digest(
                (claimText(token, "pid") + ":" + claimText(token, "lid")).getBytes("UTF-8"));
        StringBuilder name = new StringBuilder(".");
        for (int i = 0; i < 12; i++) name.append(String.format("%02x", identity[i]));
        java.nio.file.Path home = target.getParent().resolve(name.toString());
        if (!java.nio.file.Files.exists(home, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            try { java.nio.file.Files.createDirectory(home); }
            catch (java.nio.file.FileAlreadyExistsException concurrent) {}
        }
        if (!java.nio.file.Files.isDirectory(home, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalStateException("Installation state is not a private directory");
        }
        restrictRecoveryPath(home, true);
        java.nio.file.Path state = home.resolve("k");
        java.nio.file.Path lock = home.resolve("l");
        try (java.nio.channels.FileChannel channel = java.nio.channels.FileChannel.open(lock,
                java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.WRITE,
                java.nio.file.LinkOption.NOFOLLOW_LINKS);
             java.nio.channels.FileLock held = channel.lock()) {
            restrictRecoveryPath(lock, false);
            if (!java.nio.file.Files.exists(state, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                java.security.KeyPair pair = java.security.KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
                byte[] encoded = pair.getPublic().getEncoded();
                byte[] raw = java.util.Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length);
                String publicText = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
                String privateText = java.util.Base64.getUrlEncoder().withoutPadding()
                        .encodeToString(pair.getPrivate().getEncoded());
                java.nio.file.Path pending = java.nio.file.Files.createTempFile(home, ".", ".k");
                try {
                    restrictRecoveryPath(pending, false);
                    try (java.io.FileOutputStream out = new java.io.FileOutputStream(pending.toFile());
                         java.io.DataOutputStream data = new java.io.DataOutputStream(out)) {
                        data.writeUTF("1"); data.writeUTF(publicText); data.writeUTF(privateText);
                        data.flush(); out.getFD().sync();
                    }
                    java.nio.file.Files.move(pending, state, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
                } finally { java.nio.file.Files.deleteIfExists(pending); }
            }
            if (!java.nio.file.Files.isRegularFile(state, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                    || java.nio.file.Files.size(state) > 1024) throw new IllegalStateException("Installation key is invalid");
            restrictRecoveryPath(state, false);
            String publicText, privateText;
            try (java.io.DataInputStream data = new java.io.DataInputStream(java.nio.file.Files.newInputStream(state,
                    java.nio.file.LinkOption.NOFOLLOW_LINKS))) {
                if (!"1".equals(data.readUTF())) throw new IllegalStateException("Installation key format is invalid");
                publicText = data.readUTF(); privateText = data.readUTF();
                if (data.read() != -1 || fromBase64Url(publicText).length != 32) {
                    throw new IllegalStateException("Installation key is invalid");
                }
            }
            Signature check = Signature.getInstance("Ed25519");
            check.initSign(KeyFactory.getInstance("Ed25519").generatePrivate(
                    new java.security.spec.PKCS8EncodedKeySpec(fromBase64Url(privateText))));
            check.update(identity);
            if (!verifyEd25519(identity, check.sign(), fromBase64Url(publicText))) {
                throw new IllegalStateException("Installation key pair is invalid");
            }
            installationPublicKey = publicText; installationPrivateKey = privateText;
        }
    }

    private static Map<String, Object> recoveryPost(String operation, String token, String fingerprint,
                                                      String nonce, String observed, String jobId) throws Exception {
        return recoveryPost(operation, token, fingerprint, nonce, observed, jobId, "");
    }

    private static Map<String, Object> recoveryPost(String operation, String token, String fingerprint,
                                                       String nonce, String observed, String jobId,
                                                       String outcome) throws Exception {
        long timestamp = System.currentTimeMillis() / 1000L;
        String message = "recovery-v1\n" + operation + "\n" + claimText(token, "bid") + "\n"
                + fingerprint + "\n" + timestamp + "\n" + nonce + "\n" + observed + "\n" + jobId
                + ("outcome".equals(operation) ? "\n" + outcome : "");
        byte[] key = fromBase64Url(token.substring(token.indexOf('.') + 1));
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        String proof = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(mac.doFinal(message.getBytes("UTF-8")));
        String installationMessage = "recovery-v2\n" + operation + "\n" + claimText(token, "pid")
                + "\n" + claimText(token, "bid") + "\n" + claimText(token, "lid") + "\n" + installationId()
                + "\n" + fingerprint + "\n" + timestamp + "\n" + nonce + "\n" + observed + "\n" + jobId + "\n" + outcome;
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(KeyFactory.getInstance("Ed25519").generatePrivate(
                new java.security.spec.PKCS8EncodedKeySpec(fromBase64Url(installationPrivateKey))));
        signer.update(installationMessage.getBytes("UTF-8"));
        String installationProof = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign());
        String body = "{\"token\":\"" + jsonEscape(token) + "\",\"serverFingerprint\":\"" + fingerprint
                + "\",\"timestamp\":" + timestamp + ",\"nonce\":\"" + nonce
                + "\",\"requestSignature\":\"" + proof + "\""
                + ",\"installationPublicKey\":\"" + installationPublicKey + "\""
                + ",\"installationSignature\":\"" + installationProof + "\""
                + (observed.isEmpty() ? "" : ",\"observedDigest\":\"" + observed + "\"")
                + (jobId.isEmpty() ? "" : ",\"jobId\":\"" + jobId + "\"")
                + (outcome.isEmpty() ? "" : ",\"outcome\":\"" + outcome + "\"") + "}";
        HttpURLConnection c = (HttpURLConnection) new URL(VALIDATION_URL + "/v1/license/recovery/" + operation).openConnection();
        try {
            c.setRequestMethod("POST"); c.setDoOutput(true);
            c.setInstanceFollowRedirects(false);
            c.setRequestProperty("Content-Type", "application/json");
            c.setConnectTimeout(8000); c.setReadTimeout(15000);
            try (OutputStream out = c.getOutputStream()) { out.write(body.getBytes("UTF-8")); }
            if (c.getResponseCode() < 200 || c.getResponseCode() >= 300) {
                throw new IllegalStateException("Recovery service refused the request");
            }
            try (InputStream in = c.getInputStream()) {
                byte[] response = in.readNBytes(65537);
                if (response.length > 65536) throw new IllegalStateException("Recovery response exceeds limit");
                return parseJsonMap(new String(response, "UTF-8"));
            }
        } finally { c.disconnect(); }
    }

    private static Map<String, Object> verifiedEnvelope(String envelope) throws Exception {
        int dot = envelope.indexOf('.');
        if (dot <= 0 || dot == envelope.length() - 1) throw new IllegalStateException("Invalid replacement envelope");
        String payload = envelope.substring(0, dot);
        if (!verifyEd25519(payload.getBytes("US-ASCII"), fromBase64Url(envelope.substring(dot + 1)),
                fromBase64Url(PUBLIC_KEY_DATA))) {
            throw new IllegalStateException("Replacement signature rejected");
        }
        return parseJsonMap(new String(fromBase64Url(payload), "UTF-8"));
    }

    private static void launchRecoveryHelper(java.nio.file.Path target, java.nio.file.Path staged,
                                             String observed, String envelope, String token,
                                             String fingerprint, String jobId) throws Exception {
        byte[] sealed;
        try (JarFile source = new JarFile(target.toFile())) {
            JarEntry entry = source.getJarEntry(RECOVERY_HELPER_PATH);
            if (entry == null) throw new IllegalStateException("Recovery helper unavailable");
            try (InputStream resource = source.getInputStream(entry)) {
                sealed = readAllStream(resource);
            }
        }
        byte[] key = fromBase64Url(RECOVERY_HELPER_KEY);
        if (sealed.length < 29 || key.length != 32) throw new IllegalStateException("Recovery helper invalid");
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(javax.crypto.Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                new javax.crypto.spec.GCMParameterSpec(128, sealed, 0, 12));
        cipher.updateAAD(RECOVERY_HELPER_PATH.getBytes("UTF-8"));
        byte[] classBytes = cipher.doFinal(sealed, 12, sealed.length - 12);
        if (classBytes.length < 8 || classBytes[0] != (byte) 0xca || classBytes[1] != (byte) 0xfe) {
            throw new IllegalStateException("Recovery helper invalid");
        }
        java.nio.file.Path home = java.nio.file.Files.createTempDirectory("r-" + nonce().substring(0, 8));
        boolean launched = false;
        try {
            java.nio.file.Path classFile = home.resolve(RECOVERY_HELPER_CLASS.replace('.', '/') + ".class");
            restrictRecoveryPath(home, true);
            java.nio.file.Files.createDirectories(classFile.getParent());
            java.nio.file.Files.write(classFile, classBytes);
            java.nio.file.Path ipc = home.resolve("i");
            try (java.io.DataOutputStream out = new java.io.DataOutputStream(
                    java.nio.file.Files.newOutputStream(ipc))) {
                out.writeUTF(target.toString());
                out.writeUTF(staged.toString());
                out.writeUTF(observed);
                out.writeUTF(envelope);
                out.writeUTF(token);
                out.writeUTF(fingerprint);
                out.writeUTF(jobId);
                out.writeUTF(VALIDATION_URL);
                out.writeUTF(installationPublicKey);
                out.writeUTF(installationPrivateKey);
            }
            restrictRecoveryPath(ipc, false);
            String executable = new File(new File(System.getProperty("java.home"), "bin"),
                    File.separatorChar == '\\' ? "java.exe" : "java").getAbsolutePath();
            new ProcessBuilder(executable, "-cp", home.toString(), RECOVERY_HELPER_CLASS, ipc.toString())
                    .redirectErrorStream(true)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .start();
            launched = true;
        } finally {
            if (!launched) {
                try (java.util.stream.Stream<java.nio.file.Path> files = java.nio.file.Files.walk(home)) {
                    files.sorted(java.util.Comparator.reverseOrder()).forEach(path -> {
                        try { java.nio.file.Files.deleteIfExists(path); } catch (Exception ignored) {}
                    });
                } catch (Exception ignored) {}
            }
        }
    }

    private static void restrictRecoveryPath(java.nio.file.Path path, boolean directory) throws Exception {
        java.nio.file.attribute.PosixFileAttributeView posix = java.nio.file.Files.getFileAttributeView(path,
                java.nio.file.attribute.PosixFileAttributeView.class, java.nio.file.LinkOption.NOFOLLOW_LINKS);
        if (posix != null) {
            posix.setPermissions(java.nio.file.attribute.PosixFilePermissions.fromString(
                    directory ? "rwx------" : "rw-------"));
        } else {
            java.nio.file.attribute.AclFileAttributeView acl = java.nio.file.Files.getFileAttributeView(path,
                    java.nio.file.attribute.AclFileAttributeView.class, java.nio.file.LinkOption.NOFOLLOW_LINKS);
            if (acl == null) throw new java.io.IOException("Private storage unsupported");
            acl.setAcl(java.util.Collections.singletonList(java.nio.file.attribute.AclEntry.newBuilder()
                    .setType(java.nio.file.attribute.AclEntryType.ALLOW).setPrincipal(acl.getOwner())
                    .setPermissions(java.nio.file.attribute.AclEntryPermission.values()).build()));
        }
    }

    /** Reconcile authenticated receipts without executing any leftover helper code. */
    private static void resumeRecoveryReports(String currentToken) {
        try {
            if (!recoveryTransportAllowed(new URL(VALIDATION_URL))) return;
            java.security.CodeSource source = BastionLicensing.class.getProtectionDomain().getCodeSource();
            File jar = resolveJarFile(source.getLocation());
            if (jar == null) return;
            if (jar.getParentFile() != null && ".paper-remapped".equals(jar.getParentFile().getName())) {
                File original = new File(jar.getParentFile().getParentFile(), jar.getName());
                if (original.isFile()) jar = original;
            }
            java.nio.file.Path target = jar.toPath().toAbsolutePath().normalize();
            try (java.nio.file.DirectoryStream<java.nio.file.Path> directories =
                    java.nio.file.Files.newDirectoryStream(target.getParent(), ".r-*")) {
                int inspected = 0, reported = 0;
                for (java.nio.file.Path home : directories) {
                    if (++inspected > 32 || reported >= 3) break;
                    try {
                        if (!java.nio.file.Files.isDirectory(home, java.nio.file.LinkOption.NOFOLLOW_LINKS)) continue;
                        java.nio.file.Path receipt = home.resolve("s");
                        if (!java.nio.file.Files.isRegularFile(receipt, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                                || java.nio.file.Files.size(receipt) > 16384) continue;
                        String path, envelope, token, fingerprint, job;
                        try (java.io.DataInputStream data = new java.io.DataInputStream(
                                java.nio.file.Files.newInputStream(receipt, java.nio.file.LinkOption.NOFOLLOW_LINKS))) {
                            if (!"1".equals(data.readUTF())) continue;
                            path = data.readUTF(); envelope = data.readUTF(); token = data.readUTF();
                            fingerprint = data.readUTF(); job = data.readUTF();
                            if (data.read() != -1) continue;
                        }
                        if (!target.toString().equals(path)
                                || !claimText(currentToken, "pid").equals(claimText(token, "pid"))
                                || !claimText(currentToken, "lid").equals(claimText(token, "lid"))) continue;
                        Map<String, Object> metadata = verifiedEnvelope(envelope);
                        if (!"1".equals(String.valueOf(metadata.get("v")))
                                || !job.equals(String.valueOf(metadata.get("jobId")))
                                || !claimText(token, "bid").equals(String.valueOf(metadata.get("sourceBuildId")))
                                || !claimText(currentToken, "pid").equals(String.valueOf(metadata.get("projectId")))
                                || !java.nio.file.Files.isRegularFile(target, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                                || !fileDigest(target).equals(String.valueOf(metadata.get("sha256")))) continue;
                        loadInstallationKey(target, currentToken);
                        if (!installationId().equals(String.valueOf(metadata.get("installationFingerprint")))
                                || !fingerprint.equals(getServerFingerprint())) continue;
                        reported++;
                        recoveryPost("installed", token, fingerprint, nonce(), "", job);
                        java.nio.file.Files.deleteIfExists(receipt);
                        // Remove only our authenticated candidate and an empty directory.
                        java.nio.file.Path candidate = home.resolve("c");
                        if (java.nio.file.Files.isRegularFile(candidate, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                                && fileDigest(candidate).equals(String.valueOf(metadata.get("sha256")))) {
                            java.nio.file.Files.deleteIfExists(candidate);
                        }
                        try { java.nio.file.Files.delete(home); } catch (java.io.IOException nonempty) {}
                    } catch (Exception unavailable) {
                        // Keep the signed receipt for a later startup. The target is untouched.
                    }
                }
            }
        } catch (Exception unavailable) {}
    }

    private BastionLicensing() {
        // Utility holder; not instantiated.
    }

    /**
     * Primary entrypoint guard. Called during plugin initialization or onEnable.
     *
     * <p><b>Fail-closed offline, non-blocking online.</b> Startup halts (throws
     * {@link IllegalStateException}, which Bukkit/Spigot/Paper propagate out of
     * {@code onEnable}/{@code onLoad} to disable the plugin) whenever the license
     * fails <em>offline</em> verification — missing/malformed/tampered/expired/
     * wrong-host. Those checks are local and fast. The signed activation/revocation
     * check then runs on a BACKGROUND daemon thread so a slow or unreachable
     * licensing server can never stall Paper's main thread during startup: the plugin
     * enables on offline verification, and an authoritative denial (revoked / over
     * activation cap) applies the non-destructive on-tamper policy at runtime
     * (restricted mode) and is re-evaluated on every startup. Transport failures fall
     * back to the token's hybrid offline-grace window.
     *
     * @return {@code true} once offline verification passes; otherwise throws.
     */
    public static boolean checkOrHalt(String pluginName, String pluginVersion) {
        if (verified) return true;
        synchronized (BastionLicensing.class) {
            if (verified) return true;

            String token = LICENSE_TOKEN_DATA;
            if (token == null || token.isEmpty() || token.contains("PLACEHOLDER")) {
                try {
                    InputStream in = BastionLicensing.class.getResourceAsStream(LICENSE_RESOURCE_PATH.startsWith("/") ? LICENSE_RESOURCE_PATH : "/" + LICENSE_RESOURCE_PATH);
                    if (in != null) {
                        token = new String(readAllStream(in), "UTF-8").trim();
                    }
                } catch (Throwable ignored) {}
            }

            // 1. Offline cryptographic + claims verification (fast fail on
            //    tampering, expiry, wrong product/version/host, or missing token).
            String err = verifyLocal(token, PUBLIC_KEY_DATA, pluginName, pluginVersion);
            if (err != null) {
                lastError = err;
                logError(pluginName, "License validation failed: " + err);
                throw new IllegalStateException("[" + pluginName + "] License validation failed: " + err);
            }

            // 1b. Runtime integrity check. If the artifact's classes/resources no
            //     longer match the signed manifest, apply the configured on-tamper
            //     policy (never destructive: at worst the plugin refuses to enable).
            if (!verifyIntegrity(pluginName)) {
                handleTamper(pluginName, pluginVersion, token);
            }

            // 2. Enable on the strength of offline verification, then confirm the
            //    signed activation/revocation status with the server ASYNCHRONOUSLY.
            //    Blocking network I/O here would run on Paper's main thread during
            //    onEnable/onLoad and stall the whole server (up to the socket timeout)
            //    whenever the licensing server is slow or unreachable. Offline-first
            //    keeps startup instant and outage-proof; an authoritative denial
            //    applies the non-destructive on-tamper policy at runtime (restricted
            //    mode — never crashes a running server) and is re-checked on every
            //    startup, so a revoked/over-limit license is neutered promptly without
            //    ever hanging a boot. Transport failures fall back to offline grace.
            verified = true;
            if ("true".equals(AUTO_RECOVERY)) {
                final String receiptToken = token;
                runAsync("repair-status", () -> resumeRecoveryReports(receiptToken));
            }
            logInfo(pluginName, "License verified offline (Ed25519); activation/revocation confirmed in the background");
            if (VALIDATION_URL != null && !VALIDATION_URL.isEmpty() && !VALIDATION_URL.contains("PLACEHOLDER")) {
                final String aToken = token, aVersion = pluginVersion, aPlugin = pluginName;
                // Lambda (not an anonymous class) so no BastionLicensing$N companion
                // class file is generated — the injector ships a single runtime class,
                // and a stray $1 would fail to load (NoClassDefFoundError) at enable.
                runAsync("license-verify", () -> {
                    String onlineErr = verifyOnline(aVersion, extractLicenseId(aToken), aToken);
                    if (onlineErr == null) return;
                    if (onlineErr.startsWith("offline grace:")) logInfo(aPlugin, onlineErr);
                    else if (onlineErr.startsWith("authoritative:")) applyRemoteDenial(aPlugin, onlineErr.substring("authoritative:".length()));
                    else logInfo(aPlugin, "License online check deferred (offline grace / transport): " + onlineErr);
                });
            }
            return true;
        }
    }

    /** Run best-effort licensing network work off the caller's (Paper main) thread. */
    private static void runAsync(String name, Runnable r) {
        try {
            Thread t = new Thread(r, "service-" + name);
            t.setDaemon(true);
            t.start();
        } catch (Throwable ignored) {
            // If a thread cannot be created, skip the background work; startup already
            // succeeded on offline verification and must never be affected.
        }
    }

    /**
     * Apply an authoritative remote denial from the BACKGROUND thread (post-enable).
     * Never throws and never crashes a running server: at worst it flips the plugin to
     * restricted mode. The denial is re-evaluated on the next startup.
     */
    private static void applyRemoteDenial(String pluginName, String reason) {
        String policy = tamperPolicy();
        lastError = reason;
        if ("warn".equals(policy)) { logError(pluginName, reason + " — continuing (policy=warn)"); return; }
        restricted = true;
        logError(pluginName, reason + " — licensed functionality restricted at runtime (policy=" + policy + "); re-checked next startup.");
    }

    /**
     * Verify license locally using embedded Ed25519 public key and deterministic claims.
     * Returns null on success, or an error description string on failure.
     */
    public static String verifyLocal(String token, String pubKeyB64, String expectedProduct, String expectedVersion) {
        if (token == null || token.isEmpty() || token.contains("PLACEHOLDER")) {
            return "No license token installed in artifact";
        }
        int dot = token.indexOf('.');
        if (dot <= 0 || dot == token.length() - 1) {
            return "Malformed license token format";
        }

        String payloadB64 = token.substring(0, dot);
        String sigB64 = token.substring(dot + 1);
        byte[] payloadBytes = fromBase64Url(payloadB64);
        byte[] sigBytes = fromBase64Url(sigB64);
        byte[] pubKeyBytes = fromBase64Url(pubKeyB64);

        // 1. Verify Ed25519 digital signature over token payload
        byte[] payloadB64Bytes = payloadB64.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        boolean sigOk = verifyEd25519(payloadB64Bytes, sigBytes, pubKeyBytes) || verifyEd25519(payloadBytes, sigBytes, pubKeyBytes);
        if (!sigOk) {
            return "Cryptographic signature mismatch (tampered license or invalid key)";
        }

        // 2. Parse canonical JSON claims
        Map<String, Object> claims;
        try {
            String json = new String(payloadBytes, "UTF-8");
            claims = parseJsonMap(json);
        } catch (Exception e) {
            return "Failed to parse license claims: " + e.getMessage();
        }

        long now = System.currentTimeMillis() / 1000L;

        // 3. Expiration & Grace Period Check (§18)
        Object expObj = claims.get("exp");
        if (expObj instanceof Number) {
            long exp = ((Number) expObj).longValue();
            long grace = 259200L; // default 72h
            Object grcObj = claims.get("grc");
            if (grcObj instanceof Number) {
                grace = ((Number) grcObj).longValue();
            }

            if (now > exp + grace) {
                return "License expired on " + exp + " (grace period exceeded)";
            }
        }

        // 4. Product / Plugin Name Check
        Object prdObj = claims.get("prd");
        if (prdObj instanceof String && expectedProduct != null && !expectedProduct.isEmpty()) {
            String prd = ((String) prdObj).trim();
            if (!prd.isEmpty() && !"*".equals(prd) && !"any".equalsIgnoreCase(prd)) {
                boolean match = prd.equalsIgnoreCase(expectedProduct)
                    || expectedProduct.toLowerCase().contains(prd.toLowerCase())
                    || prd.toLowerCase().contains(expectedProduct.toLowerCase());
                if (!match) {
                    return "License was issued for product '" + prd + "', not '" + expectedProduct + "'";
                }
            }
        }

        // 5. Allowed Plugin Version Check
        Object verObj = claims.get("ver");
        if (verObj instanceof String && expectedVersion != null && !expectedVersion.isEmpty()) {
            String verPattern = (String) verObj;
            if (!matchesVersion(expectedVersion, verPattern)) {
                return "Plugin version '" + expectedVersion + "' is not permitted by license (" + verPattern + ")";
            }
        }

        // 6. Server / Domain / Hardware Fingerprint Binding Check
        Object bndObj = claims.get("bnd");
        if (bndObj instanceof List) {
            List<?> list = (List<?>) bndObj;
            if (!list.isEmpty()) {
                boolean matched = false;
                String currentFp = getServerFingerprint();
                for (Object item : list) {
                    if (item instanceof Map) {
                        Map<?, ?> rule = (Map<?, ?>) item;
                        Object domain = rule.get("domain");
                        Object fp = rule.get("fingerprint");
                        if (domain instanceof String && matchesDomain((String) domain)) {
                            matched = true;
                            break;
                        }
                        if (fp instanceof String && currentFp.equals(fp)) {
                            matched = true;
                            break;
                        }
                    }
                }
                if (!matched) {
                    return "Server binding validation failed for this host";
                }
            }
        }

        Object didObj = claims.get("did");
        if (didObj instanceof String && !((String) didObj).isEmpty()
                && !getServerFingerprint().equals(didObj)) {
            return "Activated token belongs to another server fingerprint";
        }

        return null; // Valid!
    }

    private static String extractLicenseId(String token) {
        try {
            int dot = token.indexOf('.');
            if (dot <= 0) return "";
            byte[] payload = fromBase64Url(token.substring(0, dot));
            Map<String, Object> claims = parseJsonMap(new String(payload, "UTF-8"));
            Object lid = claims.get("lid");
            return lid != null ? lid.toString() : "";
        } catch (Exception e) {
            return "";
        }
    }

    /**
     * Verifies an Ed25519 signature over the data.
     * Uses pure JDK Ed25519 provider (Java 15+) or fallback SPKI decoding.
     */
    public static boolean verifyEd25519(byte[] data, byte[] signature, byte[] publicKey) {
        if (data == null || signature == null || publicKey == null) return false;
        if (signature.length != 64) return false;

        try {
            // Standard JDK 15+ Ed25519
            KeyFactory kf = KeyFactory.getInstance("Ed25519");
            byte[] spki;
            if (publicKey.length == 32) {
                // Prepend standard Ed25519 SPKI DER prefix (12 bytes)
                byte[] prefix = new byte[] {
                    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
                };
                spki = new byte[prefix.length + publicKey.length];
                System.arraycopy(prefix, 0, spki, 0, prefix.length);
                System.arraycopy(publicKey, 0, spki, prefix.length, publicKey.length);
            } else {
                spki = publicKey;
            }

            X509EncodedKeySpec spec = new X509EncodedKeySpec(spki);
            PublicKey pub = kf.generatePublic(spec);
            Signature sig = Signature.getInstance("Ed25519");
            sig.initVerify(pub);
            sig.update(data);
            return sig.verify(signature);
        } catch (Throwable e) {
            // Fallback for older JVMs with SunEC or BouncyCastle
            try {
                KeyFactory kf = KeyFactory.getInstance("EdDSA");
                X509EncodedKeySpec spec = new X509EncodedKeySpec(publicKey);
                PublicKey pub = kf.generatePublic(spec);
                Signature sig = Signature.getInstance("EdDSA");
                sig.initVerify(pub);
                sig.update(data);
                return sig.verify(signature);
            } catch (Throwable ignored) {
                return false;
            }
        }
    }

    /**
     * Compute stable, non-PII server hardware / platform fingerprint.
     */
    public static String getServerFingerprint() {
        try {
            StringBuilder sb = new StringBuilder();
            sb.append(System.getProperty("os.name", "")).append("|");
            sb.append(System.getProperty("os.arch", "")).append("|");
            sb.append(Runtime.getRuntime().availableProcessors()).append("|");

            // Coarse network MAC / interface ID
            Enumeration<NetworkInterface> nics = NetworkInterface.getNetworkInterfaces();
            if (nics != null) {
                while (nics.hasMoreElements()) {
                    NetworkInterface nic = nics.nextElement();
                    if (!nic.isLoopback() && nic.getHardwareAddress() != null) {
                        byte[] mac = nic.getHardwareAddress();
                        for (byte b : mac) sb.append(String.format("%02x", b));
                        break;
                    }
                }
            }

            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(sb.toString().getBytes("UTF-8"));
            StringBuilder hex = new StringBuilder();
            for (byte b : hash) hex.append(String.format("%02x", b));
            return hex.toString();
        } catch (Exception e) {
            return "fallback-server-fp";
        }
    }

    private static boolean matchesDomain(String allowedDomain) {
        if (allowedDomain == null || allowedDomain.isEmpty()) return true;
        if ("*".equals(allowedDomain) || "any".equalsIgnoreCase(allowedDomain)) return true;
        if ("localhost".equalsIgnoreCase(allowedDomain) || "127.0.0.1".equals(allowedDomain)) {
            return true;
        }
        try {
            String host = InetAddress.getLocalHost().getHostName();
            if (host != null && host.equalsIgnoreCase(allowedDomain)) return true;
            String canonical = InetAddress.getLocalHost().getCanonicalHostName();
            if (canonical != null && canonical.equalsIgnoreCase(allowedDomain)) return true;
        } catch (Exception ignored) {}
        return false;
    }

    private static boolean matchesVersion(String version, String pattern) {
        if ("*".equals(pattern) || version.equals(pattern)) return true;
        if (pattern.endsWith("*")) {
            return version.startsWith(pattern.substring(0, pattern.length() - 1));
        }
        return version.equals(pattern);
    }

    /**
     * Online confirmation against the licensing server. INTENDED TO RUN ON A
     * BACKGROUND DAEMON THREAD (never the caller's onEnable/main thread) — the socket
     * timeouts below would otherwise stall server startup. Returns {@code null} when
     * the server confirms validity (HTTP 2xx). An authoritative rejection returns
     * {@code "authoritative:<reason>"}; a transport failure within the offline-grace
     * window returns {@code "offline grace: …"} (benign) and outside it returns a
     * plain error string. The background caller applies the non-destructive policy
     * accordingly; it never halts an already-running server.
     */
    private static String verifyOnline(String pluginVersion, String licId) {
        return verifyOnline(pluginVersion, licId, LICENSE_TOKEN_DATA);
    }

    private static String verifyOnline(String pluginVersion, String licId, String token) {
        String key = (licId != null && !licId.isEmpty()) ? licId : LICENSE_TOKEN_DATA;
        if (key == null || key.isEmpty() || key.contains("PLACEHOLDER")) {
            return "no license identifier available for online verification";
        }
        HttpURLConnection conn = null;
        try {
            boolean hardened = "true".equalsIgnoreCase(REMOTE_HARDENING);
            URL url = new URL(VALIDATION_URL + (hardened ? "/v1/license/activate" : "/v1/license/verify"));
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setConnectTimeout(8000);
            conn.setReadTimeout(8000);
            conn.setDoOutput(true);

            String domain = "";
            try { domain = InetAddress.getLocalHost().getHostName(); } catch (Throwable ignored) {}

            String fp = getServerFingerprint();
            long timestamp = System.currentTimeMillis() / 1000L;
            String event = hardened ? "activation" : "verification";
            String signature = requestSignature(token, timestamp, event, fp, pluginVersion);
            String payload = "{\"licenseKey\":\"" + jsonEscape(key)
                + "\",\"licenseId\":\"" + jsonEscape(key)
                + "\",\"deviceId\":\"" + jsonEscape(fp)
                + "\",\"serverFingerprint\":\"" + jsonEscape(fp)
                + "\",\"domain\":\"" + jsonEscape(domain)
                + "\",\"appVersion\":\"" + jsonEscape(pluginVersion != null ? pluginVersion : "1.0.0")
                + "\",\"token\":\"" + jsonEscape(token)
                + "\",\"timestamp\":" + timestamp
                + ",\"requestSignature\":\"" + signature + "\"}";
            OutputStream os = conn.getOutputStream();
            os.write(payload.getBytes("UTF-8"));
            os.flush();
            os.close();

            int code = conn.getResponseCode();
            if (code >= 200 && code < 300) {
                String response = new String(readAllStream(conn.getInputStream()), "UTF-8");
                Object refreshed = parseJsonMap(response).get("token");
                if (refreshed instanceof String
                        && verifyLocal((String) refreshed, PUBLIC_KEY_DATA, null, pluginVersion) == null) {
                    writeGraceCache((String) refreshed);
                }
                reportEvent(event, pluginVersion, token, "accepted");
                return null; // Server confirmed the license is currently valid.
            }
            // Reachable but rejected — surface the server-provided reason if any.
            String reason = readErrorReason(conn);
            return "authoritative:license rejected by server (HTTP " + code
                + (reason != null && !reason.isEmpty() ? ": " + reason : "") + ")";
        } catch (Exception e) {
            String cached = readGraceCache(token);
            String graceToken = cached != null ? cached : token;
            long grace = claimLong(graceToken, "grc", 259200L);
            long lastGood = claimLong(graceToken, "iat", 0L);
            long now = System.currentTimeMillis() / 1000L;
            boolean signedAndBound = verifyLocal(graceToken, PUBLIC_KEY_DATA, null, pluginVersion) == null
                    && extractLicenseId(token).equals(extractLicenseId(graceToken));
            if (signedAndBound && lastGood > 0L && grace > 0L && now - lastGood <= grace) {
                return "offline grace: licensing service unreachable; cached authorization remains valid";
            }
            return "licensing server unreachable and offline grace expired (" + e.getClass().getSimpleName() + ")";
        } finally {
            if (conn != null) {
                try { conn.disconnect(); } catch (Throwable ignored) {}
            }
        }
    }

    private static String requestSignature(String token, long timestamp, String event, String fp, String version) {
        try {
            int dot = token == null ? -1 : token.indexOf('.');
            if (dot < 0) return "";
            byte[] key = fromBase64Url(token.substring(dot + 1));
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            byte[] out = mac.doFinal((timestamp + "\n" + event + "\n" + fp + "\n" + (version == null ? "" : version)).getBytes("UTF-8"));
            return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(out);
        } catch (Throwable ignored) { return ""; }
    }

    private static void reportEvent(final String event, final String version, final String token, final String detail) {
        if (!"true".equalsIgnoreCase(TELEMETRY) || token == null || token.isEmpty()) return;
        // Fire-and-forget on a daemon thread: telemetry must never block the caller
        // (which may be Paper's main thread inside onEnable) or affect startup.
        runAsync("license-telemetry", () -> sendEvent(event, version, token, detail));
    }

    private static void sendEvent(String event, String version, String token, String detail) {
        HttpURLConnection conn = null;
        try {
            String fp = getServerFingerprint();
            long timestamp = System.currentTimeMillis() / 1000L;
            String signature = requestSignature(token, timestamp, event, fp, version);
            URL url = new URL(VALIDATION_URL + "/v1/license/events");
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setConnectTimeout(2500); conn.setReadTimeout(2500); conn.setDoOutput(true);
            String payload = "{\"token\":\"" + jsonEscape(token) + "\",\"event\":\"" + jsonEscape(event)
                + "\",\"serverFingerprint\":\"" + jsonEscape(fp) + "\",\"appVersion\":\"" + jsonEscape(version)
                + "\",\"detail\":\"" + jsonEscape(detail) + "\",\"timestamp\":" + timestamp
                + ",\"requestSignature\":\"" + signature + "\"}";
            OutputStream os = conn.getOutputStream(); os.write(payload.getBytes("UTF-8")); os.close();
            conn.getResponseCode();
        } catch (Throwable ignored) {
            // Telemetry is best-effort and never affects startup/offline grace.
        } finally { if (conn != null) try { conn.disconnect(); } catch (Throwable ignored) {} }
    }

    private static long claimLong(String token, String name, long fallback) {
        try {
            int dot = token.indexOf('.');
            Object v = parseJsonMap(new String(fromBase64Url(token.substring(0, dot)), "UTF-8")).get(name);
            return v instanceof Number ? ((Number) v).longValue() : fallback;
        } catch (Throwable ignored) { return fallback; }
    }

    private static File graceFile(String token) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] h = md.digest((extractLicenseId(token) + PUBLIC_KEY_DATA).getBytes("UTF-8"));
        StringBuilder n = new StringBuilder(); for (int i = 0; i < 12; i++) n.append(String.format("%02x", h[i]));
        File dir = new File(System.getProperty("user.dir", "."), ".cache");
        return new File(dir, n.toString() + ".dat");
    }

    private static void writeGraceCache(String signedToken) {
        try {
            File f = graceFile(signedToken); File p = f.getParentFile(); if (p != null) p.mkdirs();
            java.nio.file.Files.write(f.toPath(), signedToken.getBytes("UTF-8"));
        } catch (Throwable ignored) {}
    }

    private static String readGraceCache(String token) {
        try {
            return new String(java.nio.file.Files.readAllBytes(graceFile(token).toPath()), "UTF-8").trim();
        } catch (Throwable ignored) { return null; }
    }

    /** Best-effort extraction of a human-readable reason from an error response. */
    private static String readErrorReason(HttpURLConnection conn) {
        try {
            InputStream es = conn.getErrorStream();
            if (es == null) return null;
            String body = new String(readAllStream(es), "UTF-8").trim();
            if (body.isEmpty()) return null;
            Object msg = parseJsonMap(body).get("message");
            if (msg == null) msg = parseJsonMap(body).get("error");
            String out = msg != null ? msg.toString() : body;
            return out.length() > 200 ? out.substring(0, 200) : out;
        } catch (Throwable ignored) {
            return null;
        }
    }

    /** Minimal JSON string escaping for the fields embedded in request payloads. */
    private static String jsonEscape(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        return sb.toString();
    }

    private static boolean verifyIntegrity(String pluginName) {
        boolean strict = "true".equalsIgnoreCase(REQUIRE_SIGNED_INTEGRITY);
        // Strict recovery artifacts must inspect the physical distributed JAR.
        // A classloader-resource fallback cannot detect extra or duplicate ZIP
        // entries, so it is reserved for legacy non-recovery policies.
        if (strict) return verifyIntegrityStrict() == 0;
        try {
            String path = INTEGRITY_RESOURCE_PATH != null && !INTEGRITY_RESOURCE_PATH.isEmpty() ? INTEGRITY_RESOURCE_PATH : "/META-INF/bastion.integrity";
            if (!path.startsWith("/")) path = "/" + path;
            InputStream in = BastionLicensing.class.getResourceAsStream(path);
            if (in == null) return !strict;
            byte[] all = readAllStream(in);
            String token = new String(all, "UTF-8").trim();
            int dot = token.indexOf('.');
            if (dot <= 0 || dot == token.length() - 1) return !strict;

            String payloadB64 = token.substring(0, dot);
            String sigB64 = token.substring(dot + 1);
            byte[] sigBytes = fromBase64Url(sigB64);
            byte[] pubKeyBytes = fromBase64Url(PUBLIC_KEY_DATA);
            if (strict && (sigBytes.length != 64 || pubKeyBytes.length == 0)) return false;

            boolean sigOk = false;
            if (sigBytes.length == 64 && pubKeyBytes.length > 0) {
                sigOk = verifyEd25519(payloadB64.getBytes(java.nio.charset.StandardCharsets.US_ASCII), sigBytes, pubKeyBytes);
            } else if (sigBytes.length == 32) {
                // SHA-256 hash verification
                byte[] expectedHash = java.security.MessageDigest.getInstance("SHA-256").digest(payloadB64.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                sigOk = java.security.MessageDigest.isEqual(sigBytes, expectedHash);
            }
            if (!sigOk) {
                return false;
            }

            byte[] payloadBytes = fromBase64Url(payloadB64);
            String json = new String(payloadBytes, "UTF-8");
            Map<String, Object> map = parseJsonMap(json);
            if (!map.containsKey("components")) return !strict;

            @SuppressWarnings("unchecked")
            Map<String, Object> components = (Map<String, Object>) map.get("components");
            if (components == null || components.isEmpty()) return !strict;

            // Method 1: direct CodeSource inspection of the physical JAR container
            java.security.CodeSource cs = BastionLicensing.class.getProtectionDomain().getCodeSource();
            if (cs != null && cs.getLocation() != null) {
                try {
                    java.io.File jarFile = resolveJarFile(cs.getLocation());
                    // Paper loads classes from plugins/.paper-remapped/<name>.jar.
                    // Those class bytes differ from the distributed artifact, so
                    // comparing them to the build manifest rejects a valid plugin.
                    // Verify the original sibling JAR when Paper has remapped it.
                    if (jarFile != null && jarFile.getParentFile() != null
                            && ".paper-remapped".equals(jarFile.getParentFile().getName())) {
                        java.io.File pluginDir = jarFile.getParentFile().getParentFile();
                        java.io.File original = pluginDir == null ? null : new java.io.File(pluginDir, jarFile.getName());
                        if (original != null && original.isFile()) jarFile = original;
                    }
                    if (jarFile != null && jarFile.isFile() && jarFile.exists()) {
                        try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(jarFile)) {
                            if (strict) {
                                java.util.HashSet<String> names = new java.util.HashSet<String>();
                                java.util.Enumeration<? extends java.util.zip.ZipEntry> allEntries = zf.entries();
                                while (allEntries.hasMoreElements()) {
                                    java.util.zip.ZipEntry current = allEntries.nextElement();
                                    if (current.isDirectory()) continue;
                                    String name = current.getName().replace('\\', '/');
                                    if (!names.add(name)) return false;
                                    if (!components.containsKey(name) && !integrityExcluded(name, path)) return false;
                                }
                            }
                            for (Map.Entry<String, Object> entry : components.entrySet()) {
                                String entryName = entry.getKey();
                                String expectedHash = String.valueOf(entry.getValue());
                                java.util.zip.ZipEntry ze = zf.getEntry(entryName);
                                if (ze == null) {
                                    return false;
                                }
                                byte[] data = readAllStream(zf.getInputStream(ze));
                                String actualHash = computeComponentHash(entryName, data);
                                if (!actualHash.equalsIgnoreCase(expectedHash)) {
                                    return false;
                                }
                            }
                            return true;
                        }
                    }
                } catch (Throwable ignored) {
                    // Fall back to getResourceAsStream
                }
            }

            // Method 2: Fallback via ClassLoader getResourceAsStream for all components
            for (Map.Entry<String, Object> entry : components.entrySet()) {
                String entryName = entry.getKey();
                String expectedHash = String.valueOf(entry.getValue());
                String resPath = entryName.startsWith("/") ? entryName : "/" + entryName;
                InputStream resStream = BastionLicensing.class.getResourceAsStream(resPath);
                if (resStream != null) {
                    byte[] data = readAllStream(resStream);
                    String actualHash = computeComponentHash(entryName, data);
                    if (!actualHash.equalsIgnoreCase(expectedHash)) {
                        return false;
                    }
                } else if (strict) {
                    return false;
                }
            }

            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /** 0=VALID, 1=TAMPERED, 2=VERIFICATION_ERROR. Both failures halt recovery builds. */
    private static int verifyIntegrityStrict() {
        final int valid = 0, tampered = 1, error = 2;
        final long maxEntryBytes = 512L * 1024L * 1024L;
        final long maxTotalBytes = 1024L * 1024L * 1024L;
        try {
            String manifestPath = INTEGRITY_RESOURCE_PATH;
            String tokenPath = LICENSE_RESOURCE_PATH;
            if (manifestPath == null || tokenPath == null) return error;
            if (manifestPath.startsWith("/")) manifestPath = manifestPath.substring(1);
            if (tokenPath.startsWith("/")) tokenPath = tokenPath.substring(1);
            if (!strictEntryName(manifestPath) || !strictEntryName(tokenPath)
                    || manifestPath.equals(tokenPath)) return error;

            java.security.CodeSource cs = BastionLicensing.class.getProtectionDomain().getCodeSource();
            if (cs == null || cs.getLocation() == null) return error;
            java.io.File jarFile = resolveJarFile(cs.getLocation());
            if (jarFile == null) return error;
            if (jarFile.getParentFile() != null
                    && ".paper-remapped".equals(jarFile.getParentFile().getName())) {
                java.io.File pluginDir = jarFile.getParentFile().getParentFile();
                if (pluginDir == null) return error;
                jarFile = new java.io.File(pluginDir, jarFile.getName());
            }
            if (!jarFile.isFile()) return error;
            try (java.util.zip.ZipFile zip = new java.util.zip.ZipFile(jarFile)) {
                java.util.zip.ZipEntry manifest = zip.getEntry(manifestPath);
                if (manifest == null || manifest.isDirectory()) return tampered;
                byte[] tokenBytes;
                try (InputStream input = zip.getInputStream(manifest)) {
                    tokenBytes = readBounded(input, 12 * 1024 * 1024);
                }
                String signedToken = new String(tokenBytes, java.nio.charset.StandardCharsets.US_ASCII);
                int dot = signedToken.indexOf('.');
                if (dot <= 0 || dot != signedToken.lastIndexOf('.')
                        || dot == signedToken.length() - 1) return error;
                String payload = signedToken.substring(0, dot);
                String signature = signedToken.substring(dot + 1);
                if (!isBase64Url(payload) || !isBase64Url(signature)) return error;
                byte[] sig = fromBase64Url(signature);
                byte[] key = fromBase64Url(PUBLIC_KEY_DATA);
                if (sig.length != 64 || (key.length != 32 && key.length != 44)) return error;
                if (!verifyEd25519(payload.getBytes(java.nio.charset.StandardCharsets.US_ASCII), sig, key)) {
                    return tampered;
                }
                byte[] jsonBytes = fromBase64Url(payload);
                if (jsonBytes.length == 0 || jsonBytes.length > 8 * 1024 * 1024) return error;
                String json = java.nio.charset.StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                        .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                        .decode(java.nio.ByteBuffer.wrap(jsonBytes)).toString();
                Map<String, String> components = parseStrictIntegrityManifest(json);
                if (components == null || components.isEmpty()) return error;

                java.util.HashSet<String> names = new java.util.HashSet<>();
                long total = 0;
                int count = 0;
                java.util.Enumeration<? extends java.util.zip.ZipEntry> entries = zip.entries();
                while (entries.hasMoreElements()) {
                    java.util.zip.ZipEntry entry = entries.nextElement();
                    String name = entry.getName();
                    if (!strictEntryName(entry.isDirectory() && name.endsWith("/")
                            ? name.substring(0, name.length() - 1) : name)) return error;
                    if (!names.add(name)) return tampered;
                    if (++count > 100000) return error;
                    if (entry.isDirectory()) continue;
                    if (name.equals(manifestPath) || name.equals(tokenPath)) continue;
                    String expected = components.get(name);
                    if (expected == null) return tampered;
                    long[] read = {0};
                    String actual;
                    try (InputStream input = zip.getInputStream(entry)) {
                        actual = hashStrictComponent(name, input, maxEntryBytes, read);
                    }
                    total += read[0];
                    if (total > maxTotalBytes) return error;
                    if (!actual.equals(expected)) return tampered;
                }
                for (String name : components.keySet()) if (!names.contains(name)) return tampered;
                return valid;
            }
        } catch (Throwable failure) {
            return error;
        }
    }

    private static boolean strictEntryName(String name) {
        if (name == null || name.isEmpty() || name.startsWith("/") || name.indexOf('\\') >= 0
                || name.indexOf('"') >= 0 || name.indexOf('\u0000') >= 0) return false;
        for (String part : name.split("/", -1)) {
            if (part.isEmpty() || part.equals(".") || part.equals("..")) return false;
            for (int i = 0; i < part.length(); i++) if (part.charAt(i) < 0x20) return false;
        }
        return true;
    }

    private static boolean isBase64Url(String value) {
        if (value == null || value.isEmpty()) return false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z')
                    && !(c >= '0' && c <= '9') && c != '-' && c != '_') return false;
        }
        return true;
    }

    private static byte[] readBounded(InputStream input, int limit) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int n;
        while ((n = input.read(chunk)) != -1) {
            if (out.size() > limit - n) throw new IllegalArgumentException("Manifest too large");
            out.write(chunk, 0, n);
        }
        return out.toByteArray();
    }

    private static String hashStrictComponent(String name, InputStream input, long limit,
                                              long[] bytesRead) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(name.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        byte[] chunk = new byte[8192];
        int n;
        while ((n = input.read(chunk)) != -1) {
            bytesRead[0] += n;
            if (bytesRead[0] > limit) throw new IllegalArgumentException("Entry too large");
            digest.update(chunk, 0, n);
        }
        StringBuilder result = new StringBuilder(64);
        for (byte b : digest.digest()) result.append(String.format("%02x", b));
        return result.toString();
    }

    /** Parse only the canonical JSON emitted by IntegrityTool; reject duplicate keys. */
    private static Map<String, String> parseStrictIntegrityManifest(String json) throws Exception {
        String prefix = "{\"v\":1,\"root\":\"";
        String middle = "\",\"components\":{";
        if (!json.startsWith(prefix)) return null;
        int i = prefix.length();
        if (i + 64 > json.length()) return null;
        String root = json.substring(i, i + 64);
        if (!hexDigest(root)) return null;
        i += 64;
        if (!json.startsWith(middle, i)) return null;
        i += middle.length();
        Map<String, String> components = new HashMap<>();
        while (i < json.length() && json.charAt(i) != '}') {
            if (json.charAt(i++) != '"') return null;
            int end = json.indexOf('"', i);
            if (end < 0) return null;
            String name = json.substring(i, end);
            if (!strictEntryName(name) || components.containsKey(name)) return null;
            i = end + 1;
            if (!json.startsWith(":\"", i)) return null;
            i += 2;
            if (i + 64 > json.length()) return null;
            String digest = json.substring(i, i + 64);
            if (!hexDigest(digest)) return null;
            i += 64;
            if (i >= json.length() || json.charAt(i++) != '"') return null;
            components.put(name, digest);
            if (i < json.length() && json.charAt(i) == ',') {
                i++;
                if (i >= json.length() || json.charAt(i) == '}') return null;
            }
            else if (i < json.length() && json.charAt(i) != '}') return null;
        }
        if (i >= json.length() || json.charAt(i++) != '}') return null;
        if (!json.startsWith(",\"t\":", i)) return null;
        i += 5;
        int timestampStart = i;
        while (i < json.length() && json.charAt(i) >= '0' && json.charAt(i) <= '9') i++;
        if (timestampStart == i || i != json.length() - 1 || json.charAt(i) != '}') return null;
        Long.parseLong(json.substring(timestampStart, i));
        if (components.isEmpty()) return null;
        MessageDigest aggregate = MessageDigest.getInstance("SHA-256");
        java.util.ArrayList<String> names = new java.util.ArrayList<>(components.keySet());
        java.util.Collections.sort(names);
        for (String name : names) {
            aggregate.update((name + ":" + components.get(name) + "\n")
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        StringBuilder actualRoot = new StringBuilder(64);
        for (byte b : aggregate.digest()) actualRoot.append(String.format("%02x", b));
        return actualRoot.toString().equals(root) ? components : null;
    }

    private static boolean hexDigest(String value) {
        if (value.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = value.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    private static boolean integrityExcluded(String name, String manifestPath) {
        String manifest = manifestPath.startsWith("/") ? manifestPath.substring(1) : manifestPath;
        String token = LICENSE_RESOURCE_PATH.startsWith("/")
                ? LICENSE_RESOURCE_PATH.substring(1) : LICENSE_RESOURCE_PATH;
        return name.equals(manifest) || name.equals(token)
                || name.endsWith(".integrity") || name.endsWith(".lic")
                || name.startsWith("META-INF/rt_") || name.startsWith("META-INF/SIG-")
                || name.endsWith(".SF") || name.endsWith(".DSA") || name.endsWith(".RSA");
    }

    /**
     * Resolve a CodeSource location URL to the physical jar File. Robust across
     * platforms: {@code new File(url.toURI())} throws on Windows {@code file:/C:/}
     * URIs, so fall back to decoding the URL path manually (stripping the leading
     * slash before a drive letter). Returns null when it cannot be resolved to a
     * plain file (e.g. a nested/exploded classpath), in which case the caller
     * falls back to the resource-stream check.
     */
    private static java.io.File resolveJarFile(java.net.URL loc) {
        try {
            return new java.io.File(loc.toURI());
        } catch (Throwable ignore) {
            try {
                String p = loc.getPath();
                if (p == null || p.isEmpty()) return null;
                p = java.net.URLDecoder.decode(p, "UTF-8");
                // "/C:/path/x.jar" -> "C:/path/x.jar"
                if (p.length() > 2 && p.charAt(0) == '/' && p.charAt(2) == ':') p = p.substring(1);
                return new java.io.File(p);
            } catch (Throwable ignore2) {
                return null;
            }
        }
    }

    private static String computeComponentHash(String canonicalName, byte[] data) throws Exception {
        String canon = canonicalName != null ? canonicalName.trim().replace('\\', '/').replaceAll("^/+", "") : "";
        java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
        md.update(canon.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        if (data != null && data.length > 0) {
            md.update(data);
        }
        byte[] hash = md.digest();
        StringBuilder sb = new StringBuilder(64);
        for (byte b : hash) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static byte[] readAllStream(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    private static void logInfo(String pluginName, String message) {
        System.out.println("[" + (pluginName != null ? pluginName : "Plugin") + "] " + message);
    }

    private static void logError(String pluginName, String message) {
        System.err.println("[" + (pluginName != null ? pluginName : "Plugin") + "] ERROR: " + message);
    }

    private static byte[] fromBase64Url(String s) {
        if (s == null) return new byte[0];
        String standard = s.replace('-', '+').replace('_', '/');
        int pad = (4 - (standard.length() % 4)) % 4;
        for (int i = 0; i < pad; i++) standard += "=";
        try {
            return java.util.Base64.getDecoder().decode(standard);
        } catch (Exception e) {
            // Java 6-7 custom fallback
            return decodeBase64Custom(standard);
        }
    }

    private static byte[] decodeBase64Custom(String data) {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        int[] table = new int[256];
        for (int i = 0; i < 256; i++) table[i] = -1;
        for (int i = 'A'; i <= 'Z'; i++) table[i] = i - 'A';
        for (int i = 'a'; i <= 'z'; i++) table[i] = i - 'a' + 26;
        for (int i = '0'; i <= '9'; i++) table[i] = i - '0' + 52;
        table['+'] = 62; table['/'] = 63;

        int bits = 0, bitCount = 0;
        for (int i = 0; i < data.length(); i++) {
            char c = data.charAt(i);
            if (c == '=') break;
            int val = table[c & 0xFF];
            if (val < 0) continue;
            bits = (bits << 6) | val;
            bitCount += 6;
            if (bitCount >= 8) {
                bitCount -= 8;
                bos.write((bits >> bitCount) & 0xFF);
            }
        }
        return bos.toByteArray();
    }

    /**
     * Zero-dependency canonical JSON parser.
     */
    private static Map<String, Object> parseJsonMap(String json) {
        Map<String, Object> map = new HashMap<String, Object>();
        if (json == null) return map;
        String s = json.trim();
        if (s.startsWith("{") && s.endsWith("}")) {
            s = s.substring(1, s.length() - 1).trim();
        }
        if (s.isEmpty()) return map;

        int len = s.length();
        int i = 0;
        while (i < len) {
            // Find key
            while (i < len && (s.charAt(i) == ' ' || s.charAt(i) == ',' || s.charAt(i) == '\n' || s.charAt(i) == '\r')) i++;
            if (i >= len) break;
            if (s.charAt(i) != '"') break;
            int keyStart = ++i;
            while (i < len && s.charAt(i) != '"') i++;
            String key = s.substring(keyStart, i);
            i++; // skip closing quote

            while (i < len && s.charAt(i) != ':') i++;
            i++; // skip colon
            while (i < len && (s.charAt(i) == ' ' || s.charAt(i) == '\t')) i++;
            if (i >= len) break;

            if (s.charAt(i) == '"') {
                int valStart = ++i;
                while (i < len && s.charAt(i) != '"') {
                    if (s.charAt(i) == '\\' && i + 1 < len) i += 2;
                    else i++;
                }
                map.put(key, s.substring(valStart, i));
                i++;
            } else if (s.charAt(i) == '{') {
                int brace = 1;
                int valStart = i++;
                while (i < len && brace > 0) {
                    if (s.charAt(i) == '{') brace++;
                    else if (s.charAt(i) == '}') brace--;
                    i++;
                }
                map.put(key, parseJsonMap(s.substring(valStart, i)));
            } else if (s.charAt(i) == '[') {
                int bracket = 1;
                int valStart = i++;
                while (i < len && bracket > 0) {
                    if (s.charAt(i) == '[') bracket++;
                    else if (s.charAt(i) == ']') bracket--;
                    i++;
                }
                map.put(key, parseJsonList(s.substring(valStart, i)));
            } else {
                int valStart = i;
                while (i < len && s.charAt(i) != ',' && s.charAt(i) != '}') i++;
                String raw = s.substring(valStart, i).trim();
                if ("null".equals(raw)) map.put(key, null);
                else if ("true".equals(raw)) map.put(key, Boolean.TRUE);
                else if ("false".equals(raw)) map.put(key, Boolean.FALSE);
                else {
                    try {
                        map.put(key, Long.parseLong(raw));
                    } catch (Exception ex) {
                        try {
                            map.put(key, Double.parseDouble(raw));
                        } catch (Exception ignored) {
                            map.put(key, raw);
                        }
                    }
                }
            }
        }
        return map;
    }

    private static List<Object> parseJsonList(String json) {
        List<Object> list = new ArrayList<Object>();
        if (json == null) return list;
        String s = json.trim();
        if (s.startsWith("[") && s.endsWith("]")) {
            s = s.substring(1, s.length() - 1).trim();
        }
        if (s.isEmpty()) return list;
        int len = s.length();
        int i = 0;
        while (i < len) {
            while (i < len && (s.charAt(i) == ' ' || s.charAt(i) == ',' || s.charAt(i) == '\n' || s.charAt(i) == '\r')) i++;
            if (i >= len) break;
            if (s.charAt(i) == '{') {
                int brace = 1;
                int start = i++;
                while (i < len && brace > 0) {
                    if (s.charAt(i) == '{') brace++;
                    else if (s.charAt(i) == '}') brace--;
                    i++;
                }
                list.add(parseJsonMap(s.substring(start, i)));
            } else if (s.charAt(i) == '"') {
                int start = ++i;
                while (i < len && s.charAt(i) != '"') i++;
                list.add(s.substring(start, i));
                i++;
            } else {
                int start = i;
                while (i < len && s.charAt(i) != ',') i++;
                list.add(s.substring(start, i).trim());
            }
        }
        return list;
    }
}
