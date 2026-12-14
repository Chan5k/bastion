package bastion;

import java.io.DataInputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.LinkOption;
import java.nio.file.StandardOpenOption;
import java.nio.channels.FileChannel;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Ephemeral process. Shipped only as an encrypted resource inside a protected JAR. */
public final class RecoveryHelper {
    private RecoveryHelper() {}

    public static void main(String[] args) {
        if (args.length != 1) return;
        Path ipc = Paths.get(args[0]).toAbsolutePath().normalize();
        Path staged = null;
        Path candidate = null, candidateRoot = null;
        Path receipt = null;
        boolean acceptedStage = false;
        boolean confirmed = false;
        Object stagedKey = null;
        String credential = null, fingerprint = null, jobId = null, apiUrl = null;
        String publicText = "", privateText = "";
        String outcome = "install_failed";
        try (DataInputStream in = new DataInputStream(Files.newInputStream(ipc))) {
            Path target = Paths.get(in.readUTF()).toAbsolutePath().normalize();
            staged = Paths.get(in.readUTF()).toAbsolutePath().normalize();
            String expectedSource = in.readUTF();
            String envelope = in.readUTF();
            credential = in.readUTF();
            fingerprint = in.readUTF();
            jobId = in.readUTF();
            apiUrl = in.readUTF();
            if (in.available() > 0) { publicText = in.readUTF(); privateText = in.readUTF(); }
            if (in.read() != -1) return;
            if (!target.getParent().equals(staged.getParent()) || Files.isSymbolicLink(target)
                    || Files.isSymbolicLink(staged) || target.equals(staged)) return;

            int dot = envelope.indexOf('.');
            if (dot <= 0 || dot == envelope.length() - 1 || dot != envelope.lastIndexOf('.')) return;
            String payload = envelope.substring(0, dot);
            if (!verify(payload, envelope.substring(dot + 1), "PLACEHOLDER_RECOVERY_PUBLIC_KEY")) return;
            String json = new String(Base64.getUrlDecoder().decode(payload), StandardCharsets.UTF_8);
            String source = field(json, "sourceBuildId");
            String project = field(json, "projectId");
            String digest = field(json, "sha256");
            String boundFingerprint = field(json, "installationFingerprint");
            String boundSourceDigest = field(json, "expectedSourceDigest");
            long size = Long.parseLong(field(json, "sizeBytes"));
            long expires = Long.parseLong(field(json, "expiresAt"));
            long issued = Long.parseLong(field(json, "issuedAt"));
            String installText = field(json, "installBefore");
            long installBefore = installText.isEmpty() ? expires : Long.parseLong(installText);
            long now = System.currentTimeMillis() / 1000L;
            if (!source.equals(claim(credential, "bid")) || !project.equals(claim(credential, "pid"))
                    || !(publicText.isEmpty() ? fingerprint : keyId(publicText)).equals(boundFingerprint)
                    || !expectedSource.equals(boundSourceDigest)
                    || !jobId.equals(field(json, "jobId"))
                    || !"1".equals(field(json, "v")) || !digest.matches("[a-f0-9]{64}")
                    || !expectedSource.matches("[a-f0-9]{64}") || issued > now + 300
                    || expires <= now || expires > issued + 900 || installBefore < expires
                    || installBefore > issued + 86400 || size <= 0 || size > 536870912L
                    || !Files.isRegularFile(staged, LinkOption.NOFOLLOW_LINKS)) return;
            stagedKey = Files.readAttributes(staged, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).fileKey();

            // Copy untrusted staging into a directory owned by this process. Verify
            // the snapshot, not bytes a different process can swap at the old path.
            candidateRoot = Files.createTempDirectory(target.getParent(), ".r-");
            restrict(candidateRoot, true);
            candidate = candidateRoot.resolve("c");
            try (java.io.InputStream src = Files.newInputStream(staged, LinkOption.NOFOLLOW_LINKS);
                 FileChannel out = FileChannel.open(candidate, StandardOpenOption.CREATE_NEW,
                         StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                restrict(candidate, false);
                byte[] buffer = new byte[8192]; int n; long received = 0;
                while ((n = src.read(buffer)) != -1) {
                    received += n;
                    if (received > size) return;
                    java.nio.ByteBuffer bytes = java.nio.ByteBuffer.wrap(buffer, 0, n);
                    while (bytes.hasRemaining()) out.write(bytes);
                }
                if (received != size) return;
                out.force(true);
            }
            if (!digest.equals(hash(candidate))) return;
            Object candidateKey = Files.readAttributes(candidate, BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS).fileKey();
            acceptedStage = true;
            // Persist authenticated transaction intent before the atomic swap.
            // A later clean startup can reconcile a lost installation report.
            receipt = candidateRoot.resolve("s");
            try (java.io.FileOutputStream file = new java.io.FileOutputStream(receipt.toFile());
                 java.io.DataOutputStream data = new java.io.DataOutputStream(file)) {
                restrict(receipt, false);
                data.writeUTF("1"); data.writeUTF(target.toString()); data.writeUTF(envelope);
                data.writeUTF(credential); data.writeUTF(fingerprint); data.writeUTF(jobId);
                data.flush(); file.getFD().sync();
            }

            // On Windows the loaded plugin JAR may stay locked until Paper stops.
            // Recheck the target at every attempt; a legitimate owner update wins.
            boolean swapped = false;
            long started = System.nanoTime();
            long deadline = started + java.util.concurrent.TimeUnit.HOURS.toNanos(24);
            while (System.nanoTime() - deadline < 0) {
                if (System.currentTimeMillis() / 1000L >= installBefore) return;
                BasicFileAttributes attrs = Files.readAttributes(candidate, BasicFileAttributes.class,
                        LinkOption.NOFOLLOW_LINKS);
                if (!attrs.isRegularFile() || !java.util.Objects.equals(candidateKey, attrs.fileKey())
                        || attrs.size() != size || !digest.equals(hash(candidate))) return;
                BasicFileAttributes stageAttrs = Files.readAttributes(staged, BasicFileAttributes.class,
                        LinkOption.NOFOLLOW_LINKS);
                if (!stageAttrs.isRegularFile() || !java.util.Objects.equals(stagedKey, stageAttrs.fileKey())
                        || stageAttrs.size() != size || !digest.equals(hash(staged))) return;
                if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) return;
                if (!expectedSource.equals(hash(target))) {
                    outcome = "superseded";
                    return;
                }
                try {
                    Files.move(candidate, target, StandardCopyOption.ATOMIC_MOVE,
                            StandardCopyOption.REPLACE_EXISTING);
                    swapped = true;
                    break;
                } catch (java.nio.file.AtomicMoveNotSupportedException unsupported) {
                    return; // No copy/delete fallback can uphold the target invariant.
                } catch (java.nio.file.AccessDeniedException locked) {
                    Thread.sleep(System.nanoTime() - started < java.util.concurrent.TimeUnit.MINUTES.toNanos(10)
                            ? 3000L : 30000L);
                } catch (java.nio.file.FileSystemException locked) {
                    // Windows can report a sharing violation as FileSystemException.
                    // Other I/O failures are terminal, never a 24-hour busy retry.
                    String reason = locked.getReason();
                    if (java.io.File.separatorChar != '\\' || reason == null
                            || !reason.toLowerCase(java.util.Locale.ROOT).contains("used by another process")) throw locked;
                    Thread.sleep(3000L);
                }
            }
            if (swapped) {
                outcome = null;
                confirmed = report(apiUrl, credential, fingerprint, jobId, "installed", publicText, privateText);
            }
        } catch (Throwable ignored) {
            // Before the atomic swap the target is unchanged; after it the target
            // is already a complete authenticated replacement, even if reporting fails.
        } finally {
            if (outcome != null && credential != null && fingerprint != null
                    && jobId != null && apiUrl != null) {
                confirmed = report(apiUrl, credential, fingerprint, jobId, outcome, publicText, privateText);
            }
            // Delete only paths this process created or authenticated. Never walk
            // an IPC-supplied parent recursively: it may contain unrelated data.
            if (candidate != null) try { Files.deleteIfExists(candidate); } catch (Exception ignored) {}
            if (confirmed && receipt != null) try { Files.deleteIfExists(receipt); } catch (Exception ignored) {}
            if (candidateRoot != null) try { Files.deleteIfExists(candidateRoot); } catch (Exception ignored) {}
            if (acceptedStage) try {
                if (java.util.Objects.equals(stagedKey, Files.readAttributes(staged,
                        BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).fileKey())) Files.deleteIfExists(staged);
            } catch (Exception ignored) {}
            cleanupHelper(ipc);
            // Best effort only: strings/PKCS8 objects may remain in JVM memory.
            privateText = "";
        }
    }

    private static void restrict(Path path, boolean directory) throws Exception {
        java.nio.file.attribute.PosixFileAttributeView posix = Files.getFileAttributeView(path,
                java.nio.file.attribute.PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (posix != null) {
            posix.setPermissions(java.nio.file.attribute.PosixFilePermissions.fromString(
                    directory ? "rwx------" : "rw-------"));
        } else {
            java.nio.file.attribute.AclFileAttributeView acl = Files.getFileAttributeView(path,
                    java.nio.file.attribute.AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (acl == null) throw new java.io.IOException("Private storage unsupported");
            acl.setAcl(java.util.Collections.singletonList(java.nio.file.attribute.AclEntry.newBuilder()
                    .setType(java.nio.file.attribute.AclEntryType.ALLOW).setPrincipal(acl.getOwner())
                    .setPermissions(java.nio.file.attribute.AclEntryPermission.values()).build()));
        }
    }

    private static void cleanupHelper(Path ipc) {
        try {
            Path home = Paths.get(RecoveryHelper.class.getProtectionDomain().getCodeSource()
                    .getLocation().toURI()).toAbsolutePath().normalize();
            if (!Files.isDirectory(home, LinkOption.NOFOLLOW_LINKS) || !ipc.equals(home.resolve("i"))) return;
            Files.deleteIfExists(ipc);
            Path file = home.resolve(RecoveryHelper.class.getName().replace('.', '/') + ".class");
            if (!file.startsWith(home)) return;
            Files.deleteIfExists(file);
            Path parent = file.getParent();
            while (parent != null && parent.startsWith(home)) {
                try { Files.delete(parent); } catch (java.io.IOException nonempty) { break; }
                if (parent.equals(home)) break;
                parent = parent.getParent();
            }
        } catch (Exception ignored) {}
    }

    private static boolean verify(String payload, String signature, String keyText) throws Exception {
        byte[] raw = Base64.getUrlDecoder().decode(keyText);
        byte[] spki = raw;
        if (raw.length == 32) {
            byte[] prefix = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};
            spki = new byte[prefix.length + raw.length];
            System.arraycopy(prefix, 0, spki, 0, prefix.length);
            System.arraycopy(raw, 0, spki, prefix.length, raw.length);
        }
        PublicKey key = KeyFactory.getInstance("Ed25519")
                .generatePublic(new X509EncodedKeySpec(spki));
        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(key);
        verifier.update(payload.getBytes(StandardCharsets.US_ASCII));
        return verifier.verify(Base64.getUrlDecoder().decode(signature));
    }

    private static String hash(Path file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (java.io.InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            byte[] buf = new byte[8192]; int n;
            while ((n = in.read(buf)) != -1) digest.update(buf, 0, n);
        }
        StringBuilder out = new StringBuilder(64);
        for (byte b : digest.digest()) out.append(String.format("%02x", b));
        return out.toString();
    }

    private static String claim(String token, String name) throws Exception {
        int dot = token.indexOf('.');
        if (dot <= 0) return "";
        return field(new String(Base64.getUrlDecoder().decode(token.substring(0, dot)), StandardCharsets.UTF_8), name);
    }

    // Input JSON is signed before this small parser is used. Values read here are
    // constrained to plain UUIDs, hex digests, base64url and decimal integers.
    private static String field(String json, String name) {
        String mark = "\"" + name + "\":";
        int at = json.indexOf(mark);
        if (at < 0) return "";
        int start = at + mark.length();
        if (start < json.length() && json.charAt(start) == '"') {
            int end = json.indexOf('"', start + 1);
            return end < 0 ? "" : json.substring(start + 1, end);
        }
        int end = start;
        while (end < json.length() && Character.isDigit(json.charAt(end))) end++;
        return json.substring(start, end);
    }

    private static boolean report(String apiUrl, String token, String fingerprint,
                               String jobId, String outcome, String publicText, String privateText) {
        HttpURLConnection c = null;
        try {
            byte[] random = new byte[24]; new SecureRandom().nextBytes(random);
            String nonce = Base64.getUrlEncoder().withoutPadding().encodeToString(random);
            long timestamp = System.currentTimeMillis() / 1000L;
            String build = claim(token, "bid");
            String operation = "installed".equals(outcome) ? "installed" : "outcome";
            String message = "recovery-v1\n" + operation + "\n" + build + "\n" + fingerprint
                    + "\n" + timestamp + "\n" + nonce + "\n\n" + jobId
                    + ("installed".equals(outcome) ? "" : "\n" + outcome);
            byte[] key = Base64.getUrlDecoder().decode(token.substring(token.indexOf('.') + 1));
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            String proof = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(mac.doFinal(message.getBytes(StandardCharsets.UTF_8)));
            String installationFields = "";
            if (!publicText.isEmpty()) {
                String canonical = String.join("\n", "recovery-v2", operation, claim(token, "pid"),
                        build, claim(token, "lid"), keyId(publicText), fingerprint, Long.toString(timestamp),
                        nonce, "", jobId, "installed".equals(outcome) ? "" : outcome);
                Signature signer = Signature.getInstance("Ed25519");
                signer.initSign(KeyFactory.getInstance("Ed25519").generatePrivate(
                        new java.security.spec.PKCS8EncodedKeySpec(Base64.getUrlDecoder().decode(privateText))));
                signer.update(canonical.getBytes(StandardCharsets.UTF_8));
                installationFields = ",\"installationPublicKey\":\"" + publicText
                        + "\",\"installationSignature\":\""
                        + Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign()) + "\"";
            }
            String body = "{\"token\":\"" + token + "\",\"serverFingerprint\":\"" + fingerprint
                    + "\",\"timestamp\":" + timestamp + ",\"nonce\":\"" + nonce
                    + "\",\"requestSignature\":\"" + proof + "\",\"jobId\":\"" + jobId + "\""
                    + installationFields
                    + ("installed".equals(outcome) ? "}" : ",\"outcome\":\"" + outcome + "\"}");
            URL url = new URL(apiUrl + "/v1/license/recovery/" + operation);
            if (url.getUserInfo() != null || url.getRef() != null
                    || !("https".equals(url.getProtocol()) || ("true".equals("PLACEHOLDER_RECOVERY_LOCAL_HTTP")
                    && "http".equals(url.getProtocol()) && ("localhost".equals(url.getHost())
                    || "127.0.0.1".equals(url.getHost()) || "[::1]".equals(url.getHost()))))) return false;
            c = (HttpURLConnection) url.openConnection();
            c.setRequestMethod("POST"); c.setDoOutput(true);
            c.setInstanceFollowRedirects(false);
            c.setRequestProperty("Content-Type", "application/json");
            c.setConnectTimeout(5000); c.setReadTimeout(5000);
            try (OutputStream out = c.getOutputStream()) { out.write(body.getBytes(StandardCharsets.UTF_8)); }
            return c.getResponseCode() == 200;
        } catch (Throwable ignored) {
            // The verified swap is complete even if status reporting is unavailable.
        } finally { if (c != null) c.disconnect(); }
        return false;
    }

    private static String keyId(String publicText) throws Exception {
        byte[] raw = Base64.getUrlDecoder().decode(publicText);
        if (raw.length != 32) throw new IllegalArgumentException("Invalid installation key");
        StringBuilder hex = new StringBuilder(64);
        for (byte b : MessageDigest.getInstance("SHA-256").digest(raw)) hex.append(String.format("%02x", b));
        return hex.toString();
    }
}
