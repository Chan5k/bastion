package dev.bastion.integrity;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Build-specific integrity protection tool and self-test generator.
 *
 * Computes deterministic SHA-256 digests over all protected classes, resources,
 * and descriptors, signs the manifest, embeds the integrity manifest into
 * the final deliverable JAR, and runs an internal post-build self-test.
 *
 *   java -cp ... dev.bastion.integrity.IntegrityTool <inJar> <outJar> <componentsListFile> [privateKeyB64] [publicKeyB64] [manifestPath] [tokenPath]
 */
public final class IntegrityTool {

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: IntegrityTool <inJar> <outJar> <componentsListFile> [privateKeyB64] [publicKeyB64] [manifestPath] [tokenPath]");
            System.exit(2);
        }

        String inJar = args[0];
        String outJar = args[1];
        String listPath = args[2];
        String privKeyB64 = args.length >= 4 && !"null".equalsIgnoreCase(args[3]) ? args[3] : null;
        String pubKeyB64 = null;
        String manifestPath = System.getProperty("bastion.integrity.manifest_path", "META-INF/bastion.integrity");
        String tokenPath = System.getProperty("bastion.licensing.token_path", "META-INF/bastion.lic");

        if (args.length >= 5 && !"null".equalsIgnoreCase(args[4])) {
            if (args[4].contains("/") || args[4].endsWith(".integrity") || args[4].endsWith(".dat")) {
                manifestPath = args[4];
            } else {
                pubKeyB64 = args[4];
            }
        }
        if (args.length >= 6 && !"null".equalsIgnoreCase(args[5])) {
            if (args[5].contains("/") || args[5].endsWith(".integrity") || args[5].endsWith(".dat")) {
                manifestPath = args[5];
            } else if (args[5].endsWith(".lic") || args[5].endsWith(".bin")) {
                tokenPath = args[5];
            }
        }
        if (args.length >= 7 && !"null".equalsIgnoreCase(args[6])) {
            tokenPath = args[6];
        }

        manifestPath = Integrity.canonicalizeName(manifestPath);
        tokenPath = Integrity.canonicalizeName(tokenPath);
        boolean strict = Boolean.getBoolean("bastion.integrity.strict");
        if (strict && (!strictEntryName(manifestPath) || !strictEntryName(tokenPath)
                || manifestPath.equals(tokenPath))) {
            throw new IllegalArgumentException("Invalid strict integrity paths");
        }

        Set<String> explicitComponents = new HashSet<String>();
        if (Files.exists(Paths.get(listPath))) {
            List<String> lines = Files.readAllLines(Paths.get(listPath), StandardCharsets.UTF_8);
            for (String line : lines) {
                String t = line.trim();
                if (!t.isEmpty() && !t.startsWith("#")) {
                    explicitComponents.add(Integrity.canonicalizeName(t));
                }
            }
        }

        Map<String, byte[]> allEntries = new HashMap<String, byte[]>();
        Map<String, String> digests = new HashMap<String, String>();
        Set<String> encountered = new HashSet<String>();
        long totalBytes = 0;
        int entryCount = 0;

        try (ZipFile zip = new ZipFile(inJar)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                String rawName = e.getName();
                if (strict && (++entryCount > 100000 || !encountered.add(rawName))) {
                    throw new IllegalArgumentException("Too many or duplicate JAR entries");
                }
                if (strict && !strictEntryName(e.isDirectory() && rawName.endsWith("/")
                        ? rawName.substring(0, rawName.length() - 1) : rawName)) {
                    throw new IllegalArgumentException("Invalid JAR entry name: " + rawName);
                }
                if (e.isDirectory() || rawName.endsWith("/")) continue;

                String canonName = Integrity.canonicalizeName(rawName);
                if (strict && allEntries.containsKey(canonName)) {
                    throw new IllegalArgumentException("Duplicate JAR entry: " + canonName);
                }
                byte[] data;
                try (InputStream input = zip.getInputStream(e)) {
                    data = strict ? readStrict(input, 512L * 1024L * 1024L)
                                  : Integrity.readAllStream(input);
                }
                totalBytes += data.length;
                if (strict && totalBytes > 1024L * 1024L * 1024L) {
                    throw new IllegalArgumentException("JAR exceeds strict integrity size limit");
                }

                if (!canonName.equals(manifestPath)) {
                    allEntries.put(canonName, data);
                }

                if (strict ? !canonName.equals(manifestPath) && !canonName.equals(tokenPath)
                           : !Integrity.isExcluded(canonName, manifestPath, tokenPath)) {
                    if (strict || explicitComponents.isEmpty() || explicitComponents.contains(canonName)) {
                        digests.put(canonName, Integrity.computeComponentHash(canonName, data));
                    }
                }
            }
        }

        // Generate canonical manifest token
        String manifestToken = Integrity.generateManifestToken(digests, privKeyB64);

        // Write output JAR with deterministic lexicographically sorted entries
        List<String> sortedEntryNames = new ArrayList<String>(allEntries.keySet());
        Collections.sort(sortedEntryNames);

        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(Paths.get(outJar)))) {
            for (String name : sortedEntryNames) {
                writeEntry(out, name, allEntries.get(name));
            }
            writeEntry(out, manifestPath, manifestToken.getBytes(StandardCharsets.UTF_8));
        }

        // Post-Build Self-Test: reopen outJar from disk and independently verify
        Map<String, byte[]> verifyEntries = new HashMap<String, byte[]>();
        String verifyToken = null;

        try (ZipFile verifyZip = new ZipFile(outJar)) {
            Enumeration<? extends ZipEntry> en = verifyZip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                String rawName = e.getName();
                if (e.isDirectory() || rawName.endsWith("/")) continue;

                String canonName = Integrity.canonicalizeName(rawName);
                byte[] data = Integrity.readAllStream(verifyZip.getInputStream(e));

                if (canonName.equals(manifestPath)) {
                    verifyToken = new String(data, StandardCharsets.UTF_8).trim();
                } else if (strict ? !canonName.equals(tokenPath)
                                  : !Integrity.isExcluded(canonName, manifestPath, tokenPath)) {
                    verifyEntries.put(canonName, data);
                }
            }
        }

        if (verifyToken == null) {
            System.err.println("[INTEGRITY_SELF_TEST_FAILED] Manifest was not written to " + manifestPath);
            System.exit(1);
        }

        Integrity.VerificationResult vResult = Integrity.verify(
            verifyToken,
            pubKeyB64,
            verifyEntries,
            manifestPath,
            tokenPath
        );

        if (!vResult.ok) {
            System.err.println("[INTEGRITY_SELF_TEST_FAILED] error=" + vResult.error
                + (vResult.failedEntry != null ? " entry=" + vResult.failedEntry : "")
                + (vResult.expectedHash != null ? " expected=" + vResult.expectedHash : "")
                + (vResult.actualHash != null ? " actual=" + vResult.actualHash : ""));
            System.exit(1);
        }
        if (strict && verifyEntries.size() != digests.size()) {
            throw new IllegalStateException("Strict integrity self-test found unsigned entries");
        }

        System.out.println("integrity: protected " + digests.size() + " component(s) into " + outJar + " (self-test verified " + vResult.verifiedCount + " entries)");
    }

    private static void writeEntry(ZipOutputStream out, String name, byte[] data) throws Exception {
        ZipEntry ze = new ZipEntry(name);
        ze.setTime(1700000000000L); // Normalized deterministic timestamp
        out.putNextEntry(ze);
        if (data != null && data.length > 0) {
            out.write(data);
        }
        out.closeEntry();
    }

    private static boolean strictEntryName(String name) {
        if (name == null || name.isEmpty() || name.startsWith("/") || name.indexOf('\\') >= 0
                || name.indexOf('"') >= 0) return false;
        for (String part : name.split("/", -1)) {
            if (part.isEmpty() || part.equals(".") || part.equals("..")) return false;
            for (int i = 0; i < part.length(); i++) if (part.charAt(i) < 0x20) return false;
        }
        return true;
    }

    private static byte[] readStrict(InputStream input, long limit) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int n;
        while ((n = input.read(chunk)) != -1) {
            if ((long) out.size() + n > limit) {
                throw new IllegalArgumentException("JAR entry exceeds strict integrity size limit");
            }
            out.write(chunk, 0, n);
        }
        return out.toByteArray();
    }
}
