package dev.bastion.seal;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Final-pass tamper sealing (#1). Couples the string-decryption key to the shipped
 * class bytes so that editing ANY sealed class breaks decryption — not via a
 * removable check, but because the key material can no longer be reconstructed.
 *
 * <p>Run LAST, after R8. It:
 * <ol>
 *   <li>Hashes every {@code .class} entry (sorted) into {@code H} (256-bit) and
 *       records the exact hashed entry list in {@code META-INF/bastion.seal}.</li>
 *   <li>XOR-patches the key-material RESOURCE {@code META-INF/bastion.k} with
 *       {@code H}. The runtime ({@link bastion.BastionStrings}) recomputes the same
 *       {@code H} over the listed classes and XORs it back, recovering the true
 *       material only when nothing listed changed.</li>
 * </ol>
 *
 * <p>Material lives in a resource (not bytecode constants) precisely so this pass
 * is reliable: R8 restructures numeric constants unpredictably (packing them into
 * synthesized arrays), but it never rewrites resource files. Because the sealed
 * set includes the decryptor class itself, patching the decryptor also breaks
 * decryption (anti-patch). No R8 mapping is needed — nothing in bytecode is
 * touched.
 *
 *   java -cp ... dev.bastion.seal.KeySeal &lt;inJar&gt; &lt;outJar&gt;
 */
public final class KeySeal {

    // Resolved to vendor-neutral, seed-derived paths so no "bastion.*" ships. Must
    // match the string pass — pass the SAME seed (arg 3) or the same
    // -Dbastion.strings.{key,seal}_resource that Main was given. See ResourceNames.
    private static String SEAL_RESOURCE;
    private static String MATERIAL_RESOURCE;

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("usage: KeySeal <inJar> <outJar> [seedHex]");
            System.exit(2);
        }
        String inJar = args[0], outJar = args[1];
        String seedArg = args.length >= 3 ? args[2] : null;
        MATERIAL_RESOURCE = dev.bastion.strings.ResourceNames.keyResource(seedArg);
        SEAL_RESOURCE = dev.bastion.strings.ResourceNames.sealResource(seedArg);

        // 1. Sealed set: every .class entry, sorted (deterministic and reproducible).
        List<String> sealed = new ArrayList<String>();
        byte[] material = null;
        try (ZipFile zip = new ZipFile(inJar)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                if (e.getName().endsWith(".class")) sealed.add(e.getName());
                if (e.getName().equals(MATERIAL_RESOURCE)) material = readAll(zip.getInputStream(e));
            }
        }
        if (material == null || material.length < 32) {
            throw new IllegalStateException("KeySeal: material resource " + MATERIAL_RESOURCE
                    + " missing or short — was the string pass run with sealing material?");
        }
        Collections.sort(sealed);

        // 2. H over the sealed classes, in listed order.
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (ZipFile zip = new ZipFile(inJar)) {
            for (String n : sealed) md.update(sha256(readAll(zip.getInputStream(zip.getEntry(n)))));
        }
        byte[] h = md.digest();

        // 3. Seal the material: mat'[i] = mat[i] XOR H[i] (first 32 bytes).
        byte[] sealedMaterial = material.clone();
        for (int i = 0; i < 32; i++) sealedMaterial[i] ^= h[i];

        StringBuilder listing = new StringBuilder();
        for (String n : sealed) listing.append(n).append('\n');
        byte[] listBytes = listing.toString().getBytes("UTF-8");

        // 4. Emit: replace material + seal-list resources; copy classes unchanged.
        try (ZipFile zip = new ZipFile(inJar);
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(Paths.get(outJar)))) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                String n = e.getName();
                if (n.equals(SEAL_RESOURCE) || n.equals(MATERIAL_RESOURCE)) continue; // rewritten
                writeEntry(out, n, readAll(zip.getInputStream(e)));
            }
            writeEntry(out, MATERIAL_RESOURCE, sealedMaterial);
            writeEntry(out, SEAL_RESOURCE, listBytes);
        }
        System.out.println("key-seal: sealed key material to " + sealed.size() + " class(es)");
    }

    private static byte[] sha256(byte[] b) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    private static void writeEntry(ZipOutputStream out, String name, byte[] data) throws Exception {
        out.putNextEntry(new ZipEntry(name));
        out.write(data);
        out.closeEntry();
    }

    private KeySeal() {}
}
