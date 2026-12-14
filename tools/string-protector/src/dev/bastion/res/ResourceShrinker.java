package dev.bastion.res;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Safe resource shrinker for Minecraft plugins and Java applications.
 *
 * Removes ONLY entries explicitly identified as SAFE_TO_REMOVE by the
 * static reachability analyzer. Never removes framework metadata, classes,
 * or ambiguous/unproven files.
 *
 *   java -cp ... dev.bastion.res.ResourceShrinker <inJar> <outJar> <safeToRemoveListFile>
 */
public final class ResourceShrinker {

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: ResourceShrinker <inJar> <outJar> <safeToRemoveListFile>");
            System.exit(2);
        }

        String inJar = args[0];
        String outJar = args[1];
        String listPath = args[2];

        Set<String> removeSet = new HashSet<String>();
        if (Files.exists(Paths.get(listPath))) {
            List<String> lines = Files.readAllLines(Paths.get(listPath));
            for (String line : lines) {
                String trimmed = line.trim();
                if (!trimmed.isEmpty() && !trimmed.startsWith("#")) {
                    removeSet.add(trimmed);
                }
            }
        }

        int removedCount = 0;
        try (ZipFile zip = new ZipFile(inJar);
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(Paths.get(outJar)))) {

            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                String name = e.getName();

                // Safety guard: NEVER delete classfiles, manifests, or plugin descriptors
                if (name.endsWith(".class") || name.equals("plugin.yml") || name.equals("paper-plugin.yml") || name.startsWith("META-INF/")) {
                    writeEntry(out, name, readAll(zip.getInputStream(e)));
                    continue;
                }

                if (removeSet.contains(name)) {
                    removedCount++;
                    continue; // Dropped
                }

                writeEntry(out, name, readAll(zip.getInputStream(e)));
            }
        }

        System.out.println("resources: shrunk " + removedCount + " unused resource(s)");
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
}
