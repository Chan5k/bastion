package dev.bastion.loader;

import java.io.File;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Starts the bundled agent from a plugin's earliest available initializer. */
public final class SelfAttach {
    private static boolean installed;

    private SelfAttach() {}

    public static synchronized void install(Class<?> entry) {
        if (installed) return;
        Path agent = null;
        Path attachLog = null;
        try {
            File pluginFile = new File(entry.getProtectionDomain().getCodeSource().getLocation().toURI());
            try (JarFile plugin = new JarFile(pluginFile)) {
                JarEntry nested = plugin.getJarEntry("META-INF/bastion/wholejar/loader-agent.jar");
                if (nested == null) throw new IllegalStateException("Bundled Bastion agent missing");
                try (InputStream in = plugin.getInputStream(nested)) {
                    ByteArrayOutputStream sealed = new ByteArrayOutputStream();
                    byte[] buffer = new byte[8192];
                    int count;
                    while ((count = in.read(buffer)) != -1) sealed.write(buffer, 0, count);
                    byte[] data = sealed.toByteArray();
                    if (data.length < 29) throw new IllegalStateException("Bundled agent is invalid");
                    byte[] key = Base64.getDecoder().decode("__PACK_KEY_MASK__");
                    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                    cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                            new GCMParameterSpec(128, Arrays.copyOfRange(data, 0, 12)));
                    cipher.updateAAD(nested.getName().getBytes(StandardCharsets.UTF_8));
                    byte[] agentBytes = cipher.doFinal(data, 12, data.length - 12);
                    agent = Files.createTempFile("bastion-agent-", ".jar");
                    try (OutputStream out = Files.newOutputStream(agent)) {
                        out.write(agentBytes);
                    }
                }
            }
            String javaHome = System.getProperty("java.home");
            File java = new File(javaHome, "bin/java" + (File.separatorChar == '\\' ? ".exe" : ""));
            if (!java.isFile()) throw new IllegalStateException("Java executable unavailable");
            String classpath = agent.toAbsolutePath().toString();
            File tools = new File(javaHome, "../lib/tools.jar");
            if (tools.isFile()) classpath += File.pathSeparator + tools.getCanonicalPath();
            List<String> command = new ArrayList<>();
            command.add(java.getAbsolutePath());
            command.add("-cp");
            command.add(classpath);
            command.add("dev.bastion.loader.AttachHelper");
            command.add(ManagementFactory.getRuntimeMXBean().getName().split("@")[0]);
            command.add(agent.toAbsolutePath().toString());
            command.add(pluginFile.getAbsolutePath());
            attachLog = Files.createTempFile("bastion-attach-", ".log");
            Process child = new ProcessBuilder(command).redirectErrorStream(true)
                    .redirectOutput(attachLog.toFile()).start();
            if (!child.waitFor(30, TimeUnit.SECONDS)) {
                child.destroyForcibly();
                throw new IllegalStateException("Bastion agent attach timed out");
            }
            if (child.waitFor() != 0) {
                throw new IllegalStateException("Bastion agent attach failed: "
                        + new String(Files.readAllBytes(attachLog), "UTF-8"));
            }
            installed = true;
        } catch (Exception failure) {
            throw new IllegalStateException("Bastion cannot activate the bundled in-memory loader", failure);
        } finally {
            if (agent != null) try { Files.deleteIfExists(agent); } catch (Exception ignored) {}
            if (attachLog != null) try { Files.deleteIfExists(attachLog); } catch (Exception ignored) {}
        }
    }
}
