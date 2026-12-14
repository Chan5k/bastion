package bastion;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;

/** Template relocated into a build-specific class by DriverGenerator. */
public final class DriverRuntime {
    private static volatile int state;

    public static boolean available() {
        if (state == 0) {
            synchronized (DriverRuntime.class) {
                if (state == 0) state = load();
            }
        }
        if (state == -2) throw new IllegalStateException("Native driver could not be loaded on its supported platform");
        return state == 1;
    }

    public static void requireAvailable() {
        if (!available()) throw new IllegalStateException("Native driver is required on this platform");
    }

    private static int load() {
        String os = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT);
        String arch = System.getProperty("os.arch", "").toLowerCase(java.util.Locale.ROOT);
        os = os.contains("win") ? "windows" : os.contains("mac") ? "macos" : os.contains("linux") ? "linux" : "unsupported";
        arch = arch.equals("amd64") || arch.equals("x86_64") ? "x64"
                : arch.equals("aarch64") || arch.equals("arm64") ? "arm64" : "unsupported";
        if (os.equals("unsupported") || arch.equals("unsupported")) return -1;
        String builtTarget = "__DRIVER_TARGET__";
        if (!builtTarget.equals(os + "-" + arch)) return -1;
        String extension = os.equals("windows") ? ".dll" : os.equals("macos") ? ".dylib" : ".so";
        String resourceRoot = "__DRIVER_RESOURCE__";
        String path = "/" + resourceRoot + "/" + os + "-" + arch + "/driver" + extension;
        Path temporary = null;
        try (InputStream input = DriverRuntime.class.getResourceAsStream(path)) {
            if (input == null) return -2;
            byte[] bytes = input.readAllBytes();
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
            StringBuilder hex = new StringBuilder(64);
            for (byte value : digest) hex.append(String.format("%02x", value & 0xff));
            if (!hex.toString().equals("__DRIVER_SHA256__")) return -2;
            temporary = Files.createTempFile("bastion-driver-", extension);
            Files.write(temporary, bytes);
            temporary.toFile().deleteOnExit();
            System.load(temporary.toAbsolutePath().toString());
            return 1;
        } catch (Exception | LinkageError ignored) {
            if (temporary != null) {
                try { Files.deleteIfExists(temporary); } catch (Exception ignoredDelete) { /* best effort */ }
            }
            return -2;
        }
    }

    public static native int run(int method, int a, int b, int c, int d);

    private DriverRuntime() {}
}
