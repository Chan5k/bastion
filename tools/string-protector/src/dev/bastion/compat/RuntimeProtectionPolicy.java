package dev.bastion.compat;

/** Worker-only policy. No markers/annotations are added to protected artifacts. */
public final class RuntimeProtectionPolicy {
    private RuntimeProtectionPolicy() {}

    public static boolean isCriticalEntry(String entry) {
        String owners = System.getenv("BASTION_CRITICAL_RUNTIME_CLASSES");
        if (owners == null || owners.isEmpty()) return false;
        for (String owner : owners.split(",")) {
            if (entry.equals(owner + ".class") || entry.startsWith(owner + "$")) return true;
        }
        return false;
    }
}
