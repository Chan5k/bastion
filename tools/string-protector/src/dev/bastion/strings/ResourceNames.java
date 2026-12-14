package dev.bastion.strings;

/**
 * Vendor-neutral resource-path resolution shared by the string injector
 * ({@link Main}) and the tamper-sealer ({@link dev.bastion.seal.KeySeal}) so both
 * agree on where the per-build key material and seal list live — WITHOUT shipping a
 * "bastion" marker (PHASE 20, fingerprint minimization).
 *
 * <p>Resolution priority for each path:
 * <ol>
 *   <li>an explicit system property ({@code bastion.strings.key_resource} /
 *       {@code bastion.strings.seal_resource}) — the worker passes its
 *       {@code META-INF/rt_<seed>/…} paths here for one coherent runtime namespace;</li>
 *   <li>a deterministic, seed-derived name {@code META-INF/<12-hex>.bin} — so even
 *       the plain CLI never emits {@code bastion.k};</li>
 *   <li>only when no seed is available at all, the legacy {@code META-INF/bastion.*}
 *       name (back-compat for callers that pre-date this scheme).</li>
 * </ol>
 * The names are the same for the same seed (reproducible builds) and differ across
 * seeds (build diversification). Nothing here impersonates another vendor.
 */
public final class ResourceNames {

    /** The compiled-in paths the runtime decryptor references before rewriting. */
    public static final String ORIG_KEY  = "/META-INF/bastion.k";
    public static final String ORIG_SEAL = "/META-INF/bastion.seal";

    private ResourceNames() {}

    /** Key-material resource path (no leading slash; a jar entry name). */
    public static String keyResource(String seedArg) {
        return resolve("bastion.strings.key_resource", seedArg, "k", "META-INF/bastion.k");
    }

    /** Seal-list resource path (no leading slash; a jar entry name). */
    public static String sealResource(String seedArg) {
        return resolve("bastion.strings.seal_resource", seedArg, "s", "META-INF/bastion.seal");
    }

    /**
     * Per-build internal namespace for every injected runtime class, so they all
     * live under one vendor-neutral package (e.g. {@code net/internal/rt_<12hex>}).
     */
    public static String namespace(String seedArg) {
        return "net/internal/rt_" + tag(seedArg, "ns");
    }

    /**
     * Resolve an injected runtime class's internal name. Priority: explicit
     * {@code -D<prop>} (the worker's rt_&lt;seed&gt; class) &gt; a seed-derived
     * vendor-neutral name under {@link #namespace} with the given one-letter suffix
     * &gt; the legacy {@code bastion/*} name when no seed is available. So the plain
     * CLI never ships a "bastion"-named runtime class.
     */
    public static String runtimeClass(String prop, String seedArg, String letter, String legacy) {
        String p = System.getProperty(prop);
        if (p != null && !p.isEmpty()) return p.replace('.', '/');
        if (seedArg == null || seedArg.isEmpty()) return legacy;
        return namespace(seedArg) + "/" + letter;
    }

    /** Injected string-decryptor class ({@code -Dbastion.strings.class}). */
    public static String stringsClass(String seedArg) {
        return runtimeClass("bastion.strings.class", seedArg, "s", "bastion/BastionStrings");
    }

    /** Injected invokedynamic-indirection runtime class ({@code -Dbastion.indy.class}). */
    public static String indyClass(String seedArg) {
        return runtimeClass("bastion.indy.class", seedArg, "i", "bastion/BastionIndy");
    }

    /** Injected VM runtime class ({@code -Dbastion.vm.class}). */
    public static String vmClass(String seedArg) {
        return runtimeClass("bastion.vm.class", seedArg, "v", "bastion/BastionVM");
    }

    /** Injected resource-accessor runtime class ({@code -Dbastion.resources.class}). */
    public static String resourcesClass(String seedArg) {
        return runtimeClass("bastion.resources.class", seedArg, "r", "bastion/BastionResources");
    }

    private static String resolve(String prop, String seedArg, String kind, String legacy) {
        String p = System.getProperty(prop);
        if (p != null && !p.isEmpty()) return strip(p);
        if (seedArg == null || seedArg.isEmpty()) return legacy;
        return "META-INF/" + tag(seedArg, kind) + ".bin";
    }

    private static String strip(String s) { return s.startsWith("/") ? s.substring(1) : s; }

    /** Deterministic 12-hex tag from the build seed + a per-kind salt (FNV-1a, no vendor mark). */
    private static String tag(String seedArg, String kind) {
        long s = 0xCBF29CE484222325L;
        String mix = seedArg + "|" + kind;
        for (int i = 0; i < mix.length(); i++) { s ^= mix.charAt(i); s *= 0x100000001B3L; }
        String h = Long.toHexString(s);
        while (h.length() < 12) h = "0" + h;
        return h.substring(0, 12);
    }
}
