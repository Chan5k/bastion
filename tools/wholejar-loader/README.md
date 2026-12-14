# Bastion Whole-Jar Loader

Enable **Whole-jar loader protection** in a Minecraft profile, then select **Self-contained**. Bastion encrypts eligible class payloads and bundles a loader inside the protected plugin JAR. The customer only puts that JAR in the server's `plugins` directory. No separate download, script, or Java startup flag is required.

The plugin activates its bundled agent when its entry class initializes. In self-contained mode, the agent is stored as a sealed opaque resource and briefly unpacked to the server's temporary directory because the JVM attach API loads agents from JAR files. The bootstrap needed to open that resource remains readable. Protected classes are decrypted in memory; decrypted class files are not written to disk. Entry classes and their early dependencies remain readable so the plugin can start the loader. Bastion runs a real server load test and refuses to ship a self-contained build if it fails.

The server JVM must permit dynamic agent attachment and allow the plugin to launch a short-lived helper Java process and write to its temporary directory. Some managed hosts disable those capabilities; on such hosts this mode cannot start. Modern JVMs may print a dynamic-agent warning. The protected JAR must also have an active linked license and reach Bastion's licensing API at every startup. If authorization or the API is unavailable, encrypted classes cannot load. There is no offline key cache.

**Startup agent** mode is available when the host permits a startup flag. That mode can encrypt the plugin entry class too. The matching agent is bundled inside the protected plugin JAR under an opaque randomized `META-INF/...` path and can be extracted as a JAR file.

For startup agent mode, extract that nested JAR and add it to the server's Java startup command **before** `-jar`:

```sh
java -javaagent:/absolute/path/to/loader-agent.jar -jar paper.jar nogui
```

The loader works with Bukkit-style and Paper plugin class loaders in the tested versions. Classes that refer directly to Minecraft or CraftBukkit internals remain on the normal remapping path.

For Bukkit `PluginClassLoader`, decrypted classes pass through the server's `UnsafeValues.processClass` before definition, using that loader's original plugin descriptor and API version. This preserves Bukkit API conversions such as historical Material field renames; processing only the encrypted stub cannot preserve those references. Conversion failures leave the fail-closed stub in place. Custom class loaders are not claimed as covered by this conversion path.

The plugin descriptor and ordinary resources remain readable. A unique class key is stored encrypted on Bastion's backend and is absent from newly built protected JARs. The loader uses its bundled signed entitlement to request that key when it first loads an encrypted class. Loader and runtime class names, member names, and resource paths are randomized for each build; loader strings are encoded, and the build-time packer is excluded from the protected plugin JAR. The separate local key that seals the bundled agent is recoverable from the readable bootstrap, so this only conceals the agent from casual JAR browsing. A server owner can still request the class key while authorized or dump classes after the JVM decrypts them.

Build the tool locally with `build.ps1` on Windows or `build.sh` on Linux/macOS. The agent classes target Java 8; the build-time packer requires Java 17 or newer.
