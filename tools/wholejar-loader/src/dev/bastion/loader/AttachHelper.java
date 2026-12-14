package dev.bastion.loader;

import java.lang.reflect.Method;

/** Runs outside the server JVM because HotSpot rejects ordinary self-attach. */
public final class AttachHelper {
    private AttachHelper() {}

    public static void main(String[] args) throws Exception {
        if (args.length != 3) throw new IllegalArgumentException("pid, agent JAR and plugin JAR required");
        Class<?> vmClass = Class.forName("com.sun.tools.attach.VirtualMachine");
        Object vm = vmClass.getMethod("attach", String.class).invoke(null, args[0]);
        try {
            Method load = vmClass.getMethod("loadAgent", String.class, String.class);
            load.invoke(vm, args[1], args[2]);
        } finally {
            vmClass.getMethod("detach").invoke(vm);
        }
    }
}
