package dev.rz.detector;

import android.app.Application;
import android.os.Debug;

import java.io.BufferedInputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.PushbackInputStream;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import dalvik.system.BaseDexClassLoader;
import dalvik.system.DexFile;

/*
 * Inspects class loaders and stack frames that app-visible state can reach. A
 * payload injected as in-memory DEX keeps no file, so sampling has to run while
 * the injector still has a thread alive.
 */
public final class JavaProbes {
    private static final StringBuilder OUT = new StringBuilder();

    private static final Set<String> g_foreignFrames =
            Collections.synchronizedSet(new HashSet<String>());
    private static final Set<String> g_unusualLoaders =
            Collections.synchronizedSet(new HashSet<String>());
    private static final List<ClassLoader> g_extraLoaders =
            Collections.synchronizedList(new ArrayList<ClassLoader>());
    private static final Set<String> g_earlyPayload =
            Collections.synchronizedSet(new HashSet<String>());
    private static final String[] PAYLOAD = {
            "dev.zinj.injector.bootstrap.Boot",
            "dev.zinj.injector.bridge.Hooker",
            "dev.zinj.injector.bridge.JavaHooks",
            "dev.zinj.injector.sample.SampleInjector",
            "dev.zinj.injector.test.ToastInjector",
    };
    private static final String[] XPOSED_CLASSES = {
            "de.robv.android.xposed.XposedBridge",
            "de.robv.android.xposed.XposedHelpers",
            "de.robv.android.xposed.IXposedHookLoadPackage",
            "de.robv.android.xposed.XC_MethodHook",
            "de.robv.android.xposed.XSharedPreferences",
    };
    private static final String[] LIBXPOSED_CLASSES = {
            "libxposed.api.XposedInterface",
            "libxposed.api.XposedModule",
            "libxposed.api.XposedModuleInterface",
    };
    private static final String[] FRAMEWORK_MARKERS = {
            "XposedBridge", "handleHookedMethod", "XC_MethodHook",
            "XposedHelpers",
    };
    private static final String[] PRELOADED_PACKAGES = {
            "com.qti.", "com.qualcomm.", "org.codeaurora.", "com.oplus.",
            "com.mediatek.", "vendor.qti.",
    };
    private static volatile String g_earlyDex;
    private static volatile long g_startedAt;
    private static volatile int g_samples;
    private static volatile boolean g_watching;

    private static void add(char level, String probe, String detail) {
        OUT.append(level).append('|').append(probe).append('|').append(detail).append('\n');
    }

    public static void startWatch() {
        if (g_watching) return;
        g_watching = true;
        g_startedAt = System.currentTimeMillis();

        try {
            sample();
        } catch (Throwable ignored) {
        }

        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                long deadline = g_startedAt + 20000L;

                while (System.currentTimeMillis() < deadline) {
                    long elapsed = System.currentTimeMillis() - g_startedAt;

                    try {
                        sample();
                    } catch (Throwable ignored) {
                    }
                    try {
                        Thread.sleep(elapsed < 4000L ? 10L : 60L);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
            }
        }, "rzdet-watch");

        t.setDaemon(true);
        t.start();
    }

    private static void sample() {
        ClassLoader mine = JavaProbes.class.getClassLoader();

        g_samples++;

        for (Map.Entry<Thread, StackTraceElement[]> e : Thread.getAllStackTraces().entrySet()) {
            Thread thread = e.getKey();
            ClassLoader cl = thread.getContextClassLoader();
            boolean foreignClass = false;

            if (cl != null && !isStandardLoader(cl)) {
                if (g_unusualLoaders.size() < 8) {
                    g_unusualLoaders.add(thread.getName() + "=" + cl.getClass().getName());
                }
                captureFrom(cl);
            }

            for (StackTraceElement f : e.getValue()) {
                String cn = f.getClassName();

                if (isFramework(cn) || cn.startsWith("dev.rz.detector.")) continue;
                if (resolves(cn, mine)) continue;

                foreignClass = true;
                if (g_foreignFrames.size() < 8) {
                    g_foreignFrames.add(cn + "." + f.getMethodName() + " on " + thread.getName());
                }
                break;
            }

            if (foreignClass) captureFrom(cl);
        }
    }

    private static boolean isFramework(String cn) {
        return cn.startsWith("java.") || cn.startsWith("jdk.") || cn.startsWith("sun.")
                || cn.startsWith("android.") || cn.startsWith("dalvik.")
                || cn.startsWith("libcore.") || cn.startsWith("com.android.");
    }

    private static boolean resolves(String cn, ClassLoader cl) {
        try {
            Class.forName(cn, false, cl);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    public static String run(Application app) {
        OUT.setLength(0);

        ClassLoader mine = JavaProbes.class.getClassLoader();
        List<ClassLoader> loaders = new ArrayList<ClassLoader>();

        addLoader(loaders, mine);
        synchronized (g_extraLoaders) {
            for (ClassLoader cl : g_extraLoaders) addLoader(loaders, cl);
        }

        try {
            loaderChain(mine);
        } catch (Throwable t) {
            add('I', "java.chain", "error " + t);
        }
        try {
            threadLoaders(loaders);
        } catch (Throwable t) {
            add('I', "java.threadloaders", "error " + t);
        }
        try {
            appCallbacks(app, loaders);
        } catch (Throwable t) {
            add('I', "java.apphooks", "error " + t);
        }
        try {
            threadLocals(loaders);
        } catch (Throwable t) {
            add('I', "java.threadlocal", "error " + t);
        }
        try {
            dexInventory(loaders);
        } catch (Throwable t) {
            add('I', "java.dex", "error " + t);
        }
        try {
            payloadClasses(loaders);
        } catch (Throwable t) {
            add('I', "java.payload", "error " + t);
        }
        try {
            lsposedFramework(mine);
        } catch (Throwable t) {
            add('I', "lsposed.classes", "error " + t);
        }
        if (System.currentTimeMillis() - g_startedAt > 3000L) {
            try {
                heapClasses(app);
            } catch (Throwable t) {
                add('I', "java.heap", "error " + t);
            }
        }
        try {
            watchReport();
        } catch (Throwable t) {
            add('I', "java.watch", "error " + t);
        }

        return OUT.toString();
    }

    /*
     * A thread that runs payload code may keep payload objects in its thread-local
     * table. Walking that table is the only way to reach a loader the app never
     * names.
     */
    private static void threadLocals(List<ClassLoader> loaders) {
        Field localsField;
        int scanned = 0;
        int foreign = 0;
        StringBuilder sb = new StringBuilder();

        try {
            localsField = Thread.class.getDeclaredField("threadLocals");
            localsField.setAccessible(true);
        } catch (Throwable t) {
            add('I', "java.threadlocal", "threadLocals is not reflectable: " + t);
            return;
        }

        for (Thread thread : Thread.getAllStackTraces().keySet()) {
            Object map;
            Object[] table;

            try {
                map = localsField.get(thread);
            } catch (Throwable t) {
                continue;
            }
            if (map == null) continue;

            try {
                Field tableField = map.getClass().getDeclaredField("table");
                tableField.setAccessible(true);
                table = (Object[]) tableField.get(map);
            } catch (Throwable t) {
                continue;
            }
            if (table == null) continue;

            for (Object entry : table) {
                Object value;
                ClassLoader cl;

                if (entry == null) continue;

                try {
                    Field valueField = entry.getClass().getDeclaredField("value");
                    valueField.setAccessible(true);
                    value = valueField.get(entry);
                } catch (Throwable t) {
                    continue;
                }

                if (value == null) continue;
                scanned++;

                cl = value.getClass().getClassLoader();
                if (cl == null || isStandardLoader(cl)) continue;

                foreign++;
                addLoader(loaders, cl);
                if (sb.length() < 200) {
                    if (sb.length() > 0) sb.append(", ");
                    sb.append(thread.getName()).append('=').append(value.getClass().getName());
                }
            }
        }

        if (foreign > 0) {
            add('D', "java.threadlocal", foreign + " of " + scanned
                    + " thread-local value(s) come from a non-standard loader: " + sb);
        } else {
            add('I', "java.threadlocal", scanned
                    + " thread-local value(s), all from standard loaders");
        }
    }

    private static void watchReport() {
        List<String> frames;
        List<String> loaders;

        synchronized (g_foreignFrames) {
            frames = new ArrayList<String>(g_foreignFrames);
        }
        synchronized (g_unusualLoaders) {
            loaders = new ArrayList<String>(g_unusualLoaders);
        }

        add('I', "java.watch", g_samples + " sample(s) over the watcher window");

        if (!loaders.isEmpty()) {
            add('S', "java.threadloaders", loaders.size()
                    + " thread(s) carried a non-standard loader: " + join(loaders));
        }
        if (!frames.isEmpty()) {
            add('S', "java.foreign", frames.size()
                    + " stack frame class(es) never resolved through the app loader, first "
                    + frames.get(0));
        }
    }

    private static String join(List<String> items) {
        StringBuilder sb = new StringBuilder();

        for (int i = 0; i < items.size() && i < 6; i++) {
            if (i > 0) sb.append(", ");
            sb.append(items.get(i));
        }
        return sb.toString();
    }

    private static void addLoader(List<ClassLoader> list, ClassLoader cl) {
        if (cl == null) return;
        for (int i = 0; i < list.size(); i++) if (list.get(i) == cl) return;
        list.add(cl);
    }

    private static boolean isStandardLoader(ClassLoader cl) {
        String name = cl.getClass().getName();

        return "dalvik.system.PathClassLoader".equals(name)
                || "dalvik.system.DelegateLastClassLoader".equals(name)
                || "java.lang.BootClassLoader".equals(name);
    }

    private static void loaderChain(ClassLoader cl) {
        List<String> chain = new ArrayList<String>();
        int depth = 0;

        for (ClassLoader c = cl; c != null && depth < 8; c = c.getParent(), depth++) {
            chain.add(c.getClass().getName());
        }

        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < chain.size(); i++) {
            if (i > 0) sb.append(" -> ");
            sb.append(chain.get(i));
        }
        add('I', "java.chain", sb.toString());
    }

    private static void threadLoaders(List<ClassLoader> loaders) {
        Map<Thread, StackTraceElement[]> all = Thread.getAllStackTraces();
        int threads = 0;
        int unusual = 0;
        StringBuilder sb = new StringBuilder();

        for (Map.Entry<Thread, StackTraceElement[]> e : all.entrySet()) {
            ClassLoader cl = e.getKey().getContextClassLoader();

            threads++;
            if (cl == null) continue;
            addLoader(loaders, cl);
            if (isStandardLoader(cl)) continue;

            unusual++;
            if (sb.length() < 200) {
                if (sb.length() > 0) sb.append(", ");
                sb.append(e.getKey().getName()).append('=').append(cl.getClass().getName());
            }
        }

        if (unusual > 0) {
            add('S', "java.threadloaders", unusual + " of " + threads
                    + " thread(s) carry a non-standard loader: " + sb);
        } else {
            add('I', "java.threadloaders",
                    threads + " thread(s), every context loader is a standard one");
        }
    }

    private static void appCallbacks(Application app, List<ClassLoader> loaders) {
        if (app == null) {
            add('I', "java.apphooks", "no application instance available");
            return;
        }

        String[] fields = { "mActivityLifecycleCallbacks", "mComponentCallbacks" };
        int total = 0;
        int foreign = 0;
        StringBuilder sb = new StringBuilder();

        for (String name : fields) {
            Object value;

            try {
                Field f = Application.class.getDeclaredField(name);
                f.setAccessible(true);
                value = f.get(app);
            } catch (Throwable t) {
                continue;
            }
            if (!(value instanceof List)) continue;

            for (Object cb : (List<?>) value) {
                ClassLoader cl;

                if (cb == null) continue;
                total++;
                cl = cb.getClass().getClassLoader();
                addLoader(loaders, cl);
                if (cl == JavaProbes.class.getClassLoader()) continue;

                foreign++;
                if (sb.length() < 200) {
                    if (sb.length() > 0) sb.append(", ");
                    sb.append(cb.getClass().getName());
                }
            }
        }

        if (foreign > 0) {
            add('S', "java.apphooks", foreign + " of " + total
                    + " application callback(s) come from a foreign class loader: " + sb);
        } else {
            add('I', "java.apphooks", total + " application callback(s), all from the app loader");
        }
    }

    private static Object pathListOf(ClassLoader cl) {
        try {
            Field f = BaseDexClassLoader.class.getDeclaredField("pathList");
            f.setAccessible(true);
            return f.get(cl);
        } catch (Throwable t) {
            return null;
        }
    }

    private static Object[] dexElementsOf(Object pathList) {
        if (pathList == null) return null;

        try {
            Field f = pathList.getClass().getDeclaredField("dexElements");
            f.setAccessible(true);
            Object v = f.get(pathList);
            return v instanceof Object[] ? (Object[]) v : null;
        } catch (Throwable t) {
            return null;
        }
    }

    private static DexFile dexFileOf(Object element) {
        try {
            Field f = element.getClass().getDeclaredField("dexFile");
            f.setAccessible(true);
            Object v = f.get(element);
            return v instanceof DexFile ? (DexFile) v : null;
        } catch (Throwable t) {
            return null;
        }
    }

    private static String dexNameOf(Object element) {
        DexFile df = dexFileOf(element);

        if (df == null) return "?";

        try {
            String n = df.getName();
            return n == null ? "in-memory" : n;
        } catch (Throwable t) {
            return "?";
        }
    }

    private static List<String> classesOf(Object element) {
        List<String> out = new ArrayList<String>();
        DexFile df = dexFileOf(element);

        if (df == null) return out;

        try {
            Enumeration<String> e = df.entries();

            while (e != null && e.hasMoreElements() && out.size() < 6) out.add(e.nextElement());
        } catch (Throwable ignored) {
        }

        return out;
    }

    private static int dexElementScan(ClassLoader cl, StringBuilder detail) {
        Object[] elements;
        int inMemory = 0;
        StringBuilder classes = new StringBuilder();

        if (!(cl instanceof BaseDexClassLoader)) return 0;

        elements = dexElementsOf(pathListOf(cl));
        if (elements == null) return 0;

        for (Object e : elements) {
            List<String> cs;

            if (!"in-memory".equals(dexNameOf(e))) continue;
            inMemory++;

            cs = classesOf(e);
            if (cs.isEmpty()) continue;
            classes.append(" [");
            for (int i = 0; i < cs.size(); i++) {
                if (i > 0) classes.append(", ");
                classes.append(cs.get(i));
            }
            classes.append(']');
        }

        if (inMemory == 0) return 0;
        if (detail != null) {
            if (detail.length() > 0) detail.append("; ");
            detail.append(cl.getClass().getName()).append(": ").append(inMemory)
                    .append(" of ").append(elements.length)
                    .append(" dex element(s) without a backing file").append(classes);
        }
        return inMemory;
    }

    /*
     * The payload loader lives only as long as the injector thread, so the dex
     * elements are turned into text the moment the loader is seen. A report
     * taken seconds later still carries the evidence that way.
     */
    private static void captureFrom(ClassLoader cl) {
        StringBuilder detail = new StringBuilder();
        boolean payload = false;

        if (cl == null) return;

        for (String name : PAYLOAD) {
            if (!resolves(name, cl)) continue;
            payload = true;
            g_earlyPayload.add(name + "@" + cl.getClass().getSimpleName());
        }

        if (!payload && isStandardLoader(cl)) return;

        addLoader(g_extraLoaders, cl);

        if (g_earlyDex != null) return;
        if (dexElementScan(cl, detail) == 0) return;

        g_earlyDex = detail + " (seen "
                + (System.currentTimeMillis() - g_startedAt)
                + " ms after the watcher started)";
    }

    private static void dexInventory(List<ClassLoader> loaders) {
        int swept = 0;
        int unnamed = 0;
        StringBuilder detail = new StringBuilder();

        for (ClassLoader cl : loaders) {
            if (!(cl instanceof BaseDexClassLoader)) continue;
            swept++;
            unnamed += dexElementScan(cl, detail);
        }

        if (unnamed > 0) {
            add('D', "java.memdex", detail.toString());
            return;
        }

        if (g_earlyDex != null) {
            add('D', "java.memdex", g_earlyDex);
            return;
        }

        add('I', "java.dex", swept
                + " class loader(s) swept, every dex element is backed by a file");
    }

    private static void payloadClasses(List<ClassLoader> loaders) {
        List<String> found = new ArrayList<String>();

        synchronized (g_earlyPayload) {
            found.addAll(g_earlyPayload);
        }

        for (String name : PAYLOAD) {
            boolean known = false;

            for (int i = 0; i < found.size() && !known; i++) {
                known = found.get(i).startsWith(name + "@");
            }
            if (known) continue;

            for (ClassLoader cl : loaders) {
                if (!resolves(name, cl)) continue;
                found.add(name + "@" + cl.getClass().getSimpleName());
                break;
            }
        }

        if (found.isEmpty()) {
            add('I', "java.payload", "no known injector class resolves in a reachable loader");
            return;
        }

        add('D', "java.payload",
                found.size() + " injector class(es) resolve in a reachable loader: " + join(found));
    }

    /*
     * A payload loader the app cannot reach still leaves its classes live in
     * the heap. The dump records every loaded class name, so any name the app
     * loader cannot resolve is code this process obtained from somewhere else.
     */
    private static void lsposedFramework(ClassLoader mine) {
        List<String> resolved = new ArrayList<String>();
        int i;

        for (i = 0; i < XPOSED_CLASSES.length; i++) {
            if (resolves(XPOSED_CLASSES[i], mine)) resolved.add(XPOSED_CLASSES[i]);
        }
        for (i = 0; i < LIBXPOSED_CLASSES.length; i++) {
            if (resolves(LIBXPOSED_CLASSES[i], mine)) resolved.add(LIBXPOSED_CLASSES[i]);
        }

        if (resolved.isEmpty()) {
            add('I', "lsposed.classes", (XPOSED_CLASSES.length + LIBXPOSED_CLASSES.length)
                    + " framework class name(s) tested, none resolves through the app loader");
        } else {
            add('S', "lsposed.classes", resolved.size()
                    + " framework class(es) resolve through the app loader: " + join(resolved));
        }

        bridgeFields(mine);
        loaderShape(mine);
        defaultHandler();
        stackMarkers();
    }

    private static void bridgeFields(ClassLoader mine) {
        Class<?> bridge;
        String[] names = { "disableHooks", "sHookedMethodCallbacks" };
        StringBuilder sb = new StringBuilder();
        int i;

        try {
            bridge = Class.forName(XPOSED_CLASSES[0], false, mine);
        } catch (Throwable t) {
            add('I', "lsposed.bridge", XPOSED_CLASSES[0] + " does not resolve through the app loader");
            return;
        }

        for (i = 0; i < names.length; i++) {
            try {
                Field field = bridge.getDeclaredField(names[i]);

                field.setAccessible(true);
                if (sb.length() > 0) sb.append(", ");
                sb.append(field.getName()).append(':').append(field.getType().getSimpleName());
            } catch (Throwable ignored) {
            }
        }

        if (sb.length() > 0) {
            add('S', "lsposed.bridge", "the framework bridge exposes " + sb);
        } else {
            add('I', "lsposed.bridge", "the bridge resolves without its hook bookkeeping fields");
        }
    }

    private static void loaderShape(ClassLoader mine) {
        ClassLoader c;
        int depth = 0;
        StringBuilder marked = new StringBuilder();

        for (c = mine; c != null && depth < 32; c = c.getParent()) {
            String cn = c.getClass().getName();

            depth++;
            if (hasMarker(cn)) {
                if (marked.length() > 0) marked.append(", ");
                marked.append(cn);
            }
        }

        if (marked.length() > 0) {
            add('S', "lsposed.chain", "the app loader chain carries " + marked);
        } else if (depth > 5) {
            add('W', "lsposed.chain", "the app loader chain is " + depth
                    + " deep, every link is a platform loader class");
        } else {
            add('I', "lsposed.chain", "the app loader chain is " + depth + " deep");
        }
    }

    private static void defaultHandler() {
        Thread.UncaughtExceptionHandler handler = Thread.getDefaultUncaughtExceptionHandler();
        String cn;

        if (handler == null) {
            add('I', "lsposed.handler", "no default uncaught exception handler is installed");
            return;
        }

        cn = handler.getClass().getName();
        if (hasMarker(cn)) {
            add('S', "lsposed.handler", "the default uncaught exception handler is " + cn);
        } else {
            add('I', "lsposed.handler", "the default uncaught exception handler is " + cn);
        }
    }

    private static void stackMarkers() {
        StringBuilder hits = new StringBuilder();
        int frames = 0;

        for (Map.Entry<Thread, StackTraceElement[]> e
                : Thread.getAllStackTraces().entrySet()) {
            for (StackTraceElement frame : e.getValue()) {
                String cn = frame.getClassName();
                String mn = frame.getMethodName();

                frames++;
                if (!hasMarker(cn) && !hasMarker(mn)) continue;
                if (hits.length() > 120) continue;
                if (hits.length() > 0) hits.append(", ");
                hits.append(cn).append('.').append(mn).append('@').append(e.getKey().getName());
            }
        }

        if (hits.length() > 0) {
            add('S', "lsposed.stack", "framework frames are live: " + hits);
        } else {
            add('I', "lsposed.stack", frames
                    + " frame(s) sampled across all threads, none names the hook framework");
        }
    }

    private static boolean hasMarker(String text) {
        if (text == null) return false;
        for (int i = 0; i < FRAMEWORK_MARKERS.length; i++) {
            if (text.contains(FRAMEWORK_MARKERS[i])) return true;
        }
        return false;
    }

    /*
     * The platform preloads OEM jars that never enter the app loader chain, so
     * their classes stay live in the heap while Class.forName against the app
     * loader fails. Names under these packages are counted, not scored.
     */
    private static boolean preloaded(String cn) {
        for (int i = 0; i < PRELOADED_PACKAGES.length; i++) {
            if (cn.startsWith(PRELOADED_PACKAGES[i])) return true;
        }
        return false;
    }

    private static void heapClasses(Application app) {

        ClassLoader mine = JavaProbes.class.getClassLoader();
        Set<String> names = new HashSet<String>();
        List<String> unresolved = new ArrayList<String>();
        List<String> preloadedNames = new ArrayList<String>();
        int preloadedCount = 0;
        File dir;
        File dump;
        long started;
        long size;

        if (app == null) {
            add('I', "java.heap", "no application instance available");
            return;
        }

        dir = app.getCacheDir();
        if (dir == null) {
            add('I', "java.heap", "no cache directory");
            return;
        }

        dump = new File(dir, "rzdet.hprof");
        started = System.currentTimeMillis();

        try {
            Debug.dumpHprofData(dump.getAbsolutePath());
        } catch (Throwable t) {
            dump.delete();
            add('I', "java.heap", "heap dump refused: " + t);
            return;
        }

        size = dump.length();

        try {
            readClassNames(dump, names);
        } catch (Throwable t) {
            dump.delete();
            add('I', "java.heap", "heap dump unreadable: " + t);
            return;
        }

        dump.delete();

        for (String name : names) {
            String base = elementName(name);

            if (isPrimitive(base)) continue;
            if (isProxyName(base)) continue;
            if (resolves(base, mine)) continue;
            if (preloaded(base)) {
                preloadedCount++;
                if (preloadedNames.size() < 6) preloadedNames.add(name);
                continue;
            }
            unresolved.add(name);
        }

        if (unresolved.isEmpty()) {
            if (preloadedCount == 0) {
                add('I', "java.heap", names.size() + " live class name(s) in a "
                        + (size / 1024L) + " KiB dump, every one resolves through the app loader ("
                        + (System.currentTimeMillis() - started) + " ms)");
            } else {
                add('I', "java.heap", names.size() + " live class name(s) in a "
                        + (size / 1024L) + " KiB dump, " + (names.size() - preloadedCount)
                        + " resolve through the app loader and " + preloadedCount
                        + " come from jars the platform preloads outside it ("
                        + join(preloadedNames) + "; "
                        + (System.currentTimeMillis() - started) + " ms)");
            }
            return;
        }

        add('D', "java.heap", unresolved.size() + " of " + names.size()
                + " live class name(s) resolve through no reachable loader: "
                + join(unresolved));
    }

    private static int readHeader(DataInputStream in, PushbackInputStream pin) throws IOException {
        byte[] tail = new byte[20];
        int c;
        int guard = 0;
        int idSize = -1;
        int pos = -1;
        int off;

        while ((c = in.read()) >= 0x20 && guard++ < 64) {
        }
        if (c < 0) throw new IOException("header truncated");

        in.readFully(tail);
        for (off = 0; off <= 4; off++) {
            int value = ((tail[off] & 0xff) << 24) | ((tail[off + 1] & 0xff) << 16)
                    | ((tail[off + 2] & 0xff) << 8) | (tail[off + 3] & 0xff);

            if (value == 4 || value == 8) {
                idSize = value;
                pos = off;
                break;
            }
        }
        if (idSize < 0) throw new IOException("id size not found");
        if (20 - (pos + 12) > 0) pin.unread(tail, pos + 12, 20 - (pos + 12));
        return idSize;
    }

    private static void readClassNames(File file, Set<String> out) throws IOException {
        PushbackInputStream pin = new PushbackInputStream(
                new BufferedInputStream(new FileInputStream(file), 1 << 20), 32);
        DataInputStream in = new DataInputStream(pin);
        Map<Long, String> strings = new HashMap<Long, String>();
        List<Long> owners = new ArrayList<Long>();
        int idSize;

        try {
            idSize = readHeader(in, pin);

            for (;;) {
                int tag;
                long length;

                try {
                    tag = in.readUnsignedByte();
                } catch (EOFException end) {
                    break;
                }

                in.readInt();
                length = in.readInt() & 0xffffffffL;

                if (tag == 0x01 && length > idSize && length < 4096L) {
                    byte[] body = new byte[(int) length];
                    String text;

                    in.readFully(body);
                    text = new String(body, idSize, body.length - idSize, "UTF-8");
                    if (text.length() < 200 && text.indexOf('.') > 0 && text.indexOf(' ') < 0) {
                        strings.put(idOf(body, 0, idSize), text);
                    }
                } else if (tag == 0x02 && length >= idSize * 2 + 8) {
                    byte[] body = new byte[(int) length];

                    in.readFully(body);
                    owners.add(idOf(body, 8 + idSize, idSize));
                } else if (length > 0) {
                    skipBytes(in, length);
                }
            }
        } finally {
            try {
                in.close();
            } catch (Throwable ignored) {
            }
        }

        for (Long nameId : owners) {
            String name = strings.get(nameId);

            if (name != null) out.add(name);
        }
    }

    private static String elementName(String name) {
        String result = name;

        while (result.endsWith("[]")) result = result.substring(0, result.length() - 2);
        return result;
    }

    private static boolean isPrimitive(String name) {
        return "int".equals(name) || "long".equals(name) || "short".equals(name)
                || "byte".equals(name) || "char".equals(name) || "float".equals(name)
                || "double".equals(name) || "boolean".equals(name) || "void".equals(name);
    }

    /*
     * Proxy.newProxyInstance defines $ProxyN classes that no loader resolves by
     * name, so they are excluded or every proxy-using app trips the probe.
     */
    private static boolean isProxyName(String name) {
        int dollar = name.lastIndexOf('$');

        if (dollar < 0 || !name.startsWith("$Proxy", dollar)) return false;
        if (name.length() <= dollar + 6) return false;
        for (int i = dollar + 6; i < name.length(); i++) {
            if (name.charAt(i) < '0' || name.charAt(i) > '9') return false;
        }
        return true;
    }

    private static long idOf(byte[] buf, int off, int idSize) {
        long value = 0;

        for (int i = 0; i < idSize && off + i < buf.length; i++) {
            value = (value << 8) | (buf[off + i] & 0xffL);
        }
        return value;
    }

    private static void skipBytes(DataInputStream in, long length) throws IOException {
        while (length > 0) {
            long moved = in.skip(length);

            if (moved <= 0) {
                if (in.read() < 0) return;
                length--;
            } else {
                length -= moved;
            }
        }
    }
}

