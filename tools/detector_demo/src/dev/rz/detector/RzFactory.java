package dev.rz.detector;

import android.app.AppComponentFactory;
import android.content.pm.ApplicationInfo;
import android.os.Process;
import android.system.Os;
import android.system.OsConstants;
import java.io.FileDescriptor;

/*
 * The earliest point an app can run code: the class loader exists but the
 * application object, the content providers and the first native library do
 * not. Counting the birth here leaves out everything this app loads for
 * itself, so the cycles another process spent inside this one after the fork
 * carry a far larger share of the figure than they do at JNI_OnLoad.
 */
public class RzFactory extends AppComponentFactory {
    private static volatile String early = "";

    @Override
    public ClassLoader instantiateClassLoader(ClassLoader cl, ApplicationInfo info) {
        if (early.length() == 0) early = snapshot();
        return cl;
    }

    static String early() {
        return early;
    }

    private static String snapshot() {
        StringBuilder sb = new StringBuilder(4096);
        int tid = Process.myTid();

        read(sb, "sched", "/proc/self/task/" + tid + "/schedstat");
        read(sb, "stat", "/proc/self/task/" + tid + "/stat");
        read(sb, "status", "/proc/self/status");
        return sb.toString();
    }

    private static void read(StringBuilder sb, String tag, String path) {
        byte[] buf = new byte[4096];
        FileDescriptor fd = null;
        int n;

        sb.append(tag).append('=');
        try {
            fd = Os.open(path, OsConstants.O_RDONLY, 0);
            n = Os.read(fd, buf, 0, buf.length);
            if (n > 0) sb.append(new String(buf, 0, n, "UTF-8"));
        } catch (Throwable t) {
            sb.append('!').append(t.getClass().getSimpleName());
        } finally {
            if (fd != null) {
                try {
                    Os.close(fd);
                } catch (Throwable ignored) {
                }
            }
        }
        sb.append('\n');
    }
}

