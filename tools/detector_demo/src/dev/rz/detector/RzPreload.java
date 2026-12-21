package dev.rz.detector;

import android.app.ZygotePreload;
import android.content.pm.ApplicationInfo;
import android.util.Log;

/*
 * Runs inside the app zygote, the process the system forks for this package
 * before it hands a child to a component that asked to be isolated. None of the
 * app's own activity code has run at this point, so every page this process
 * faulted and every wait it entered belong to whoever touched it between the
 * fork and this line.
 */
public class RzPreload implements ZygotePreload {
    @Override
    public void doPreload(ApplicationInfo info) {
        Log.i("RZDET", "preload enter threads=" + threadNames());

        try {
            System.loadLibrary("rzdetector");
        } catch (Throwable t) {
            Log.w("RZDET", "preload library failed: " + t);
            return;
        }

        Log.i("RZDET", "preload loaded threads=" + threadNames());

        try {
            String report = MainActivity.nativeRun(null, null, 0, null,
                    RzFactory.early());

            Log.i("RZDET", "preload report chars="
                    + (report == null ? -1 : report.length()));
        } catch (Throwable t) {
            Log.w("RZDET", "preload run failed: " + t);
        }

        Log.i("RZDET", "preload exit threads=" + threadNames());
    }

    private static String threadNames() {
        StringBuilder sb = new StringBuilder();
        Thread[] all = new Thread[Thread.activeCount() + 16];
        int n = Thread.enumerate(all);

        for (int i = 0; i < n; i++) {
            if (i > 0) sb.append(',');
            sb.append(all[i].getName());
        }
        return sb.toString();
    }
}
