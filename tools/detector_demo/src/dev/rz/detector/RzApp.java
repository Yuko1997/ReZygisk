package dev.rz.detector;

import android.app.Application;
import android.content.Context;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;

/*
 * Runs before the first activity exists. Payload injection into a target app
 * happens around this point, so the watcher has to be live here to see the
 * injector thread at all.
 */
public class RzApp extends Application {
    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        /*
         * The plain role child exists only to answer one binder call with the
         * snapshot its factory already took, so it stays a shell.
         */
        if ((getPackageName() + ":probe").equals(Application.getProcessName()))
            return;
        System.loadLibrary("rzdetector");
        if (MainActivity.nativeIsZygoteRole()) {
            Log.i("RZDET", "attach: preload role, watchers stay off");
            return;
        }
        JavaProbes.startWatch();
        snapshotEarly();
    }

    private void snapshotEarly() {
        final Application app = this;

        new Thread(new Runnable() {
            @Override
            public void run() {
                File dir;

                try {
                    Thread.sleep(250L);
                } catch (InterruptedException ignored) {
                }

                dir = app.getExternalFilesDir(null);
                if (dir == null) return;
                write(new File(dir, "java-early.txt"), JavaProbes.run(app));
            }
        }, "rzdet-early").start();
    }

    private static void write(File file, String text) {
        FileOutputStream out = null;

        try {
            out = new FileOutputStream(file);
            out.write(text.getBytes("UTF-8"));
        } catch (Throwable t) {
            Log.i("RZDET", "early snapshot not written: " + t);
        } finally {
            if (out != null) {
                try {
                    out.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }
}

