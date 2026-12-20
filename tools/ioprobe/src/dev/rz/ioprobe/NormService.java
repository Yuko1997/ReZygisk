package dev.rz.ioprobe;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

public class NormService extends Service {
    static {
        System.loadLibrary("ioprobe");
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
