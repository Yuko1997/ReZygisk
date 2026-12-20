package dev.rz.ioprobe;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Bundle;
import android.os.IBinder;

public class MainActivity extends Activity {
    private final ServiceConnection c1 = new ServiceConnection() {
        @Override public void onServiceConnected(ComponentName n, IBinder b) {}
        @Override public void onServiceDisconnected(ComponentName n) {}
    };
    private final ServiceConnection c2 = new ServiceConnection() {
        @Override public void onServiceConnected(ComponentName n, IBinder b) {}
        @Override public void onServiceDisconnected(ComponentName n) {}
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        bindService(new Intent(this, NormService.class), c1, Context.BIND_AUTO_CREATE);
        bindService(new Intent(this, IsoService.class), c2, Context.BIND_AUTO_CREATE);
    }
}
