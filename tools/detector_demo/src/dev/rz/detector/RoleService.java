package dev.rz.detector;

import android.app.Application;
import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.Process;
import android.os.RemoteException;

/*
 * Every role answers with the snapshot its own process took at the first java
 * line. The plain role dies on unbind so the next round forks a new child
 * instead of reading the same early string twice.
 */
public class RoleService extends Service {
    @Override
    public IBinder onBind(Intent intent) {
        String text = RzFactory.early();

        return new Binder() {
            @Override
            protected boolean onTransact(int code, Parcel in, Parcel out, int flags)
                    throws RemoteException {
                if (code != FIRST_CALL_TRANSACTION) return super.onTransact(code, in, out, flags);
                out.writeString(text);
                return true;
            }
        };
    }

    @Override
    public boolean onUnbind(Intent intent) {
        if ((getPackageName() + ":probe").equals(Application.getProcessName())) {
            Process.killProcess(Process.myPid());
        }
        return super.onUnbind(intent);
    }
}
