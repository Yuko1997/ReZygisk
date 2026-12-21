package dev.rz.detector;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;

/*
 * The isolated service is what makes the system fork an app zygote for this
 * package. The probe ran in that zygote before this class was instantiated, so
 * its report already sits in this address space: the fork that created this
 * process copied the zygote's native memory, and the application cannot read
 * that memory any other way. A raw binder transaction carries it back.
 */
public class IsoService extends Service {
    private static final int CODE_REPORT = 1;

    private final Binder bridge = new Binder() {
        @Override
        protected boolean onTransact(int code, Parcel data, Parcel reply, int flags)
                throws RemoteException {
            if (code == CODE_REPORT) {
                String report = MainActivity.nativePreloadReport();

                reply.writeString(report == null ? "" : report);
                return true;
            }
            return super.onTransact(code, data, reply, flags);
        }
    };

    @Override
    public IBinder onBind(Intent intent) {
        return bridge;
    }
}
