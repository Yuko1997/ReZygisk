package dev.rz.detector;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.IBinder;
import android.os.Parcel;
import android.util.Log;

import java.util.Arrays;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;

/*
 * Three processes leave the same zygote generation under different rules: the
 * plain child runs the loader's per-child decision, the isolated child from the
 * main zygote runs the same decision for an isolated uid, and the child from
 * this package's app zygote leaves before the main zygote hands anything over.
 * The last one is the control that shares the phone, the rom and the install
 * state without sharing the injection path.
 */
final class RoleSamples {
    static final String[] ROLES = {"probe", "iso", "az_iso"};
    private static final Class<?>[] SERVICES = {
            ProbeService.class, IsoSampleService.class, AzSampleService.class,
    };
    private static final int ROUNDS = 3;

    static final class Sample {
        int uid;
        int pid;
        int threadFaults;
        int processFaults;
        int runs;
        int blocks;
    }

    static final class Result {
        final Sample[][] samples = new Sample[ROLES.length][ROUNDS];
        final StringBuilder raw = new StringBuilder();
        String failure;
    }

    static Result collect(Context context) {
        Result result = new Result();
        int serial = 0;

        for (int round = 0; round < ROUNDS; round++) {
            for (int j = 0; j < ROLES.length; j++) {
                int i = (round + j) % ROLES.length;
                String role = ROLES[i];

                try {
                    String text = read(context, SERVICES[i], i != 0,
                            role + serial++);
                    result.samples[i][round] = parse(text);
                    result.raw.append("sample=").append(role).append(" round=")
                            .append(round).append('\n').append(text);
                } catch (Throwable t) {
                    result.failure = role + " 第 " + round + " 轮失败 "
                            + t.getClass().getSimpleName();
                    result.raw.append("failure=").append(role).append(" round=")
                            .append(round).append(' ').append(t).append('\n');
                    return result;
                }
            }
        }
        return result;
    }

    private static String read(Context context, Class<?> service, boolean isolated,
                               String instance) throws Exception {
        try {
            return readOnce(context, service, isolated, instance);
        } catch (IllegalStateException e) {
            Log.w("RZDET", "role sample retry " + service.getSimpleName(), e);
            Thread.sleep(250L);
            return readOnce(context, service, isolated, instance);
        }
    }

    private static String readOnce(Context context, Class<?> service,
                                   boolean isolated, String instance)
            throws Exception {
        ArrayBlockingQueue<IBinder> queue = new ArrayBlockingQueue<>(1);
        ServiceConnection connection = new ServiceConnection() {
            @Override
            public void onServiceConnected(ComponentName name, IBinder binder) {
                queue.offer(binder);
            }

            @Override
            public void onServiceDisconnected(ComponentName name) {
            }

            @Override
            public void onNullBinding(ComponentName name) {
                Log.w("RZDET", "role null binding " + name);
            }
        };
        Intent intent = new Intent(context, service);
        boolean bound = isolated
                ? context.bindIsolatedService(intent, Context.BIND_AUTO_CREATE,
                        instance, context.getMainExecutor(), connection)
                : context.bindService(intent, connection, Context.BIND_AUTO_CREATE);

        if (!bound) throw new IllegalStateException("bind returned false");
        Parcel in = Parcel.obtain();
        Parcel out = Parcel.obtain();
        try {
            IBinder binder = queue.poll(20L, TimeUnit.SECONDS);

            if (binder == null) throw new IllegalStateException("bind timeout");
            if (!binder.transact(IBinder.FIRST_CALL_TRANSACTION, in, out, 0))
                throw new IllegalStateException("no reply");
            String text = out.readString();
            if (text == null || text.isEmpty())
                throw new IllegalStateException("empty sample");
            return text;
        } finally {
            in.recycle();
            out.recycle();
            context.unbindService(connection);
        }
    }

    private static String line(String text, String key) {
        int start = text.startsWith(key) ? 0 : text.indexOf("\n" + key);

        if (start < 0) throw new IllegalArgumentException("missing " + key);
        if (start != 0) start++;
        int end = text.indexOf('\n', start);
        return text.substring(start + key.length(), end < 0 ? text.length() : end);
    }

    private static int field10(String stat) {
        int end = stat.lastIndexOf(')');

        if (end < 0) throw new IllegalArgumentException("bad stat");
        String[] v = stat.substring(end + 1).trim().split("\\s+");
        if (v.length < 8) throw new IllegalArgumentException("short stat");
        return Integer.parseInt(v[7]);
    }

    private static Sample parse(String text) {
        Sample sample = new Sample();
        String origin = line(text, "uid=");
        String sched = line(text, "sched=");
        String voluntary = line(text, "voluntary_ctxt_switches:");
        String[] fields = origin.trim().split("\\s+");

        if (fields.length < 3) throw new IllegalArgumentException("bad origin");
        sample.uid = Integer.parseInt(fields[0].substring("uid=".length()));
        sample.pid = Integer.parseInt(fields[1].substring("pid=".length()));
        sample.threadFaults = field10(line(text, "stat="));
        sample.processFaults = field10(line(text, "proc="));
        String[] s = sched.trim().split("\\s+");
        if (s.length < 3) throw new IllegalArgumentException("bad schedstat");
        sample.runs = Integer.parseInt(s[2]);
        sample.blocks = Integer.parseInt(voluntary.trim());
        return sample;
    }

    static String report(Result result) {
        if (result.failure != null)
            return "I|timing.delta|三进程采样失败 · " + result.failure + "\n";

        int alpha = MainActivity.nativeAlpha();
        int alphaProc = MainActivity.nativeAlphaProc();
        int[][] l = new int[2][ROLES.length];
        int[][] f = new int[2][ROLES.length];
        int[][][] perRound = new int[2][ROLES.length][ROUNDS];
        int[] blocks = new int[ROLES.length];

        for (int i = 0; i < ROLES.length; i++) {
            int[] thread = new int[ROUNDS];
            int[] process = new int[ROUNDS];
            int[] block = new int[ROUNDS];
            int[] runs = new int[ROUNDS];
            int[] lThread = new int[ROUNDS];
            int[] lProcess = new int[ROUNDS];

            for (int round = 0; round < ROUNDS; round++) {
                Sample sample = result.samples[i][round];
                if (sample == null) return "I|timing.delta|三进程采样不完整\n";
                thread[round] = sample.threadFaults;
                process[round] = sample.processFaults;
                block[round] = sample.blocks;
                runs[round] = sample.runs;
                /*
                 * The two counters react to a voluntary block in opposite
                 * directions: the thread line drops as background threads take
                 * the shared faults, the process total keeps them. The slopes
                 * therefore differ in sign, and the pair has to stay together
                 * until after the projection.
                 */
                lThread[round] = thread[round] + alpha * block[round] / 1000;
                lProcess[round] = process[round] + alphaProc * block[round] / 1000;
            }
            for (int round = 0; round < ROUNDS; round++) {
                perRound[0][i][round] = lThread[round];
                perRound[1][i][round] = lProcess[round];
            }
            Arrays.sort(thread);
            Arrays.sort(process);
            Arrays.sort(block);
            Arrays.sort(runs);
            Arrays.sort(lThread);
            Arrays.sort(lProcess);
            f[0][i] = thread[1];
            f[1][i] = process[1];
            blocks[i] = block[1];
            l[0][i] = lThread[1];
            l[1][i] = lProcess[1];
        }

        int[] pairedThread = new int[ROUNDS];
        int[] pairedProcess = new int[ROUNDS];

        for (int round = 0; round < ROUNDS; round++) {
            pairedThread[round] = perRound[0][0][round] - perRound[0][2][round];
            pairedProcess[round] = perRound[1][0][round] - perRound[1][2][round];
        }
        Arrays.sort(pairedThread);
        Arrays.sort(pairedProcess);

        int dt = pairedThread[1];
        int dp = pairedProcess[1];
        int it = l[0][0] - l[0][1];
        int ip = l[1][0] - l[1][1];

        return "I|timing.delta|L=F" + (alpha >= 0 ? "+" : "") + alpha
                + "/1000*B thread, F" + (alphaProc >= 0 ? "+" : "") + alphaProc
                + "/1000*B process, median of " + ROUNDS + " round(s)"
                + ": probe " + l[0][0] + "/" + l[1][0]
                + ", iso " + l[0][1] + "/" + l[1][1]
                + ", az_iso " + l[0][2] + "/" + l[1][2]
                + " (thread/process); probe-az_iso " + dt + "/" + dp
                + ", probe-iso " + it + "/" + ip
                + "; F " + f[0][0] + "/" + f[1][0] + " " + f[0][1] + "/" + f[1][1]
                + " " + f[0][2] + "/" + f[1][2]
                + "; blocks " + blocks[0] + "/" + blocks[1] + "/" + blocks[2] + "\n";
    }
}
