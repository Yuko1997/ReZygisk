package dev.rz.detector;

import android.animation.Animator;
import android.animation.AnimatorListenerAdapter;
import android.animation.ValueAnimator;
import android.app.Activity;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Parcel;
import android.os.Looper;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class MainActivity extends Activity {
    static {
        System.loadLibrary("rzdetector");
        /*
         * The app zygote has to stay single threaded until the system forks a
         * child from it, and the runtime refuses that fork outright once a
         * second thread exists. This class is loaded there by the preload hook,
         * so the watcher only starts outside a zygote role.
         */
        if (!nativeIsZygoteRole()) JavaProbes.startWatch();
    }

    private static final int BG = 0xFF0E1116;
    private static final int FG = 0xFFE6E9EF;
    private static final int DIM = 0xFF8A93A5;
    private static final int BAD = 0xFFFF5C5C;
    private static final int WARN = 0xFFFFB454;
    private static final int GOOD = 0xFF4CD48B;
    private static final int ACCENT = 0xFF5B8DEF;
    private static final long DEEP_DELAY_MS = 3500L;
    private static final long DEEP_ESTIMATE_MS = 4500L;

    private TextView headline;
    private TextView meta;
    private TextView stage;
    private TextView keys;
    private TextView pathView;
    private Button rerun;
    private ProgressBar bar;
    private int quickPoints = -1;
    private int generation;
    private int tickerGen = -1;
    private boolean busy;
    private boolean phaseDeep;
    private long phaseStart;
    private String stageBase = "";
    private String roleReport = "";
    private final List<String> quickHits = new ArrayList<String>();
    private boolean timingPairSeen;

    private final Handler ui = new Handler(Looper.getMainLooper());

    /*
     * The bar is the animation; the stage line only carries elapsed seconds.
     * Deep progress creeps toward 90% at a fixed estimate, so it never claims
     * to know when the heap dump actually finishes.
     */
    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            long elapsed;
            int progress;

            if (!busy || tickerGen != generation) return;

            elapsed = System.currentTimeMillis() - phaseStart;
            stage.setText(stageBase + "  " + tenths(elapsed) + " s");

            if (phaseDeep && elapsed > 400L) {
                progress = 50 + (int) Math.min(40L, 40L * elapsed / DEEP_ESTIMATE_MS);
                bar.setProgress(progress);
            }

            ui.postDelayed(this, 100L);
        }
    };

    static native String nativeRun(String outPath, String javaReport, int stage,
                                   String appZygoteReport, String earlyReport);
    static native boolean nativeIsZygoteRole();
    static native String nativePreloadReport();
    static native int nativeAlpha();
    static native int nativeAlphaProc();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(buildUi());
        scan();
    }

    private View buildUi() {
        ScrollView scroll = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);

        scroll.setBackgroundColor(BG);
        scroll.setFillViewport(true);
        scroll.setFitsSystemWindows(true);

        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(28), dp(20), dp(28));
        scroll.addView(root, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        root.addView(label("Zygisk 检测器", 15, DIM, Typeface.DEFAULT, Typeface.NORMAL));
        headline = label("采集中…", 34, DIM, Typeface.DEFAULT, Typeface.BOLD);
        headline.setPadding(0, dp(6), 0, dp(10));
        root.addView(headline);

        meta = label("", 13, DIM, Typeface.MONOSPACE, Typeface.NORMAL);
        root.addView(meta);

        stage = label("", 12, DIM, Typeface.DEFAULT, Typeface.NORMAL);
        stage.setPadding(0, dp(8), 0, 0);
        root.addView(stage);

        bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        bar.setIndeterminate(true);
        bar.setIndeterminateTintList(ColorStateList.valueOf(ACCENT));
        bar.setProgressTintList(ColorStateList.valueOf(ACCENT));
        bar.setMax(100);
        bar.setVisibility(View.GONE);
        root.addView(bar, barParams());

        keys = label("", 13, FG, Typeface.MONOSPACE, Typeface.NORMAL);
        keys.setTextIsSelectable(true);
        keys.setPadding(0, dp(18), 0, 0);
        root.addView(keys);

        pathView = label("", 11, DIM, Typeface.MONOSPACE, Typeface.NORMAL);
        pathView.setPadding(0, dp(18), 0, dp(16));
        root.addView(pathView);

        rerun = new Button(this);
        rerun.setText("重新检测");
        rerun.setAllCaps(false);
        rerun.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                scan();
            }
        });
        root.addView(rerun, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        return scroll;
    }

    private LinearLayout.LayoutParams barParams() {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(6));

        params.topMargin = dp(10);
        return params;
    }

    private void beginPhase(boolean deep, String text) {
        busy = true;
        phaseDeep = deep;
        phaseStart = System.currentTimeMillis();
        tickerGen = generation;
        stageBase = text;
        stage.setText(text + "  0.0 s");
        bar.setVisibility(View.VISIBLE);
        ui.removeCallbacks(tick);
        ui.post(tick);
    }

    private void finishBusy(int gen, String text) {
        busy = false;
        ui.removeCallbacks(tick);
        stage.setText(text);
        animateBar(bar.getProgress(), 100, 350, gen, true);
    }

    private void animateBar(int from, int to, int durationMs, final int gen, final boolean hide) {
        ValueAnimator anim = ValueAnimator.ofInt(from, to);

        bar.setIndeterminate(false);
        anim.setDuration(durationMs);
        anim.addUpdateListener(new ValueAnimator.AnimatorUpdateListener() {
            @Override
            public void onAnimationUpdate(ValueAnimator value) {
                bar.setProgress((Integer) value.getAnimatedValue());
            }
        });
        anim.addListener(new AnimatorListenerAdapter() {
            @Override
            public void onAnimationEnd(Animator animator) {
                if (!hide || gen != generation) return;
                ui.postDelayed(new Runnable() {
                    @Override
                    public void run() {
                        if (gen != generation || busy) return;
                        bar.setVisibility(View.GONE);
                    }
                }, 400L);
            }
        });
        anim.start();
    }

    private static String tenths(long ms) {
        return (ms / 1000L) + "." + ((ms % 1000L) / 100L);
    }

    private TextView label(String text, int size, int color, Typeface family, int style) {
        TextView view = new TextView(this);

        view.setText(text);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setTypeface(family, style);
        view.setGravity(Gravity.START);
        return view;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private void scan() {
        final int gen = ++generation;

        rerun.setEnabled(false);
        headline.setTextColor(DIM);
        headline.setText("采集中…");
        meta.setText("");
        keys.setText("");
        pathView.setText("");
        quickPoints = -1;
        timingPairSeen = false;
        bar.setProgress(0);
        bar.setIndeterminate(true);
        beginPhase(false, "读取 /proc、mountinfo 与类加载器");

        new Thread(new Runnable() {
            @Override
            public void run() {
                long t0 = System.currentTimeMillis();
                roleReport = collectRoles();
                startAppZygote();
                final String quick = runStage(0, "report-quick.txt");
                long wait;
                final String full;

                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        show(quick, true, gen);
                    }
                });

                wait = DEEP_DELAY_MS - (System.currentTimeMillis() - t0);
                if (wait > 0) {
                    try {
                        Thread.sleep(wait);
                    } catch (InterruptedException ignored) {
                    }
                }

                full = runStage(1, "report.txt");
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        show(full, false, gen);
                    }
                });
            }
        }, "rzdet-main").start();
    }

    private static final long APP_ZYGOTE_WAIT_MS = 12000L;
    private static final int APP_ZYGOTE_CODE_REPORT = 1;

    private volatile IBinder appZygoteBridge;
    private volatile String appZygoteReport;

    private final ServiceConnection appZygote = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            appZygoteBridge = binder;
            Log.i("RZDET", "app zygote service connected");
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            appZygoteBridge = null;
        }
    };

    /*
     * Binding an isolated service of this package makes the system fork an app
     * zygote first, and the preload hook runs there while almost nothing else
     * lives in the process. That zygote cannot write into this package's data
     * directory, because the directory is mounted into this process's namespace
     * and not into the zygote's. The isolated service forked from the same
     * zygote inherits the report with the rest of the address space and hands
     * it over through a binder transaction, which is the one channel the system
     * keeps open between these two processes.
     */
    private void startAppZygote() {
        File out = appZygoteFile();
        String text = "";
        long deadline;
        boolean bound = false;

        try {
            bound = bindService(new Intent(this, IsoService.class), appZygote,
                    Context.BIND_AUTO_CREATE);
        } catch (Throwable t) {
            Log.w("RZDET", "app zygote bind threw: " + t);
        }

        deadline = System.currentTimeMillis() + APP_ZYGOTE_WAIT_MS;
        while (appZygoteBridge == null && System.currentTimeMillis() < deadline) {
            try {
                Thread.sleep(200L);
            } catch (InterruptedException ignored) {
            }
        }

        if (appZygoteBridge != null) {
            Parcel data = Parcel.obtain();
            Parcel reply = Parcel.obtain();

            try {
                appZygoteBridge.transact(APP_ZYGOTE_CODE_REPORT, data, reply, 0);
                text = reply.readString();
            } catch (Throwable t) {
                Log.w("RZDET", "app zygote transaction failed: " + t);
            } finally {
                data.recycle();
                reply.recycle();
            }
        }

        if (text != null && text.length() > 0) writeText(out, text);
        appZygoteReport = text;

        Log.i("RZDET", "app zygote bound=" + bound + " chars="
                + (text == null ? -1 : text.length()) + " file="
                + out.getAbsolutePath() + " length=" + out.length());

        if (bound) {
            try {
                unbindService(appZygote);
            } catch (Throwable ignored) {
            }
        }
    }

    private File appZygoteFile() {
        File dir = getExternalFilesDir(null);

        return new File(dir == null ? getFilesDir() : dir, "appzygote.txt");
    }

    private void writeText(File file, String text) {
        java.io.FileOutputStream stream = null;

        try {
            stream = new java.io.FileOutputStream(file);
            stream.write(text.getBytes("UTF-8"));
        } catch (Throwable t) {
            Log.w("RZDET", "app zygote report not written: " + t);
        } finally {
            if (stream != null) {
                try {
                    stream.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    /*
     * Deep probes dump a 62 MB heap image and sweep several hundred megabytes of
     * anonymous memory, so they run on a second pass. The first pass has to land
     * before the injector thread exits, otherwise the loader evidence is gone.
     */
    private String runStage(int stage, String name) {
        File dir = getExternalFilesDir(null);
        String path = dir == null ? "" : new File(dir, name).getAbsolutePath();
        String javaReport = JavaProbes.run((android.app.Application) getApplication())
                + roleReport;
        String report = nativeRun(path, javaReport, stage, appZygoteReport,
                RzFactory.early());

        Log.i("RZDET", "stage=" + stage + " written to " + path + " chars=" + report.length());
        return report;
    }

    private String collectRoles() {
        RoleSamples.Result result = RoleSamples.collect(this);
        File dir = getExternalFilesDir(null);

        if (dir != null)
            writeText(new File(dir, "delta-samples.txt"), result.raw.toString());
        return RoleSamples.report(result);
    }

    private void show(String report, boolean quick, int gen) {
        String scope = "-";
        String verdict = "CLEAN";
        String stageName = quick ? "quick" : "full";
        int selfPoints = 0;
        int globalPoints = 0;
        int moduleHits = 0;
        int zygiskHits = 0;
        int lsposedHits = 0;
        List<String> hits = new ArrayList<String>();

        if (gen != generation) return;

        for (String line : report.split("\n")) {
            if (line.startsWith("RZDET")) {
                scope = field(line, "scope=");
                stageName = field(line, "stage=");
                moduleHits = intField(line, "module_hits=");
                zygiskHits = intField(line, "zygisk_hits=");
                lsposedHits = intField(line, "lsposed_hits=");
            } else if (line.startsWith("self_score=")) {
                verdict = field(line, "self_verdict=");
                selfPoints = intField(line, "self_score=");
                globalPoints = intField(line, "global_score=");
            } else if (line.startsWith("[DECISIVE]") || line.startsWith("[STRONG]")
                    || line.startsWith("[WEAK]")) {
                hits.add(line);
            }
        }

        if (quick) quickPoints = selfPoints;
        if (quick) {
            quickHits.clear();
            quickHits.addAll(hits);
        }
        if (hasStrong(hits, "timing.projection") && hasStrong(hits, "timing.birth"))
            timingPairSeen = true;
        List<String> startupOnly = new ArrayList<String>();
        if (!quick && !quickHits.isEmpty()) {
            Set<String> deep = new HashSet<String>();

            for (String line : hits) deep.add(hitProbe(line));
            for (String line : quickHits)
                if (!deep.contains(hitProbe(line))) startupOnly.add(line);
        }
        int bestPoints = Math.max(selfPoints, quickPoints);

        if ("HIGH_RISK".equals(verdict) || timingPairSeen || bestPoints >= 100) {
            headline.setTextColor(BAD);
            headline.setText("检测到注入");
        } else if ("NYA_LOADER_TRACE".equals(scope) || "NYA_ENVIRONMENT".equals(scope)) {
            headline.setTextColor(WARN);
            headline.setText("NYA_LOADER_TRACE".equals(scope)
                    ? "发现 NyaZygisk 加载痕迹" : "发现 NyaZygisk 环境");
        } else if ("SUSPICIOUS".equals(verdict) || bestPoints >= 40 || globalPoints >= 40) {
            headline.setTextColor(WARN);
            headline.setText("可疑迹象");
        } else if ("HINTS_ONLY".equals(verdict) || bestPoints >= 10 || globalPoints >= 10) {
            headline.setTextColor(WARN);
            headline.setText("存在线索");
        } else if (quick) {
            headline.setTextColor(DIM);
            headline.setText("初步未发现");
        } else {
            headline.setTextColor(GOOD);
            headline.setText("未检测到注入");
        }

        meta.setText("stage=" + stageName + " · scope=" + scope
                + " · self " + selfPoints + " · global " + globalPoints
                + (!quick && quickPoints >= 0 ? " · 启动 " + quickPoints : "")
                + (timingPairSeen ? " · 时序双判据" : "")
                + "\nmodule " + moduleHits + " · zygisk " + zygiskHits
                + " · lsposed " + lsposedHits);

        if (quick) {
            animateBar(0, 50, 300, gen, false);
            beginPhase(true, "深度检测：堆转储与匿名内存扫描");
        } else if (quickPoints >= 0) {
            finishBusy(gen, "深度检测完成；启动阶段 " + quickPoints + " 分"
                    + (startupOnly.isEmpty() ? "，判据在深度阶段仍可见"
                       : "，" + startupOnly.size() + " 条启动期判据已单列"));
        } else {
            finishBusy(gen, "深度检测完成");
        }

        if (hits.isEmpty() && startupOnly.isEmpty()) {
            keys.setTextColor(DIM);
            keys.setText(quick ? "快速阶段暂无强判据。"
                    : "没有强判据，详细观测见报告。");
        } else {
            StringBuilder sb = new StringBuilder();
            int shownStart = 0;
            int shownDeep = 0;

            keys.setTextColor(FG);
            if (!quick && !quickHits.isEmpty()) {
                int named = Math.min(quickHits.size(), 5);

                sb.append("启动阶段 ").append(quickPoints).append(" 分：");
                for (int i = 0; i < named; i++) {
                    if (i > 0) sb.append("、");
                    sb.append(hitName(quickHits.get(i)));
                }
                if (quickHits.size() > named)
                    sb.append(" 等 ").append(quickHits.size()).append(" 条");
                if (!startupOnly.isEmpty()) {
                    sb.append("\n\n启动期独有");
                    for (; shownStart < startupOnly.size() && shownStart < 4; shownStart++)
                        sb.append("\n\n").append(startupOnly.get(shownStart));
                    if (startupOnly.size() > shownStart)
                        sb.append("\n\n…另 ").append(startupOnly.size() - shownStart)
                          .append(" 条见报告");
                }
                if (!hits.isEmpty()) sb.append("\n\n深度阶段");
            }
            for (; shownDeep < hits.size() && shownDeep < 6; shownDeep++) {
                if (sb.length() > 0) sb.append("\n\n");
                sb.append(hits.get(shownDeep));
            }
            if (hits.size() > shownDeep)
                sb.append("\n\n…另 ").append(hits.size() - shownDeep)
                  .append(" 条见报告");
            keys.setText(sb);
        }

        pathView.setText("报告 report-quick.txt、report.txt 与 java-early.txt 位于应用外部私有目录");
        rerun.setEnabled(true);
    }

    private static int intField(String line, String key) {
        try {
            return Integer.parseInt(field(line, key));
        } catch (Throwable t) {
            return 0;
        }
    }

    @Override
    protected void onDestroy() {
        busy = false;
        ui.removeCallbacks(tick);
        super.onDestroy();
    }

    private static String field(String line, String key) {
        int at = line.indexOf(key);
        int end;

        if (at < 0) return "-";

        at += key.length();
        end = line.indexOf(' ', at);
        if (end < 0) end = line.length();
        return line.substring(at, end);
    }

    private static String hitProbe(String line) {
        int start = line.indexOf("] ");
        int end;

        if (start < 0) return line;
        end = line.indexOf(':', start + 2);
        return end < 0 ? line.substring(start + 2) : line.substring(start + 2, end);
    }

    private static String hitName(String line) {
        int end = line.indexOf(']');

        return hitProbe(line) + (end > 0 ? "(" + line.substring(1, end) + ")" : "");
    }

    private static boolean hasStrong(List<String> hits, String probe) {
        for (String line : hits) {
            if (!line.startsWith("[STRONG]") && !line.startsWith("[DECISIVE]"))
                continue;
            if (probe.equals(hitProbe(line))) return true;
        }
        return false;
    }
}

