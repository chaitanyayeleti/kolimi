package dev.kolimi.android.glue;

import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import android.util.Log;

/** Schedules the A0 JobScheduler smoke job with AOSP framework APIs only. */
public final class SyncScheduler {
    public static final int JOB_ID = 1001;

    private SyncScheduler() {}

    public static boolean schedule(Context context) {
        JobScheduler scheduler =
                (JobScheduler) context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (scheduler == null) {
            Log.i("KolimiProbe", "SyncScheduler: no JobScheduler service");
            return false;
        }
        ComponentName component = new ComponentName(context, SyncJobService.class);
        JobInfo job =
                new JobInfo.Builder(JOB_ID, component)
                        .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                        // Long enough that the smoke test force-runs it explicitly.
                        .setMinimumLatency(60_000)
                        .setOverrideDeadline(120_000)
                        .setPersisted(false)
                        .build();
        boolean ok = scheduler.schedule(job) == JobScheduler.RESULT_SUCCESS;
        Log.i("KolimiProbe", "SyncScheduler.schedule -> " + ok);
        return ok;
    }

    public static boolean cancel(Context context) {
        JobScheduler scheduler =
                (JobScheduler) context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (scheduler == null) {
            return false;
        }
        scheduler.cancel(JOB_ID);
        return true;
    }
}
