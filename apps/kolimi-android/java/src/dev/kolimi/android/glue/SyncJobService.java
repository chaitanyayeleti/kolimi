package dev.kolimi.android.glue;

import android.app.job.JobParameters;
import android.app.job.JobService;
import android.util.Log;

/** AOSP JobService that calls into the app's Rust code. */
public final class SyncJobService extends JobService {
    @Override
    public boolean onStartJob(JobParameters params) {
        Log.i("KolimiProbe", "SyncJobService.onStartJob");
        nativeOnStart();
        // The native callback is synchronous for the A0 probe, so the job is
        // already complete when onStartJob returns.
        return false;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        Log.i("KolimiProbe", "SyncJobService.onStopJob");
        return true;
    }

    private static native void nativeOnStart();
}
