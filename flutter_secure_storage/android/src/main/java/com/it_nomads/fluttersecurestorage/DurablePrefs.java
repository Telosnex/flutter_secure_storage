package com.it_nomads.fluttersecurestorage;

import android.content.SharedPreferences;

import java.io.IOException;

/**
 * Saves SharedPreferences edits to disk before returning.
 * <p>
 * {@link SharedPreferences.Editor#apply()} changes memory at once and writes the file later on a
 * background thread, so a process kill right after it can lose the edit. A lost wrapped key or IV
 * makes data written with it unreadable, and a lost data write or delete brings back an older
 * value. Storage edits therefore use {@link SharedPreferences.Editor#commit()} and report a failed
 * commit as an error.
 */
public final class DurablePrefs {
    private DurablePrefs() {
    }

    /**
     * Commits {@code editor} and throws if the write to disk failed.
     *
     * @param what names the edit in the error message.
     */
    public static void commit(SharedPreferences.Editor editor, String what) throws IOException {
        if (!editor.commit()) {
            throw new IOException("Could not save " + what + " to SharedPreferences");
        }
    }
}
