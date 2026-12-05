package com.it_nomads.fluttersecurestorage;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import android.content.SharedPreferences;

import java.io.IOException;
import java.util.Set;

import org.junit.Test;

public class DurablePrefsTest {
    /** An editor whose commit returns a fixed result. */
    private static final class FakeEditor implements SharedPreferences.Editor {
        final boolean commitResult;
        int commits;
        int applies;

        FakeEditor(boolean commitResult) {
            this.commitResult = commitResult;
        }

        @Override public SharedPreferences.Editor putString(String key, String value) { return this; }
        @Override public SharedPreferences.Editor putStringSet(String key, Set<String> values) { return this; }
        @Override public SharedPreferences.Editor putInt(String key, int value) { return this; }
        @Override public SharedPreferences.Editor putLong(String key, long value) { return this; }
        @Override public SharedPreferences.Editor putFloat(String key, float value) { return this; }
        @Override public SharedPreferences.Editor putBoolean(String key, boolean value) { return this; }
        @Override public SharedPreferences.Editor remove(String key) { return this; }
        @Override public SharedPreferences.Editor clear() { return this; }

        @Override
        public boolean commit() {
            commits++;
            return commitResult;
        }

        @Override
        public void apply() {
            applies++;
        }
    }

    @Test
    public void commitWritesSynchronously() throws IOException {
        FakeEditor editor = new FakeEditor(true);
        DurablePrefs.commit(editor, "write");
        assertEquals(1, editor.commits);
        assertEquals(0, editor.applies);
    }

    @Test
    public void failedCommitIsAnError() {
        FakeEditor editor = new FakeEditor(false);
        IOException error = assertThrows(IOException.class, () -> DurablePrefs.commit(editor, "delete"));
        assertTrue(error.getMessage().contains("delete"));
    }
}
