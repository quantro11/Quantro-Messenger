package com.quantro.messenger;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileNotFoundException;
import java.util.regex.Pattern;

/**
 * Hardened read-only ContentProvider that exposes only verified .apk files
 * stored inside the app's private cache/updates/ directory to Android's PackageInstaller.
 */
public final class ApkContentProvider extends ContentProvider {
    public static final String AUTHORITY = "com.quantro.messenger.apkprovider";
    private static final String MIME_APK = "application/vnd.android.package-archive";
    private static final Pattern SAFE_NAME = Pattern.compile("^[a-zA-Z0-9._-]+\\.apk$");

    @Override
    public boolean onCreate() {
        return true;
    }

    private File resolveSafeApk(Uri uri) throws FileNotFoundException {
        if (getContext() == null || uri == null) {
            throw new FileNotFoundException("Invalid context or URI");
        }
        String fileName = uri.getLastPathSegment();
        if (fileName == null || !SAFE_NAME.matcher(fileName).matches()) {
            throw new FileNotFoundException("Unsafe APK filename");
        }
        File updatesDir = new File(getContext().getCacheDir(), "updates");
        File target = new File(updatesDir, fileName);
        try {
            String canonicalDir = updatesDir.getCanonicalPath();
            String canonicalTarget = target.getCanonicalPath();
            if (!canonicalTarget.startsWith(canonicalDir + File.separator)) {
                throw new FileNotFoundException("Path traversal blocked");
            }
        } catch (Exception e) {
            throw new FileNotFoundException("Canonical path validation failed");
        }
        if (!target.exists() || !target.isFile()) {
            throw new FileNotFoundException("APK not found");
        }
        return target;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        File file = resolveSafeApk(uri);
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override
    public String getType(Uri uri) {
        return MIME_APK;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        try {
            File file = resolveSafeApk(uri);
            String[] cols = (projection != null && projection.length > 0)
                    ? projection
                    : new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE};
            MatrixCursor cursor = new MatrixCursor(cols, 1);
            Object[] row = new Object[cols.length];
            for (int i = 0; i < cols.length; i++) {
                if (OpenableColumns.DISPLAY_NAME.equals(cols[i])) {
                    row[i] = file.getName();
                } else if (OpenableColumns.SIZE.equals(cols[i])) {
                    row[i] = file.length();
                }
            }
            cursor.addRow(row);
            return cursor;
        } catch (Exception e) {
            return null;
        }
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException("Read-only provider");
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("Read-only provider");
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("Read-only provider");
    }
}
