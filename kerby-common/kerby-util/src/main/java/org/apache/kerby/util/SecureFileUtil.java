/**
 *  Licensed to the Apache Software Foundation (ASF) under one
 *  or more contributor license agreements.  See the NOTICE file
 *  distributed with this work for additional information
 *  regarding copyright ownership.  The ASF licenses this file
 *  to you under the Apache License, Version 2.0 (the
 *  "License"); you may not use this file except in compliance
 *  with the License.  You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing,
 *  software distributed under the License is distributed on an
 *  "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 *  KIND, either express or implied.  See the License for the
 *  specific language governing permissions and limitations
 *  under the License.
 *
 */
package org.apache.kerby.util;

import java.io.File;
import java.io.IOException;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;

/**
 * Helpers for files that hold credentials and may live in a directory shared with
 * other local users, such as /tmp.
 */
public final class SecureFileUtil {
    private static final String TEMP_PREFIX = ".kerby";

    private SecureFileUtil() { }

    /**
     * Replace the content of a file, leaving it readable and writable by the current user only.
     * <p>
     * The content is written to a newly created file, which is then renamed over the target. An
     * existing file or symbolic link at the target is therefore replaced, never written to or
     * followed, so whoever put it there can't get at the new content. If the target can't be
     * replaced then it is left as it was.
     *
     * @param file The file to write
     * @param content The new content
     * @throws IOException If the file can't be replaced
     */
    public static void writeOwnerOnly(File file, byte[] content) throws IOException {
        Path target = file.toPath().toAbsolutePath();
        // Don't rename over a device or a directory
        if (Files.exists(target) && !Files.isRegularFile(target)) {
            throw new IOException("Not a regular file: " + target);
        }

        Path temp = createOwnerOnlyTempFile(target.getParent());
        try {
            Files.write(temp, content);
            Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    /**
     * Check that a file belongs to the current user, as does the symbolic link if it is one.
     * This does nothing if the file system has no POSIX file ownership.
     *
     * @param file The file to check
     * @throws IOException If the file belongs to another user, or its owner can't be determined
     */
    public static void checkOwnedByCurrentUser(File file) throws IOException {
        Path path = file.toPath().toAbsolutePath();
        if (!isPosix(path.getParent())) {
            return;
        }

        // Java has no API for the effective user, but a new file belongs to it
        Path probe = createOwnerOnlyTempFile(path.getParent());
        UserPrincipal currentUser;
        try {
            currentUser = Files.getOwner(probe);
        } finally {
            Files.deleteIfExists(probe);
        }

        if (!currentUser.equals(Files.getOwner(path, LinkOption.NOFOLLOW_LINKS))
                || !currentUser.equals(Files.getOwner(path))) {
            throw new IOException("File is not owned by the current user: " + path);
        }
    }

    private static Path createOwnerOnlyTempFile(Path dir) throws IOException {
        if (isPosix(dir)) {
            return Files.createTempFile(dir, TEMP_PREFIX, null,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        }
        return Files.createTempFile(dir, TEMP_PREFIX, null);
    }

    private static boolean isPosix(Path dir) throws IOException {
        FileStore store = Files.getFileStore(dir);
        return store.supportsFileAttributeView("posix");
    }
}
