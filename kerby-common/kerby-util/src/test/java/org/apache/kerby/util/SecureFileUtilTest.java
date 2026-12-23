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

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

public class SecureFileUtilTest {
    private static final byte[] SECRET = "secret".getBytes(StandardCharsets.UTF_8);
    private static final byte[] PLANTED = "planted".getBytes(StandardCharsets.UTF_8);

    @TempDir
    private Path dir;
    private Path target;

    @BeforeEach
    public void setUp() throws IOException {
        assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("posix"));
        target = dir.resolve("cache");
    }

    @Test
    public void createsOwnerOnlyFile() throws IOException {
        SecureFileUtil.writeOwnerOnly(target.toFile(), SECRET);
        assertSecretStored();
    }

    @Test
    public void replacesExistingFileInsteadOfWritingToIt() throws IOException {
        Files.write(target, PLANTED);
        Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rw-rw-rw-"));

        // Another user may already have the planted file open
        try (InputStream planted = Files.newInputStream(target)) {
            SecureFileUtil.writeOwnerOnly(target.toFile(), SECRET);
            byte[] seen = new byte[PLANTED.length];
            Assertions.assertEquals(PLANTED.length, planted.read(seen));
            Assertions.assertArrayEquals(PLANTED, seen);
        }
        assertSecretStored();
    }

    @Test
    public void replacesSymlinkInsteadOfFollowingIt() throws IOException {
        Path other = Files.write(dir.resolve("other"), PLANTED);
        Files.createSymbolicLink(target, other);

        SecureFileUtil.writeOwnerOnly(target.toFile(), SECRET);
        Assertions.assertArrayEquals(PLANTED, Files.readAllBytes(other));
        Files.delete(other);
        assertSecretStored();
    }

    @Test
    public void replacesDanglingSymlinkInsteadOfFollowingIt() throws IOException {
        Path other = dir.resolve("other");
        Files.createSymbolicLink(target, other);

        SecureFileUtil.writeOwnerOnly(target.toFile(), SECRET);
        Assertions.assertFalse(Files.exists(other));
        assertSecretStored();
    }

    @Test
    public void refusesNonRegularFile() throws IOException {
        Files.createDirectory(target);
        Assertions.assertThrows(IOException.class, () -> SecureFileUtil.writeOwnerOnly(target.toFile(), SECRET));
        Assertions.assertTrue(Files.isDirectory(target));
        Assertions.assertEquals(1, dir.toFile().list().length);
    }

    @Test
    public void acceptsOwnFile() throws IOException {
        Files.write(target, SECRET);
        SecureFileUtil.checkOwnedByCurrentUser(target.toFile());
        Assertions.assertEquals(1, dir.toFile().list().length);
    }

    @Test
    public void rejectsFileOfOtherUser() throws IOException {
        Files.write(target, PLANTED);
        giveAway(target);
        Assertions.assertThrows(IOException.class, () -> SecureFileUtil.checkOwnedByCurrentUser(target.toFile()));
    }

    @Test
    public void rejectsSymlinkOfOtherUser() throws IOException {
        Files.createSymbolicLink(target, Files.write(dir.resolve("own"), SECRET));
        giveAway(target);
        Assertions.assertThrows(IOException.class, () -> SecureFileUtil.checkOwnedByCurrentUser(target.toFile()));
    }

    /** Only root can do this, so the test is skipped for other users. */
    private static void giveAway(Path path) {
        boolean changed;
        try {
            Files.setAttribute(path, "unix:uid", 65534, LinkOption.NOFOLLOW_LINKS);
            changed = true;
        } catch (IOException | UnsupportedOperationException e) {
            changed = false;
        }
        assumeTrue(changed, "Needs permission to change file ownership");
    }

    private void assertSecretStored() throws IOException {
        Assertions.assertTrue(Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS));
        Assertions.assertArrayEquals(SECRET, Files.readAllBytes(target));
        Assertions.assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(target)));
        // No temporary file is left behind
        Assertions.assertEquals(1, dir.toFile().list().length);
    }
}
