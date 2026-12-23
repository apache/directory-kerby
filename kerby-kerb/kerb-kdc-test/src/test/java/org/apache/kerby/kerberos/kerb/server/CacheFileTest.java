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
package org.apache.kerby.kerberos.kerb.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;

import org.apache.kerby.kerberos.kerb.KrbException;
import org.apache.kerby.kerberos.kerb.type.ticket.SgtTicket;
import org.apache.kerby.kerberos.kerb.type.ticket.TgtTicket;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

public class CacheFileTest extends KdcTestBase {

    @TempDir
    Path tempDir;

    @Test
    public void testStoringSGT() throws Exception {

        TgtTicket tgt = getKrbClient().requestTgt(getClientPrincipal(),
                                        getClientPassword());
        assertThat(tgt).isNotNull();

        SgtTicket tkt = getKrbClient().requestSgt(tgt, getServerPrincipal());
        assertThat(tkt).isNotNull();

        File ccFile = new File("target/cache.cc");
        if (ccFile.exists()) {
            ccFile.delete();
        }

        try {
            // Test storing the SGT and not the TGT
            getKrbClient().storeTicket(tkt, ccFile);
        } catch (Throwable t) {
            t.printStackTrace();
        }
    }

    @Test
    public void testStoredCacheIsOwnerOnly() throws Exception {
        assumePosix();
        Path cache = tempDir.resolve("cache.cc");

        TgtTicket tgt = requestTgt();
        getKrbClient().storeTicket(tgt, cache.toFile());
        assertOwnerOnly(cache);

        // Adding a service ticket keeps the TGT
        getKrbClient().storeTicket(getKrbClient().requestSgt(tgt, getServerPrincipal()), cache.toFile());
        assertOwnerOnly(cache);
        assertThat(getKrbClient().resolveCredCache(cache.toFile()).getCredentials()).hasSize(2);
    }

    @Test
    public void testPlantedFileDoesNotReceiveTicket() throws Exception {
        assumePosix();
        byte[] planted = {1, 2, 3};
        Path plantedFile = Files.write(tempDir.resolve("planted"), planted);
        Files.setPosixFilePermissions(plantedFile, PosixFilePermissions.fromString("rw-rw-rw-"));
        // The hard link shows whether the planted file itself was written to
        Path hardLink = Files.createLink(tempDir.resolve("hard.cc"), plantedFile);
        Path symlink = Files.createSymbolicLink(tempDir.resolve("sym.cc"), plantedFile);

        TgtTicket tgt = requestTgt();
        for (Path cache : Arrays.asList(hardLink, symlink)) {
            getKrbClient().storeTicket(tgt, cache.toFile());
            assertOwnerOnly(cache);
            assertThat(Files.readAllBytes(plantedFile)).isEqualTo(planted);
        }
    }

    @Test
    public void testServiceTicketNotMergedIntoCacheOfOtherUser() throws Exception {
        assumePosix();
        Path cache = tempDir.resolve("cache.cc");
        TgtTicket tgt = requestTgt();
        SgtTicket sgt = getKrbClient().requestSgt(tgt, getServerPrincipal());
        getKrbClient().storeTicket(tgt, cache.toFile());
        byte[] before = Files.readAllBytes(cache);

        boolean changed;
        try {
            Files.setAttribute(cache, "unix:uid", 65534);
            changed = true;
        } catch (IOException | UnsupportedOperationException e) {
            changed = false;
        }
        assumeTrue(changed, "Needs permission to change file ownership");

        assertThatThrownBy(() -> getKrbClient().storeTicket(sgt, cache.toFile()))
                .isInstanceOf(KrbException.class);
        assertThat(Files.readAllBytes(cache)).isEqualTo(before);
    }

    private TgtTicket requestTgt() throws KrbException {
        return getKrbClient().requestTgt(getClientPrincipal(), getClientPassword());
    }

    private void assumePosix() throws IOException {
        assumeTrue(Files.getFileStore(tempDir).supportsFileAttributeView("posix"));
    }

    private static void assertOwnerOnly(Path file) throws IOException {
        assertThat(Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)).isTrue();
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(file))).isEqualTo("rw-------");
    }
}
