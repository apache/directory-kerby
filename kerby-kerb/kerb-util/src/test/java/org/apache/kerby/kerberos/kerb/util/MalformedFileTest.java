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
package org.apache.kerby.kerberos.kerb.util;

import org.apache.kerby.kerberos.kerb.ccache.CredCacheInputStream;
import org.apache.kerby.kerberos.kerb.ccache.CredentialCache;
import org.apache.kerby.kerberos.kerb.keytab.Keytab;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * A damaged or malicious file must only cause an IOException, and must not take more memory than its size warrants.
 */
public class MalformedFileTest {

    private interface Loader {
        void load(InputStream inputStream) throws IOException;
    }

    private static byte[] readResource(String name) throws IOException {
        try (InputStream is = MalformedFileTest.class.getResourceAsStream(name)) {
            byte[] data = new byte[is.available()];
            new DataInputStream(is).readFully(data);
            return data;
        }
    }

    private static void checkLoad(Loader loader, byte[] data, String description) {
        try {
            loader.load(new ByteArrayInputStream(data));
        } catch (IOException e) {
            assertThat(e).as(description).isNotNull();
        } catch (RuntimeException | OutOfMemoryError e) {
            throw new AssertionError(description, e);
        }
    }

    private static void checkMalformed(Loader loader, String name) throws IOException {
        byte[] data = readResource(name);
        loader.load(new ByteArrayInputStream(data));
        for (int i = 0; i < data.length; i++) {
            checkLoad(loader, Arrays.copyOf(data, i), name + ", length " + i);
            for (int value : new int[] {0, 1, 0x7F, 0x80, 0xFF}) {
                byte[] modified = data.clone();
                modified[i] = (byte) value;
                checkLoad(loader, modified, name + ", byte " + i + " = " + value);
            }
            if (i + 4 <= data.length) {
                for (int value : new int[] {0, -1, Integer.MAX_VALUE, Integer.MIN_VALUE}) {
                    byte[] modified = data.clone();
                    ByteBuffer.wrap(modified).putInt(i, value);
                    checkLoad(loader, modified, name + ", int " + i + " = " + value);
                }
            }
        }
    }

    @Test
    public void testMalformedCredentialCache() throws Exception {
        checkMalformed(is -> new CredentialCache().load(is), "/test.cc");
        checkMalformed(is -> new CredentialCache().load(is), "/aes256-cts-hmac-sha1-96.cc");
    }

    @Test
    public void testMalformedKeytab() throws Exception {
        checkMalformed(is -> new Keytab().load(is), "/test.keytab");
    }

    @Test
    public void testHugeCounts() {
        byte[] data = ByteBuffer.allocate(12).putInt(Integer.MAX_VALUE).array();
        assertThrows(IOException.class, () -> new CredCacheInputStream(new ByteArrayInputStream(data)).readAddr());
        assertThrows(IOException.class, () -> new CredCacheInputStream(new ByteArrayInputStream(data)).readAuthzData());
    }

    /**
     * Load a version 4 file with this header in place of its own one.
     */
    private static CredentialCache loadWithHeader(int... header) throws IOException {
        byte[] data = readResource("/test.cc");
        int bodyOffset = 4 + ByteBuffer.wrap(data).getShort(2);
        ByteArrayOutputStream os = new ByteArrayOutputStream();
        os.write(data, 0, 2);
        os.write(header.length >> 8);
        os.write(header.length);
        for (int b : header) {
            os.write(b);
        }
        os.write(data, bodyOffset, data.length - bodyOffset);
        CredentialCache cache = new CredentialCache();
        cache.load(new ByteArrayInputStream(os.toByteArray()));
        return cache;
    }

    @Test
    public void testHeaderTags() throws Exception {
        String name = "drankye@SH.INTEL.COM";
        assertThat(loadWithHeader().getPrimaryPrincipal().getName()).isEqualTo(name);

        // An unknown tag is skipped
        CredentialCache cache = loadWithHeader(0, 9, 0, 3, 1, 2, 3, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0);
        assertThat(cache.getPrimaryPrincipal().getName()).isEqualTo(name);
        assertThat(cache.getTags()).hasSize(1);

        // Also if its length doesn't fit in a signed short
        int[] header = new int[4 + 0x8001];
        header[1] = 9;
        header[2] = 0x80;
        header[3] = 0x01;
        assertThat(loadWithHeader(header).getPrimaryPrincipal().getName()).isEqualTo(name);

        assertThrows(IOException.class, () -> loadWithHeader(0, 9, 0xFF, 0xFF));
        assertThrows(IOException.class, () -> loadWithHeader(0, 9, 0, 1));
        assertThrows(IOException.class, () -> loadWithHeader(0, 1, 0, 4, 0, 0, 0, 0));
    }
}
