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
package org.apache.kerby.kerberos.kerb.gss.impl;

import org.apache.kerby.kerberos.kerb.crypto.EncryptionHandler;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionKey;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionType;
import org.ietf.jgss.GSSException;
import org.ietf.jgss.MessageProp;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/**
 * Tests the checks on received Wrap tokens of RFC 4121.
 */
public class WrapTokenV2Test {
    private static final byte[] MESSAGE = "The message to wrap".getBytes(StandardCharsets.UTF_8);
    private static final int HEADER_SIZE = 16;
    private static final int INITIATOR_SEAL = 24;

    private EncryptionKey key;

    @BeforeEach
    public void setUp() throws Exception {
        key = EncryptionHandler.random2Key(EncryptionType.AES128_CTS_HMAC_SHA1_96);
    }

    @Test
    public void testSealedHeaderIsProtected() throws Exception {
        assertHeaderIsProtected(true);
    }

    @Test
    public void testSignedHeaderIsProtected() throws Exception {
        assertHeaderIsProtected(false);
    }

    @Test
    public void testRotation() throws Exception {
        for (boolean privacy : new boolean[] {true, false}) {
            byte[] token = wrap(privacy);
            int length = token.length - HEADER_SIZE;
            for (int count : new int[] {0, 1, 28, length - 1, length, length + 1, 0x7FFF, 0x8000, 0xFFFF}) {
                assertThat(unwrap(rotate(token, count))).as("RRC " + count).isEqualTo(MESSAGE);
            }
        }
    }

    @Test
    public void testFiller() throws Exception {
        for (int count : new int[] {0, 1, 16, 300}) {
            assertThat(unwrap(sealWithFiller(count, count))).as("EC " + count).isEqualTo(MESSAGE);
        }
    }

    @Test
    public void testFillerLongerThanData() throws Exception {
        for (int count : new int[] {MESSAGE.length + 1, 0x7FFF, 0x8000, 0xFFFF}) {
            assertThat(catchThrowable(() -> unwrap(sealWithFiller(0, count)))).as("EC " + count)
                .isInstanceOf(GSSException.class);
        }
    }

    private void assertHeaderIsProtected(boolean privacy) throws Exception {
        byte[] token = wrap(privacy);
        assertThat(unwrap(token)).isEqualTo(MESSAGE);
        for (int i = 0; i < HEADER_SIZE; i++) {
            if (i == 6 || i == 7) {
                // The RRC can't be protected, see testRotation()
                continue;
            }
            for (int bit = 0; bit < 8; bit++) {
                byte[] changed = token.clone();
                changed[i] ^= 1 << bit;
                assertThat(catchThrowable(() -> unwrap(changed))).as("byte " + i + ", bit " + bit)
                    .isInstanceOf(GSSException.class);
            }
        }
    }

    private byte[] wrap(boolean privacy) throws Exception {
        return new WrapTokenV2(GssContextStub.create(key, true, true), MESSAGE, 0, MESSAGE.length,
            new MessageProp(0, privacy)).wrap();
    }

    private byte[] unwrap(byte[] token) throws Exception {
        return new WrapTokenV2(GssContextStub.create(key, false, true), new MessageProp(0, false),
            token, 0, token.length).unwrap();
    }

    private static byte[] rotate(byte[] token, int count) {
        int length = token.length - HEADER_SIZE;
        byte[] rotated = token.clone();
        for (int i = 0; i < length; i++) {
            rotated[HEADER_SIZE + (i + count) % length] = token[HEADER_SIZE + i];
        }
        rotated[6] = (byte) (count >>> 8);
        rotated[7] = (byte) count;
        return rotated;
    }

    /**
     * Seal the message like other implementations may do, with filler bytes before the header.
     */
    private byte[] sealWithFiller(int fillerSize, int ec) throws Exception {
        byte[] header = Arrays.copyOf(wrap(true), HEADER_SIZE);
        header[4] = (byte) (ec >>> 8);
        header[5] = (byte) ec;
        byte[] plainText = Arrays.copyOf(MESSAGE, MESSAGE.length + fillerSize + HEADER_SIZE);
        System.arraycopy(header, 0, plainText, MESSAGE.length + fillerSize, HEADER_SIZE);
        byte[] cipherText = new GssEncryptor(key).encryptData(plainText, INITIATOR_SEAL);
        byte[] token = Arrays.copyOf(header, HEADER_SIZE + cipherText.length);
        System.arraycopy(cipherText, 0, token, HEADER_SIZE, cipherText.length);
        return token;
    }
}
