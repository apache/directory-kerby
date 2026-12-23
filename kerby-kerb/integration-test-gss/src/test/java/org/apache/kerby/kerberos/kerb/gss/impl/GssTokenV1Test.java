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
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Checks the RFC 1964 tokens, which are used with DES, triple DES and RC4 keys.
 */
public class GssTokenV1Test {
    private static final EncryptionType[] TYPES = {
        EncryptionType.DES_CBC_MD5, EncryptionType.DES3_CBC_SHA1, EncryptionType.ARCFOUR_HMAC
    };
    private static final byte[] MESSAGE = "a secret message".getBytes(StandardCharsets.UTF_8);

    private static byte[] unwrap(EncryptionKey key, boolean confState, byte[] token, MessageProp prop)
            throws GSSException {
        return new WrapTokenV1(GssContextStub.create(key, false, confState), prop, token, 0, token.length).unwrap();
    }

    private static byte[] unwrapStream(EncryptionKey key, byte[] token) throws GSSException {
        ByteArrayOutputStream os = new ByteArrayOutputStream();
        new WrapTokenV1(GssContextStub.create(key, false, true), new MessageProp(0, false),
            new ByteArrayInputStream(token)).unwrap(os);
        return os.toByteArray();
    }

    private static byte[] wrap(EncryptionKey key, boolean privacy) throws GSSException {
        return new WrapTokenV1(GssContextStub.create(key, true, true), MESSAGE, 0, MESSAGE.length,
            new MessageProp(0, privacy)).wrap();
    }

    private static boolean contains(byte[] token, byte[] message) {
        return new String(token, StandardCharsets.ISO_8859_1)
            .contains(new String(message, StandardCharsets.ISO_8859_1));
    }

    /**
     * Find the token header, which follows the OID of the mechanism.
     */
    private static int headerOffset(byte[] token) {
        return 2 + 2 + token[3];
    }

    private static int sealAlg(byte[] token) {
        int offset = headerOffset(token) + 4;
        return (token[offset] & 0xFF) << 8 | token[offset + 1] & 0xFF;
    }

    private static void checkWrap(EncryptionKey key, boolean confState, boolean privacy) throws Exception {
        boolean encrypted = confState && privacy;
        GssContext sender = GssContextStub.create(key, true, confState);

        MessageProp sent = new MessageProp(0, privacy);
        byte[] token = new WrapTokenV1(sender, MESSAGE, 0, MESSAGE.length, sent).wrap();
        assertThat(sent.getPrivacy()).isEqualTo(encrypted);
        assertThat(sealAlg(token))
            .isEqualTo(encrypted ? sender.getGssEncryptor().getSealAlg() : GssTokenV1.SEAL_ALG_NONE);
        assertThat(contains(token, MESSAGE)).isEqualTo(!encrypted);

        MessageProp received = new MessageProp(0, !encrypted);
        assertThat(unwrap(key, confState, token, received)).isEqualTo(MESSAGE);
        assertThat(received.getPrivacy()).isEqualTo(encrypted);

        // The algorithm and the data are protected by the checksum
        for (int offset : new int[] {headerOffset(token) + 4, token.length - 4}) {
            byte[] modified = token.clone();
            modified[offset] ^= 1;
            assertThrows(GSSException.class, () -> unwrap(key, confState, modified, new MessageProp(0, false)));
        }
    }

    @Test
    public void testWrap() throws Exception {
        for (EncryptionType type : TYPES) {
            EncryptionKey key = EncryptionHandler.random2Key(type);
            checkWrap(key, true, true);
            checkWrap(key, true, false);
            checkWrap(key, false, true);
            checkWrap(key, false, false);
        }
    }

    @Test
    public void testMic() throws Exception {
        for (EncryptionType type : TYPES) {
            EncryptionKey key = EncryptionHandler.random2Key(type);
            byte[] token = new MicTokenV1(GssContextStub.create(key, true, true), MESSAGE, 0, MESSAGE.length,
                new MessageProp(0, false)).getMic();
            assertThat(sealAlg(token)).isEqualTo(0xFFFF);

            MessageProp received = new MessageProp(0, true);
            new MicTokenV1(GssContextStub.create(key, false, true), received, token, 0, token.length)
                .verify(MESSAGE, 0, MESSAGE.length);
            assertThat(received.getPrivacy()).isFalse();
        }
    }

    /**
     * A peer without the key can send anything, which must only lead to a GSSException.
     */
    private static void checkMalformed(EncryptionKey key, byte[] token, String description) {
        try {
            assertThat(unwrap(key, true, token, new MessageProp(0, false))).as(description).isEqualTo(MESSAGE);
        } catch (GSSException e) {
            assertThat(e.getMajor()).as(description).isNotZero();
        } catch (RuntimeException e) {
            throw new AssertionError(description, e);
        }
        try {
            assertThat(unwrapStream(key, token)).as(description).isEqualTo(MESSAGE);
        } catch (GSSException e) {
            assertThat(e.getMajor()).as(description).isNotZero();
        } catch (RuntimeException e) {
            throw new AssertionError(description, e);
        }
    }

    @Test
    public void testMalformedTokens() throws Exception {
        for (EncryptionType type : TYPES) {
            EncryptionKey key = EncryptionHandler.random2Key(type);
            for (boolean privacy : new boolean[] {true, false}) {
                byte[] token = wrap(key, privacy);
                String description = type + ", privacy " + privacy;
                for (int len = 0; len < token.length; len++) {
                    checkMalformed(key, Arrays.copyOf(token, len), description + ", length " + len);
                }
                for (int i = 0; i < token.length; i++) {
                    for (int value = 0; value < 256; value++) {
                        byte[] modified = token.clone();
                        modified[i] = (byte) value;
                        checkMalformed(key, modified, description + ", byte " + i + " = " + value);
                    }
                }
            }
        }
    }

    @Test
    public void testInvalidBodyLength() throws Exception {
        for (EncryptionType type : TYPES) {
            EncryptionKey key = EncryptionHandler.random2Key(type);
            byte[] token = wrap(key, false);
            // The body has a confounder of 8 bytes and at least 1 byte of padding
            int emptyLen = headerOffset(token) - 2 + 16 + new GssEncryptor(key).getCheckSumSize();
            for (int len : new int[] {emptyLen - 1, emptyLen, emptyLen + 8, token[1] + 1}) {
                token[1] = (byte) len;
                GSSException e = assertThrows(GSSException.class,
                    () -> unwrap(key, true, token, new MessageProp(0, false)));
                assertThat(e.getMajor()).isEqualTo(GSSException.DEFECTIVE_TOKEN);
            }
        }
    }

    /**
     * Even a peer with the key must not be able to cause other exceptions, so these tokens have a valid checksum.
     */
    @Test
    public void testInvalidPadding() throws Exception {
        for (EncryptionType type : TYPES) {
            EncryptionKey key = EncryptionHandler.random2Key(type);
            GssEncryptor encryptor = new GssEncryptor(key);
            for (int padding = 0; padding < 256; padding++) {
                byte[] token = wrap(key, false);
                int offset = headerOffset(token);
                int checkSumOffset = offset + 16;
                int bodyOffset = checkSumOffset + encryptor.getCheckSumSize();
                token[token.length - 1] = (byte) padding;
                byte[] checkSum = encryptor.calculateCheckSum(null, Arrays.copyOfRange(token, offset, offset + 8),
                    token, bodyOffset, token.length - bodyOffset, 0, false);
                System.arraycopy(checkSum, 0, token, checkSumOffset, checkSum.length);
                System.arraycopy(encryptor.encryptSequenceNumber(new byte[8], checkSum, true), 0,
                    token, offset + 8, 8);

                if (padding >= 1 && padding <= 8) {
                    assertThat(unwrap(key, true, token, new MessageProp(0, false)))
                        .hasSize(token.length - bodyOffset - 8 - padding);
                } else {
                    GSSException e = assertThrows(GSSException.class,
                        () -> unwrap(key, true, token, new MessageProp(0, false)));
                    assertThat(e.getMajor()).isEqualTo(GSSException.DEFECTIVE_TOKEN);
                }
            }
        }
    }

    @Test
    public void testShortMessages() throws Exception {
        for (EncryptionType type : TYPES) {
            EncryptionKey key = EncryptionHandler.random2Key(type);
            for (boolean privacy : new boolean[] {true, false}) {
                for (int len = 0; len <= MESSAGE.length; len++) {
                    byte[] token = new WrapTokenV1(GssContextStub.create(key, true, true), MESSAGE, 0, len,
                        new MessageProp(0, privacy)).wrap();
                    assertThat(unwrap(key, true, token, new MessageProp(0, false)))
                        .isEqualTo(Arrays.copyOf(MESSAGE, len));
                }
            }
        }
    }
}
