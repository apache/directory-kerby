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

import java.nio.charset.StandardCharsets;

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
}
