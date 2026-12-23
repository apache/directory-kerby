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

import org.apache.kerby.kerberos.kerb.type.base.CheckSum;
import org.apache.kerby.kerberos.kerb.type.base.CheckSumType;
import org.ietf.jgss.ChannelBinding;
import org.ietf.jgss.GSSException;
import org.junit.jupiter.api.Test;

import java.security.MessageDigest;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests cases that can't be produced with the JDK or Kerby as the initiator.
 */
public class GssChecksumTest {
    private static final ChannelBinding BINDING = new ChannelBinding(new byte[] {'t', 'l', 's'});

    private static void assertRejected(CheckSum checkSum) {
        GSSException e = assertThrows(GSSException.class,
            () -> GssChecksum.verifyChannelBinding(checkSum, BINDING));
        assertThat(e.getMajor()).isEqualTo(GSSException.BAD_BINDINGS);

        // It does not matter to an acceptor without channel bindings
        assertDoesNotThrow(() -> GssChecksum.verifyChannelBinding(checkSum, null));
    }

    /**
     * The checksum of an initiator that uses the given type for absent addresses.
     */
    private static CheckSum checkSum(int addressType) throws Exception {
        byte type = (byte) addressType;
        byte[] hash = MessageDigest.getInstance("MD5").digest(new byte[] {
            type, 0, 0, 0, 0, 0, 0, 0, type, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 't', 'l', 's'});
        byte[] value = new byte[24];
        value[0] = 16;
        System.arraycopy(hash, 0, value, 4, 16);
        value[20] = 2;
        return new CheckSum(CheckSumType.GSSAPI, value);
    }

    @Test
    public void testFormat() throws Exception {
        assertThat(GssChecksum.create(BINDING, GssChecksum.FLAG_MUTUAL)).isEqualTo(checkSum(255));
        assertThat(CheckSumType.fromValue(0x8003)).isEqualTo(CheckSumType.GSSAPI);
    }

    @Test
    public void testAbsentAddressTypes() throws Exception {
        GssChecksum.verifyChannelBinding(checkSum(255), BINDING);
        GssChecksum.verifyChannelBinding(checkSum(0), BINDING);
        assertRejected(checkSum(1));
    }

    @Test
    public void testExtraData() throws Exception {
        byte[] value = Arrays.copyOf(checkSum(255).getChecksum(), 40);
        GssChecksum.verifyChannelBinding(new CheckSum(CheckSumType.GSSAPI, value), BINDING);
    }

    @Test
    public void testMissingOrMalformedChecksum() throws Exception {
        byte[] value = checkSum(255).getChecksum();
        assertRejected(null);
        assertRejected(new CheckSum(CheckSumType.GSSAPI, new byte[0]));
        assertRejected(new CheckSum(CheckSumType.GSSAPI, Arrays.copyOf(value, 23)));
        assertRejected(new CheckSum(CheckSumType.RSA_MD5, value));
        assertRejected(GssChecksum.create(null, 0));

        byte[] wrongLength = value.clone();
        wrongLength[0] = 15;
        assertRejected(new CheckSum(CheckSumType.GSSAPI, wrongLength));
    }
}
