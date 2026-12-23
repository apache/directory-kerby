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

import org.apache.kerby.kerberos.kerb.type.base.EncryptionKey;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionType;
import org.apache.kerby.util.HexUtil;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Checks the keys of DES tokens: RFC 1964 encrypts the data with the context key XOR F0,
 * and uses the context key itself for the checksum and the sequence number.
 */
public class GssEncryptorTest {
    private static final byte[] KEY = HexUtil.hex2bytes("0123456789ABCDEF");
    private static final byte[] SEAL_KEY = HexUtil.hex2bytes("F1D3B597795B3D1F");
    private static final byte[] CONFOUNDER = HexUtil.hex2bytes("0011223344556677");
    private static final byte[] DATA = "message".getBytes(StandardCharsets.UTF_8);
    private static final byte[] PADDED = HexUtil.hex2bytes("00112233445566776D65737361676501");

    private static byte[] des(byte[] key, byte[] iv, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/CBC/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "DES"), new IvParameterSpec(iv));
        return cipher.doFinal(data);
    }

    @Test
    public void testDesKeys() throws Exception {
        for (EncryptionType type : new EncryptionType[] {EncryptionType.DES_CBC_CRC, EncryptionType.DES_CBC_MD5}) {
            GssEncryptor encryptor = new GssEncryptor(new EncryptionKey(type, KEY.clone()));

            byte[] sealed = encryptor.encryptTokenV1(CONFOUNDER, DATA, 0, DATA.length, 1, null, true);
            assertThat(sealed).isEqualTo(des(SEAL_KEY, new byte[8], PADDED));
            assertThat(encryptor.encryptTokenV1(null, sealed, 0, sealed.length, 0, null, false)).isEqualTo(PADDED);

            // After the data, to check that the context key was not changed
            byte[] header = new byte[8];
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            md5.update(header);
            byte[] mac = des(KEY, new byte[8], md5.digest(PADDED));
            byte[] checkSum = encryptor.calculateCheckSum(CONFOUNDER, header, DATA, 0, DATA.length, 1, false);
            assertThat(checkSum).isEqualTo(Arrays.copyOfRange(mac, 8, 16));

            byte[] sequence = new byte[8];
            assertThat(encryptor.encryptSequenceNumber(sequence, checkSum, true))
                .isEqualTo(des(KEY, checkSum, sequence));
        }
    }
}
