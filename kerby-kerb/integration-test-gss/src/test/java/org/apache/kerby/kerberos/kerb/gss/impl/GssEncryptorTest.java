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
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Checks the keys and algorithms of RFC 1964 tokens. The tests with real contexts can't find mistakes here if
 * both sides are Kerby, and the JDK disables these encryption types by default.
 */
public class GssEncryptorTest {
    private static final byte[] KEY = HexUtil.hex2bytes("0123456789ABCDEF");
    private static final byte[] SEAL_KEY = HexUtil.hex2bytes("F1D3B597795B3D1F");
    private static final byte[] DES3_KEY = HexUtil.hex2bytes("0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123");
    private static final byte[] RC4_KEY = HexUtil.hex2bytes("000102030405060708090A0B0C0D0E0F");
    private static final byte[] CONFOUNDER = HexUtil.hex2bytes("0011223344556677");
    private static final byte[] DATA = "message".getBytes(StandardCharsets.UTF_8);
    private static final byte[] PADDED = HexUtil.hex2bytes("00112233445566776D65737361676501");

    private static byte[] des(byte[] key, byte[] iv, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/CBC/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "DES"), new IvParameterSpec(iv));
        return cipher.doFinal(data);
    }

    private static byte[] des3(byte[] iv, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("DESede/CBC/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(DES3_KEY, "DESede"), new IvParameterSpec(iv));
        return cipher.doFinal(data);
    }

    private static byte[] rc4(byte[] key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("ARCFOUR");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ARCFOUR"));
        return cipher.doFinal(data);
    }

    private static byte[] hmac(byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacMD5");
        mac.init(new SecretKeySpec(key, "HmacMD5"));
        return mac.doFinal(data);
    }

    /**
     * RFC 1964 encrypts the data with the context key XOR F0, and uses the context key itself for the checksum
     * and the sequence number.
     */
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

    /**
     * Triple DES encrypts both the data and the sequence number with the context key itself.
     */
    @Test
    public void testDes3Keys() throws Exception {
        GssEncryptor encryptor = new GssEncryptor(new EncryptionKey(EncryptionType.DES3_CBC_SHA1, DES3_KEY.clone()));

        byte[] sealed = encryptor.encryptTokenV1(CONFOUNDER, DATA, 0, DATA.length, 1, null, true);
        assertThat(sealed).isEqualTo(des3(new byte[8], PADDED));
        assertThat(encryptor.encryptTokenV1(null, sealed, 0, sealed.length, 0, null, false)).isEqualTo(PADDED);

        byte[] checkSum = encryptor.calculateCheckSum(CONFOUNDER, new byte[8], DATA, 0, DATA.length, 1, false);
        assertThat(checkSum).hasSize(20);
        byte[] sequence = new byte[8];
        byte[] encrypted = encryptor.encryptSequenceNumber(sequence, checkSum, true);
        assertThat(encrypted).isEqualTo(des3(Arrays.copyOf(checkSum, 8), sequence));
        assertThat(encryptor.encryptSequenceNumber(encrypted, checkSum, false)).isEqualTo(sequence);
    }

    /**
     * RFC 4757 signs with a key that is derived from the context key, and sends 8 bytes of the checksum. Its salt
     * for Wrap tokens is wrong: all implementations use 13, and 15 only for MIC tokens.
     */
    @Test
    public void testRc4Keys() throws Exception {
        GssEncryptor encryptor = new GssEncryptor(new EncryptionKey(EncryptionType.ARCFOUR_HMAC, RC4_KEY.clone()));
        byte[] signKey = hmac(RC4_KEY, "signaturekey\0".getBytes(StandardCharsets.US_ASCII));
        byte[] header = new byte[8];
        for (boolean isMic : new boolean[] {false, true}) {
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            md5.update(new byte[] {(byte) (isMic ? 15 : 13), 0, 0, 0});
            md5.update(header);
            byte[] expected = Arrays.copyOf(hmac(signKey, md5.digest(PADDED)), 8);
            assertThat(encryptor.calculateCheckSum(CONFOUNDER, header, DATA, 0, DATA.length, 1, isMic))
                .isEqualTo(expected);
        }
        assertThat(encryptor.getCheckSumSize()).isEqualTo(8);

        byte[] checkSum = HexUtil.hex2bytes("1122334455667788");
        byte[] sequence = HexUtil.hex2bytes("0000002A00000000");
        assertThat(encryptor.encryptSequenceNumber(sequence, checkSum, true))
            .isEqualTo(rc4(hmac(hmac(RC4_KEY, new byte[4]), checkSum), sequence));

        byte[] sealKey = HexUtil.hex2bytes("F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF");
        byte[] plainSequence = Arrays.copyOf(sequence, 4);
        assertThat(encryptor.encryptTokenV1(CONFOUNDER, DATA, 0, DATA.length, 1, plainSequence, true))
            .isEqualTo(rc4(hmac(hmac(sealKey, new byte[4]), plainSequence), PADDED));
    }
}
