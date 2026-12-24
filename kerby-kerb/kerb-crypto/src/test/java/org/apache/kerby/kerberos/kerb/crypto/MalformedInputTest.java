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
package org.apache.kerby.kerberos.kerb.crypto;

import org.apache.kerby.kerberos.kerb.KrbErrorCode;
import org.apache.kerby.kerberos.kerb.KrbException;
import org.apache.kerby.kerberos.kerb.type.base.CheckSum;
import org.apache.kerby.kerberos.kerb.type.base.CheckSumType;
import org.apache.kerby.kerberos.kerb.type.base.EncryptedData;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionKey;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionType;
import org.apache.kerby.kerberos.kerb.type.base.KeyUsage;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Encrypted data and checksums come from the peer and can have any length.
 */
public class MalformedInputTest {
    private static final KeyUsage USAGE = KeyUsage.AS_REQ_PA_ENC_TS;
    private static final byte[] DATA = "The quick brown fox jumps over the lazy dog".getBytes(StandardCharsets.UTF_8);

    @TestFactory
    public Stream<DynamicTest> testTruncatedCipher() {
        return Stream.of(EncryptionType.DES_CBC_CRC, EncryptionType.DES_CBC_MD4, EncryptionType.DES_CBC_MD5,
                EncryptionType.DES3_CBC_SHA1, EncryptionType.ARCFOUR_HMAC, EncryptionType.ARCFOUR_HMAC_EXP,
                EncryptionType.AES128_CTS_HMAC_SHA1_96, EncryptionType.AES256_CTS_HMAC_SHA1_96,
                EncryptionType.CAMELLIA128_CTS_CMAC, EncryptionType.CAMELLIA256_CTS_CMAC)
            .map(type -> DynamicTest.dynamicTest(type.getName(), () -> checkTruncatedCipher(type)));
    }

    private static void checkTruncatedCipher(EncryptionType type) throws Exception {
        EncryptionKey key = EncryptionHandler.random2Key(type);
        for (int dataLen = 0; dataLen <= DATA.length; dataLen++) {
            byte[] data = Arrays.copyOf(DATA, dataLen);
            byte[] cipher = EncryptionHandler.encrypt(data, key, USAGE).getCipher();
            byte[] original = cipher.clone();

            // DES and triple DES can't tell the data from its padding
            assertThat(Arrays.copyOf(EncryptionHandler.decrypt(cipher, key, USAGE), dataLen)).isEqualTo(data);
            assertThat(cipher).isEqualTo(original);

            for (int len = 0; len < cipher.length; len++) {
                byte[] truncated = Arrays.copyOf(cipher, len);
                KrbException e = assertThrows(KrbException.class,
                    () -> EncryptionHandler.decrypt(truncated, key, USAGE), "Length " + len);
                assertThat(e.getKrbErrorCode()).isEqualTo(KrbErrorCode.KRB_AP_ERR_BAD_INTEGRITY);
            }
        }
    }

    @Test
    public void testMissingCipher() throws Exception {
        EncryptionKey key = EncryptionHandler.random2Key(EncryptionType.AES128_CTS_HMAC_SHA1_96);
        KrbException e = assertThrows(KrbException.class,
            () -> EncryptionHandler.decrypt(new EncryptedData(), key, USAGE));
        assertThat(e.getKrbErrorCode()).isEqualTo(KrbErrorCode.KRB_AP_ERR_BAD_INTEGRITY);
    }

    @TestFactory
    public Stream<DynamicTest> testCheckSumLength() {
        return Stream.of(CheckSumType.RSA_MD4_DES, CheckSumType.RSA_MD5_DES,
                CheckSumType.HMAC_SHA1_DES3, CheckSumType.HMAC_MD5_ARCFOUR, CheckSumType.MD5_HMAC_ARCFOUR,
                CheckSumType.HMAC_SHA1_96_AES128, CheckSumType.HMAC_SHA1_96_AES256,
                CheckSumType.CMAC_CAMELLIA128, CheckSumType.CMAC_CAMELLIA256)
            .map(type -> DynamicTest.dynamicTest(type.getName(), () -> checkCheckSumLength(type)));
    }

    private static void checkCheckSumLength(CheckSumType type) throws Exception {
        byte[] key = EncryptionHandler.random2Key(keyType(type)).getKeyData();
        CheckSum checkSum = CheckSumHandler.checksumWithKey(type, DATA, key, USAGE);
        byte[] original = checkSum.getChecksum().clone();

        // Verifying must not change the checksum, so do it twice
        assertThat(CheckSumHandler.verifyWithKey(checkSum, DATA, key, USAGE)).isTrue();
        assertThat(checkSum.getChecksum()).isEqualTo(original);
        assertThat(CheckSumHandler.verifyWithKey(checkSum, DATA, key, USAGE)).isTrue();

        for (int len = 0; len <= original.length + 16; len++) {
            if (len != original.length) {
                checkSum.setChecksum(Arrays.copyOf(original, len));
                assertThat(CheckSumHandler.verifyWithKey(checkSum, DATA, key, USAGE)).as("Length " + len).isFalse();
            }
        }
        CheckSum missing = new CheckSum();
        missing.setCksumtype(type);
        assertThat(CheckSumHandler.verifyWithKey(missing, DATA, key, USAGE)).isFalse();
    }

    private static EncryptionType keyType(CheckSumType type) {
        switch (type) {
            case RSA_MD4_DES:
            case RSA_MD5_DES:
                return EncryptionType.DES_CBC_MD5;
            case HMAC_SHA1_DES3:
                return EncryptionType.DES3_CBC_SHA1;
            case HMAC_SHA1_96_AES256:
            case CMAC_CAMELLIA256:
                return EncryptionType.AES256_CTS_HMAC_SHA1_96;
            default:
                return EncryptionType.AES128_CTS_HMAC_SHA1_96;
        }
    }
}
