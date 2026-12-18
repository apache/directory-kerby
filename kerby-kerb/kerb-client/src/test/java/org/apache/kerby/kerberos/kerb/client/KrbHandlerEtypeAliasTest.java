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
package org.apache.kerby.kerberos.kerb.client;

import org.apache.kerby.KOptions;
import org.apache.kerby.kerberos.kerb.KrbCodec;
import org.apache.kerby.kerberos.kerb.KrbErrorCode;
import org.apache.kerby.kerberos.kerb.KrbException;
import org.apache.kerby.kerberos.kerb.client.request.AsRequestWithPasswd;
import org.apache.kerby.kerberos.kerb.client.request.KdcRequest;
import org.apache.kerby.kerberos.kerb.type.KerberosTime;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionType;
import org.apache.kerby.kerberos.kerb.type.base.EtypeInfo2;
import org.apache.kerby.kerberos.kerb.type.base.EtypeInfo2Entry;
import org.apache.kerby.kerberos.kerb.type.base.KrbError;
import org.apache.kerby.kerberos.kerb.type.base.MethodData;
import org.apache.kerby.kerberos.kerb.type.base.PrincipalName;
import org.apache.kerby.kerberos.kerb.type.pa.PaDataEntry;
import org.apache.kerby.kerberos.kerb.type.pa.PaDataType;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.DynamicTest.dynamicTest;

public class KrbHandlerEtypeAliasTest {
    @TempDir
    private Path tempDir;

    @TestFactory
    public Stream<DynamicTest> testConfiguredAliases() {
        return Stream.of("aes256-cts", "aes128-cts", "rc4-hmac", "arcfour-hmac-md5",
                "des3-hmac-sha1")
                .map(alias -> dynamicTest(alias, () -> {
                    KdcRequest request = newRequest(alias);
                    assertThat(request.getContext().getConfig().getEncryptionTypes())
                            .containsExactly(EncryptionType.fromName(alias));
                    assertAccepted(request, EncryptionType.fromName(alias));
                }));
    }

    @TestFactory
    public Stream<DynamicTest> testCamelliaOrderingIsUnchanged() {
        return Stream.of("camellia128-cts", "camellia256-cts")
                .map(alias -> dynamicTest(alias, () -> {
                    EncryptionType canonical = EncryptionType.fromValue(EncryptionType.fromName(alias).getValue());
                    // The existing strength ordering does not support either Camellia spelling.
                    assertThrows(IllegalArgumentException.class, () -> newRequest(alias).getEncryptionTypes());
                    assertThrows(IllegalArgumentException.class,
                            () -> newRequest(canonical.getName()).getEncryptionTypes());
                }));
    }

    @Test
    public void testCanonicalName() throws Exception {
        assertAccepted(newRequest("aes256-cts-hmac-sha1-96"),
                EncryptionType.AES256_CTS_HMAC_SHA1_96);
    }

    @Test
    public void testConfiguredAliasWithCanonicalInitialType() throws Exception {
        KdcRequest request = newRequest("aes256-cts");
        request.setEncryptionTypes(Arrays.asList(EncryptionType.AES256_CTS_HMAC_SHA1_96,
                EncryptionType.AES128_CTS_HMAC_SHA1_96));
        assertAccepted(request, EncryptionType.AES256_CTS_HMAC_SHA1_96);
    }

    @Test
    public void testConfiguredCanonicalWithInitialAlias() throws Exception {
        KdcRequest request = newRequest("aes256-cts-hmac-sha1-96");
        request.setEncryptionTypes(Collections.singletonList(EncryptionType.AES256_CTS));
        assertAccepted(request, EncryptionType.AES256_CTS_HMAC_SHA1_96);
    }

    @Test
    public void testUnpermittedWireTypeIsRejected() throws Exception {
        KdcRequest request = newRequest("aes256-cts");
        RecordingHandler handler = new RecordingHandler();
        KrbException error = assertThrows(KrbException.class, () -> handler.onResponseMessage(
                request, preauthRequired(EncryptionType.AES128_CTS_HMAC_SHA1_96)));
        assertThat(error.getKrbErrorCode()).isEqualTo(KrbErrorCode.KDC_ERR_ETYPE_NOSUPP);
        assertThat(handler.retryCount).isZero();
    }

    @Test
    public void testInitialRestrictionIsNotWidened() throws Exception {
        KdcRequest request = newRequest("aes256-cts aes128-cts");
        request.setEncryptionTypes(Collections.singletonList(EncryptionType.AES256_CTS_HMAC_SHA1_96));
        assertThat(request.getAllowedEncryptionTypes())
                .containsExactly(EncryptionType.AES256_CTS_HMAC_SHA1_96);
        RecordingHandler handler = new RecordingHandler();
        KrbException error = assertThrows(KrbException.class, () -> handler.onResponseMessage(
                request, preauthRequired(EncryptionType.AES128_CTS_HMAC_SHA1_96)));
        assertThat(error.getKrbErrorCode()).isEqualTo(KrbErrorCode.KDC_ERR_ETYPE_NOSUPP);
        assertThat(handler.retryCount).isZero();
    }

    @Test
    public void testCanonicalSnapshotIsImmutableAndSurvivesFailover() throws Exception {
        KdcRequest request = newRequest("aes256-cts aes256-cts-hmac-sha1-96");
        List<EncryptionType> allowed = request.getAllowedEncryptionTypes();
        assertThat(allowed).containsExactly(EncryptionType.AES256_CTS_HMAC_SHA1_96);
        assertThrows(UnsupportedOperationException.class, allowed::clear);
        request.setEncryptionTypes(Collections.singletonList(EncryptionType.AES128_CTS));
        request.incrementPreauthRetryCount();
        request.resetForNextKdc();
        assertThat(request.getAllowedEncryptionTypes()).isSameAs(allowed);
        assertThat(request.getEncryptionTypes()).containsExactly(EncryptionType.AES256_CTS_HMAC_SHA1_96);
        assertThat(request.getPreauthRetryCount()).isZero();
        assertThat(request.getTotalPreauthRetryCount()).isEqualTo(1);
    }

    @TestFactory
    public Stream<DynamicTest> testAesIterationCounts() {
        return Stream.of(EncryptionType.AES128_CTS_HMAC_SHA1_96, EncryptionType.AES128_CTS,
                EncryptionType.AES256_CTS_HMAC_SHA1_96, EncryptionType.AES256_CTS)
                .flatMap(type -> IntStream.of(0, 1, 4095, 4096, 1_000_000, 1_000_001, -1)
                        .mapToObj(iterations -> dynamicTest(type + "/" + iterations, () -> {
                            KdcRequest request = newRequest(type.getName());
                            RecordingHandler handler = new RecordingHandler();
                            byte[] params = ByteBuffer.allocate(4).putInt(iterations).array();
                            if (iterations < 4096 || iterations > 1_000_000) {
                                KrbException error = assertThrows(KrbException.class,
                                        () -> handler.onResponseMessage(request, preauthRequired(type, params)));
                                assertThat(error.getKrbErrorCode()).isEqualTo(KrbErrorCode.KDC_ERR_ETYPE_NOSUPP);
                                assertThat(handler.retryCount).isZero();
                                assertThat(request.getEtypeS2kParams()).isNull();
                            } else {
                                handler.onResponseMessage(request, preauthRequired(type, params));
                                assertThat(handler.retryCount).isEqualTo(1);
                                assertThat(request.getEtypeS2kParams()).containsExactly(params);
                            }
                        })));
    }

    @TestFactory
    public Stream<DynamicTest> testCamelliaIterationCounts() {
        // Camellia is not supported by the client's strength-ordering helper.
        // Exercise only the parameter validator, without changing that boundary.
        return Stream.of(EncryptionType.CAMELLIA128_CTS_CMAC, EncryptionType.CAMELLIA128_CTS,
                EncryptionType.CAMELLIA256_CTS_CMAC, EncryptionType.CAMELLIA256_CTS)
                .flatMap(type -> IntStream.of(0, 1, 4096, 32767, 32768, 1_000_000, 1_000_001, -1)
                        .mapToObj(iterations -> dynamicTest(type + "/" + iterations, () -> {
                            byte[] params = ByteBuffer.allocate(4).putInt(iterations).array();
                            if (iterations < 32768 || iterations > 1_000_000) {
                                KrbException error = assertThrows(KrbException.class,
                                        () -> validateParams(type, params));
                                assertThat(error.getKrbErrorCode()).isEqualTo(KrbErrorCode.KDC_ERR_ETYPE_NOSUPP);
                            } else {
                                assertThat(validateParams(type, params)).containsExactly(params);
                            }
                        })));
    }

    @TestFactory
    public Stream<DynamicTest> testPbkdf2DefaultParameters() {
        return pbkdf2Types().map(type -> dynamicTest(type.toString(), () -> {
            assertThat(validateParams(type, null)).isNull();
            assertThat(validateParams(type, new byte[0])).isNull();
        }));
    }

    @TestFactory
    public Stream<DynamicTest> testPbkdf2MalformedParameters() {
        return pbkdf2Types().map(type -> dynamicTest(type.toString(), () -> {
            for (int length : new int[]{1, 3, 5, 65}) {
                KrbException error = assertThrows(KrbException.class,
                        () -> validateParams(type, new byte[length]));
                assertThat(error.getKrbErrorCode()).isEqualTo(KrbErrorCode.KDC_ERR_ETYPE_NOSUPP);
            }
        }));
    }

    @Test
    public void testDesAndRc4ParametersRemainUnchanged() throws Exception {
        for (EncryptionType type : Arrays.asList(EncryptionType.DES_CBC_CRC, EncryptionType.DES_CBC_MD5,
                EncryptionType.DES_CBC_MD4, EncryptionType.DES)) {
            assertThat(validateParams(type, new byte[]{0})).containsExactly((byte) 0);
            KrbException error = assertThrows(KrbException.class, () -> validateParams(type, new byte[]{1}));
            assertThat(error.getKrbErrorCode()).isEqualTo(KrbErrorCode.KDC_ERR_ETYPE_NOSUPP);
        }
        for (EncryptionType type : Arrays.asList(EncryptionType.RC4_HMAC, EncryptionType.ARCFOUR_HMAC,
                EncryptionType.ARCFOUR_HMAC_MD5, EncryptionType.RC4_HMAC_EXP,
                EncryptionType.ARCFOUR_HMAC_EXP, EncryptionType.ARCFOUR_HMAC_MD5_EXP)) {
            assertThat(validateParams(type, null)).isNull();
            KrbException error = assertThrows(KrbException.class, () -> validateParams(type, new byte[]{0}));
            assertThat(error.getKrbErrorCode()).isEqualTo(KrbErrorCode.KDC_ERR_ETYPE_NOSUPP);
        }
    }

    private Stream<EncryptionType> pbkdf2Types() {
        return Stream.of(EncryptionType.AES128_CTS_HMAC_SHA1_96, EncryptionType.AES128_CTS,
                EncryptionType.AES256_CTS_HMAC_SHA1_96, EncryptionType.AES256_CTS,
                EncryptionType.CAMELLIA128_CTS_CMAC, EncryptionType.CAMELLIA128_CTS,
                EncryptionType.CAMELLIA256_CTS_CMAC, EncryptionType.CAMELLIA256_CTS);
    }

    private byte[] validateParams(EncryptionType type, byte[] params) throws Exception {
        Method validator = KrbHandler.class.getDeclaredMethod("validateS2kParams", EncryptionType.class, byte[].class);
        validator.setAccessible(true);
        try {
            return (byte[]) validator.invoke(new RecordingHandler(), type, params);
        } catch (InvocationTargetException error) {
            if (error.getCause() instanceof KrbException) {
                throw (KrbException) error.getCause();
            }
            throw error;
        }
    }

    private KdcRequest newRequest(String permitted) throws Exception {
        Path configFile = Files.createTempFile(tempDir, "krb5-", ".conf");
        Files.write(configFile, Arrays.asList("[libdefaults]", "default_realm = EXAMPLE.COM",
                "allow_weak_crypto = true", "permitted_enctypes = " + permitted), StandardCharsets.UTF_8);
        KrbConfig config = new KrbConfig();
        config.addKrb5Config(configFile.toFile());
        KrbContext context = new KrbContext();
        context.init(new KrbSetting(config));
        KdcRequest request = new AsRequestWithPasswd(context);
        request.setRequestOptions(new KOptions());
        return request;
    }

    private void assertAccepted(KdcRequest request, EncryptionType offered) throws Exception {
        RecordingHandler handler = new RecordingHandler();
        handler.onResponseMessage(request, preauthRequired(offered));
        EncryptionType canonical = EncryptionType.fromValue(offered.getValue());
        assertThat(request.getAllowedEncryptionTypes()).containsExactly(canonical);
        assertThat(request.getEncryptionTypes()).containsOnly(canonical);
        assertThat(request.getEtypeSalt()).isEqualTo("EXAMPLE.COMclient");
        assertThat(request.getPreauthContext().isPreauthRequired()).isTrue();
        assertThat(request.getPreauthRetryCount()).isEqualTo(1);
        assertThat(handler.retryCount).isEqualTo(1);
    }

    private ByteBuffer preauthRequired(EncryptionType offered) throws Exception {
        return preauthRequired(offered, null);
    }

    private ByteBuffer preauthRequired(EncryptionType offered, byte[] params) throws Exception {
        EtypeInfo2Entry entry = new EtypeInfo2Entry();
        entry.setS2kParams(params);
        entry.setEtype(offered);
        entry.setSalt("EXAMPLE.COMclient");
        EtypeInfo2 info = new EtypeInfo2();
        info.addElement(entry);
        PaDataEntry pa = new PaDataEntry();
        pa.setPaDataType(PaDataType.ETYPE_INFO2);
        pa.setPaDataValue(KrbCodec.encode(info));
        MethodData methods = new MethodData();
        methods.addElement(pa);
        KrbError error = new KrbError();
        error.setErrorCode(KrbErrorCode.KDC_ERR_PREAUTH_REQUIRED);
        error.setStime(new KerberosTime(0));
        error.setSusec(0);
        error.setRealm("EXAMPLE.COM");
        error.setSname(new PrincipalName("krbtgt/EXAMPLE.COM"));
        error.setEdata(KrbCodec.encode(methods));
        return ByteBuffer.wrap(KrbCodec.encode(error));
    }

    private static class RecordingHandler extends KrbHandler {
        private int retryCount;

        @Override
        public void handleRequest(KdcRequest request, boolean tryNextKdc) {
            // Stop at the retry boundary: these unit tests do not use a transport.
            retryCount++;
        }

        @Override
        protected void sendMessage(KdcRequest request, ByteBuffer message) {
            throw new AssertionError("No transport expected in this test");
        }
    }
}
