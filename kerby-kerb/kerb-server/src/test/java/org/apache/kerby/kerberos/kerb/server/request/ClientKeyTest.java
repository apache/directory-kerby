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
package org.apache.kerby.kerberos.kerb.server.request;

import org.apache.kerby.kerberos.kerb.KrbCodec;
import org.apache.kerby.kerberos.kerb.KrbErrorCode;
import org.apache.kerby.kerberos.kerb.common.EncryptionUtil;
import org.apache.kerby.kerberos.kerb.crypto.EncryptionHandler;
import org.apache.kerby.kerberos.kerb.identity.backend.MemoryIdentityBackend;
import org.apache.kerby.kerberos.kerb.request.KrbIdentity;
import org.apache.kerby.kerberos.kerb.server.KdcConfig;
import org.apache.kerby.kerberos.kerb.server.KdcConfigKey;
import org.apache.kerby.kerberos.kerb.server.KdcContext;
import org.apache.kerby.kerberos.kerb.server.KdcHandler;
import org.apache.kerby.kerberos.kerb.server.KdcSetting;
import org.apache.kerby.kerberos.kerb.server.preauth.PreauthHandler;
import org.apache.kerby.kerberos.kerb.type.KerberosTime;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionKey;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionType;
import org.apache.kerby.kerberos.kerb.type.base.KeyUsage;
import org.apache.kerby.kerberos.kerb.type.base.KrbError;
import org.apache.kerby.kerberos.kerb.type.base.KrbMessage;
import org.apache.kerby.kerberos.kerb.type.base.NameType;
import org.apache.kerby.kerberos.kerb.type.base.PrincipalName;
import org.apache.kerby.kerberos.kerb.type.kdc.AsRep;
import org.apache.kerby.kerberos.kerb.type.kdc.AsReq;
import org.apache.kerby.kerberos.kerb.type.kdc.KdcOptions;
import org.apache.kerby.kerberos.kerb.type.kdc.KdcReqBody;
import org.apache.kerby.kerberos.kerb.type.pa.PaData;
import org.apache.kerby.kerberos.kerb.type.pa.PaDataEntry;
import org.apache.kerby.kerberos.kerb.type.pa.PaDataType;
import org.apache.kerby.kerberos.kerb.type.pa.PaEncTsEnc;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests that the KDC only uses client keys of the configured encryption types.
 */
public class ClientKeyTest {
    private static final String REALM = "EXAMPLE.COM";
    private static final EncryptionType AES128 = EncryptionType.AES128_CTS_HMAC_SHA1_96;
    private static final EncryptionType AES256 = EncryptionType.AES256_CTS_HMAC_SHA1_96;
    private static final EncryptionType RC4 = EncryptionType.ARCFOUR_HMAC;

    private KdcConfig kdcConfig;
    private KdcHandler kdcHandler;
    private KrbIdentity alice;

    @BeforeEach
    public void setUp() throws Exception {
        MemoryIdentityBackend backend = new MemoryIdentityBackend();
        backend.initialize();
        alice = addIdentity(backend, "alice", AES128, AES256, RC4);
        addIdentity(backend, "legacy", RC4);
        addIdentity(backend, "krbtgt/" + REALM, AES128, AES256, RC4);

        kdcConfig = new KdcConfig();
        kdcConfig.setString(KdcConfigKey.KDC_REALM, REALM);
        kdcConfig.setString(KdcConfigKey.ENCRYPTION_TYPES, "aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96");
        KdcContext kdcContext = new KdcContext(new KdcSetting(kdcConfig, null));
        kdcContext.setIdentityService(backend);
        PreauthHandler preauthHandler = new PreauthHandler();
        preauthHandler.init();
        kdcContext.setPreauthHandler(preauthHandler);
        kdcHandler = new KdcHandler(kdcContext);
    }

    @Test
    public void testReplyKey() throws Exception {
        kdcConfig.setBoolean(KdcConfigKey.PREAUTH_REQUIRED, false);
        assertIssued(send("alice", null, RC4, AES128), AES128);
        // The client decides between the configured types
        assertIssued(send("alice", null, AES128, AES256), AES128);
        assertIssued(send("alice", null, AES256, AES128), AES256);
    }

    @Test
    public void testNoConfiguredKey() throws Exception {
        kdcConfig.setBoolean(KdcConfigKey.PREAUTH_REQUIRED, false);
        assertRejected(send("legacy", null, RC4, AES128), KrbErrorCode.KDC_ERR_ETYPE_NOSUPP);
        assertRejected(send("alice", null, RC4), KrbErrorCode.KDC_ERR_ETYPE_NOSUPP);
    }

    @Test
    public void testEncryptedTimestamp() throws Exception {
        assertIssued(send("alice", AES128, RC4, AES128), AES128);
        assertRejected(send("alice", RC4, RC4, AES128), KrbErrorCode.KDC_ERR_ETYPE_NOSUPP);
    }

    @Test
    public void testConfiguredWeakType() throws Exception {
        kdcConfig.setString(KdcConfigKey.ENCRYPTION_TYPES, "aes128-cts arcfour-hmac-md5");
        assertIssued(send("alice", RC4, RC4, AES128), RC4);
        assertIssued(send("alice", AES128, AES128, RC4), AES128);
    }

    private void assertIssued(KrbMessage reply, EncryptionType keyType) throws Exception {
        assertThat(reply).isInstanceOf(AsRep.class);
        assertThat(((AsRep) reply).getEncryptedEncPart().getEType()).isEqualTo(keyType);
        assertThat(EncryptionHandler.decrypt(((AsRep) reply).getEncryptedEncPart(), alice.getKey(keyType),
                KeyUsage.AS_REP_ENCPART)).isNotEmpty();
    }

    private static void assertRejected(KrbMessage reply, KrbErrorCode errorCode) {
        assertThat(reply).isInstanceOf(KrbError.class);
        assertThat(((KrbError) reply).getErrorCode()).isEqualTo(errorCode);
    }

    private KrbMessage send(String client, EncryptionType timestampKey,
                            EncryptionType... etypes) throws Exception {
        KdcReqBody body = new KdcReqBody();
        body.setKdcOptions(new KdcOptions());
        body.setCname(new PrincipalName(client, NameType.NT_PRINCIPAL));
        body.setRealm(REALM);
        body.setSname(new PrincipalName("krbtgt/" + REALM, NameType.NT_SRV_INST));
        body.setTill(KerberosTime.now().extend(KerberosTime.DAY));
        body.setNonce(1234);
        body.setEtypes(Arrays.asList(etypes));

        AsReq asReq = new AsReq();
        asReq.setReqBody(body);
        if (timestampKey != null) {
            PaEncTsEnc timestamp = new PaEncTsEnc();
            timestamp.setPaTimestamp(KerberosTime.now());
            PaData paData = new PaData();
            paData.addElement(new PaDataEntry(PaDataType.ENC_TIMESTAMP, KrbCodec.encode(EncryptionUtil.seal(
                    timestamp, alice.getKey(timestampKey), KeyUsage.AS_REQ_PA_ENC_TS))));
            asReq.setPaData(paData);
        }
        return KrbCodec.decodeMessage(kdcHandler.handleMessage(ByteBuffer.wrap(KrbCodec.encode(asReq)), false,
                InetAddress.getLoopbackAddress()));
    }

    private static KrbIdentity addIdentity(MemoryIdentityBackend backend, String name,
                                           EncryptionType... keyTypes) throws Exception {
        KrbIdentity identity = new KrbIdentity(name + "@" + REALM);
        for (EncryptionType keyType : keyTypes) {
            EncryptionKey key = EncryptionHandler.random2Key(keyType);
            identity.addKey(key);
        }
        identity.setExpireTime(KerberosTime.now().extend(KerberosTime.DAY));
        backend.addIdentity(identity);
        return identity;
    }
}
