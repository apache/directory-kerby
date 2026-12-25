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
package org.apache.kerby.kerberos.kerb.server;

import org.apache.kerby.kerberos.kerb.KrbCodec;
import org.apache.kerby.kerberos.kerb.crypto.EncryptionHandler;
import org.apache.kerby.kerberos.kerb.identity.backend.MemoryIdentityBackend;
import org.apache.kerby.kerberos.kerb.request.KrbIdentity;
import org.apache.kerby.kerberos.kerb.server.preauth.PreauthHandler;
import org.apache.kerby.kerberos.kerb.type.KerberosTime;
import org.apache.kerby.kerberos.kerb.type.ap.ApOptions;
import org.apache.kerby.kerberos.kerb.type.ap.ApReq;
import org.apache.kerby.kerberos.kerb.type.base.EncryptedData;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionType;
import org.apache.kerby.kerberos.kerb.type.base.KrbError;
import org.apache.kerby.kerberos.kerb.type.base.KrbMessage;
import org.apache.kerby.kerberos.kerb.type.base.NameType;
import org.apache.kerby.kerberos.kerb.type.base.PrincipalName;
import org.apache.kerby.kerberos.kerb.type.kdc.KdcOptions;
import org.apache.kerby.kerberos.kerb.type.kdc.KdcReqBody;
import org.apache.kerby.kerberos.kerb.type.kdc.TgsReq;
import org.apache.kerby.kerberos.kerb.type.pa.PaData;
import org.apache.kerby.kerberos.kerb.type.pa.PaDataEntry;
import org.apache.kerby.kerberos.kerb.type.pa.PaDataType;
import org.apache.kerby.kerberos.kerb.type.ticket.Ticket;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.util.Collections;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests that the errors sent to clients don't contain internal details.
 */
public class KdcErrorTextTest {
    private static final String REALM = "EXAMPLE.COM";
    private static final EncryptionType AES128 = EncryptionType.AES128_CTS_HMAC_SHA1_96;

    private KdcHandler kdcHandler;

    @BeforeEach
    public void setUp() throws Exception {
        MemoryIdentityBackend backend = new MemoryIdentityBackend();
        backend.initialize();
        for (String name : new String[] {"krbtgt/" + REALM + "@" + REALM, "krbtgt/" + REALM + "@TRUSTED.COM"}) {
            KrbIdentity identity = new KrbIdentity(name);
            identity.addKey(EncryptionHandler.random2Key(AES128));
            backend.addIdentity(identity);
        }

        KdcConfig kdcConfig = new KdcConfig();
        kdcConfig.setString(KdcConfigKey.KDC_REALM, REALM);
        KdcContext kdcContext = new KdcContext(new KdcSetting(kdcConfig, null));
        kdcContext.setIdentityService(backend);
        PreauthHandler preauthHandler = new PreauthHandler();
        preauthHandler.init();
        kdcContext.setPreauthHandler(preauthHandler);
        kdcHandler = new KdcHandler(kdcContext);
    }

    @Test
    public void testRemoteRealms() throws Exception {
        // There is no key of this type for any realm
        KrbError trusted = requestWithTicketOf("TRUSTED.COM", EncryptionType.AES256_CTS_HMAC_SHA1_96);
        KrbError unknown = requestWithTicketOf("UNKNOWN.COM", EncryptionType.AES256_CTS_HMAC_SHA1_96);
        assertGenericText(trusted);
        assertGenericText(unknown);
        assertThat(trusted.getErrorCode()).isEqualTo(unknown.getErrorCode());
        assertThat(trusted.getEtext()).isEqualTo(unknown.getEtext());
    }

    @Test
    public void testUnexpectedException() throws Exception {
        PaDataEntry paData = new PaDataEntry(PaDataType.TGS_REQ, KrbCodec.encode(new ApReq()));
        assertGenericText(send(paData));
    }

    @Test
    public void testMalformedPaData() throws Exception {
        assertGenericText(send(new PaDataEntry(PaDataType.TGS_REQ, new byte[] {1, 2, 3})));
    }

    @Test
    public void testMalformedMessage() throws Exception {
        assertGenericText(send(new byte[] {0x6a, 0x03, 0x02, 0x01}));
    }

    private static void assertGenericText(KrbError error) {
        assertThat(error.getEtext()).isEqualTo(error.getErrorCode().getMessage());
    }

    private KrbError requestWithTicketOf(String realm, EncryptionType keyType) throws Exception {
        EncryptedData encrypted = new EncryptedData();
        encrypted.setEType(keyType);
        encrypted.setCipher(new byte[64]);
        Ticket ticket = new Ticket();
        ticket.setRealm(realm);
        ticket.setSname(new PrincipalName("krbtgt/" + REALM, NameType.NT_SRV_INST));
        ticket.setEncryptedEncPart(encrypted);
        ApReq apReq = new ApReq();
        apReq.setApOptions(new ApOptions());
        apReq.setTicket(ticket);
        apReq.setEncryptedAuthenticator(encrypted);
        return send(new PaDataEntry(PaDataType.TGS_REQ, KrbCodec.encode(apReq)));
    }

    private KrbError send(PaDataEntry entry) throws Exception {
        KdcReqBody body = new KdcReqBody();
        body.setKdcOptions(new KdcOptions());
        body.setRealm(REALM);
        body.setSname(new PrincipalName("krbtgt/" + REALM, NameType.NT_SRV_INST));
        body.setTill(KerberosTime.now().extend(KerberosTime.DAY));
        body.setNonce(1234);
        body.setEtypes(Collections.singletonList(AES128));
        PaData paData = new PaData();
        paData.addElement(entry);
        TgsReq tgsReq = new TgsReq();
        tgsReq.setReqBody(body);
        tgsReq.setPaData(paData);
        return send(KrbCodec.encode(tgsReq));
    }

    private KrbError send(byte[] request) throws Exception {
        KrbMessage reply = KrbCodec.decodeMessage(kdcHandler.handleMessage(ByteBuffer.wrap(request), false,
                InetAddress.getLoopbackAddress()));
        assertThat(reply).isInstanceOf(KrbError.class);
        return (KrbError) reply;
    }
}
