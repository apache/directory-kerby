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
import org.apache.kerby.kerberos.kerb.KrbConstant;
import org.apache.kerby.kerberos.kerb.KrbErrorCode;
import org.apache.kerby.kerberos.kerb.common.CheckSumUtil;
import org.apache.kerby.kerberos.kerb.common.EncryptionUtil;
import org.apache.kerby.kerberos.kerb.crypto.EncryptionHandler;
import org.apache.kerby.kerberos.kerb.crypto.fast.FastUtil;
import org.apache.kerby.kerberos.kerb.identity.backend.MemoryIdentityBackend;
import org.apache.kerby.kerberos.kerb.request.KrbIdentity;
import org.apache.kerby.kerberos.kerb.server.KdcConfig;
import org.apache.kerby.kerberos.kerb.server.KdcConfigKey;
import org.apache.kerby.kerberos.kerb.server.KdcContext;
import org.apache.kerby.kerberos.kerb.server.KdcHandler;
import org.apache.kerby.kerberos.kerb.server.KdcSetting;
import org.apache.kerby.kerberos.kerb.server.preauth.PreauthHandler;
import org.apache.kerby.kerberos.kerb.type.KerberosTime;
import org.apache.kerby.kerberos.kerb.type.ap.ApOptions;
import org.apache.kerby.kerberos.kerb.type.ap.ApReq;
import org.apache.kerby.kerberos.kerb.type.ap.Authenticator;
import org.apache.kerby.kerberos.kerb.type.base.CheckSumType;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionKey;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionType;
import org.apache.kerby.kerberos.kerb.type.base.KeyUsage;
import org.apache.kerby.kerberos.kerb.type.base.KrbError;
import org.apache.kerby.kerberos.kerb.type.base.KrbMessage;
import org.apache.kerby.kerberos.kerb.type.base.NameType;
import org.apache.kerby.kerberos.kerb.type.base.PrincipalName;
import org.apache.kerby.kerberos.kerb.type.base.TransitedEncoding;
import org.apache.kerby.kerberos.kerb.type.base.TransitedEncodingType;
import org.apache.kerby.kerberos.kerb.type.fast.ArmorType;
import org.apache.kerby.kerberos.kerb.type.fast.FastOptions;
import org.apache.kerby.kerberos.kerb.type.fast.KrbFastArmor;
import org.apache.kerby.kerberos.kerb.type.fast.KrbFastArmoredReq;
import org.apache.kerby.kerberos.kerb.type.fast.KrbFastReq;
import org.apache.kerby.kerberos.kerb.type.fast.PaFxFastRequest;
import org.apache.kerby.kerberos.kerb.type.kdc.AsRep;
import org.apache.kerby.kerberos.kerb.type.kdc.AsReq;
import org.apache.kerby.kerberos.kerb.type.kdc.KdcOptions;
import org.apache.kerby.kerberos.kerb.type.kdc.KdcReqBody;
import org.apache.kerby.kerberos.kerb.type.pa.PaData;
import org.apache.kerby.kerberos.kerb.type.pa.PaDataEntry;
import org.apache.kerby.kerberos.kerb.type.pa.PaDataType;
import org.apache.kerby.kerberos.kerb.type.ticket.EncTicketPart;
import org.apache.kerby.kerberos.kerb.type.ticket.Ticket;
import org.apache.kerby.kerberos.kerb.type.ticket.TicketFlag;
import org.apache.kerby.kerberos.kerb.type.ticket.TicketFlags;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.util.Collections;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests how the KDC checks the ticket and the authenticator of a FAST armor.
 */
public class FastArmorTest {
    private static final String REALM = "EXAMPLE.COM";
    private static final EncryptionType ETYPE = EncryptionType.AES128_CTS_HMAC_SHA1_96;
    private static final long MINUTE = 60 * 1000L;

    private final EncryptionKey tgsKey = newKey();
    private final EncryptionKey sessionKey = newKey();
    private final EncryptionKey subKey = newKey();
    private final KerberosTime now = KerberosTime.now();
    private KdcHandler kdcHandler;
    private Ticket ticket;
    private EncTicketPart encTicketPart;
    private Authenticator authenticator;
    private EncryptionKey ticketKey = tgsKey;

    @BeforeEach
    public void setUp() throws Exception {
        MemoryIdentityBackend backend = new MemoryIdentityBackend();
        backend.initialize();
        addIdentity(backend, "krbtgt/" + REALM, tgsKey);
        addIdentity(backend, "alice", newKey());

        KdcConfig kdcConfig = new KdcConfig();
        kdcConfig.setString(KdcConfigKey.KDC_REALM, REALM);
        kdcConfig.setBoolean(KdcConfigKey.PREAUTH_REQUIRED, false);
        KdcContext kdcContext = new KdcContext(new KdcSetting(kdcConfig, null));
        kdcContext.setIdentityService(backend);
        PreauthHandler preauthHandler = new PreauthHandler();
        preauthHandler.init();
        kdcContext.setPreauthHandler(preauthHandler);
        kdcHandler = new KdcHandler(kdcContext);

        TicketFlags flags = new TicketFlags();
        flags.setFlag(TicketFlag.INITIAL);
        encTicketPart = new EncTicketPart();
        encTicketPart.setFlags(flags);
        encTicketPart.setKey(sessionKey);
        encTicketPart.setCname(new PrincipalName("host/client", NameType.NT_PRINCIPAL));
        encTicketPart.setCrealm(REALM);
        TransitedEncoding transited = new TransitedEncoding();
        transited.setTrType(TransitedEncodingType.DOMAIN_X500_COMPRESS);
        transited.setContents(new byte[0]);
        encTicketPart.setTransited(transited);
        encTicketPart.setAuthTime(now.extend(-60 * MINUTE));
        encTicketPart.setEndTime(now.extend(60 * MINUTE));

        ticket = new Ticket();
        ticket.setSname(new PrincipalName("krbtgt/" + REALM, NameType.NT_SRV_INST));
        ticket.setRealm(REALM);

        authenticator = new Authenticator();
        authenticator.setAuthenticatorVno(5);
        authenticator.setCname(new PrincipalName("host/client", NameType.NT_PRINCIPAL));
        authenticator.setCrealm(REALM);
        authenticator.setCtime(now);
        authenticator.setCusec(0);
        authenticator.setSubKey(subKey);
    }

    @Test
    public void testValidArmor() throws Exception {
        assertThat(send()).isInstanceOf(AsRep.class);
        // Clients may use the same armor for each request of an exchange
        byte[] request = armoredRequest();
        assertThat(send(request)).isInstanceOf(AsRep.class);
        assertThat(send(request)).isInstanceOf(AsRep.class);
    }

    @Test
    public void testNameTypeIsIgnored() throws Exception {
        authenticator.setCname(new PrincipalName("host/client", NameType.NT_SRV_HST));
        assertThat(send()).isInstanceOf(AsRep.class);
    }

    @Test
    public void testTicketTimes() throws Exception {
        encTicketPart.setEndTime(now.extend(-10 * MINUTE));
        assertRejected(KrbErrorCode.KRB_AP_ERR_TKT_EXPIRED);
        encTicketPart.setEndTime(now.extend(-2 * MINUTE));
        assertThat(send()).isInstanceOf(AsRep.class);

        encTicketPart.setEndTime(now.extend(60 * MINUTE));
        encTicketPart.setStartTime(now.extend(10 * MINUTE));
        assertRejected(KrbErrorCode.KRB_AP_ERR_TKT_NYV);
        encTicketPart.setStartTime(now.extend(2 * MINUTE));
        assertThat(send()).isInstanceOf(AsRep.class);
    }

    @Test
    public void testInvalidTicket() throws Exception {
        encTicketPart.getFlags().setFlag(TicketFlag.INVALID);
        assertRejected(KrbErrorCode.KRB_AP_ERR_TKT_NYV);
    }

    @Test
    public void testAuthenticatorTime() throws Exception {
        authenticator.setCtime(now.extend(-10 * MINUTE));
        assertRejected(KrbErrorCode.KRB_AP_ERR_SKEW);
        authenticator.setCtime(now.extend(10 * MINUTE));
        assertRejected(KrbErrorCode.KRB_AP_ERR_SKEW);
    }

    @Test
    public void testOtherClient() throws Exception {
        authenticator.setCname(new PrincipalName("host/other", NameType.NT_PRINCIPAL));
        assertRejected(KrbErrorCode.KRB_AP_ERR_BADMATCH);
        authenticator.setCname(new PrincipalName("host/client", NameType.NT_PRINCIPAL));
        authenticator.setCrealm("OTHER.COM");
        assertRejected(KrbErrorCode.KRB_AP_ERR_BADMATCH);
    }

    @Test
    public void testAnonymousClient() throws Exception {
        PrincipalName anonymous = new PrincipalName(KrbConstant.ANONYMOUS_PRINCIPAL, NameType.NT_WELLKNOWN);
        encTicketPart.setCname(anonymous);
        encTicketPart.setCrealm("WELLKNOWN:ANONYMOUS");
        assertRejected(KrbErrorCode.KRB_AP_ERR_BADMATCH);
        authenticator.setCname(anonymous);
        assertThat(send()).isInstanceOf(AsRep.class);
        authenticator.setCrealm("WELLKNOWN:ANONYMOUS");
        assertThat(send()).isInstanceOf(AsRep.class);
    }

    @Test
    public void testNoClientRealm() throws Exception {
        // Sent by Kerby clients up to 2.1.2
        authenticator.setCrealm(null);
        assertThat(send()).isInstanceOf(AsRep.class);
    }

    @Test
    public void testNoSubKey() throws Exception {
        authenticator.setSubKey(null);
        assertRejected(KrbErrorCode.KDC_ERR_POLICY);
    }

    @Test
    public void testTicketForOtherServer() throws Exception {
        ticket.setSname(new PrincipalName("host/server", NameType.NT_SRV_HST));
        assertRejected(KrbErrorCode.KRB_AP_ERR_NOT_US);
    }

    @Test
    public void testNoKeyForEncryptionType() throws Exception {
        ticketKey = EncryptionHandler.random2Key(EncryptionType.AES256_CTS_HMAC_SHA1_96);
        assertRejected(KrbErrorCode.KRB_AP_ERR_NOKEY);
    }

    private void assertRejected(KrbErrorCode errorCode) throws Exception {
        KrbMessage reply = send();
        assertThat(reply).isInstanceOf(KrbError.class);
        assertThat(((KrbError) reply).getErrorCode()).isEqualTo(errorCode);
    }

    private KrbMessage send() throws Exception {
        return send(armoredRequest());
    }

    private KrbMessage send(byte[] request) throws Exception {
        return KrbCodec.decodeMessage(kdcHandler.handleMessage(ByteBuffer.wrap(request), false,
                InetAddress.getLoopbackAddress()));
    }

    private byte[] armoredRequest() throws Exception {
        KdcReqBody body = new KdcReqBody();
        body.setKdcOptions(new KdcOptions());
        body.setCname(new PrincipalName("alice", NameType.NT_PRINCIPAL));
        body.setRealm(REALM);
        body.setSname(new PrincipalName("krbtgt/" + REALM, NameType.NT_SRV_INST));
        body.setTill(now.extend(KerberosTime.DAY));
        body.setNonce(1234);
        body.setEtypes(Collections.singletonList(ETYPE));

        ticket.setEncryptedEncPart(EncryptionUtil.seal(encTicketPart, ticketKey, KeyUsage.KDC_REP_TICKET));
        ApReq apReq = new ApReq();
        apReq.setApOptions(new ApOptions());
        apReq.setTicket(ticket);
        apReq.setEncryptedAuthenticator(EncryptionUtil.seal(authenticator, sessionKey, KeyUsage.AP_REQ_AUTH));
        KrbFastArmor armor = new KrbFastArmor();
        armor.setArmorType(ArmorType.ARMOR_AP_REQUEST);
        armor.setArmorValue(KrbCodec.encode(apReq));

        EncryptionKey armorKey = FastUtil.makeArmorKey(subKey, sessionKey);
        KrbFastReq fastReq = new KrbFastReq();
        fastReq.setFastOptions(new FastOptions());
        fastReq.setKdcReqBody(body);
        KrbFastArmoredReq armoredReq = new KrbFastArmoredReq();
        armoredReq.setArmor(armor);
        armoredReq.setReqChecksum(CheckSumUtil.makeCheckSumWithKey(CheckSumType.NONE,
                KrbCodec.encode(body), armorKey, KeyUsage.FAST_REQ_CHKSUM));
        armoredReq.setEncryptedFastReq(EncryptionUtil.seal(fastReq, armorKey, KeyUsage.FAST_ENC));
        PaFxFastRequest paFxFastRequest = new PaFxFastRequest();
        paFxFastRequest.setFastArmoredReq(armoredReq);

        PaData paData = new PaData();
        paData.addElement(new PaDataEntry(PaDataType.FX_FAST, KrbCodec.encode(paFxFastRequest)));
        AsReq asReq = new AsReq();
        asReq.setReqBody(body);
        asReq.setPaData(paData);
        return KrbCodec.encode(asReq);
    }

    private static void addIdentity(MemoryIdentityBackend backend, String name,
                                    EncryptionKey key) throws Exception {
        KrbIdentity identity = new KrbIdentity(name + "@" + REALM);
        identity.addKey(key);
        identity.setExpireTime(KerberosTime.now().extend(KerberosTime.DAY));
        backend.addIdentity(identity);
    }

    private static EncryptionKey newKey() {
        try {
            return EncryptionHandler.random2Key(ETYPE);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
