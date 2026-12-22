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
package org.apache.kerby.kerberos.kerb.request;

import org.apache.kerby.kerberos.kerb.KrbErrorCode;
import org.apache.kerby.kerberos.kerb.KrbException;
import org.apache.kerby.kerberos.kerb.common.EncryptionUtil;
import org.apache.kerby.kerberos.kerb.crypto.EncryptionHandler;
import org.apache.kerby.kerberos.kerb.type.KerberosTime;
import org.apache.kerby.kerberos.kerb.type.ap.ApReq;
import org.apache.kerby.kerberos.kerb.type.ap.Authenticator;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionKey;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionType;
import org.apache.kerby.kerberos.kerb.type.base.KeyUsage;
import org.apache.kerby.kerberos.kerb.type.base.PrincipalName;
import org.apache.kerby.kerberos.kerb.type.kdc.EncTgsRepPart;
import org.apache.kerby.kerberos.kerb.type.ticket.EncTicketPart;
import org.apache.kerby.kerberos.kerb.type.ticket.SgtTicket;
import org.apache.kerby.kerberos.kerb.type.ticket.Ticket;
import org.apache.kerby.kerberos.kerb.type.ticket.TicketFlag;
import org.apache.kerby.kerberos.kerb.type.ticket.TicketFlags;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests for AP-REQ validation in {@link ApRequest}.
 */
public class ApRequestTest {
    private static final String REALM = "EXAMPLE.COM";
    private static final long SKEW = 5 * 60 * 1000L;

    private EncryptionKey serviceKey;
    private EncryptionKey sessionKey;
    private PrincipalName client;

    @BeforeEach
    public void setUp() throws KrbException {
        serviceKey = EncryptionHandler.random2Key(EncryptionType.AES128_CTS_HMAC_SHA1_96);
        sessionKey = EncryptionHandler.random2Key(EncryptionType.AES128_CTS_HMAC_SHA1_96);
        client = new PrincipalName("client@" + REALM);
    }

    private ApReq createApReq(TicketFlags flags) throws KrbException {
        KerberosTime now = KerberosTime.now();
        EncTicketPart encTicketPart = new EncTicketPart();
        encTicketPart.setFlags(flags);
        encTicketPart.setKey(sessionKey);
        encTicketPart.setCname(client);
        encTicketPart.setCrealm(REALM);
        encTicketPart.setAuthTime(now);
        encTicketPart.setEndTime(now.extend(60 * 60 * 1000L));

        Ticket ticket = new Ticket();
        ticket.setRealm(REALM);
        ticket.setSname(new PrincipalName("service/host@" + REALM));
        ticket.setEncryptedEncPart(EncryptionUtil.seal(encTicketPart, serviceKey, KeyUsage.KDC_REP_TICKET));

        EncTgsRepPart encKdcRepPart = new EncTgsRepPart();
        encKdcRepPart.setKey(sessionKey);
        return new ApRequest(client, new SgtTicket(ticket, encKdcRepPart)).getApReq();
    }

    /**
     * Simulate receiving the AP-REQ: decode its bytes, so that nothing
     * decrypted on the sending side is carried over.
     */
    private static ApReq receive(ApReq apReq) throws Exception {
        ApReq received = new ApReq();
        received.decode(apReq.encode());
        return received;
    }

    private static KrbErrorCode errorCode(KrbException e) {
        return e.getKrbErrorCode();
    }

    @Test
    public void testValidApReqIsAccepted() throws Exception {
        ApReq apReq = createApReq(new TicketFlags());
        ApRequest.validate(serviceKey, receive(apReq), null, SKEW, new ApReplayCache());
    }

    @Test
    public void testReplayIsRejected() throws Exception {
        ApReplayCache cache = new ApReplayCache();
        ApReq apReq = createApReq(new TicketFlags());
        ApRequest.validate(serviceKey, receive(apReq), null, SKEW, cache);

        KrbException e = assertThrows(KrbException.class,
            () -> ApRequest.validate(serviceKey, receive(apReq), null, SKEW, cache));
        assertThat(errorCode(e)).isEqualTo(KrbErrorCode.KRB_AP_ERR_REPEAT);

        // A different AP-REQ for the same ticket is still accepted
        ApRequest.validate(serviceKey, receive(createApReq(new TicketFlags())), null, SKEW, cache);
    }

    @Test
    public void testDefaultCacheDetectsReplay() throws Exception {
        ApReq apReq = createApReq(new TicketFlags());
        ApRequest.validate(serviceKey, receive(apReq), null, SKEW);

        KrbException e = assertThrows(KrbException.class,
            () -> ApRequest.validate(serviceKey, receive(apReq), null, SKEW));
        assertThat(errorCode(e)).isEqualTo(KrbErrorCode.KRB_AP_ERR_REPEAT);
    }

    @Test
    public void testInvalidTicketIsRejected() throws Exception {
        TicketFlags flags = new TicketFlags();
        flags.setFlag(TicketFlag.INVALID);
        ApReq apReq = createApReq(flags);

        KrbException e = assertThrows(KrbException.class,
            () -> ApRequest.validate(serviceKey, receive(apReq), null, SKEW, new ApReplayCache()));
        assertThat(errorCode(e)).isEqualTo(KrbErrorCode.KRB_AP_ERR_TKT_NYV);
    }

    @Test
    public void testZeroSkewStillChecksTime() throws Exception {
        ApReq apReq = createApReq(new TicketFlags());

        // Re-seal the authenticator with a ctime an hour in the past
        Authenticator authenticator = apReq.getAuthenticator();
        authenticator.setCtime(new KerberosTime(System.currentTimeMillis() - 60 * 60 * 1000L));
        apReq.setEncryptedAuthenticator(EncryptionUtil.seal(authenticator, sessionKey, KeyUsage.AP_REQ_AUTH));

        KrbException e = assertThrows(KrbException.class,
            () -> ApRequest.validate(serviceKey, receive(apReq), null, 0, new ApReplayCache()));
        assertThat(errorCode(e)).isEqualTo(KrbErrorCode.KRB_AP_ERR_SKEW);
    }

    @Test
    public void testAuthenticatorHasSequenceNumber() throws Exception {
        ApReq apReq = createApReq(new TicketFlags());
        int seqNumber = apReq.getAuthenticator().getSeqNumber();
        assertThat(seqNumber).isBetween(0, 0x3FFFFFFF);
    }

    @Test
    public void testExpiredCacheEntryIsReplaced() {
        ApReplayCache cache = new ApReplayCache();
        byte[] authenticator = new byte[] {1, 2, 3};
        long past = System.currentTimeMillis() - 1000;
        assertThat(cache.checkAndRecord(authenticator, past)).isTrue();
        // The earlier entry has expired, so it no longer blocks the same bytes
        assertThat(cache.checkAndRecord(authenticator, System.currentTimeMillis() + SKEW)).isTrue();
        assertThat(cache.checkAndRecord(authenticator, System.currentTimeMillis() + SKEW)).isFalse();
    }
}
