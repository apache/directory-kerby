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
package org.apache.kerby.kerberos.kerb.response;

import org.apache.kerby.kerberos.kerb.KrbCodec;
import org.apache.kerby.kerberos.kerb.KrbException;
import org.apache.kerby.kerberos.kerb.common.EncryptionUtil;
import org.apache.kerby.kerberos.kerb.crypto.EncryptionHandler;
import org.apache.kerby.kerberos.kerb.request.ApRequest;
import org.apache.kerby.kerberos.kerb.type.ap.ApRep;
import org.apache.kerby.kerberos.kerb.type.ap.ApReq;
import org.apache.kerby.kerberos.kerb.type.ap.Authenticator;
import org.apache.kerby.kerberos.kerb.type.base.CheckSum;
import org.apache.kerby.kerberos.kerb.type.base.CheckSumType;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionKey;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionType;
import org.apache.kerby.kerberos.kerb.type.base.KeyUsage;
import org.apache.kerby.kerberos.kerb.type.base.PrincipalName;
import org.apache.kerby.kerberos.kerb.type.kdc.EncTgsRepPart;
import org.apache.kerby.kerberos.kerb.type.ticket.EncTicketPart;
import org.apache.kerby.kerberos.kerb.type.ticket.SgtTicket;
import org.apache.kerby.kerberos.kerb.type.ticket.Ticket;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class ApResponseTest {
    private EncryptionKey sessionKey;
    private SgtTicket sgtTicket;

    @BeforeEach
    public void setUp() throws KrbException {
        sessionKey = EncryptionHandler.random2Key(EncryptionType.ARCFOUR_HMAC);
        EncTicketPart encTicketPart = new EncTicketPart();
        encTicketPart.setKey(sessionKey);
        Ticket ticket = new Ticket();
        ticket.setRealm("EXAMPLE.COM");
        ticket.setEncPart(encTicketPart);
        EncTgsRepPart encKdcRepPart = new EncTgsRepPart();
        encKdcRepPart.setKey(sessionKey);
        sgtTicket = new SgtTicket(ticket, encKdcRepPart);
    }

    private ApReq createGssApReq() throws KrbException {
        CheckSum checkSum = new CheckSum(CheckSumType.NONE, new byte[4]);
        return new ApRequest(new PrincipalName("client@EXAMPLE.COM"), sgtTicket, checkSum).getApReq();
    }

    @Test
    public void testEachGssApReqHasItsOwnSubKey() throws Exception {
        Set<EncryptionKey> keys = new HashSet<>();
        keys.add(sessionKey);
        for (int i = 0; i < 10; i++) {
            EncryptionKey subKey = createGssApReq().getAuthenticator().getSubKey();
            assertThat(subKey.getKeyType()).isEqualTo(sessionKey.getKeyType());
            assertThat(keys.add(subKey)).isTrue();
        }
    }

    @Test
    public void testServerSequenceNumberIsFarFromClient() throws Exception {
        ApReq apReq = createGssApReq();
        for (int client : new int[] {0, 1, 0x1FFFFFFF, 0x20000000, 0x3FFFFFFF, 0x40000000, Integer.MAX_VALUE,
            Integer.MIN_VALUE, -2}) {
            apReq.getAuthenticator().setSeqNumber(client);
            ApRep apRep = new ApResponse(apReq).getApRep();
            ApResponse.validate(sessionKey, apRep, apReq);
            int server = apRep.getEncRepPart().getSeqNumber();
            assertThat(server).isBetween(0, 0x3FFFFFFF);
            // The numbers wrap around
            assertThat(Integer.toUnsignedLong(server - client)).as("Client " + client)
                .isBetween(0x20000000L, 0xE0000000L);
        }
    }

    @Test
    public void testServerSequenceNumberIsRandomWithoutClientNumber() throws Exception {
        Set<Integer> numbers = new HashSet<>();
        for (int i = 0; i < 10; i++) {
            ApReq apReq = createGssApReq();
            Authenticator authenticator = new Authenticator();
            authenticator.setCtime(apReq.getAuthenticator().getCtime());
            authenticator.setCusec(apReq.getAuthenticator().getCusec());
            apReq.setAuthenticator(authenticator);
            numbers.add(new ApResponse(apReq).getApRep().getEncRepPart().getSeqNumber());
        }
        assertThat(numbers.size()).isGreaterThan(5);
    }

    @Test
    public void testClientWithoutSubKey() throws Exception {
        ApReq apReq = createGssApReq();
        apReq.getAuthenticator().setSubKey(null);
        ApRep apRep = new ApResponse(apReq).getApRep();

        ApRep received = KrbCodec.decode(KrbCodec.encode(apRep), ApRep.class);
        ApResponse.validate(sessionKey, received, apReq);
        assertThat(received.getEncRepPart().getSubkey()).isNull();
        assertThat(received.getEncRepPart().getSeqNumber()).isEqualTo(apRep.getEncRepPart().getSeqNumber());
        assertThrows(KrbException.class, () -> ApResponse.validate(
            EncryptionHandler.random2Key(EncryptionType.ARCFOUR_HMAC), received, apReq));
    }

    /**
     * Servers up to 2.1.2 encrypt the AP-REP with the subkey.
     */
    @Test
    public void testValidateAcceptsSubKey() throws Exception {
        ApReq apReq = createGssApReq();
        ApRep apRep = new ApResponse(apReq).getApRep();
        apRep.setEncryptedEncPart(EncryptionUtil.seal(apRep.getEncRepPart(),
            apReq.getAuthenticator().getSubKey(), KeyUsage.AP_REP_ENCPART));
        ApResponse.validate(sessionKey, apRep, apReq);

        apRep.setEncryptedEncPart(EncryptionUtil.seal(apRep.getEncRepPart(),
            EncryptionHandler.random2Key(EncryptionType.ARCFOUR_HMAC), KeyUsage.AP_REP_ENCPART));
        assertThrows(KrbException.class, () -> ApResponse.validate(sessionKey, apRep, apReq));
    }
}
