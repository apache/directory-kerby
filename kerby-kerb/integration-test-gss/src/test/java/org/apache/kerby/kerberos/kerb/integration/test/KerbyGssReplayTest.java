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
package org.apache.kerby.kerberos.kerb.integration.test;

import org.apache.kerby.kerberos.kerb.gss.KerbyGssProvider;
import org.apache.kerby.kerberos.kerb.server.LoginTestBase;
import org.ietf.jgss.GSSContext;
import org.ietf.jgss.GSSCredential;
import org.ietf.jgss.GSSException;
import org.ietf.jgss.GSSManager;
import org.ietf.jgss.GSSName;
import org.ietf.jgss.Oid;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.security.auth.Subject;
import java.security.PrivilegedActionException;
import java.security.PrivilegedExceptionAction;
import java.security.Security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Checks that the Kerby GSS-API mechanism detects replayed AP-REQ tokens.
 */
public class KerbyGssReplayTest extends LoginTestBase {
    private static final String KRB5_OID = "1.2.840.113554.1.2.2";

    private String providerName;
    private GSSManager manager;
    private Oid krb5Oid;
    private Subject clientSubject;
    private Subject serverSubject;

    @BeforeEach
    @Override
    public void setUp() throws Exception {
        KerbyGssProvider provider = new KerbyGssProvider();
        providerName = provider.getName();
        Security.insertProviderAt(provider, 1);
        super.setUp();

        manager = GSSManager.getInstance();
        krb5Oid = new Oid(KRB5_OID);
        clientSubject = loginClientUsingTicketCache();
        serverSubject = loginServiceUsingKeytab();
    }

    @AfterEach
    public void removeProvider() {
        Security.removeProvider(providerName);
    }

    private static <T> T as(Subject subject, PrivilegedExceptionAction<T> action) throws Exception {
        try {
            return Subject.doAs(subject, action);
        } catch (PrivilegedActionException e) {
            throw e.getException();
        }
    }

    private GSSContext createInitiator(final boolean sequenceDet) throws Exception {
        return as(clientSubject, () -> {
            GSSName clientName = manager.createName(getClientPrincipal(), GSSName.NT_USER_NAME);
            GSSName serverName = manager.createName(getServerPrincipal(), GSSName.NT_USER_NAME);
            GSSCredential cred = manager.createCredential(clientName,
                GSSCredential.DEFAULT_LIFETIME, krb5Oid, GSSCredential.INITIATE_ONLY);
            GSSContext context = manager.createContext(serverName, krb5Oid, cred,
                GSSContext.DEFAULT_LIFETIME);
            context.requestMutualAuth(true);
            context.requestConf(true);
            context.requestInteg(true);
            context.requestSequenceDet(sequenceDet);
            return context;
        });
    }

    private GSSContext createAcceptor() throws Exception {
        return as(serverSubject, () -> {
            GSSName serverName = manager.createName(getServerPrincipal(), GSSName.NT_USER_NAME);
            GSSCredential cred = manager.createCredential(serverName,
                GSSCredential.DEFAULT_LIFETIME, krb5Oid, GSSCredential.ACCEPT_ONLY);
            return manager.createContext(cred);
        });
    }

    private byte[] init(final GSSContext initiator, final byte[] token) throws Exception {
        return as(clientSubject, () -> initiator.initSecContext(token, 0, token.length));
    }

    private byte[] accept(final GSSContext acceptor, final byte[] token) throws Exception {
        return as(serverSubject, () -> acceptor.acceptSecContext(token, 0, token.length));
    }

    /**
     * Establish a context pair and return the AP-REQ token that was used.
     */
    private byte[] establish(GSSContext initiator, GSSContext acceptor) throws Exception {
        byte[] apReq = init(initiator, new byte[0]);
        byte[] apRep = accept(acceptor, apReq);
        init(initiator, apRep);
        assertThat(initiator.isEstablished()).isTrue();
        assertThat(acceptor.isEstablished()).isTrue();
        return apReq;
    }

    @Test
    public void testReplayedApReqIsRejected() throws Exception {
        GSSContext initiator = createInitiator(true);
        byte[] apReq = establish(initiator, createAcceptor());

        // Sending the same AP-REQ to a new acceptor context must fail
        final GSSContext replayAcceptor = createAcceptor();
        GSSException e = assertThrows(GSSException.class, () -> accept(replayAcceptor, apReq));
        assertThat(e.getMessage()).contains("Request is a replay");
        assertThat(replayAcceptor.isEstablished()).isFalse();

        // A fresh AP-REQ from the same client is still accepted
        establish(createInitiator(true), createAcceptor());
    }

    @Test
    public void testSequenceDetectionCanBeDisabled() throws Exception {
        GSSContext initiator = createInitiator(false);
        GSSContext acceptor = createAcceptor();
        establish(initiator, acceptor);

        assertThat(initiator.getSequenceDetState()).isFalse();
        assertThat(initiator.getReplayDetState()).isTrue();
    }
}
