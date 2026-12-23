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
import org.ietf.jgss.MessageProp;
import org.ietf.jgss.Oid;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.security.auth.Subject;
import java.nio.charset.StandardCharsets;
import java.security.PrivilegedActionException;
import java.security.PrivilegedExceptionAction;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Checks that a Kerby GSS-API acceptor works with an initiator that uses the
 * JDK's own Kerberos mechanism.
 */
public class KerbyGssInteropTest extends LoginTestBase {
    private Oid krb5Oid;
    private GSSManager jdkManager;
    private GSSManager kerbyManager;
    private Subject clientSubject;
    private Subject serverSubject;

    @BeforeEach
    @Override
    public void setUp() throws Exception {
        super.setUp();

        krb5Oid = new Oid("1.2.840.113554.1.2.2");
        jdkManager = GSSManager.getInstance();
        kerbyManager = GSSManager.getInstance();
        kerbyManager.addProviderAtFront(new KerbyGssProvider(), krb5Oid);
        clientSubject = loginClientUsingTicketCache();
        serverSubject = loginServiceUsingKeytab();
    }

    private static <T> T as(Subject subject, PrivilegedExceptionAction<T> action) throws Exception {
        try {
            return Subject.doAs(subject, action);
        } catch (PrivilegedActionException e) {
            throw e.getException();
        }
    }

    private GSSContext createInitiator(final GSSManager manager) throws Exception {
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
            return context;
        });
    }

    private GSSContext createAcceptor(final GSSManager manager) throws Exception {
        return as(serverSubject, () -> {
            GSSName serverName = manager.createName(getServerPrincipal(), GSSName.NT_USER_NAME);
            GSSCredential cred = manager.createCredential(serverName,
                GSSCredential.DEFAULT_LIFETIME, krb5Oid, GSSCredential.ACCEPT_ONLY);
            return manager.createContext(cred);
        });
    }

    private void establish(final GSSContext initiator, final GSSContext acceptor) throws Exception {
        byte[] apReq = as(clientSubject, () -> initiator.initSecContext(new byte[0], 0, 0));
        byte[] apRep = as(serverSubject, () -> acceptor.acceptSecContext(apReq, 0, apReq.length));
        as(clientSubject, () -> initiator.initSecContext(apRep, 0, apRep.length));
        assertThat(initiator.isEstablished()).isTrue();
        assertThat(acceptor.isEstablished()).isTrue();
    }

    private static void assertInSequence(MessageProp prop) {
        assertThat(prop.isDuplicateToken()).as("duplicate").isFalse();
        assertThat(prop.isOldToken()).as("old").isFalse();
        assertThat(prop.isUnseqToken()).as("unsequenced").isFalse();
        assertThat(prop.isGapToken()).as("gap").isFalse();
    }

    /**
     * Send Wrap tokens, with and without privacy, and a MIC token.
     */
    private static void exchange(GSSContext sender, GSSContext receiver) throws GSSException {
        byte[] message = "message".getBytes(StandardCharsets.UTF_8);
        for (boolean privacy : new boolean[] {true, false}) {
            byte[] token = sender.wrap(message, 0, message.length, new MessageProp(0, privacy));
            MessageProp prop = new MessageProp(0, false);
            assertThat(receiver.unwrap(token, 0, token.length, prop)).isEqualTo(message);
            assertThat(prop.getPrivacy()).isEqualTo(privacy);
            assertInSequence(prop);
        }

        byte[] mic = sender.getMIC(message, 0, message.length, new MessageProp(0, false));
        MessageProp prop = new MessageProp(0, false);
        receiver.verifyMIC(mic, 0, mic.length, message, 0, message.length, prop);
        assertInSequence(prop);
    }

    /**
     * The acceptor must report the authenticated client as the source name,
     * and itself as the target name.
     */
    private void assertAcceptorNames(GSSContext acceptor) throws GSSException {
        assertThat(acceptor.getSrcName().toString()).isEqualTo(getClientPrincipal());
        assertThat(acceptor.getSrcName())
            .isEqualTo(kerbyManager.createName(getClientPrincipal(), GSSName.NT_USER_NAME));
        assertThat(acceptor.getTargName().toString()).isEqualTo(getServerPrincipal());
    }

    @Test
    public void testKerbyInitiatorWithKerbyAcceptor() throws Exception {
        GSSContext initiator = createInitiator(kerbyManager);
        GSSContext acceptor = createAcceptor(kerbyManager);
        establish(initiator, acceptor);
        assertAcceptorNames(acceptor);
        assertThat(initiator.getSrcName()).isEqualTo(acceptor.getSrcName());
        assertThat(initiator.getTargName()).isEqualTo(acceptor.getTargName());
        exchange(initiator, acceptor);
        exchange(acceptor, initiator);
    }

    @Test
    public void testJdkInitiatorWithKerbyAcceptor() throws Exception {
        GSSContext initiator = createInitiator(jdkManager);
        GSSContext acceptor = createAcceptor(kerbyManager);
        establish(initiator, acceptor);
        assertAcceptorNames(acceptor);
        exchange(initiator, acceptor);
        exchange(acceptor, initiator);
    }
}
