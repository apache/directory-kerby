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
package org.apache.kerby.kerberos.kdc;

import org.apache.kerby.KOptions;
import org.apache.kerby.kerberos.kerb.KrbConstant;
import org.apache.kerby.kerberos.kerb.KrbException;
import org.apache.kerby.kerberos.kerb.ccache.Credential;
import org.apache.kerby.kerberos.kerb.client.KrbConfigKey;
import org.apache.kerby.kerberos.kerb.client.KrbKdcOption;
import org.apache.kerby.kerberos.kerb.client.KrbOption;
import org.apache.kerby.kerberos.kerb.client.KrbPkinitClient;
import org.apache.kerby.kerberos.kerb.common.EncryptionUtil;
import org.apache.kerby.kerberos.kerb.common.KrbUtil;
import org.apache.kerby.kerberos.kerb.server.KdcConfigKey;
import org.apache.kerby.kerberos.kerb.server.KdcTestBase;
import org.apache.kerby.kerberos.kerb.type.base.KeyUsage;
import org.apache.kerby.kerberos.kerb.type.base.NameType;
import org.apache.kerby.kerberos.kerb.type.ticket.EncTicketPart;
import org.apache.kerby.kerberos.kerb.type.ticket.SgtTicket;
import org.apache.kerby.kerberos.kerb.type.ticket.TgtTicket;
import org.apache.kerby.kerberos.kerb.type.ticket.TicketFlag;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.File;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Anonymous PKINIT test.
 */
public class AnonymousPkinitKdcTest extends KdcTestBase {
    private String serverPrincipal;
    private KrbPkinitClient pkinitClient;

    @BeforeEach
    public void setUp() throws Exception {
        super.setUp();

        pkinitClient = getPkinitClient();
    }

    @Override
    protected void configKdcSeverAndClient() {
        super.configKdcSeverAndClient();

        String pkinitIdentity = getClass().getResource("/pkinit/kdc.pem").getPath() + ","
                + getClass().getResource("/pkinit/kdc.key").getPath();
        getKdcServer().getKdcConfig().setString(KdcConfigKey.PKINIT_IDENTITY, pkinitIdentity);

        String pkinitAnchors = getClass().getResource("/cacerttest.pem").getPath();
        getKrbClient().getKrbConfig().setString(KrbConfigKey.PKINIT_ANCHORS, pkinitAnchors);
    }

    @Override
    protected void createPrincipals() throws KrbException {
        super.createPrincipals();
        //Anonymity support is not enabled by default.
        //To enable it, you must create the principal WELLKNOWN/ANONYMOUS
        getKdcServer().createPrincipal(KrbConstant.ANONYMOUS_PRINCIPAL);
    }

    @Test
    public void testAnonymity() throws Exception {
        TgtTicket tgt;

        try {
            tgt = pkinitClient.requestTgt();
        } catch (KrbException te) {
            te.printStackTrace();
            Assertions.fail();
            return;
        }
        assertThat(tgt).isNotNull();

        serverPrincipal = getServerPrincipal();
        SgtTicket tkt = pkinitClient.requestSgt(tgt, serverPrincipal);
        assertThat(tkt).isNotNull();

        assertThat(tgt.getClientPrincipal()).isEqualTo(KrbUtil.makeAnonymousPrincipal());
        assertThat(tgt.getClientPrincipal().getRealm()).isEqualTo("WELLKNOWN:ANONYMOUS");
        EncTicketPart encPart = EncryptionUtil.unseal(tkt.getTicket().getEncryptedEncPart(),
                getKdcServer().getIdentityService().getIdentity(serverPrincipal).getKey(
                        tkt.getTicket().getEncryptedEncPart().getEType()),
                KeyUsage.KDC_REP_TICKET, EncTicketPart.class);
        assertThat(encPart.getCname().getNameStrings()).containsExactly("WELLKNOWN", "ANONYMOUS");
        assertThat(encPart.getCname().getNameType()).isEqualTo(NameType.NT_WELLKNOWN);
        assertThat(encPart.getCrealm()).isEqualTo("WELLKNOWN:ANONYMOUS");
        assertThat(encPart.getFlags().isFlagSet(TicketFlag.ANONYMOUS)).isTrue();
    }

    @Test
    public void testKdcIdentityWithoutKey() {
        for (String identity : new String[] {"/pkinit/kdc.pem", "/pkinit/kdc.key"}) {
            getKdcServer().getKdcConfig().setString(KdcConfigKey.PKINIT_IDENTITY,
                    getClass().getResource(identity).getPath());
            assertThatThrownBy(() -> pkinitClient.requestTgt()).isInstanceOf(KrbException.class);
        }
    }

    @Test
    public void testCredentialCache() throws Exception {
        File ccache = new File(getTestDir(), "anonymous.cc");
        pkinitClient.storeTicket(pkinitClient.requestTgt(), ccache);

        Credential credential = pkinitClient.getCredentialFromFile(ccache);
        assertThat(credential.getClientName().getRealm()).isEqualTo("WELLKNOWN:ANONYMOUS");
        assertThat(pkinitClient.requestSgt(ccache, getServerPrincipal())).isNotNull();
    }

    @Test
    public void testRestrictAnonymousToTgt() throws Exception {
        getKdcServer().getKdcConfig().setBoolean(KdcConfigKey.RESTRICT_ANONYMOUS_TO_TGT, true);
        TgtTicket tgt = pkinitClient.requestTgt();
        assertThatThrownBy(() -> pkinitClient.requestSgt(tgt, getServerPrincipal()))
                .isInstanceOf(KrbException.class).hasMessageContaining("policy");
    }

    @Test
    public void testAnonymousServiceTicketForNamedClient() throws Exception {
        TgtTicket tgt = getKrbClient().requestTgt(getClientPrincipal(), getClientPassword());
        KOptions options = new KOptions();
        options.add(KrbOption.USE_TGT, tgt);
        options.add(KrbOption.SERVER_PRINCIPAL, getServerPrincipal());
        options.add(KrbKdcOption.REQUEST_ANONYMOUS);
        assertThatThrownBy(() -> getKrbClient().requestSgt(options))
                .isInstanceOf(KrbException.class).hasMessageContaining("requested option");
    }
}
