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

import org.apache.kerby.kerberos.kerb.KrbErrorCode;
import org.apache.kerby.kerberos.kerb.KrbException;
import org.apache.kerby.kerberos.kerb.client.KrbConfigKey;
import org.apache.kerby.kerberos.kerb.keytab.Keytab;
import org.apache.kerby.kerberos.kerb.keytab.KeytabEntry;
import org.apache.kerby.kerberos.kerb.type.KerberosTime;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionKey;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionType;
import org.apache.kerby.kerberos.kerb.type.base.PrincipalName;
import org.apache.kerby.kerberos.kerb.type.ticket.SgtTicket;
import org.apache.kerby.kerberos.kerb.type.ticket.TgtTicket;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests logins if the client and the KDC permit different encryption types.
 */
public class EncryptionTypeNegotiationTest extends KdcTestBase {
    private static final String AES256 = "aes256-cts-hmac-sha1-96";
    private static final String AES128 = "aes128-cts-hmac-sha1-96";
    private static final String RC4 = "arcfour-hmac";
    private static final String CAMELLIA = "camellia256-cts-cmac";

    private File keytabFile;

    @BeforeEach
    public void createKeytabFile(@TempDir File directory) {
        keytabFile = new File(directory, "client.keytab");
    }

    @Test
    public void testKdcWithoutRc4() throws Exception {
        configure(AES128, RC4 + " " + AES128);
        assertLogin(EncryptionType.AES128_CTS_HMAC_SHA1_96);
    }

    @Test
    public void testKdcWithRc4Only() throws Exception {
        configure(RC4, AES128 + " " + RC4);
        assertLogin(EncryptionType.ARCFOUR_HMAC);
    }

    @Test
    public void testKdcWithoutAes256() throws Exception {
        configure(AES128, AES256 + " " + AES128);
        assertLogin(EncryptionType.AES128_CTS_HMAC_SHA1_96);
    }

    @Test
    public void testCamellia() throws Exception {
        configure(CAMELLIA, CAMELLIA);
        assertLogin(EncryptionType.CAMELLIA256_CTS_CMAC);
        configure(CAMELLIA, AES256 + " " + AES128 + " " + CAMELLIA);
        assertLogin(EncryptionType.CAMELLIA256_CTS_CMAC);
    }

    @Test
    public void testNoCommonType() throws Exception {
        configure(AES128, AES256 + " " + RC4);
        assertThatThrownBy(() -> getKrbClient().requestTgt(getClientPrincipal(), getClientPassword()))
            .isInstanceOf(KrbException.class).hasMessageContaining(KrbErrorCode.KDC_ERR_ETYPE_NOSUPP.name());
    }

    @Test
    public void testWrongPassword() throws Exception {
        configure(AES128, AES256 + " " + AES128);
        assertThatThrownBy(() -> getKrbClient().requestTgt(getClientPrincipal(), "wrong"))
            .isInstanceOf(KrbException.class);
    }

    @Test
    public void testKeytabWithRc4Only() throws Exception {
        configure(RC4, AES128 + " " + RC4);
        assertThat(loginWithKeytab()).isEqualTo(EncryptionType.ARCFOUR_HMAC);
    }

    @Test
    public void testKeytabWithoutAes256() throws Exception {
        configure(AES128, AES256 + " " + AES128);
        assertThat(loginWithKeytab()).isEqualTo(EncryptionType.AES128_CTS_HMAC_SHA1_96);
    }

    @Test
    public void testKeytabWithAesAndRc4() throws Exception {
        configure(RC4 + " " + AES128, RC4 + " " + AES128);
        getKdcServer().getKdcConfig().setString(KdcConfigKey.ENCRYPTION_TYPES, AES128 + " " + RC4);
        assertThat(loginWithKeytab()).isEqualTo(EncryptionType.AES128_CTS_HMAC_SHA1_96);
    }

    @Test
    public void testKeytabWithFewerKeysThanKdc() throws Exception {
        configure(AES128 + " " + RC4, AES128 + " " + RC4);
        PrincipalName client = new PrincipalName(getClientPrincipal());
        EncryptionKey key = getKdcServer().getIdentityService().getIdentity(getClientPrincipal())
            .getKey(EncryptionType.ARCFOUR_HMAC);
        Keytab keytab = new Keytab();
        keytab.addEntry(new KeytabEntry(client, KerberosTime.now(), key.getKvno(), key));
        keytab.store(keytabFile);
        assertThat(getKrbClient().requestTgt(getClientPrincipal(), keytabFile)).isNotNull();
    }

    private EncryptionType loginWithKeytab() throws KrbException {
        getKdcServer().exportPrincipal(getClientPrincipal(), keytabFile);
        return getKrbClient().requestTgt(getClientPrincipal(), keytabFile)
            .getTicket().getEncryptedEncPart().getEType();
    }

    private void configure(String kdcTypes, String clientTypes) throws KrbException {
        getKdcServer().getKdcConfig().setString(KdcConfigKey.ENCRYPTION_TYPES, kdcTypes);
        deletePrincipals();
        getKdcServer().getKadmin().createBuiltinPrincipals();
        createPrincipals();
        getKrbClient().getKrbConfig().setString(KrbConfigKey.PERMITTED_ENCTYPES, clientTypes);
    }

    private void assertLogin(EncryptionType expected) throws KrbException {
        TgtTicket tgt = getKrbClient().requestTgt(getClientPrincipal(), getClientPassword());
        assertThat(tgt.getTicket().getEncryptedEncPart().getEType()).isEqualTo(expected);
        SgtTicket serviceTicket = getKrbClient().requestSgt(tgt, getServerPrincipal());
        assertThat(serviceTicket.getTicket().getEncryptedEncPart().getEType()).isEqualTo(expected);
    }
}
