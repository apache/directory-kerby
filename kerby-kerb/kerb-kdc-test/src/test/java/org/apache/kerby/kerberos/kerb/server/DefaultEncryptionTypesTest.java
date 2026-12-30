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
import org.apache.kerby.kerberos.kerb.type.base.EncryptionType;
import org.apache.kerby.kerberos.kerb.type.ticket.SgtTicket;
import org.apache.kerby.kerberos.kerb.type.ticket.TgtTicket;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests that the KDC doesn't use Triple DES unless it is configured.
 */
public class DefaultEncryptionTypesTest extends KdcTestBase {
    private static final String AES = "aes128-cts-hmac-sha1-96";
    private static final String DES3 = "des3-cbc-sha1-kd";

    @Test
    public void testDefault() throws Exception {
        assertThat(getKdcServer().getKdcConfig().getEncryptionTypes())
            .containsExactly(EncryptionType.AES128_CTS_HMAC_SHA1_96);
        assertThat(getKdcServer().getIdentityService().getIdentity(getServerPrincipal()).getKeys())
            .containsOnlyKeys(EncryptionType.AES128_CTS_HMAC_SHA1_96);
        assertDes3Refused();
    }

    @Test
    public void testExistingDes3Keys() throws Exception {
        String defaultTypes = getKdcServer().getKdcConfig().getString(KdcConfigKey.ENCRYPTION_TYPES, true);

        permitDes3();
        client(DES3);
        TgtTicket tgt = getKrbClient().requestTgt(getClientPrincipal(), getClientPassword());
        SgtTicket serviceTicket = getKrbClient().requestSgt(tgt, getServerPrincipal());
        assertThat(serviceTicket.getTicket().getEncryptedEncPart().getEType().getValue())
            .isEqualTo(EncryptionType.DES3_CBC_SHA1_KD.getValue());

        getKdcServer().getKdcConfig().setString(KdcConfigKey.ENCRYPTION_TYPES, defaultTypes);
        assertDes3Refused();
    }

    private void permitDes3() throws KrbException {
        getKdcServer().getKdcConfig().setString(KdcConfigKey.ENCRYPTION_TYPES, AES + " " + DES3);
        deletePrincipals();
        getKdcServer().getKadmin().createBuiltinPrincipals();
        createPrincipals();
    }

    private void assertDes3Refused() throws KrbException {
        client(AES);
        TgtTicket tgt = getKrbClient().requestTgt(getClientPrincipal(), getClientPassword());
        assertThat(getKrbClient().requestSgt(tgt, getServerPrincipal())).isNotNull();

        client(DES3);
        String error = KrbErrorCode.KDC_ERR_ETYPE_NOSUPP.name();
        assertThatThrownBy(() -> getKrbClient().requestSgt(tgt, getServerPrincipal()))
            .isInstanceOf(KrbException.class).hasMessageContaining(error);
        assertThatThrownBy(() -> getKrbClient().requestTgt(getClientPrincipal(), getClientPassword()))
            .isInstanceOf(KrbException.class).hasMessageContaining(error);
    }

    private void client(String encryptionTypes) {
        getKrbClient().getKrbConfig().setString(KrbConfigKey.PERMITTED_ENCTYPES, encryptionTypes);
    }
}
