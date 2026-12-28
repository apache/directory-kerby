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
package org.apache.kerby.x509.type;

import org.apache.kerby.asn1.util.HexUtil;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class KeyUsageTest {
    private static final String KEY_USAGE_OID = "2.5.29.15";

    private static int bit(int number) {
        return 1 << (31 - number);
    }

    @Test
    public void testCertificates() throws Exception {
        for (String resource : new String[] {"/kdccert.pem", "/usercert.pem"}) {
            X509Certificate expected;
            try (InputStream is = KeyUsageTest.class.getResourceAsStream(resource)) {
                expected = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(is);
            }
            Certificate certificate = new Certificate();
            certificate.decode(expected.getEncoded());
            byte[] encoded = null;
            for (Extension extension : certificate.getTBSCertificate().getExtensions().getElements()) {
                if (KEY_USAGE_OID.equals(extension.getExtnId().getValue())) {
                    encoded = extension.getExtnValue();
                }
            }

            KeyUsage keyUsage = new KeyUsage();
            keyUsage.decode(encoded);
            for (int i = 0; i < expected.getKeyUsage().length; i++) {
                assertThat(keyUsage.isFlagSet(bit(i))).as(resource + " bit " + i).isEqualTo(expected.getKeyUsage()[i]);
            }
            assertThat(keyUsage.encode()).isEqualTo(encoded);
        }
    }

    @Test
    public void testEncoding() throws IOException {
        KeyUsage keyUsage = new KeyUsage();
        // keyCertSign and cRLSign
        keyUsage.setFlags(bit(5) | bit(6));
        assertThat(keyUsage.encode()).isEqualTo(HexUtil.hex2bytes("03020106"));
        // keyAgreement and decipherOnly
        keyUsage.setFlags(bit(4) | bit(8));
        assertThat(keyUsage.encode()).isEqualTo(HexUtil.hex2bytes("0303070880"));

        KeyUsage decoded = new KeyUsage();
        decoded.decode(HexUtil.hex2bytes("0303070880"));
        assertThat(decoded.getFlags()).isEqualTo(bit(4) | bit(8));
    }

    @Test
    public void testMalformed() {
        for (String bad : new String[] {"03020840", "030107", "0306000000000001"}) {
            assertThrows(IOException.class, () -> new KeyUsage().decode(HexUtil.hex2bytes(bad)), bad);
        }
    }
}
