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
package org.apache.kerby.cms;

import org.apache.kerby.asn1.type.Asn1Integer;
import org.apache.kerby.asn1.util.HexUtil;
import org.apache.kerby.asn1.util.IOUtil;
import org.apache.kerby.x509.type.BasicConstraints;
import org.apache.kerby.x509.type.Certificate;
import org.apache.kerby.x509.type.Extension;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

public class BasicConstraintsTest {
    private static final String BASIC_CONSTRAINTS_OID = "2.5.29.19";

    @Test
    public void testCaCertificate() throws IOException {
        // cacert.pem: CA:TRUE, no path length limit
        BasicConstraints bc = basicConstraintsOf("/cacert.pem");
        assertThat(bc.isCA()).isTrue();
        assertThat(bc.getCA()).isTrue();
        assertThat(bc.getPathLenConstraint()).isNull();
    }

    @Test
    public void testEndEntityCertificates() throws IOException {
        // kdccert.pem and usercert.pem: CA:FALSE, encoded in DER as an empty SEQUENCE
        for (String resource : new String[] {"/kdccert.pem", "/usercert.pem"}) {
            BasicConstraints bc = basicConstraintsOf(resource);
            assertThat(bc.isCA()).as(resource).isFalse();
            assertThat(bc.getCA()).as(resource).isFalse();
            assertThat(bc.getPathLenConstraint()).as(resource).isNull();
        }
    }

    @Test
    public void testPathLenConstraint() throws IOException {
        // SEQUENCE { BOOLEAN TRUE, INTEGER 0 }
        BasicConstraints bc = new BasicConstraints();
        bc.decode(HexUtil.hex2bytesFriendly("30 06 01 01 FF 02 01 00"));
        assertThat(bc.isCA()).isTrue();
        assertThat(bc.getPathLenConstraint()).isEqualTo(BigInteger.ZERO);
    }

    @Test
    public void testEncodingOmitsDefaultFalse() throws IOException {
        BasicConstraints bc = new BasicConstraints();
        bc.setCA(true);
        bc.setCA(false);
        assertThat(bc.encode()).isEqualTo(new byte[] {0x30, 0x00});

        bc.setCA(true);
        bc.setPathLenConstraint(new Asn1Integer(2));
        assertThat(bc.encode()).isEqualTo(HexUtil.hex2bytesFriendly("30 06 01 01 FF 02 01 02"));
    }

    private static BasicConstraints basicConstraintsOf(String pemResource) throws IOException {
        Certificate certificate = new Certificate();
        certificate.decode(readPem(pemResource));
        for (Extension extension : certificate.getTBSCertificate().getExtensions().getElements()) {
            if (BASIC_CONSTRAINTS_OID.equals(extension.getExtnId().getValue())) {
                BasicConstraints bc = new BasicConstraints();
                bc.decode(extension.getExtnValue());
                return bc;
            }
        }
        throw new AssertionError("No BasicConstraints extension in " + pemResource);
    }

    private static byte[] readPem(String resource) throws IOException {
        try (InputStream is = BasicConstraintsTest.class.getResourceAsStream(resource)) {
            String pem = IOUtil.readInput(is);
            String base64 = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
            return Base64.getDecoder().decode(base64);
        }
    }
}
