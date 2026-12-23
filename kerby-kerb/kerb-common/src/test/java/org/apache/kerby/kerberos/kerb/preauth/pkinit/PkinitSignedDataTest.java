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
package org.apache.kerby.kerberos.kerb.preauth.pkinit;

import org.apache.kerby.cms.type.ContentInfo;
import org.apache.kerby.cms.type.SignedData;
import org.apache.kerby.kerberos.kerb.KrbErrorCode;
import org.apache.kerby.kerberos.kerb.KrbException;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Verify signatures that were created by "openssl cms -sign".
 */
public class PkinitSignedDataTest {

    @Test
    public void testValidSignatures() throws Exception {
        for (String name : new String[] {"rsa-sha256", "rsa-sha512", "ecdsa-sha384"}) {
            X509Certificate signer = verify(load(name));
            assertThat(signer.getSubjectX500Principal().getName()).as(name).startsWith("CN=alice");
            assertThat(PkinitCrypto.getPkinitSans(signer)).as(name)
                    .extracting(principal -> principal.getName()).containsExactly("alice@EXAMPLE.COM");
        }
    }

    @Test
    public void testModifiedContent() throws Exception {
        SignedData signedData = load("rsa-sha256");
        signedData.getEncapContentInfo().setContent(new byte[] {1, 2, 3});
        assertRejected(signedData, KrbErrorCode.KDC_ERR_INVALID_SIG);
    }

    @Test
    public void testModifiedSignature() throws Exception {
        SignedData signedData = load("rsa-sha256");
        signedData.getSignerInfos().getElements().get(0).getSignatureValue().getValue()[10] ^= 1;
        assertRejected(signedData, KrbErrorCode.KDC_ERR_INVALID_SIG);
    }

    @Test
    public void testMissingSignedAttributes() throws Exception {
        assertRejected(load("no-attributes"), KrbErrorCode.KDC_ERR_INVALID_SIG);
    }

    @Test
    public void testNumberOfSigners() throws Exception {
        assertRejected(load("two-signers"), KrbErrorCode.KDC_ERR_INVALID_SIG);

        SignedData signedData = load("rsa-sha256");
        signedData.getSignerInfos().clear();
        assertRejected(signedData, KrbErrorCode.KDC_ERR_INVALID_SIG);

        signedData.setSignerInfos(null);
        assertRejected(signedData, KrbErrorCode.KDC_ERR_INVALID_SIG);
    }

    @Test
    public void testSha1Digest() throws Exception {
        assertRejected(load("rsa-sha1"), KrbErrorCode.KDC_ERR_DIGEST_IN_SIGNED_DATA_NOT_ACCEPTED);
    }

    @Test
    public void testUntrustedOrMissingCertificate() throws Exception {
        assertRejected(load("untrusted"), KrbErrorCode.KDC_ERR_CANT_VERIFY_CERTIFICATE);
        assertRejected(load("no-certificates"), KrbErrorCode.KDC_ERR_CANT_VERIFY_CERTIFICATE);
    }

    @Test
    public void testNoAnchors() throws Exception {
        SignedData signedData = load("rsa-sha256");
        assertThatThrownBy(() -> PkinitCrypto.verifySignedData(CmsMessageType.CMS_SIGN_CLIENT,
                signedData, Collections.<X509Certificate>emptyList()))
                .isInstanceOfSatisfying(KrbException.class, e -> assertThat(e.getKrbErrorCode())
                        .isEqualTo(KrbErrorCode.KDC_ERR_CANT_VERIFY_CERTIFICATE));
    }

    @Test
    public void testWrongContentType() throws Exception {
        SignedData signedData = load("rsa-sha256");
        List<X509Certificate> anchors = loadAnchors();
        assertThatThrownBy(() -> PkinitCrypto.verifySignedData(CmsMessageType.CMS_SIGN_SERVER,
                signedData, anchors)).isInstanceOf(KrbException.class);

        // The content type in the signed attributes is the one of the client
        signedData.getEncapContentInfo().setContentType(PkinitPlgCryptoContext.getIdPkinitDHKeyDataOID());
        assertThatThrownBy(() -> PkinitCrypto.verifySignedData(CmsMessageType.CMS_SIGN_SERVER,
                signedData, anchors))
                .isInstanceOfSatisfying(KrbException.class, e -> assertThat(e.getKrbErrorCode())
                        .isEqualTo(KrbErrorCode.KDC_ERR_INVALID_SIG));
    }

    private static void assertRejected(SignedData signedData, KrbErrorCode errorCode) {
        assertThatThrownBy(() -> verify(signedData))
                .isInstanceOfSatisfying(KrbException.class,
                        e -> assertThat(e.getKrbErrorCode()).isEqualTo(errorCode));
    }

    private static X509Certificate verify(SignedData signedData) throws KrbException {
        return PkinitCrypto.verifySignedData(CmsMessageType.CMS_SIGN_CLIENT, signedData, loadAnchors());
    }

    private static List<X509Certificate> loadAnchors() throws KrbException {
        return Collections.singletonList(
                (X509Certificate) CertificateHelper.loadCerts("FILE:cms/ca.pem").get(0));
    }

    private static SignedData load(String name) throws IOException {
        try (InputStream in = PkinitSignedDataTest.class.getResourceAsStream("/cms/" + name + ".der")) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
            }
            ContentInfo contentInfo = new ContentInfo();
            contentInfo.decode(out.toByteArray());
            return contentInfo.getContentAs(SignedData.class);
        }
    }
}
