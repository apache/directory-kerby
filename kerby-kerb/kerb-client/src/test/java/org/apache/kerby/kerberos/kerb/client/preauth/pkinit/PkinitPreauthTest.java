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
package org.apache.kerby.kerberos.kerb.client.preauth.pkinit;

import org.apache.kerby.KOptions;
import org.apache.kerby.asn1.type.Asn1Integer;
import org.apache.kerby.cms.type.CertificateChoices;
import org.apache.kerby.cms.type.CertificateSet;
import org.apache.kerby.cms.type.EncapsulatedContentInfo;
import org.apache.kerby.kerberos.kerb.KrbCodec;
import org.apache.kerby.kerberos.kerb.KrbErrorCode;
import org.apache.kerby.kerberos.kerb.KrbException;
import org.apache.kerby.kerberos.kerb.client.KrbConfig;
import org.apache.kerby.kerberos.kerb.client.KrbConfigKey;
import org.apache.kerby.kerberos.kerb.client.KrbContext;
import org.apache.kerby.kerberos.kerb.client.KrbSetting;
import org.apache.kerby.kerberos.kerb.client.PkinitOption;
import org.apache.kerby.kerberos.kerb.client.request.AsRequestWithCert;
import org.apache.kerby.kerberos.kerb.common.KrbUtil;
import org.apache.kerby.kerberos.kerb.crypto.dh.DiffieHellmanServer;
import org.apache.kerby.kerberos.kerb.preauth.pkinit.CertificateHelper;
import org.apache.kerby.kerberos.kerb.preauth.pkinit.PkinitCrypto;
import org.apache.kerby.kerberos.kerb.preauth.pkinit.PkinitPlgCryptoContext;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionKey;
import org.apache.kerby.kerberos.kerb.type.pa.PaData;
import org.apache.kerby.kerberos.kerb.type.pa.PaDataEntry;
import org.apache.kerby.kerberos.kerb.type.pa.PaDataType;
import org.apache.kerby.kerberos.kerb.type.pa.pkinit.AuthPack;
import org.apache.kerby.kerberos.kerb.type.pa.pkinit.DhRepInfo;
import org.apache.kerby.kerberos.kerb.type.pa.pkinit.KdcDhKeyInfo;
import org.apache.kerby.kerberos.kerb.type.pa.pkinit.PaPkAsRep;
import org.apache.kerby.kerberos.kerb.type.pa.pkinit.PaPkAsReq;
import org.apache.kerby.x509.type.DhParameter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.crypto.interfaces.DHPublicKey;
import java.math.BigInteger;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

/**
 * Tests how the client authenticates the KDC in a PKINIT reply. All certificates but untrusted.pem are
 * issued by ca.pem.
 */
public class PkinitPreauthTest {
    private static final String KDC = "pkinit/kdc.pem,pkinit/kdc.key";

    private KrbConfig config;
    private AsRequestWithCert request;
    private EncryptionKey kdcSideKey;
    private BigInteger dhPublicValue;

    @BeforeEach
    public void setUp() throws Exception {
        config = new KrbConfig();
        config.setString(KrbConfigKey.KDC_REALM, "EXAMPLE.COM");
        config.setString(KrbConfigKey.PKINIT_ANCHORS, "FILE:pkinit/ca.pem");
        sendRequest();
    }

    private void sendRequest() throws Exception {
        KrbContext context = new KrbContext();
        context.init(new KrbSetting(config));
        KOptions options = new KOptions();
        options.add(PkinitOption.USE_ANONYMOUS);
        request = new AsRequestWithCert(context);
        request.setRequestOptions(options);
        request.setClientPrincipal(KrbUtil.makeAnonymousPrincipal());
        request.process();
    }

    @Test
    public void testValidReply() throws Exception {
        for (String identity : new String[] {KDC, " FILE:pkinit/kdc.pem , pkinit/kdc.key ",
            "pkinit/chain.pem,pkinit/kdc.key", "pkinit/ec.pem,pkinit/ec.key"}) {
            sendRequest();
            assertAccepted(sign(identity, keyInfo(request.getChosenNonce())));
        }
    }

    @Test
    public void testSeveralAnchors() throws Exception {
        config.setString(KrbConfigKey.PKINIT_ANCHORS, "pkinit/untrusted.pem, pkinit/ca.pem");
        sendRequest();
        assertAccepted(sign(KDC, keyInfo(request.getChosenNonce())));
    }

    @Test
    public void testSignatureWithOtherKey() throws Exception {
        // The certificate of the KDC is public, so anyone can send it
        assertRejected(sign("pkinit/kdc.pem,pkinit/other.key", keyInfo(request.getChosenNonce())),
                KrbErrorCode.KDC_ERR_INVALID_SIG);
    }

    @Test
    public void testUnsigned() throws Exception {
        X509Certificate certificate = (X509Certificate) CertificateHelper.loadCerts("pkinit/kdc.pem").get(0);
        CertificateChoices choice = new CertificateChoices();
        choice.setCertificate(PkinitCrypto.changeToCertificate(certificate));
        CertificateSet certificates = new CertificateSet();
        certificates.addElement(choice);
        byte[] unsigned = PkinitCrypto.cmsSignedDataCreate(KrbCodec.encode(keyInfo(request.getChosenNonce())),
                PkinitPlgCryptoContext.getIdPkinitDHKeyDataOID(), 3, null, certificates, null, null);
        assertRejected(unsigned, KrbErrorCode.KDC_ERR_INVALID_SIG);
    }

    @Test
    public void testNotSignedData() throws Exception {
        assertRejected(new byte[] {0x30, 0x00}, KrbErrorCode.KDC_ERR_PREAUTH_FAILED);
        assertRejected(KrbCodec.encode(keyInfo(request.getChosenNonce())), KrbErrorCode.KDC_ERR_PREAUTH_FAILED);
    }

    @Test
    public void testOtherNonce() throws Exception {
        for (int nonce : new int[] {0, request.getChosenNonce() + 1}) {
            assertRejected(sign(KDC, keyInfo(nonce)), KrbErrorCode.KDC_ERR_PREAUTH_FAILED);
        }
    }

    @Test
    public void testDhPublicValueOutOfRange() throws Exception {
        dhPublicValue = BigInteger.ONE;
        assertRejected(sign(KDC, keyInfo(request.getChosenNonce())), KrbErrorCode.KDC_ERR_PREAUTH_FAILED);
    }

    @Test
    public void testUntrustedCertificate() throws Exception {
        assertRejected(sign("pkinit/untrusted.pem,pkinit/kdc.key", keyInfo(request.getChosenNonce())),
                KrbErrorCode.KDC_ERR_CANT_VERIFY_CERTIFICATE);
    }

    @Test
    public void testNoAnchors() throws Exception {
        config.setString(KrbConfigKey.PKINIT_ANCHORS, "");
        sendRequest();
        assertRejected(sign(KDC, keyInfo(request.getChosenNonce())),
                KrbErrorCode.KDC_ERR_CANT_VERIFY_CERTIFICATE);
    }

    @Test
    public void testPublicKeyEncryption() {
        PaPkAsRep reply = new PaPkAsRep();
        reply.setEncKeyPack(new byte[] {1, 2, 3});
        assertRejected(reply, KrbErrorCode.KDC_ERR_PREAUTH_FAILED);
    }

    private KdcDhKeyInfo keyInfo(int nonce) throws Exception {
        PaDataEntry entry = request.getKdcReq().getPaData().findEntry(PaDataType.PK_AS_REQ);
        PaPkAsReq paPkAsReq = KrbCodec.decode(entry.getPaDataValue(), PaPkAsReq.class);
        EncapsulatedContentInfo contentInfo = new EncapsulatedContentInfo();
        contentInfo.decode(paPkAsReq.getSignedAuthPack());
        AuthPack authPack = KrbCodec.decode(contentInfo.getContent(), AuthPack.class);

        DhParameter parameter = authPack.getClientPublicValue().getAlgorithm().getParametersAs(DhParameter.class);
        BigInteger y = KrbCodec.decode(authPack.getClientPublicValue().getSubjectPubKey().getValue(),
                Asn1Integer.class).getValue();
        DiffieHellmanServer server = new DiffieHellmanServer();
        DHPublicKey publicKey = (DHPublicKey) server.initAndDoPhase(
                PkinitCrypto.createDHPublicKey(parameter.getP(), parameter.getG(), y).getEncoded());
        kdcSideKey = server.generateKey(null, null, request.getChosenEncryptionType());

        KdcDhKeyInfo keyInfo = new KdcDhKeyInfo();
        keyInfo.setNonce(nonce);
        keyInfo.setSubjectPublicKey(KrbCodec.encode(
                new Asn1Integer(dhPublicValue != null ? dhPublicValue : publicKey.getY())));
        return keyInfo;
    }

    private static byte[] sign(String identity, KdcDhKeyInfo keyInfo) throws KrbException {
        return PkinitCrypto.signKdcDhKeyInfo(identity, keyInfo);
    }

    private static PaPkAsRep reply(byte[] dhSignedData) {
        DhRepInfo dhRepInfo = new DhRepInfo();
        dhRepInfo.setDHSignedData(dhSignedData);
        PaPkAsRep reply = new PaPkAsRep();
        reply.setDHRepInfo(dhRepInfo);
        return reply;
    }

    private void process(PaPkAsRep reply) throws KrbException {
        PaData paData = new PaData();
        paData.addElement(new PaDataEntry(PaDataType.PK_AS_REP, KrbCodec.encode(reply)));
        request.getContext().getPreauthHandler().process(request, paData, new PaData());
    }

    private void assertAccepted(byte[] dhSignedData) throws KrbException {
        process(reply(dhSignedData));
        assertThat(request.getAsKey().getKeyData()).isEqualTo(kdcSideKey.getKeyData());
    }

    private void assertRejected(byte[] dhSignedData, KrbErrorCode errorCode) {
        assertRejected(reply(dhSignedData), errorCode);
    }

    private void assertRejected(PaPkAsRep reply, KrbErrorCode errorCode) {
        KrbException error = catchThrowableOfType(() -> process(reply), KrbException.class);
        assertThat(error).isNotNull();
        assertThat(error.getKrbErrorCode()).isEqualTo(errorCode);
    }
}
