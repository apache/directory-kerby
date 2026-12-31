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
package org.apache.kerby.kerberos.kerb.server.preauth.pkinit;

import org.apache.kerby.asn1.type.Asn1Any;
import org.apache.kerby.asn1.type.Asn1Integer;
import org.apache.kerby.asn1.type.Asn1ObjectIdentifier;
import org.apache.kerby.asn1.type.Asn1OctetString;
import org.apache.kerby.asn1.type.Asn1Type;
import org.apache.kerby.cms.type.Attribute;
import org.apache.kerby.cms.type.CertificateChoices;
import org.apache.kerby.cms.type.CertificateSet;
import org.apache.kerby.cms.type.ContentInfo;
import org.apache.kerby.cms.type.DigestAlgorithmIdentifier;
import org.apache.kerby.cms.type.DigestAlgorithmIdentifiers;
import org.apache.kerby.cms.type.IssuerAndSerialNumber;
import org.apache.kerby.cms.type.SignatureAlgorithmIdentifier;
import org.apache.kerby.cms.type.SignatureValue;
import org.apache.kerby.cms.type.SignedAttributes;
import org.apache.kerby.cms.type.SignerIdentifier;
import org.apache.kerby.cms.type.SignerInfo;
import org.apache.kerby.cms.type.SignerInfos;
import org.apache.kerby.kerberos.kerb.KrbCodec;
import org.apache.kerby.kerberos.kerb.KrbConstant;
import org.apache.kerby.kerberos.kerb.KrbErrorCode;
import org.apache.kerby.kerberos.kerb.common.CheckSumUtil;
import org.apache.kerby.kerberos.kerb.common.EncryptionUtil;
import org.apache.kerby.kerberos.kerb.common.PrivateKeyReader;
import org.apache.kerby.kerberos.kerb.crypto.EncryptionHandler;
import org.apache.kerby.kerberos.kerb.crypto.dh.DhGroup;
import org.apache.kerby.kerberos.kerb.crypto.dh.DiffieHellmanClient;
import org.apache.kerby.kerberos.kerb.identity.backend.MemoryIdentityBackend;
import org.apache.kerby.kerberos.kerb.preauth.pkinit.CertificateHelper;
import org.apache.kerby.kerberos.kerb.preauth.pkinit.PkinitCrypto;
import org.apache.kerby.kerberos.kerb.preauth.pkinit.PkinitPlgCryptoContext;
import org.apache.kerby.kerberos.kerb.request.KrbIdentity;
import org.apache.kerby.kerberos.kerb.server.KdcConfig;
import org.apache.kerby.kerberos.kerb.server.KdcConfigKey;
import org.apache.kerby.kerberos.kerb.server.KdcContext;
import org.apache.kerby.kerberos.kerb.server.KdcHandler;
import org.apache.kerby.kerberos.kerb.server.KdcSetting;
import org.apache.kerby.kerberos.kerb.server.preauth.PreauthHandler;
import org.apache.kerby.kerberos.kerb.type.KerberosTime;
import org.apache.kerby.kerberos.kerb.type.base.CheckSumType;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionType;
import org.apache.kerby.kerberos.kerb.type.base.KeyUsage;
import org.apache.kerby.kerberos.kerb.type.base.KrbError;
import org.apache.kerby.kerberos.kerb.type.base.KrbMessage;
import org.apache.kerby.kerberos.kerb.type.base.NameType;
import org.apache.kerby.kerberos.kerb.type.base.PrincipalName;
import org.apache.kerby.kerberos.kerb.type.kdc.AsRep;
import org.apache.kerby.kerberos.kerb.type.kdc.AsReq;
import org.apache.kerby.kerberos.kerb.type.kdc.KdcOption;
import org.apache.kerby.kerberos.kerb.type.kdc.KdcOptions;
import org.apache.kerby.kerberos.kerb.type.kdc.KdcReqBody;
import org.apache.kerby.kerberos.kerb.type.pa.PaData;
import org.apache.kerby.kerberos.kerb.type.pa.PaDataEntry;
import org.apache.kerby.kerberos.kerb.type.pa.PaDataType;
import org.apache.kerby.kerberos.kerb.type.pa.pkinit.AuthPack;
import org.apache.kerby.kerberos.kerb.type.pa.pkinit.PaPkAsReq;
import org.apache.kerby.kerberos.kerb.type.pa.pkinit.PkAuthenticator;
import org.apache.kerby.kerberos.kerb.type.ticket.EncTicketPart;
import org.apache.kerby.kerberos.kerb.type.ticket.TicketFlag;
import org.apache.kerby.x500.type.Name;
import org.apache.kerby.x509.type.AlgorithmIdentifier;
import org.apache.kerby.x509.type.AttributeValues;
import org.apache.kerby.x509.type.DhParameter;
import org.apache.kerby.x509.type.SubjectKeyIdentifier;
import org.apache.kerby.x509.type.SubjectPublicKeyInfo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.crypto.interfaces.DHPublicKey;
import javax.crypto.spec.DHParameterSpec;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.Collections;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests how the KDC authenticates PKINIT clients.
 */
public class PkinitPreauthTest {
    private static final String REALM = "EXAMPLE.COM";
    private static final String SHA256 = "2.16.840.1.101.3.4.2.1";
    private static final String SHA256_WITH_RSA = "1.2.840.113549.1.1.11";

    private MemoryIdentityBackend backend;
    private KdcConfig kdcConfig;
    private KdcHandler kdcHandler;
    private DHParameterSpec dhGroup = DhGroup.MODP_GROUP14;
    private BigInteger dhPublicValue;
    private boolean anonymous;
    private String server = "krbtgt/" + REALM;

    @BeforeEach
    public void setUp() throws Exception {
        backend = new MemoryIdentityBackend();
        backend.initialize();
        for (String name : new String[] {"krbtgt/" + REALM, "alice", "admin",
            KrbConstant.ANONYMOUS_PRINCIPAL}) {
            KrbIdentity identity = new KrbIdentity(name + "@" + REALM);
            identity.addKey(EncryptionHandler.random2Key(EncryptionType.AES128_CTS_HMAC_SHA1_96));
            identity.setExpireTime(KerberosTime.now().extend(KerberosTime.DAY));
            backend.addIdentity(identity);
        }

        kdcConfig = new KdcConfig();
        kdcConfig.setString(KdcConfigKey.KDC_REALM, REALM);
        kdcConfig.setString(KdcConfigKey.PKINIT_IDENTITY, "pkinit/kdc-eku.pem,pkinit/kdc-eku.key");
        kdcConfig.setString(KdcConfigKey.PKINIT_ANCHORS, "FILE:pkinit/ca.pem");
        startKdc();
    }

    private void startKdc() throws Exception {
        KdcContext kdcContext = new KdcContext(new KdcSetting(kdcConfig, null));
        kdcContext.setIdentityService(backend);
        PreauthHandler preauthHandler = new PreauthHandler();
        preauthHandler.init();
        kdcContext.setPreauthHandler(preauthHandler);
        kdcHandler = new KdcHandler(kdcContext);
    }

    @Test
    public void testValidCertificate() throws Exception {
        assertIssued(request("alice", "alice"), "alice");
    }

    @Test
    public void testSmartcardLogonCertificate() throws Exception {
        assertIssued(request("alice", "smartcard"), "alice");
    }

    @Test
    public void testSeveralAnchors() throws Exception {
        kdcConfig.setString(KdcConfigKey.PKINIT_ANCHORS, "pkinit/bob.pem, FILE:pkinit/ca.pem");
        assertIssued(request("alice", "alice"), "alice");
    }

    @Test
    public void testCertificateOfOtherPrincipal() throws Exception {
        assertRejected(request("admin", "alice"), KrbErrorCode.KDC_ERR_CLIENT_NAME_MISMATCH);
        assertRejected(request("alice", "bob"), KrbErrorCode.KDC_ERR_CLIENT_NAME_MISMATCH);
        assertRejected(request("alice", "other-realm"), KrbErrorCode.KDC_ERR_CLIENT_NAME_MISMATCH);
        assertRejected(request("alice", "no-san"), KrbErrorCode.KDC_ERR_CLIENT_NAME_MISMATCH);
    }

    @Test
    public void testCertificateWithOtherPurpose() throws Exception {
        assertRejected(request("alice", "kdc-eku"), KrbErrorCode.KDC_ERR_INCONSISTENT_KEY_PURPOSE);
        assertRejected(request("alice", "no-key-usage"), KrbErrorCode.KDC_ERR_INCONSISTENT_KEY_PURPOSE);
    }

    @Test
    public void testUntrustedCertificate() throws Exception {
        assertRejected(request("alice", "untrusted"), KrbErrorCode.KDC_ERR_CANT_VERIFY_CERTIFICATE);
        assertRejected(request("alice", "expired"), KrbErrorCode.KDC_ERR_CANT_VERIFY_CERTIFICATE);
    }

    @Test
    public void testNoAnchorsConfigured() throws Exception {
        kdcConfig.setString(KdcConfigKey.PKINIT_ANCHORS, "");
        assertRejected(request("alice", "alice"), KrbErrorCode.KDC_ERR_CANT_VERIFY_CERTIFICATE);
    }

    @Test
    public void testUnsigned() throws Exception {
        assertRejected(send("admin", authPack -> signedData(authPack, null, new SignerInfos())),
                KrbErrorCode.KDC_ERR_INVALID_SIG);
        assertRejected(send("admin", authPack -> signedData(authPack, null, null)),
                KrbErrorCode.KDC_ERR_INVALID_SIG);
        assertRejected(send("alice", authPack -> signedData(authPack, "alice", new SignerInfos())),
                KrbErrorCode.KDC_ERR_INVALID_SIG);
    }

    @Test
    public void testNotSignedData() throws Exception {
        assertRejected(send("admin", authPack -> PkinitCrypto.eContentInfoCreate(authPack,
                PkinitPlgCryptoContext.getIdPkinitAuthDataOID())), KrbErrorCode.KDC_ERR_PREAUTH_FAILED);
        assertRejected(send("admin", authPack -> new byte[] {1, 2, 3}), KrbErrorCode.KDC_ERR_PREAUTH_FAILED);
        assertRejected(send("admin", authPack -> {
            ContentInfo contentInfo = new ContentInfo();
            contentInfo.setContentType("1.2.840.113549.1.7.2");
            contentInfo.setContent(new Asn1Integer(1));
            return KrbCodec.encode(contentInfo);
        }), KrbErrorCode.KDC_ERR_PREAUTH_FAILED);
    }

    @Test
    public void testPkAsRepIsNotAccepted() throws Exception {
        PaDataEntry pkAsRep = new PaDataEntry(PaDataType.PK_AS_REP, new byte[0]);
        assertRejected(sendPaData("alice", pkAsRep), KrbErrorCode.KDC_ERR_PREAUTH_REQUIRED);
        assertRejected(sendPaData("alice", new PaDataEntry(PaDataType.PK_AS_REP, KrbCodec.encode(new PaPkAsReq()))),
                KrbErrorCode.KDC_ERR_PREAUTH_REQUIRED);

        // It doesn't hide an invalid PK_AS_REQ either
        PaPkAsReq unsigned = new PaPkAsReq();
        unsigned.setSignedAuthPack(new byte[] {0x30, 0x00});
        PaDataEntry pkAsReq = new PaDataEntry(PaDataType.PK_AS_REQ, KrbCodec.encode(unsigned));
        assertThat(sendPaData("alice", pkAsRep, pkAsReq)).isInstanceOf(KrbError.class);
        assertThat(sendPaData("alice", pkAsReq, pkAsRep)).isInstanceOf(KrbError.class);
    }

    private KrbMessage sendPaData(String client, PaDataEntry... entries) throws Exception {
        KdcReqBody body = new KdcReqBody();
        body.setKdcOptions(new KdcOptions());
        body.setCname(new PrincipalName(client, NameType.NT_PRINCIPAL));
        body.setRealm(REALM);
        body.setSname(new PrincipalName("krbtgt/" + REALM + "@" + REALM, NameType.NT_SRV_INST));
        body.setTill(KerberosTime.now().extend(KerberosTime.DAY));
        body.setNonce(1234);
        body.setEtypes(Collections.singletonList(EncryptionType.AES128_CTS_HMAC_SHA1_96));

        PaData paData = new PaData();
        for (PaDataEntry entry : entries) {
            paData.addElement(entry);
        }
        AsReq asReq = new AsReq();
        asReq.setReqBody(body);
        asReq.setPaData(paData);
        return KrbCodec.decodeMessage(kdcHandler.handleMessage(ByteBuffer.wrap(KrbCodec.encode(asReq)), false,
                InetAddress.getLoopbackAddress()));
    }

    @Test
    public void testSignatureWithOtherKey() throws Exception {
        // The certificate is public, so anyone can send it
        assertRejected(send("alice", authPack -> signedData(authPack, "alice",
                sign(authPack, "alice", "untrusted"))), KrbErrorCode.KDC_ERR_INVALID_SIG);
    }

    @Test
    public void testSignerWithSubjectKeyIdentifier() throws Exception {
        assertRejected(send("alice", authPack -> {
            SubjectKeyIdentifier keyIdentifier = new SubjectKeyIdentifier();
            keyIdentifier.setValue(new byte[] {1, 2, 3});
            SignerIdentifier identifier = new SignerIdentifier();
            identifier.setSubjectKeyIdentifier(keyIdentifier);
            SignerInfos signerInfos = sign(authPack, "alice", "alice");
            signerInfos.getElements().get(0).setSignerIdentifier(identifier);
            return signedData(authPack, "alice", signerInfos);
        }), KrbErrorCode.KDC_ERR_CANT_VERIFY_CERTIFICATE);
    }

    @Test
    public void testSignatureOfOtherContent() throws Exception {
        assertRejected(send("alice", authPack -> signedData(authPack, "alice",
                sign(new byte[] {1, 2, 3}, "alice", "alice"))), KrbErrorCode.KDC_ERR_INVALID_SIG);
    }

    @Test
    public void testDhGroupTooSmall() throws Exception {
        dhGroup = DhGroup.MODP_GROUP2;
        assertRejected(request("alice", "alice"), KrbErrorCode.KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED);
    }

    @Test
    public void testLargeDhGroup() throws Exception {
        dhGroup = DhGroup.MODP_GROUP16;
        assertIssued(request("alice", "alice"), "alice");
    }

    @Test
    public void testAllowSmallDhGroup() throws Exception {
        kdcConfig.setInt(KdcConfigKey.PKINIT_DH_MIN_BITS, 1024);
        startKdc();
        dhGroup = DhGroup.MODP_GROUP2;
        assertIssued(request("alice", "alice"), "alice");
        dhGroup = DhGroup.MODP_GROUP14;
        assertIssued(request("alice", "alice"), "alice");
    }

    @Test
    public void testDhPublicValueRange() throws Exception {
        BigInteger p = dhGroup.getP();
        BigInteger[] invalidValues = {BigInteger.ONE.negate(), BigInteger.ZERO, BigInteger.ONE,
            p.subtract(BigInteger.ONE), p, p.add(BigInteger.ONE), p.add(BigInteger.valueOf(2))};
        for (BigInteger value : invalidValues) {
            dhPublicValue = value;
            assertRejected(request("alice", "alice"), KrbErrorCode.KDC_ERR_PREAUTH_FAILED);
        }
        for (BigInteger value : new BigInteger[] {BigInteger.valueOf(2), p.subtract(BigInteger.valueOf(2))}) {
            dhPublicValue = value;
            assertIssued(request("alice", "alice"), "alice");
        }
    }

    @Test
    public void testAnonymous() throws Exception {
        anonymous = true;
        KrbMessage reply = requestAnonymous(KrbConstant.ANONYMOUS_PRINCIPAL);
        assertThat(reply).isInstanceOf(AsRep.class);
        AsRep asRep = (AsRep) reply;
        assertThat(asRep.getCname().getNameStrings()).containsExactly("WELLKNOWN", "ANONYMOUS");
        assertThat(asRep.getCname().getNameType()).isEqualTo(NameType.NT_WELLKNOWN);
        assertThat(asRep.getCrealm()).isEqualTo("WELLKNOWN:ANONYMOUS");

        EncTicketPart ticket = decryptTicket(asRep);
        assertThat(ticket.getCname().getNameStrings()).containsExactly("WELLKNOWN", "ANONYMOUS");
        assertThat(ticket.getCname().getNameType()).isEqualTo(NameType.NT_WELLKNOWN);
        assertThat(ticket.getCrealm()).isEqualTo("WELLKNOWN:ANONYMOUS");
        assertThat(ticket.getFlags().isFlagSet(TicketFlag.ANONYMOUS)).isTrue();
    }

    @Test
    public void testAnonymousRequestWithOtherName() throws Exception {
        anonymous = true;
        for (String name : new String[] {"admin", "krbtgt/" + REALM, "unknown", "ANONYMOUS", "WELLKNOWN",
            KrbConstant.ANONYMOUS_PRINCIPAL + "/admin", "wellknown/anonymous"}) {
            assertRejected(requestAnonymous(name), KrbErrorCode.KDC_ERR_BADOPTION);
        }
        assertRejected(request("alice", "alice"), KrbErrorCode.KDC_ERR_BADOPTION);
        assertRejected(send("alice", null), KrbErrorCode.KDC_ERR_BADOPTION);
    }

    @Test
    public void testAnonymousNameWithoutOption() throws Exception {
        assertRejected(requestAnonymous(KrbConstant.ANONYMOUS_PRINCIPAL), KrbErrorCode.KDC_ERR_BADOPTION);
    }

    @Test
    public void testAnonymousRequiresPkinit() throws Exception {
        kdcConfig.setBoolean(KdcConfigKey.PREAUTH_REQUIRED, false);
        startKdc();
        anonymous = true;
        assertRejected(send(KrbConstant.ANONYMOUS_PRINCIPAL, null), KrbErrorCode.KDC_ERR_PREAUTH_REQUIRED);
    }

    @Test
    public void testRestrictAnonymousToTgt() throws Exception {
        anonymous = true;
        server = "admin";
        assertThat(requestAnonymous(KrbConstant.ANONYMOUS_PRINCIPAL)).isInstanceOf(AsRep.class);
        kdcConfig.setBoolean(KdcConfigKey.RESTRICT_ANONYMOUS_TO_TGT, true);
        startKdc();
        assertRejected(requestAnonymous(KrbConstant.ANONYMOUS_PRINCIPAL), KrbErrorCode.KDC_ERR_POLICY);
        server = "krbtgt/" + REALM;
        assertThat(requestAnonymous(KrbConstant.ANONYMOUS_PRINCIPAL)).isInstanceOf(AsRep.class);
        anonymous = false;
        server = "admin";
        assertIssued(request("alice", "alice"), "alice");
    }

    @Test
    public void testNamedTicketIsNotAnonymous() throws Exception {
        EncTicketPart ticket = decryptTicket((AsRep) request("alice", "alice"));
        assertThat(ticket.getCname().getNameStrings()).containsExactly("alice");
        assertThat(ticket.getCrealm()).isEqualTo(REALM);
        assertThat(ticket.getFlags().isFlagSet(TicketFlag.ANONYMOUS)).isFalse();
    }

    private KrbMessage requestAnonymous(String client) throws Exception {
        return send(client, authPack -> PkinitCrypto.eContentInfoCreate(authPack,
                PkinitPlgCryptoContext.getIdPkinitAuthDataOID()));
    }

    private EncTicketPart decryptTicket(AsRep reply) throws Exception {
        return EncryptionUtil.unseal(reply.getTicket().getEncryptedEncPart(),
                backend.getIdentity("krbtgt/" + REALM + "@" + REALM).getKey(EncryptionType.AES128_CTS_HMAC_SHA1_96),
                KeyUsage.KDC_REP_TICKET, EncTicketPart.class);
    }

    private static void assertIssued(KrbMessage reply, String client) {
        assertThat(reply).isInstanceOf(AsRep.class);
        assertThat(((AsRep) reply).getCname().getNameStrings()).containsExactly(client);
    }

    private static void assertRejected(KrbMessage reply, KrbErrorCode errorCode) {
        assertThat(reply).isInstanceOf(KrbError.class);
        assertThat(((KrbError) reply).getErrorCode()).isEqualTo(errorCode);
    }

    private KrbMessage request(String client, String certificate) throws Exception {
        return send(client, authPack ->
                signedData(authPack, certificate, sign(authPack, certificate, certificate)));
    }

    private KrbMessage send(String client, Signer signer) throws Exception {
        KdcReqBody body = new KdcReqBody();
        KdcOptions kdcOptions = new KdcOptions();
        kdcOptions.setFlag(KdcOption.REQUEST_ANONYMOUS, anonymous);
        body.setKdcOptions(kdcOptions);
        body.setCname(new PrincipalName(client, NameType.NT_PRINCIPAL));
        body.setRealm(REALM);
        body.setSname(new PrincipalName(server + "@" + REALM, NameType.NT_SRV_INST));
        body.setTill(KerberosTime.now().extend(KerberosTime.DAY));
        body.setNonce(1234);
        body.setEtypes(Collections.singletonList(EncryptionType.AES128_CTS_HMAC_SHA1_96));

        PaPkAsReq paPkAsReq = new PaPkAsReq();
        if (signer != null) {
            paPkAsReq.setSignedAuthPack(signer.sign(KrbCodec.encode(authPack(body))));
        }
        PaData paData = new PaData();
        paData.addElement(new PaDataEntry(PaDataType.PK_AS_REQ, KrbCodec.encode(paPkAsReq)));

        AsReq asReq = new AsReq();
        asReq.setReqBody(body);
        if (signer != null) {
            asReq.setPaData(paData);
        }
        ByteBuffer reply = kdcHandler.handleMessage(ByteBuffer.wrap(KrbCodec.encode(asReq)), false,
                InetAddress.getLoopbackAddress());
        return KrbCodec.decodeMessage(reply);
    }

    private AuthPack authPack(KdcReqBody body) throws Exception {
        PkAuthenticator authenticator = new PkAuthenticator();
        authenticator.setCusec(0);
        authenticator.setCtime(KerberosTime.now());
        authenticator.setNonce(body.getNonce());
        authenticator.setPaChecksum(
                CheckSumUtil.makeCheckSum(CheckSumType.NIST_SHA, KrbCodec.encode(body)).getChecksum());

        DHPublicKey publicKey = new DiffieHellmanClient().init(dhGroup);
        DhParameter parameter = new DhParameter();
        parameter.setP(publicKey.getParams().getP());
        parameter.setG(publicKey.getParams().getG());
        parameter.setQ(publicKey.getParams().getP().shiftRight(1));
        AlgorithmIdentifier algorithm = new AlgorithmIdentifier();
        algorithm.setAlgorithm("1.2.840.10046.2.1");
        algorithm.setParameters(parameter);
        SubjectPublicKeyInfo publicKeyInfo = new SubjectPublicKeyInfo();
        publicKeyInfo.setAlgorithm(algorithm);
        publicKeyInfo.setSubjectPubKey(KrbCodec.encode(new Asn1Integer(
                dhPublicValue != null ? dhPublicValue : publicKey.getY())));

        AuthPack authPack = new AuthPack();
        authPack.setPkAuthenticator(authenticator);
        authPack.setClientPublicValue(publicKeyInfo);
        return authPack;
    }

    private static byte[] signedData(byte[] content, String certificate,
                                     SignerInfos signerInfos) throws Exception {
        CertificateSet certificates = null;
        if (certificate != null) {
            CertificateChoices choice = new CertificateChoices();
            choice.setCertificate(PkinitCrypto.changeToCertificate(loadCertificate(certificate)));
            certificates = new CertificateSet();
            certificates.addElement(choice);
        }
        DigestAlgorithmIdentifiers digests = new DigestAlgorithmIdentifiers();
        digests.addElement(digestAlgorithm());
        return PkinitCrypto.cmsSignedDataCreate(content, PkinitPlgCryptoContext.getIdPkinitAuthDataOID(),
                3, digests, certificates, null, signerInfos);
    }

    private static SignerInfos sign(byte[] content, String certificate, String key) throws Exception {
        SignedAttributes attributes = new SignedAttributes();
        attributes.addElement(attribute("1.2.840.113549.1.9.3",
                new Asn1ObjectIdentifier(PkinitPlgCryptoContext.getIdPkinitAuthDataOID())));
        attributes.addElement(attribute("1.2.840.113549.1.9.4",
                new Asn1OctetString(MessageDigest.getInstance("SHA-256").digest(content))));

        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(loadKey(key));
        signature.update(attributes.encode());
        SignatureValue signatureValue = new SignatureValue();
        signatureValue.setValue(signature.sign());

        X509Certificate x509Certificate = loadCertificate(certificate);
        Name issuer = new Name();
        issuer.decode(x509Certificate.getIssuerX500Principal().getEncoded());
        IssuerAndSerialNumber issuerAndSerial = new IssuerAndSerialNumber();
        issuerAndSerial.setIssuer(issuer);
        issuerAndSerial.setSerialNumber(x509Certificate.getSerialNumber().intValue());
        SignerIdentifier identifier = new SignerIdentifier();
        identifier.setIssuerAndSerialNumber(issuerAndSerial);

        SignatureAlgorithmIdentifier signatureAlgorithm = new SignatureAlgorithmIdentifier();
        signatureAlgorithm.setAlgorithm(SHA256_WITH_RSA);

        SignerInfo signerInfo = new SignerInfo();
        signerInfo.setCmsVersion(1);
        signerInfo.setSignerIdentifier(identifier);
        signerInfo.setDigestAlgorithmIdentifier(digestAlgorithm());
        signerInfo.setSignedAttributes(attributes);
        signerInfo.setSignatureAlgorithmIdentifier(signatureAlgorithm);
        signerInfo.setSignatureValue(signatureValue);
        SignerInfos signerInfos = new SignerInfos();
        signerInfos.addElement(signerInfo);
        return signerInfos;
    }

    private static Attribute attribute(String oid, Asn1Type value) {
        AttributeValues values = new AttributeValues();
        values.addElement(new Asn1Any(value));
        Attribute attribute = new Attribute();
        attribute.setAttrType(new Asn1ObjectIdentifier(oid));
        attribute.setAttrValues(values);
        return attribute;
    }

    private static DigestAlgorithmIdentifier digestAlgorithm() {
        DigestAlgorithmIdentifier algorithm = new DigestAlgorithmIdentifier();
        algorithm.setAlgorithm(SHA256);
        return algorithm;
    }

    private static X509Certificate loadCertificate(String name) throws Exception {
        return (X509Certificate) CertificateHelper.loadCerts("pkinit/" + name + ".pem").get(0);
    }

    private static PrivateKey loadKey(String name) throws Exception {
        try (InputStream in = PkinitPreauthTest.class.getResourceAsStream("/pkinit/" + name + ".key")) {
            return PrivateKeyReader.loadPrivateKey(in);
        }
    }

    private interface Signer {
        byte[] sign(byte[] authPack) throws Exception;
    }
}
