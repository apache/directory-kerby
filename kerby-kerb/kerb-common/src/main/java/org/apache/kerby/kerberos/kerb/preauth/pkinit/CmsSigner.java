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

import org.apache.kerby.asn1.type.Asn1Any;
import org.apache.kerby.asn1.type.Asn1Null;
import org.apache.kerby.asn1.type.Asn1ObjectIdentifier;
import org.apache.kerby.asn1.type.Asn1OctetString;
import org.apache.kerby.asn1.type.Asn1Type;
import org.apache.kerby.cms.type.Attribute;
import org.apache.kerby.cms.type.CertificateChoices;
import org.apache.kerby.cms.type.CertificateSet;
import org.apache.kerby.cms.type.DigestAlgorithmIdentifier;
import org.apache.kerby.cms.type.DigestAlgorithmIdentifiers;
import org.apache.kerby.cms.type.IssuerAndSerialNumber;
import org.apache.kerby.cms.type.SignatureAlgorithmIdentifier;
import org.apache.kerby.cms.type.SignatureValue;
import org.apache.kerby.cms.type.SignedAttributes;
import org.apache.kerby.cms.type.SignerIdentifier;
import org.apache.kerby.cms.type.SignerInfo;
import org.apache.kerby.cms.type.SignerInfos;
import org.apache.kerby.kerberos.kerb.KrbException;
import org.apache.kerby.x500.type.Name;
import org.apache.kerby.x509.type.AttributeValues;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.List;

/**
 * Creates a CMS SignedData (RFC 5652) as used by PKINIT (RFC 4556), with a SHA-256 digest.
 * The counterpart of {@link CmsSignatureVerifier}.
 */
final class CmsSigner {
    private static final String OID_SHA256 = "2.16.840.1.101.3.4.2.1";
    private static final String OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11";
    private static final String OID_SHA256_WITH_ECDSA = "1.2.840.10045.4.3.2";

    private CmsSigner() {
    }

    /**
     * Sign some content.
     *
     * @param content The content
     * @param contentType The object identifier of the content type
     * @param certificates The certificates to include, starting with the one of the signer
     * @param privateKey The private key of the signer
     * @return the encoded ContentInfo with the SignedData
     * @throws KrbException if the content can't be signed
     */
    static byte[] sign(byte[] content, String contentType, List<X509Certificate> certificates,
                       PrivateKey privateKey) throws KrbException {
        CertificateSet certificateSet = new CertificateSet();
        for (X509Certificate certificate : certificates) {
            CertificateChoices choice = new CertificateChoices();
            choice.setCertificate(PkinitCrypto.changeToCertificate(certificate));
            certificateSet.addElement(choice);
        }
        DigestAlgorithmIdentifiers digestAlgorithms = new DigestAlgorithmIdentifiers();
        digestAlgorithms.addElement(digestAlgorithm());

        SignerInfos signerInfos = new SignerInfos();
        try {
            signerInfos.addElement(createSignerInfo(content, contentType, certificates.get(0), privateKey));
        } catch (GeneralSecurityException | IOException e) {
            throw new KrbException("Failed to sign the CMS SignedData", e);
        }
        return PkinitCrypto.cmsSignedDataCreate(content, contentType, 3, digestAlgorithms,
                certificateSet, null, signerInfos);
    }

    private static SignerInfo createSignerInfo(byte[] content, String contentType, X509Certificate certificate,
                                               PrivateKey privateKey) throws GeneralSecurityException, IOException {
        // In the order that DER requires
        SignedAttributes attributes = new SignedAttributes();
        attributes.addElement(attribute(CmsSignatureVerifier.OID_CONTENT_TYPE,
                new Asn1ObjectIdentifier(contentType)));
        attributes.addElement(attribute(CmsSignatureVerifier.OID_MESSAGE_DIGEST,
                new Asn1OctetString(MessageDigest.getInstance("SHA-256").digest(content))));

        boolean ecKey = "EC".equals(privateKey.getAlgorithm());
        SignatureAlgorithmIdentifier signatureAlgorithm = new SignatureAlgorithmIdentifier();
        if (ecKey) {
            signatureAlgorithm.setAlgorithm(OID_SHA256_WITH_ECDSA);
        } else {
            signatureAlgorithm.setAlgorithm(OID_SHA256_WITH_RSA);
            signatureAlgorithm.setParameters(Asn1Null.INSTANCE);
        }
        Signature signature = Signature.getInstance(ecKey ? "SHA256withECDSA" : "SHA256withRSA");
        signature.initSign(privateKey);
        signature.update(attributes.encode());
        SignatureValue signatureValue = new SignatureValue();
        signatureValue.setValue(signature.sign());

        Name issuer = new Name();
        issuer.decode(certificate.getIssuerX500Principal().getEncoded());
        IssuerAndSerialNumber issuerAndSerial = new IssuerAndSerialNumber();
        issuerAndSerial.setIssuer(issuer);
        issuerAndSerial.setSerialNumber(certificate.getSerialNumber());
        SignerIdentifier identifier = new SignerIdentifier();
        identifier.setIssuerAndSerialNumber(issuerAndSerial);

        SignerInfo signerInfo = new SignerInfo();
        signerInfo.setCmsVersion(1);
        signerInfo.setSignerIdentifier(identifier);
        signerInfo.setDigestAlgorithmIdentifier(digestAlgorithm());
        signerInfo.setSignedAttributes(attributes);
        signerInfo.setSignatureAlgorithmIdentifier(signatureAlgorithm);
        signerInfo.setSignatureValue(signatureValue);
        return signerInfo;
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
        algorithm.setAlgorithm(OID_SHA256);
        return algorithm;
    }
}
