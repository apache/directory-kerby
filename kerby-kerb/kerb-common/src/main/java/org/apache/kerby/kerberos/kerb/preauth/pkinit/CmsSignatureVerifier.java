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
import org.apache.kerby.asn1.type.Asn1ObjectIdentifier;
import org.apache.kerby.asn1.type.Asn1OctetString;
import org.apache.kerby.asn1.type.Asn1Type;
import org.apache.kerby.cms.type.Attribute;
import org.apache.kerby.cms.type.CertificateChoices;
import org.apache.kerby.cms.type.CertificateSet;
import org.apache.kerby.cms.type.EncapsulatedContentInfo;
import org.apache.kerby.cms.type.IssuerAndSerialNumber;
import org.apache.kerby.cms.type.SignedAttributes;
import org.apache.kerby.cms.type.SignedData;
import org.apache.kerby.cms.type.SignerIdentifier;
import org.apache.kerby.cms.type.SignerInfo;
import org.apache.kerby.cms.type.SignerInfos;
import org.apache.kerby.kerberos.kerb.KrbErrorCode;
import org.apache.kerby.kerberos.kerb.KrbException;
import org.apache.kerby.x509.type.Certificate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.security.auth.x500.X500Principal;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertStore;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Verifies the signature of a CMS SignedData (RFC 5652) as used by PKINIT
 * (RFC 4556), and the certification path of its signer.
 *
 * Anything that is missing, malformed or not supported is rejected.
 */
final class CmsSignatureVerifier {
    private static final Logger LOG = LoggerFactory.getLogger(CmsSignatureVerifier.class);

    private static final String OID_CONTENT_TYPE = "1.2.840.113549.1.9.3";
    private static final String OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";

    private CmsSignatureVerifier() {
    }

    /**
     * Verify the signature, and that the signer's certificate chains to one of the trust anchors.
     *
     * @param signedData The signed data
     * @param anchors The trust anchors
     * @return the certificate of the signer
     * @throws KrbException if the signature or the certificate is not valid
     */
    static X509Certificate verify(SignedData signedData, Collection<X509Certificate> anchors)
            throws KrbException {
        if (anchors == null || anchors.isEmpty()) {
            throw new KrbException(KrbErrorCode.KDC_ERR_CANT_VERIFY_CERTIFICATE,
                    "No PKINIT trust anchors are configured");
        }

        SignerInfos signerInfos = signedData.getSignerInfos();
        // RFC 4556, 3.2.1: signerInfos contains a single signerInfo
        if (signerInfos == null || signerInfos.getElements().size() != 1) {
            throw invalidSignature("The CMS SignedData must have exactly one signer");
        }
        SignerInfo signerInfo = signerInfos.getElements().get(0);

        List<X509Certificate> certificates = getCertificates(signedData.getCertificates());
        X509Certificate signer = findSigner(signerInfo.getSignerIdentifier(), certificates);

        validatePath(signer, certificates, anchors);
        verifySignature(signedData.getEncapContentInfo(), signerInfo, signer);

        return signer;
    }

    private static List<X509Certificate> getCertificates(CertificateSet certificateSet) throws KrbException {
        List<X509Certificate> certificates = new ArrayList<>();
        if (certificateSet != null) {
            try {
                CertificateFactory factory = CertificateFactory.getInstance("X.509");
                for (CertificateChoices choice : certificateSet.getElements()) {
                    if (choice.getValue() instanceof Certificate) {
                        certificates.add((X509Certificate) factory.generateCertificate(
                                new ByteArrayInputStream(choice.getCertificate().encode())));
                    }
                }
            } catch (CertificateException | IOException e) {
                throw new KrbException(KrbErrorCode.KDC_ERR_INVALID_CERTIFICATE, e);
            }
        }
        return certificates;
    }

    private static X509Certificate findSigner(SignerIdentifier identifier,
                                              List<X509Certificate> certificates) throws KrbException {
        // The ASN.1 decoder does not support the other alternative, a subject key identifier
        if (identifier != null && identifier.getValue() instanceof IssuerAndSerialNumber) {
            IssuerAndSerialNumber issuerAndSerial = identifier.getIssuerAndSerialNumber();
            for (X509Certificate certificate : certificates) {
                if (matches(issuerAndSerial, certificate)) {
                    return certificate;
                }
            }
        }
        throw new KrbException(KrbErrorCode.KDC_ERR_CANT_VERIFY_CERTIFICATE,
                "The CMS SignedData does not contain the certificate of the signer");
    }

    private static boolean matches(IssuerAndSerialNumber issuerAndSerial,
                                   X509Certificate certificate) throws KrbException {
        if (issuerAndSerial.getIssuer() == null || issuerAndSerial.getSerialNumber() == null) {
            return false;
        }
        try {
            BigInteger serial = issuerAndSerial.getSerialNumber().getValue();
            X500Principal issuer = new X500Principal(issuerAndSerial.getIssuer().encode());
            return certificate.getSerialNumber().equals(serial)
                    && certificate.getIssuerX500Principal().equals(issuer);
        } catch (IOException | IllegalArgumentException e) {
            throw new KrbException(KrbErrorCode.KDC_ERR_INVALID_SIG, e);
        }
    }

    private static void validatePath(X509Certificate signer, List<X509Certificate> certificates,
                                     Collection<X509Certificate> anchors) throws KrbException {
        try {
            // The path is empty, and so not checked, if the signer itself is an anchor
            signer.checkValidity();

            Set<TrustAnchor> trustAnchors = new HashSet<>();
            for (X509Certificate anchor : anchors) {
                trustAnchors.add(new TrustAnchor(anchor, null));
            }
            X509CertSelector selector = new X509CertSelector();
            selector.setCertificate(signer);

            PKIXBuilderParameters parameters = new PKIXBuilderParameters(trustAnchors, selector);
            parameters.setRevocationEnabled(false);
            parameters.addCertStore(CertStore.getInstance("Collection",
                    new CollectionCertStoreParameters(certificates)));
            CertPathBuilder.getInstance("PKIX").build(parameters);
        } catch (GeneralSecurityException e) {
            LOG.warn("The PKINIT certificate of {} is not trusted: {}",
                    signer.getSubjectX500Principal(), e.getMessage());
            throw new KrbException(KrbErrorCode.KDC_ERR_CANT_VERIFY_CERTIFICATE, e);
        }
    }

    private static void verifySignature(EncapsulatedContentInfo contentInfo, SignerInfo signerInfo,
                                        X509Certificate signer) throws KrbException {
        // RFC 5652, 5.3: the signed attributes are mandatory if the content type is not id-data,
        // which is never the case for PKINIT.
        SignedAttributes attributes = signerInfo.getSignedAttributes();
        if (attributes == null || attributes.getElements().isEmpty()) {
            throw invalidSignature("The CMS signed attributes are missing");
        }
        if (signerInfo.getDigestAlgorithmIdentifier() == null
                || signerInfo.getSignatureAlgorithmIdentifier() == null
                || signerInfo.getSignatureValue() == null
                || signerInfo.getSignatureValue().getValue() == null) {
            throw invalidSignature("The CMS SignerInfo is not complete");
        }

        String digestAlgorithm = getDigestAlgorithm(
                signerInfo.getDigestAlgorithmIdentifier().getAlgorithm());
        String signatureAlgorithm = getSignatureAlgorithm(
                signerInfo.getSignatureAlgorithmIdentifier().getAlgorithm(), digestAlgorithm);

        Asn1ObjectIdentifier contentType = new Asn1ObjectIdentifier();
        decodeAttribute(attributes, OID_CONTENT_TYPE, contentType);
        if (!contentInfo.getContentType().equals(contentType.getValue())) {
            throw invalidSignature("The signed content type does not match the content");
        }
        Asn1OctetString messageDigest = new Asn1OctetString();
        decodeAttribute(attributes, OID_MESSAGE_DIGEST, messageDigest);

        try {
            byte[] digest = MessageDigest.getInstance(digestAlgorithm).digest(contentInfo.getContent());
            if (!MessageDigest.isEqual(digest, messageDigest.getValue())) {
                throw invalidSignature("The signed message digest does not match the content");
            }

            Signature signature = Signature.getInstance(signatureAlgorithm);
            signature.initVerify(signer.getPublicKey());
            // This encodes the attributes with the SET OF tag, as required by RFC 5652, 5.4
            signature.update(attributes.encode());
            if (!signature.verify(signerInfo.getSignatureValue().getValue())) {
                throw invalidSignature("The CMS signature is not valid");
            }
        } catch (GeneralSecurityException | IOException e) {
            throw new KrbException(KrbErrorCode.KDC_ERR_INVALID_SIG, e);
        }
    }

    /**
     * Decode the value of a signed attribute, which must be present once, with a single value.
     */
    private static void decodeAttribute(SignedAttributes attributes, String oid,
                                        Asn1Type value) throws KrbException {
        Asn1Any encoded = null;
        for (Attribute attribute : attributes.getElements()) {
            if (attribute.getAttrType() == null || !oid.equals(attribute.getAttrType().getValue())) {
                continue;
            }
            if (encoded != null || attribute.getAttrValues() == null
                    || attribute.getAttrValues().getElements().size() != 1) {
                throw invalidSignature("The CMS signed attribute " + oid + " must have a single value");
            }
            encoded = attribute.getAttrValues().getElements().get(0);
        }
        if (encoded == null) {
            throw invalidSignature("The CMS signed attribute " + oid + " is missing");
        }
        try {
            value.decode(encoded.encode());
        } catch (IOException e) {
            throw new KrbException(KrbErrorCode.KDC_ERR_INVALID_SIG, e);
        }
    }

    private static String getDigestAlgorithm(String oid) throws KrbException {
        if ("2.16.840.1.101.3.4.2.1".equals(oid)) {
            return "SHA-256";
        } else if ("2.16.840.1.101.3.4.2.2".equals(oid)) {
            return "SHA-384";
        } else if ("2.16.840.1.101.3.4.2.3".equals(oid)) {
            return "SHA-512";
        }
        throw new KrbException(KrbErrorCode.KDC_ERR_DIGEST_IN_SIGNED_DATA_NOT_ACCEPTED,
                "The CMS digest algorithm is not accepted: " + oid);
    }

    private static String getSignatureAlgorithm(String oid, String digestAlgorithm) throws KrbException {
        String digest = digestAlgorithm.replace("-", "");
        // rsaEncryption, where the digest is only given by the digest algorithm
        if ("1.2.840.113549.1.1.1".equals(oid)) {
            return digest + "withRSA";
        }

        String algorithm = null;
        if ("1.2.840.113549.1.1.11".equals(oid)) {
            algorithm = "SHA256withRSA";
        } else if ("1.2.840.113549.1.1.12".equals(oid)) {
            algorithm = "SHA384withRSA";
        } else if ("1.2.840.113549.1.1.13".equals(oid)) {
            algorithm = "SHA512withRSA";
        } else if ("1.2.840.10045.4.3.2".equals(oid)) {
            algorithm = "SHA256withECDSA";
        } else if ("1.2.840.10045.4.3.3".equals(oid)) {
            algorithm = "SHA384withECDSA";
        } else if ("1.2.840.10045.4.3.4".equals(oid)) {
            algorithm = "SHA512withECDSA";
        }
        if (algorithm == null || !algorithm.startsWith(digest + "with")) {
            throw invalidSignature("The CMS signature algorithm is not accepted: " + oid);
        }
        return algorithm;
    }

    private static KrbException invalidSignature(String message) {
        return new KrbException(KrbErrorCode.KDC_ERR_INVALID_SIG, message);
    }
}
