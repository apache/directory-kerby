/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 * <p/>
 * http://www.apache.org/licenses/LICENSE-2.0
 * <p/>
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.kerby.kerberos.kerb.preauth.pkinit;

import org.apache.kerby.asn1.type.Asn1ObjectIdentifier;
import org.apache.kerby.asn1.type.Asn1OctetString;
import org.apache.kerby.cms.type.CertificateSet;
import org.apache.kerby.cms.type.ContentInfo;
import org.apache.kerby.cms.type.DigestAlgorithmIdentifiers;
import org.apache.kerby.cms.type.EncapsulatedContentInfo;
import org.apache.kerby.cms.type.RevocationInfoChoices;
import org.apache.kerby.cms.type.SignedContentInfo;
import org.apache.kerby.cms.type.SignedData;
import org.apache.kerby.cms.type.SignerInfos;
import org.apache.kerby.kerberos.kerb.KrbCodec;
import org.apache.kerby.kerberos.kerb.KrbErrorCode;
import org.apache.kerby.kerberos.kerb.KrbException;
import org.apache.kerby.kerberos.kerb.type.base.PrincipalName;
import org.apache.kerby.kerberos.kerb.type.pa.pkinit.KdcDhKeyInfo;
import org.apache.kerby.kerberos.kerb.type.pa.pkinit.Krb5PrincipalName;
import org.apache.kerby.util.HexUtil;
import org.apache.kerby.x509.type.Certificate;
import org.apache.kerby.x509.type.DhParameter;
import org.apache.kerby.x509.type.GeneralName;
import org.apache.kerby.x509.type.GeneralNames;
import org.apache.kerby.x509.type.OtherName;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.crypto.interfaces.DHPublicKey;
import javax.crypto.spec.DHParameterSpec;
import javax.crypto.spec.DHPublicKeySpec;
import java.io.IOException;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.util.ArrayList;
import java.util.List;

/**
  * Ref. pkinit_crypto_openssl.c in MIT krb5 project.
  */
public class PkinitCrypto {

    private static final Logger LOG = LoggerFactory.getLogger(PkinitCrypto.class);
    private static final String ID_SUBJECT_ALT_NAME = "2.5.29.17";
    private static final String ID_PKINIT_SAN = "1.3.6.1.5.2.2";
    private static final String ID_SIGNED_DATA = "1.2.840.113549.1.7.2";

    /**
     * Check the content type of CMS Signed Data. This does NOT verify the signature, see
     * {@link #verifySignedData(CmsMessageType, SignedData, List)}.
     * @param cmsMsgType The CMS message type
     * @param signedData The signed data
     * @throws KrbException e
     */
    public static void verifyCmsSignedData(CmsMessageType cmsMsgType, SignedData signedData)
            throws KrbException {
        String oid = pkinitType2OID(cmsMsgType);
        if (oid == null) {
            throw new KrbException("Can't get the right oid ");
        }

        String etype = signedData.getEncapContentInfo().getContentType();
        if (oid.equals(etype)) {
            LOG.debug("The CMS content type is as expected");
        } else {
            LOG.error("Wrong oid in eContentType");
            throw new KrbException(KrbErrorCode.KDC_ERR_PREAUTH_FAILED, "Wrong oid in eContentType");
        }
    }

    /**
     * Verify the content type and the signature of CMS Signed Data, and that the certificate of the
     * signer chains to a trust anchor. It is up to the caller to check that the certificate is
     * the one of the expected peer.
     * @param cmsMsgType The CMS message type
     * @param signedData The signed data
     * @param anchors The trust anchors
     * @return the certificate of the signer
     * @throws KrbException if the signed data can't be verified
     */
    public static X509Certificate verifySignedData(CmsMessageType cmsMsgType, SignedData signedData,
                                                   List<X509Certificate> anchors) throws KrbException {
        if (signedData == null || signedData.getEncapContentInfo() == null
                || signedData.getEncapContentInfo().getContent() == null) {
            throw new KrbException(KrbErrorCode.KDC_ERR_PREAUTH_FAILED, "The CMS SignedData has no content");
        }
        verifyCmsSignedData(cmsMsgType, signedData);
        return CmsSignatureVerifier.verify(signedData, anchors);
    }

    /**
     * Decode a CMS ContentInfo which contains a SignedData
     * @param encoded The encoded ContentInfo
     * @return the signed data
     * @throws KrbException if it is something else
     */
    public static SignedData decodeSignedData(byte[] encoded) throws KrbException {
        SignedData signedData = null;
        if (encoded != null) {
            try {
                ContentInfo contentInfo = new ContentInfo();
                contentInfo.decode(encoded);
                if (ID_SIGNED_DATA.equals(contentInfo.getContentType())) {
                    signedData = contentInfo.getContentAs(SignedData.class);
                }
            } catch (IOException | RuntimeException e) {
                // Decoding the content throws a RuntimeException if it is malformed
                throw new KrbException(KrbErrorCode.KDC_ERR_PREAUTH_FAILED, e);
            }
        }
        if (signedData == null) {
            throw new KrbException(KrbErrorCode.KDC_ERR_PREAUTH_FAILED, "The content is not a CMS SignedData");
        }
        return signedData;
    }

    /**
     * Load the trust anchors
     * @param locations The values of pkinit_anchors
     * @return the certificates, which are empty if there are no locations
     * @throws KrbException if a certificate can't be loaded
     */
    public static List<X509Certificate> loadAnchors(List<String> locations) throws KrbException {
        List<X509Certificate> anchors = new ArrayList<>();
        for (String location : locations) {
            if (location.trim().isEmpty()) {
                continue;
            }
            for (java.security.cert.Certificate certificate : CertificateHelper.loadCerts(location.trim())) {
                anchors.add((X509Certificate) certificate);
            }
        }
        if (anchors.isEmpty()) {
            LOG.error("PKINIT certificates can't be verified as pkinit_anchors is not configured");
        }
        return anchors;
    }

    /**
     * Sign the KDCDHKeyInfo of a PKINIT reply
     * @param identity The value of pkinit_identity, a certificate file and a key file separated by a comma
     * @param kdcDhKeyInfo The key info
     * @return the encoded ContentInfo with the SignedData
     * @throws KrbException if the certificate or the key can't be loaded
     */
    public static byte[] signKdcDhKeyInfo(String identity, KdcDhKeyInfo kdcDhKeyInfo) throws KrbException {
        String[] files = identity.split(",");
        if (files.length < 2) {
            throw new KrbException("pkinit_identity must contain a certificate file and a key file: " + identity);
        }
        String certificateFile = files[0].trim();
        String keyFile = files[1].trim();

        List<X509Certificate> certificates = new ArrayList<>();
        for (java.security.cert.Certificate loaded : CertificateHelper.loadCerts(certificateFile)) {
            X509Certificate certificate = (X509Certificate) loaded;
            // The client must already have the root certificate, so don't send it
            if (certificates.isEmpty()
                    || !certificate.getSubjectX500Principal().equals(certificate.getIssuerX500Principal())) {
                certificates.add(certificate);
            }
        }
        if (certificates.isEmpty()) {
            throw new KrbException("No certificate found in " + certificateFile);
        }
        PrivateKey privateKey = CertificateHelper.loadPrivateKey(keyFile,
                certificates.get(0).getPublicKey().getAlgorithm());
        return CmsSigner.sign(KrbCodec.encode(kdcDhKeyInfo), pkinitType2OID(CmsMessageType.CMS_SIGN_SERVER),
                certificates, privateKey);
    }

    /**
     * Get the Kerberos principal names (id-pkinit-san) in the subject alternative names of a certificate
     * @param certificate The certificate
     * @return the principal names, including their realm
     * @throws KrbException e
     */
    public static List<PrincipalName> getPkinitSans(X509Certificate certificate) throws KrbException {
        List<PrincipalName> principals = new ArrayList<>();
        byte[] extension = certificate.getExtensionValue(ID_SUBJECT_ALT_NAME);
        if (extension == null) {
            return principals;
        }
        try {
            Asn1OctetString extensionValue = new Asn1OctetString();
            extensionValue.decode(extension);
            GeneralNames generalNames = new GeneralNames();
            generalNames.decode(extensionValue.getValue());
            for (GeneralName generalName : generalNames.getElements()) {
                // The getters of a choice throw an exception if another alternative was chosen
                if (!(generalName.getValue() instanceof OtherName)) {
                    continue;
                }
                OtherName otherName = generalName.getOtherName();
                if (otherName.getTypeId() == null
                        || !ID_PKINIT_SAN.equals(otherName.getTypeId().getValue())) {
                    continue;
                }
                Krb5PrincipalName san = otherName.getOtherNameValueAs(Krb5PrincipalName.class);
                if (san != null && san.getPrincipalName() != null && san.getRelm() != null) {
                    PrincipalName principal = san.getPrincipalName();
                    principal.setRealm(san.getRelm());
                    principals.add(principal);
                }
            }
        } catch (IOException e) {
            throw new KrbException(KrbErrorCode.KDC_ERR_INVALID_CERTIFICATE, e);
        }
        return principals;
    }

    /**
     * Change the CMS message type to oid
     * @param cmsMsgType The CMS message type
     * @return oid
     */
    public static String pkinitType2OID(CmsMessageType cmsMsgType) {
        switch (cmsMsgType) {
            case UNKNOWN:
                return null;
            case CMS_SIGN_CLIENT:
                return PkinitPlgCryptoContext.getIdPkinitAuthDataOID();
            case CMS_SIGN_SERVER:
                return PkinitPlgCryptoContext.getIdPkinitDHKeyDataOID();
            case CMS_ENVEL_SERVER:
                return PkinitPlgCryptoContext.getIdPkinitRkeyDataOID();
            default:
                return null;
        }
    }

    /**
     * KDC check the key parameter
     * @param pluginOpts The PluginOpts
     * @param cryptoctx The PkinitPlgCryptoContext
     * @param dhParameter The DhParameter
     * @throws KrbException e
     */
    public static void serverCheckDH(PluginOpts pluginOpts, PkinitPlgCryptoContext cryptoctx,
                                     DhParameter dhParameter) throws KrbException {
         /* KDC SHOULD check to see if the key parameters satisfy its policy */
        int dhPrimeBits = dhParameter.getP().bitLength();
        if (dhPrimeBits < pluginOpts.getDhMinBits()) {
            String errMsg = "client sent dh params with " + dhPrimeBits
                    + "bits, we require " + pluginOpts.getDhMinBits();
            LOG.error(errMsg);
            throw new KrbException(KrbErrorCode.KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED, errMsg);
        }
        if (!checkDHWellknown(cryptoctx, dhParameter, dhPrimeBits)) {
            throw new KrbException(KrbErrorCode.KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED);
        }
    }

    /**
     * Check DH wellknown
     * @param cryptoctx The PkinitPlgCryptoContext
     * @param dhParameter The DhParameter
     * @param dhPrimeBits The dh prime bits
     * @return boolean
     * @throws KrbException e
     */
    public static boolean checkDHWellknown(PkinitPlgCryptoContext cryptoctx,
                                           DhParameter dhParameter, int dhPrimeBits) throws KrbException {
        boolean valid = false;
        switch (dhPrimeBits) {
            case 1024:
                /* Oakley MODP group 2 */
            case 2048:
                /* Oakley MODP group 14 */
            case 4096:
               /* Oakley MODP group 16 */
                valid = pkinitCheckDhParams(cryptoctx.createDHParameterSpec(dhPrimeBits), dhParameter);
                break;
            default:
                break;
        }
        return valid;
    }

    /**
     * Check parameters against a well-known DH group
     *
     * @param dh1 The DHParameterSpec
     * @param dh2 The DhParameter
     */
    public static boolean pkinitCheckDhParams(DHParameterSpec dh1, DhParameter dh2) {

        if (!dh1.getP().equals(dh2.getP())) {
            LOG.error("p is not well-known group dhparameter");
            return false;
        }
        if (!dh1.getG().equals(dh2.getG())) {
            LOG.error("bad g dhparameter");
            return false;
        }
        LOG.info("Good dhparams {}", dh1.getP().bitLength());
        return true;
    }

    /**
     * Check that a DH public value is in the range [2, p - 2]. Any other value leads to a predictable shared secret.
     * This is enough for the well-known groups, as their primes are safe primes.
     *
     * @param p The prime modulus
     * @param y The public value
     * @throws KrbException if the public value is not valid
     */
    public static void checkDHPublicValue(BigInteger p, BigInteger y) throws KrbException {
        if (y.compareTo(BigInteger.ONE) <= 0 || y.compareTo(p.subtract(BigInteger.ONE)) >= 0) {
            String errMsg = "The DH public value is out of range";
            LOG.error(errMsg);
            throw new KrbException(KrbErrorCode.KDC_ERR_PREAUTH_FAILED, errMsg);
        }
    }

    /**
     * Create DH public key
     *
     * @param p The prime modulus
     * @param g The base generator
     * @param y The public value
     * @return  DHPublicKey
     */
    public static DHPublicKey createDHPublicKey(BigInteger p, BigInteger g, BigInteger y) {
        DHPublicKeySpec dhPublicKeySpec = new DHPublicKeySpec(y, p, g);

        KeyFactory keyFactory = null;
        try {
            keyFactory = KeyFactory.getInstance("DH");
        } catch (NoSuchAlgorithmException e) {
            LOG.error("Fail to get dh instance. " + e);
        }
        DHPublicKey dhPublicKey = null;
        try {
            if (keyFactory != null) {
                dhPublicKey = (DHPublicKey) keyFactory.generatePublic(dhPublicKeySpec);
            }
        } catch (InvalidKeySpecException e) {
            LOG.error("Fail to generate public key. " + e);
        }
        return dhPublicKey;
    }

    /**
     * RFC4556: The contentType field of the type ContentInfo
     * is id-signedData (1.2.840.113549.1.7.2),
     * and the content field is a SignedData.
     * The eContentType field for the type SignedData is
     * id-pkinit-authData (1.3.6.1.5.2.3.1), and the
     * eContent field contains the DER encoding of the
     * type AuthPack.
     *
     * @param data The data
     * @param oid The oid for eContentType
     * @param version The SignedData version
     * @param digestAlgorithmIdentifiers The digest algorithmIdentifiers
     * @param certificateSet The certificate set
     * @param crls The revocation info choices
     * @param signerInfos The signerInfos
     * @return The encoded signed data bytes
     * @throws KrbException e
     */
    public static byte[] cmsSignedDataCreate(byte[] data, String oid, int version,
                                             DigestAlgorithmIdentifiers digestAlgorithmIdentifiers,
                                             CertificateSet certificateSet,
                                             RevocationInfoChoices crls, SignerInfos signerInfos)
            throws KrbException {
        SignedContentInfo contentInfo = new SignedContentInfo();
        contentInfo.setContentType("1.2.840.113549.1.7.2");
        SignedData signedData = new SignedData();
        signedData.setVersion(version);
        if (digestAlgorithmIdentifiers != null) {
            signedData.setDigestAlgorithms(digestAlgorithmIdentifiers);
        }
        EncapsulatedContentInfo eContentInfo = new EncapsulatedContentInfo();
        eContentInfo.setContentType(oid);
        eContentInfo.setContent(data);
        signedData.setEncapContentInfo(eContentInfo);
        if (certificateSet != null) {
            signedData.setCertificates(certificateSet);
        }
        if (crls != null) {
            signedData.setCrls(crls);
        }
        if (signerInfos != null) {
            signedData.setSignerInfos(signerInfos);
        }
        contentInfo.setSignedData(signedData);
        return KrbCodec.encode(contentInfo);
    }

    public static byte[] eContentInfoCreate(byte[] data, String oid) throws KrbException {
        EncapsulatedContentInfo eContentInfo = new EncapsulatedContentInfo();
        eContentInfo.setContentType(oid);
        eContentInfo.setContent(data);
        return KrbCodec.encode(eContentInfo);
    }

    public static X509Certificate[] createCertChain(PkinitPlgCryptoContext cryptoContext)
            throws CertificateNotYetValidException, CertificateExpiredException {
        LOG.info("Building certificate chain.");

        // TODO Build client chain.
        X509Certificate[] clientChain = new X509Certificate[3];

        return clientChain;
    }

    /**
     * Create oid
     *
     * @param content The hex content
     * @return  The oid
     * @throws KrbException e
     */
    public static Asn1ObjectIdentifier createOid(String content) throws KrbException {
        Asn1ObjectIdentifier oid = new Asn1ObjectIdentifier();
        oid.useDER();
        KrbCodec.decode(HexUtil.hex2bytesFriendly(content), oid);
        return oid;
    }

    /**
     * Change the X509Certificate to Certificate
     *
     * @param x509Certificate The X509Certificate
     * @return The Certificate
     */
    public static Certificate changeToCertificate(X509Certificate x509Certificate) {

        Certificate certificate = new Certificate();
        try {
            certificate.decode(x509Certificate.getEncoded());
        } catch (IOException e) {
            LOG.error("Fail to decode certificate. " + e);
        } catch (CertificateEncodingException e) {
            LOG.error("Fail to encode x509 certificate. " + e);
        }
        return certificate;
    }
}
