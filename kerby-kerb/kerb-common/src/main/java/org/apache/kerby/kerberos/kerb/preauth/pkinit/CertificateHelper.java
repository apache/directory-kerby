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

import org.apache.kerby.asn1.type.Asn1Integer;
import org.apache.kerby.asn1.type.Asn1Null;
import org.apache.kerby.asn1.type.Asn1OctetString;
import org.apache.kerby.asn1.type.Asn1Sequence;
import org.apache.kerby.kerberos.kerb.KrbException;
import org.apache.kerby.x509.type.AlgorithmIdentifier;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class CertificateHelper {
    private static final String FILE_PREFIX = "FILE:";
    private static final Pattern PRIVATE_KEY =
            Pattern.compile("-----BEGIN (RSA )?PRIVATE KEY-----([^-]*)-----END (?:RSA )?PRIVATE KEY-----");

    public static List<Certificate> loadCerts(String filename) throws KrbException {
        try (InputStream res = open(filename)) {
            return loadCerts(res);
        } catch (IOException e) {
            throw new KrbException("Failed to load certificates from " + filename, e);
        }
    }

    /**
     * Load an unencrypted private key from a PEM file, which may also contain other things.
     *
     * @param filename The file
     * @param algorithm The algorithm of the key, for example RSA or EC
     * @return the private key
     * @throws KrbException if there is no such key
     */
    public static PrivateKey loadPrivateKey(String filename, String algorithm) throws KrbException {
        try (InputStream res = open(filename)) {
            if (res == null) {
                throw new KrbException("Private key file not found: " + filename);
            }
            ByteArrayOutputStream content = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            for (int length = res.read(buffer); length != -1; length = res.read(buffer)) {
                content.write(buffer, 0, length);
            }
            Matcher matcher = PRIVATE_KEY.matcher(new String(content.toByteArray(), StandardCharsets.ISO_8859_1));
            if (!matcher.find()) {
                throw new KrbException("No unencrypted PKCS#8 or RSA private key found in " + filename);
            }
            byte[] key = Base64.getMimeDecoder().decode(matcher.group(2));
            if (matcher.group(1) != null) {
                key = toPkcs8(key);
            }
            return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(key));
        } catch (IOException | GeneralSecurityException | IllegalArgumentException e) {
            throw new KrbException("Failed to load the private key from " + filename, e);
        }
    }

    /**
     * Wrap a PKCS#1 RSAPrivateKey in a PKCS#8 PrivateKeyInfo, as Java only supports the latter
     */
    private static byte[] toPkcs8(byte[] rsaPrivateKey) throws IOException {
        AlgorithmIdentifier algorithm = new AlgorithmIdentifier();
        algorithm.setAlgorithm("1.2.840.113549.1.1.1");
        algorithm.setParameters(Asn1Null.INSTANCE);
        Asn1Sequence privateKeyInfo = new Asn1Sequence();
        privateKeyInfo.addItem(new Asn1Integer(0));
        privateKeyInfo.addItem(algorithm);
        privateKeyInfo.addItem(new Asn1OctetString(rsaPrivateKey));
        return privateKeyInfo.encode();
    }

    private static InputStream open(String filename) throws IOException {
        String path = filename.startsWith(FILE_PREFIX) ? filename.substring(FILE_PREFIX.length()) : filename;
        File file = new File(path);
        if (file.isFile()) {
            return Files.newInputStream(file.toPath());
        }
        return CertificateHelper.class.getClassLoader().getResourceAsStream(path);
    }

    public static List<Certificate> loadCerts(InputStream inputStream) throws KrbException {
        CertificateFactory certFactory = null;
        try {
            certFactory = CertificateFactory.getInstance("X.509");
            Collection<? extends Certificate> certs = (Collection<? extends Certificate>)
                    certFactory.generateCertificates(inputStream);
            return new ArrayList<Certificate>(certs);
        } catch (CertificateException e) {
            throw new KrbException("Failed to load certificates", e);
        }
    }
}

