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
package org.apache.kerby.kerberos.kerb.crypto.enc;

import org.apache.kerby.kerberos.kerb.crypto.AbstractCryptoTypeHandler;
import org.apache.kerby.kerberos.kerb.crypto.EncTypeHandler;
import org.apache.kerby.kerberos.kerb.crypto.cksum.HashProvider;
import org.apache.kerby.kerberos.kerb.crypto.key.KeyMaker;
import org.apache.kerby.kerberos.kerb.KrbErrorCode;
import org.apache.kerby.kerberos.kerb.KrbException;

public abstract class AbstractEncTypeHandler
        extends AbstractCryptoTypeHandler implements EncTypeHandler {

    private int prfSize;
    private KeyMaker keyMaker;

    public AbstractEncTypeHandler(EncryptProvider encProvider,
                                  HashProvider hashProvider, int prfSize) {
        super(encProvider, hashProvider);
        this.prfSize = prfSize;
    }

    protected void keyMaker(KeyMaker keyMaker) {
        this.keyMaker = keyMaker;
    }

    protected KeyMaker keyMaker() {
        return keyMaker;
    }

    @Override
    public int prfSize() {
        return this.prfSize;
    }

    @Override
    public String name() {
        return eType().getName();
    }

    @Override
    public String displayName() {
        return eType().getDisplayName();
    }

    protected abstract int paddingLength(int inputLen);
    @Override
    public int keyInputSize() {
        return encProvider().keyInputSize();
    }

    @Override
    public int keySize() {
        return encProvider().keySize();
    }

    @Override
    public int confounderSize() {
        return encProvider().blockSize();
    }

    @Override
    public int checksumSize() {
        return hashProvider().hashSize();
    }

    @Override
    public int paddingSize() {
        return encProvider().blockSize();
    }

    @Override
    public byte[] str2key(String string, String salt, byte[] param) throws KrbException {
        return keyMaker.str2key(string, salt, param);
    }

    @Override
    public byte[] random2Key(byte[] randomBits) throws KrbException {
        return keyMaker.random2Key(randomBits);
    }

    @Override
    public byte[] encrypt(byte[] data, byte[] key, int usage) throws KrbException {
        byte[] iv = new byte[encProvider().blockSize()];
        return encrypt(data, key, iv, usage);
    }

    @Override
    public byte[] encrypt(byte[] data, byte[] key, byte[] iv, int usage) throws KrbException {
        int confounderLen = confounderSize();
        int checksumLen = checksumSize();
        int headerLen = confounderLen + checksumLen;
        int inputLen = data.length;
        int paddingLen = paddingLength(inputLen);

        /**
         *  E(Confounder | Checksum | Plaintext | Padding), or
         *  header | data | padding | trailer, where trailer may be absent
         */

        int workLength = headerLen + inputLen + paddingLen;

        byte[] workBuffer = new byte[workLength];
        System.arraycopy(data, 0, workBuffer, headerLen, data.length);

        int[] workLens = new int[] {confounderLen, checksumLen,
                inputLen, paddingLen};

        encryptWith(workBuffer, workLens, key, iv, usage, false);
        return workBuffer;
    }

    @Override
    public byte[] encryptRaw(byte[] data, byte[] key, int usage) throws KrbException {
        byte[] iv = new byte[encProvider().blockSize()];
        return encryptRaw(data, key, iv, usage);
    }

    @Override
    public byte[] encryptRaw(byte[] data, byte[] key, byte[] iv, int usage) throws KrbException {
        int checksumLen = checksumSize();
        int[] workLens = new int[] {0, checksumLen, data.length, 0};
        byte[] workBuffer = new byte[data.length];
        System.arraycopy(data, 0, workBuffer, 0, data.length);

        encryptWith(workBuffer, workLens, key, iv, usage, true);
        return workBuffer;
    }

    protected void encryptWith(byte[] workBuffer, int[] workLens,
                          byte[] key, byte[] iv, int usage, boolean raw) throws KrbException {

    }

    public byte[] decrypt(byte[] cipher, byte[] key, int usage)
            throws KrbException {
        byte[] iv = new byte[encProvider().blockSize()];
        return decrypt(cipher, key, iv, usage);
    }

    public byte[] decrypt(byte[] cipher, byte[] key, byte[] iv, int usage)
            throws KrbException {

        int confounderLen = confounderSize();
        int checksumLen = checksumSize();
        // The cipher comes from the peer, and can be missing or have any length
        if (cipher == null || cipher.length < confounderLen + checksumLen) {
            throw new KrbException(KrbErrorCode.KRB_AP_ERR_BAD_INTEGRITY);
        }

        int totalLen = cipher.length;
        int dataLen = totalLen - (confounderLen + checksumLen);

        int[] workLens = new int[] {confounderLen, checksumLen, dataLen};
        return decryptWith(cipher, workLens, key, iv, usage, false);
    }

    @Override
    public byte[] decryptRaw(byte[] cipher, byte[] key, int usage)
            throws KrbException {
        byte[] iv = new byte[encProvider().blockSize()];
        return decryptRaw(cipher, key, iv, usage);
    }

    @Override
    public byte[] decryptRaw(byte[] cipher, byte[] key, byte[] iv, int usage)
            throws KrbException {
        int checksumLen = checksumSize();
        int[] workLens = new int[] {0, checksumLen, cipher.length};
        return decryptWith(cipher, workLens, key, iv, usage, true);
    }

    protected byte[] decryptWith(byte[] workBuffer, int[] workLens,
                               byte[] key, byte[] iv, int usage, boolean raw) throws KrbException {
        return null;
    }
}
