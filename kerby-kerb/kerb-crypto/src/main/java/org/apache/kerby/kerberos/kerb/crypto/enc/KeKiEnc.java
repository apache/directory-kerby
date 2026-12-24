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

import org.apache.kerby.kerberos.kerb.KrbErrorCode;
import org.apache.kerby.kerberos.kerb.crypto.util.BytesUtil;
import org.apache.kerby.kerberos.kerb.crypto.util.Confounder;
import org.apache.kerby.kerberos.kerb.crypto.cksum.HashProvider;
import org.apache.kerby.kerberos.kerb.crypto.key.DkKeyMaker;
import org.apache.kerby.kerberos.kerb.KrbException;

public abstract class KeKiEnc extends AbstractEncTypeHandler {

    public KeKiEnc(EncryptProvider encProvider,
                   HashProvider hashProvider) {
        super(encProvider, hashProvider, 16);
    }

    @Override
    public int paddingSize() {
        return 0;
    }

    @Override
    protected int paddingLength(int inputLen) {
        int payloadLen = confounderSize() + inputLen;
        int padding = paddingSize();

        if (padding == 0 || (payloadLen % padding) == 0) {
            return 0;
        }

        return padding - (payloadLen % padding);
    }

    @Override
    protected void encryptWith(byte[] workBuffer, int[] workLens,
                               byte[] key, byte[] iv, int usage, boolean raw) throws KrbException {
        int confounderLen = workLens[0];
        int checksumLen = workLens[1];
        int inputLen = workLens[2];
        int paddingLen = workLens[3];

        byte[] constant = new byte[5];
        constant[0] = (byte) ((usage >> 24) & 0xff);
        constant[1] = (byte) ((usage >> 16) & 0xff);
        constant[2] = (byte) ((usage >> 8) & 0xff);
        constant[3] = (byte) (usage & 0xff);
        constant[4] = (byte) 0xaa;
        
        byte[] ke = ((DkKeyMaker) keyMaker()).dk(key, constant);
        constant[4] = (byte) 0x55;
        byte[] ki = ((DkKeyMaker) keyMaker()).dk(key, constant);

        /**
         * Instead of E(Confounder | Checksum | Plaintext | Padding),
         * E(Confounder | Plaintext | Padding) | Checksum,
         * so need to adjust the workBuffer arrangement
         */

        if (!raw) {
            byte[] tmpEnc = new byte[confounderLen + inputLen + paddingLen];
            // confounder
            byte[] confounder = Confounder.makeBytes(confounderLen);
            System.arraycopy(confounder, 0, tmpEnc, 0, confounderLen);

            // data
            System.arraycopy(workBuffer, confounderLen + checksumLen,
                    tmpEnc, confounderLen, inputLen);

            // padding
            for (int i = confounderLen + inputLen; i < paddingLen; ++i) {
                tmpEnc[i] = 0;
            }

            // checksum & encrypt
            byte[] checksum = makeChecksum(ki, tmpEnc, checksumLen);
            encProvider().encrypt(ke, iv, tmpEnc);

            System.arraycopy(tmpEnc, 0, workBuffer, 0, tmpEnc.length);
            System.arraycopy(checksum, 0, workBuffer, tmpEnc.length, checksum.length);
        } else {
            encProvider().encrypt(ke, iv, workBuffer);
        }
    }

    @Override
    protected byte[] decryptWith(byte[] workBuffer, int[] workLens,
                                 byte[] key, byte[] iv, int usage, boolean raw) throws KrbException {
        int confounderLen = workLens[0];
        int checksumLen = workLens[1];
        int dataLen = workLens[2];

        if (!raw && paddingSize() > 0 && (confounderLen + dataLen) % paddingSize() != 0) {
            throw new KrbException(KrbErrorCode.KRB_AP_ERR_BAD_INTEGRITY);
        }

        byte[] constant = new byte[5];
        BytesUtil.int2bytes(usage, constant, 0, true);
        constant[4] = (byte) 0xaa;
        byte[] ke = ((DkKeyMaker) keyMaker()).dk(key, constant);
        constant[4] = (byte) 0x55;
        byte[] ki = ((DkKeyMaker) keyMaker()).dk(key, constant);

        // decrypt and verify checksum

        byte[] tmpEnc = new byte[confounderLen + dataLen];
        System.arraycopy(workBuffer, 0,
                tmpEnc, 0, confounderLen + dataLen);
        if (!raw) {
            byte[] checksum = new byte[checksumLen];
            System.arraycopy(workBuffer, confounderLen + dataLen,
                    checksum, 0, checksumLen);

            encProvider().decrypt(ke, iv, tmpEnc);
            byte[] newChecksum = makeChecksum(ki, tmpEnc, checksumLen);

            if (!checksumEqual(checksum, newChecksum)) {
                throw new KrbException(KrbErrorCode.KRB_AP_ERR_BAD_INTEGRITY);
            }

            byte[] data = new byte[dataLen];
            System.arraycopy(tmpEnc, confounderLen, data, 0, dataLen);
            return data;
        } else {
            encProvider().decrypt(ke, iv, tmpEnc);
            return tmpEnc;
        }
    }

    protected abstract byte[] makeChecksum(byte[] key, byte[] data, int hashSize)
            throws KrbException;
}
