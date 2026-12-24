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
package org.apache.kerby.kerberos.kerb.response;

import org.apache.kerby.kerberos.kerb.KrbErrorCode;
import org.apache.kerby.kerberos.kerb.KrbException;
import org.apache.kerby.kerberos.kerb.common.EncryptionUtil;
import org.apache.kerby.kerberos.kerb.request.ApRequest;
import org.apache.kerby.kerberos.kerb.type.ap.ApRep;
import org.apache.kerby.kerberos.kerb.type.ap.ApReq;
import org.apache.kerby.kerberos.kerb.type.ap.Authenticator;
import org.apache.kerby.kerberos.kerb.type.ap.EncAPRepPart;
import org.apache.kerby.kerberos.kerb.type.base.EncryptedData;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionKey;
import org.apache.kerby.kerberos.kerb.type.base.KeyUsage;

import java.security.SecureRandom;

/**
 * A wrapper for ApRep request.
 */
public class ApResponse {
    private static final int MAX_SEQ_NUMBER = 0x3FFFFFFF;
    private static final SecureRandom RANDOM = new SecureRandom();

    private ApReq apReq;
    private ApRep apRep;
    EncryptionKey encryptionKey;

    public ApResponse(ApReq apReq, EncryptionKey encryptionKey) {
        this.apReq = apReq;
        this.encryptionKey = encryptionKey;
    }

    public ApResponse(ApReq apReq) {
        this.apReq = apReq;
    }

    public ApRep getApRep() throws KrbException {
        if (encryptionKey != null) {
            ApRequest.validate(encryptionKey, apReq);
        }

        if (apRep == null) {
            apRep = makeApRep();
        }
        return apRep;
    }

    public void setApRep(ApRep apRep) {
        this.apRep = apRep;
    }

    /*
     *  The KRB_AP_REP message contains the Kerberos protocol version number,
     *  the message type, and an encrypted time-stamp.
     */
    private ApRep makeApRep() throws KrbException {

        ApRep apRep = new ApRep();
        EncAPRepPart encAPRepPart = new EncAPRepPart();

        Authenticator auth = apReq.getAuthenticator();
        // This field contains the current time on the client's host.
        encAPRepPart.setCtime(auth.getCtime());
        // This field contains the microsecond part of the client's timestamp.
        encAPRepPart.setCusec(auth.getCusec());
        encAPRepPart.setSubkey(auth.getSubKey());
        encAPRepPart.setSeqNumber(makeSeqNumber(auth.getSeqNumber()));
        apRep.setEncRepPart(encAPRepPart);
        // RFC 4120 section 5.5.2: this is encrypted in the session key of the
        // ticket, not in the subkey from the authenticator.
        EncryptionKey sessionKey = apReq.getTicket().getEncPart().getKey();
        EncryptedData encPart = EncryptionUtil.seal(encAPRepPart, sessionKey, KeyUsage.AP_REP_ENCPART);
        apRep.setEncryptedEncPart(encPart);

        return apRep;
    }

    /**
     * Make the initial sequence number of the server. Both sides can use the same key, and RC4 GSS tokens with the
     * same key and sequence number have the same key stream. So this is far away from the one of the client, which
     * is random. A client that doesn't send one can use the same key and number again, so ours is random then.
     */
    private static int makeSeqNumber(int clientSeqNumber) {
        int start = clientSeqNumber == -1 ? RANDOM.nextInt() : clientSeqNumber;
        return (start + (MAX_SEQ_NUMBER + 1) / 2) & MAX_SEQ_NUMBER;
    }

    /**
     * Validation for KRB_AP_REP message
     * @param encKey the session key of the ticket
     * @param apRep KRB_AP_REP message received
     * @param apReqSent the KRB_AP_REQ message that caused the KRB_AP_REP message from server
     * @throws KrbException
     */
    public static void validate(EncryptionKey encKey, ApRep apRep, ApReq apReqSent) throws KrbException {
        EncAPRepPart encPart = unsealEncPart(encKey, apRep, apReqSent);
        apRep.setEncRepPart(encPart);
        if (apReqSent != null) {
            Authenticator auth = apReqSent.getAuthenticator();
            if (!encPart.getCtime().equals(auth.getCtime())
                    || encPart.getCusec() != auth.getCusec()) {
                throw new KrbException(KrbErrorCode.KRB_AP_ERR_MUT_FAIL);
            }
        }
    }

    private static EncAPRepPart unsealEncPart(EncryptionKey encKey, ApRep apRep,
                                              ApReq apReqSent) throws KrbException {
        try {
            return EncryptionUtil.unseal(apRep.getEncryptedEncPart(),
                    encKey, KeyUsage.AP_REP_ENCPART, EncAPRepPart.class);
        } catch (KrbException e) {
            // Kerby servers up to 2.1.2 use the subkey of the client instead of the session key
            EncryptionKey subKey = apReqSent == null ? null : apReqSent.getAuthenticator().getSubKey();
            if (subKey == null || subKey.equals(encKey)) {
                throw e;
            }
            return EncryptionUtil.unseal(apRep.getEncryptedEncPart(),
                    subKey, KeyUsage.AP_REP_ENCPART, EncAPRepPart.class);
        }
    }
}
