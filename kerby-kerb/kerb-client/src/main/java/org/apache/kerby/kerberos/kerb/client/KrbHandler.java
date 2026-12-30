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
package org.apache.kerby.kerberos.kerb.client;

import org.apache.kerby.kerberos.kerb.KrbCodec;
import org.apache.kerby.kerberos.kerb.KrbErrorCode;
import org.apache.kerby.kerberos.kerb.KrbException;
import org.apache.kerby.kerberos.kerb.client.preauth.PreauthHandler;
import org.apache.kerby.kerberos.kerb.client.request.KdcRequest;
import org.apache.kerby.kerberos.kerb.transport.KrbTransport;
import org.apache.kerby.kerberos.kerb.type.base.EncryptionType;
import org.apache.kerby.kerberos.kerb.type.base.EtypeInfo2;
import org.apache.kerby.kerberos.kerb.type.base.EtypeInfo2Entry;
import org.apache.kerby.kerberos.kerb.type.base.KrbError;
import org.apache.kerby.kerberos.kerb.type.base.KrbMessage;
import org.apache.kerby.kerberos.kerb.type.base.KrbMessageType;
import org.apache.kerby.kerberos.kerb.type.base.MethodData;
import org.apache.kerby.kerberos.kerb.type.kdc.KdcRep;
import org.apache.kerby.kerberos.kerb.type.kdc.KdcReq;
import org.apache.kerby.kerberos.kerb.type.pa.PaDataEntry;
import org.apache.kerby.kerberos.kerb.type.pa.PaDataType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

public abstract class KrbHandler {

    private static final Logger LOG = LoggerFactory.getLogger(KrbHandler.class);
    private static final int MAX_PREAUTH_RETRIES = 3;
    private static final int MAX_TOTAL_PREAUTH_RETRIES = 9;
    private static final int MAX_S2KPARAMS_LENGTH = 64;
    private static final int MAX_S2K_ITERATION_COUNT = 1_000_000;
    // Use the RFC 3962 and RFC 6803 defaults as minimum accepted work factors.
    private static final int MIN_AES_S2K_ITERATION_COUNT = 4096;
    private static final int MIN_CAMELLIA_S2K_ITERATION_COUNT = 32768;
    private static final int MAX_SALT_LENGTH = 1024;
    private PreauthHandler preauthHandler;

    /**
     * Init with krbcontext.
     *
     * @param context The krbcontext
     */
    public void init(KrbContext context) {
        preauthHandler = new PreauthHandler();
        preauthHandler.init(context);
    }

    /**
     * Handle the kdc request.
     *
     * @param kdcRequest The kdc request
     * @param tryNextKdc try next kdc or not
     * @throws KrbException e
     */
    public void handleRequest(KdcRequest kdcRequest, boolean tryNextKdc) throws KrbException {
        if (!tryNextKdc || kdcRequest.getKdcReq() == null) {
            kdcRequest.process();
        }
        KdcReq kdcReq = kdcRequest.getKdcReq();
        int bodyLen = kdcReq.encodingLength();
        KrbTransport transport = (KrbTransport) kdcRequest.getSessionData();
        boolean isTcp = transport.isTcp();
        ByteBuffer requestMessage;

        if (!isTcp) {
            requestMessage = ByteBuffer.allocate(bodyLen);

        } else {
            requestMessage = ByteBuffer.allocate(bodyLen + 4);
            requestMessage.putInt(bodyLen);
        }
        KrbCodec.encode(kdcReq, requestMessage);
        requestMessage.flip();
        try {
            sendMessage(kdcRequest, requestMessage);
        } catch (IOException e) {
            throw new KrbException("sending message failed", e);
        }
    }

    /**
     * Process the response message from kdc.
     *
     * @param kdcRequest The kdc request
     * @param responseMessage The message from kdc
     * @throws KrbException e
     */
    public void onResponseMessage(
            KdcRequest kdcRequest, ByteBuffer responseMessage) throws KrbException {

        KrbMessage kdcRep = null;
        try {
            kdcRep = KrbCodec.decodeMessage(responseMessage);
        } catch (IOException e) {
            throw new KrbException("Krb decoding message failed", e);
        }

        KrbMessageType messageType = kdcRep.getMsgType();
        if (messageType == KrbMessageType.AS_REP) {

            kdcRequest.processResponse((KdcRep) kdcRep);
        } else if (messageType == KrbMessageType.TGS_REP) {
            kdcRequest.processResponse((KdcRep) kdcRep);
        } else if (messageType == KrbMessageType.KRB_ERROR) {
            KrbError error = (KrbError) kdcRep;
            LOG.info("KDC server response with message: "
                    + error.getErrorCode().getMessage());
            if (error.getErrorCode() == KrbErrorCode.KDC_ERR_PREAUTH_REQUIRED) {
                if (kdcRequest.getPreauthRetryCount() >= MAX_PREAUTH_RETRIES
                        || kdcRequest.getTotalPreauthRetryCount() >= MAX_TOTAL_PREAUTH_RETRIES) {
                    throw new KrbException(error.getErrorCode(),
                            "Exceeded maximum pre-authentication retries");
                }
                kdcRequest.incrementPreauthRetryCount();

                byte[] eData = error.getEdata();
                if (eData == null || eData.length == 0) {
                    throw new KrbException(error.getErrorCode(),
                            "Missing e-data in KDC_ERR_PREAUTH_REQUIRED");
                }
                MethodData methodData = KrbCodec.decode(eData, MethodData.class);
                List<PaDataEntry> paDataEntryList = methodData.getElements();
                List<EncryptionType> permittedEtypes =
                        kdcRequest.getAllowedEncryptionTypes();
                List<EncryptionType> encryptionTypes = new ArrayList<>();
                Map<EncryptionType, EtypeInfo2Entry> permittedInfo2 = new LinkedHashMap<>();
                boolean sawEtypeInfo2 = false;
                if (paDataEntryList != null) {
                    for (PaDataEntry paDataEntry : paDataEntryList) {
                        if (paDataEntry.getPaDataType() == PaDataType.ETYPE_INFO2) {
                            sawEtypeInfo2 = true;
                            byte[] paValue = paDataEntry.getPaDataValue();
                            if (paValue == null || paValue.length == 0) {
                                throw new KrbException(KrbErrorCode.KDC_ERR_ETYPE_NOSUPP,
                                        "Empty ETYPE_INFO2 data in KDC_ERR_PREAUTH_REQUIRED");
                            }
                            EtypeInfo2 etypeInfo2 = KrbCodec.decode(paValue,
                                    EtypeInfo2.class);
                            List<EtypeInfo2Entry> info2Entries = etypeInfo2.getElements();
                            if (info2Entries != null) {
                                for (EtypeInfo2Entry info2Entry : info2Entries) {
                                    EncryptionType etype = info2Entry.getEtype();
                                    if (etype != null) {
                                        etype = EncryptionType.fromValue(etype.getValue());
                                    }
                                    if (etype != null && permittedEtypes.contains(etype)
                                            && !encryptionTypes.contains(etype)) {
                                        encryptionTypes.add(etype);
                                        permittedInfo2.put(etype, info2Entry);
                                    }
                                }
                            }
                        }
                    }
                }
                if (sawEtypeInfo2 && encryptionTypes.isEmpty()) {
                    throw new KrbException(KrbErrorCode.KDC_ERR_ETYPE_NOSUPP,
                            "No permitted encryption types offered by KDC in ETYPE_INFO2");
                }
                if (!encryptionTypes.isEmpty()) {
                    EncryptionType previousChosen = kdcRequest.getChosenEncryptionType();
                    String previousSalt = kdcRequest.getEtypeSalt();
                    byte[] previousS2kParams = kdcRequest.getEtypeS2kParams();
                    kdcRequest.setEncryptionTypes(encryptionTypes);
                    List<EncryptionType> orderedEtypes = kdcRequest.getEncryptionTypes();
                    EncryptionType nextChosen = orderedEtypes.isEmpty()
                            ? null : orderedEtypes.get(0);
                    EtypeInfo2Entry chosenEntry = nextChosen != null
                            ? permittedInfo2.get(nextChosen) : null;
                    String nextSalt = chosenEntry != null ? chosenEntry.getSalt() : null;
                    if (nextSalt != null && nextSalt.length() > MAX_SALT_LENGTH) {
                        throw new KrbException(KrbErrorCode.KDC_ERR_ETYPE_NOSUPP,
                                "ETYPE_INFO2 salt exceeds maximum allowed length");
                    }
                    byte[] nextS2kParams = chosenEntry != null
                            ? validateS2kParams(nextChosen, chosenEntry.getS2kParams()) : null;
                    kdcRequest.setEtypeSalt(nextSalt);
                    kdcRequest.setEtypeS2kParams(nextS2kParams);
                    boolean etypeChanged = previousChosen != null
                            && !previousChosen.equals(nextChosen);
                    boolean saltChanged = !Objects.equals(previousSalt, nextSalt);
                    boolean s2kParamsChanged = !Arrays.equals(previousS2kParams, nextS2kParams);
                    if (etypeChanged || saltChanged || s2kParamsChanged) {
                        kdcRequest.invalidateCachedKeys();
                    }
                    kdcRequest.clearReqBody();
                }
                kdcRequest.setPreauthRequired(true);
                kdcRequest.resetPrequthContxt();
                handleRequest(kdcRequest, false);
                LOG.info("Retry with the new kdc request including pre-authentication.");
            } else if (error.getErrorCode() == KrbErrorCode.KDC_ERR_ETYPE_NOSUPP
                    && isTimestampSentUnasked(kdcRequest)) {
                // Without the timestamp, the KDC tells which encryption types can be used for it
                LOG.info("Ask the KDC for its encryption types.");
                kdcRequest.incrementPreauthRetryCount();
                kdcRequest.setPreauthRequired(false);
                kdcRequest.resetPrequthContxt();
                kdcRequest.clearReqBody();
                handleRequest(kdcRequest, false);
            } else {
                LOG.info(error.getErrorCode().getMessage());
                throw new KrbException(error.getErrorCode(), error.getEtext());
            }
        }
    }

    /**
     * Check if the first request contained a timestamp, which was encrypted with the preferred type
     * although the client also permits other types.
     */
    private boolean isTimestampSentUnasked(KdcRequest kdcRequest) throws KrbException {
        KdcReq kdcReq = kdcRequest.getKdcReq();
        return kdcRequest.getPreauthRetryCount() == 0
                && kdcRequest.getTotalPreauthRetryCount() < MAX_TOTAL_PREAUTH_RETRIES
                && kdcRequest.getAllowedEncryptionTypes().size() > 1
                && kdcReq != null && kdcReq.getPaData() != null
                && kdcReq.getPaData().findEntry(PaDataType.ENC_TIMESTAMP) != null;
    }

    private byte[] validateS2kParams(EncryptionType etype, byte[] s2kParams)
            throws KrbException {
        if (s2kParams == null || s2kParams.length == 0) {
            return null;
        }
        if (s2kParams.length > MAX_S2KPARAMS_LENGTH) {
            throw new KrbException(KrbErrorCode.KDC_ERR_ETYPE_NOSUPP,
                    "ETYPE_INFO2 s2kparams exceeds maximum allowed length");
        }
        if (etype == null) {
            return s2kParams;
        }
        switch (etype) {
            case AES128_CTS_HMAC_SHA1_96:
            case AES128_CTS:
            case AES256_CTS_HMAC_SHA1_96:
            case AES256_CTS:
                return validatePbkdf2Params(s2kParams, MIN_AES_S2K_ITERATION_COUNT);
            case CAMELLIA128_CTS_CMAC:
            case CAMELLIA128_CTS:
            case CAMELLIA256_CTS_CMAC:
            case CAMELLIA256_CTS:
                return validatePbkdf2Params(s2kParams, MIN_CAMELLIA_S2K_ITERATION_COUNT);
            case DES_CBC_CRC:
            case DES_CBC_MD5:
            case DES_CBC_MD4:
            case DES:
                if (s2kParams.length != 1 || s2kParams[0] != 0) {
                    throw new KrbException(KrbErrorCode.KDC_ERR_ETYPE_NOSUPP,
                            "Unsupported ETYPE_INFO2 s2kparams for DES encryption type");
                }
                return s2kParams;
            case RC4_HMAC:
            case ARCFOUR_HMAC:
            case ARCFOUR_HMAC_MD5:
            case RC4_HMAC_EXP:
            case ARCFOUR_HMAC_EXP:
            case ARCFOUR_HMAC_MD5_EXP:
                throw new KrbException(KrbErrorCode.KDC_ERR_ETYPE_NOSUPP,
                        "Unsupported ETYPE_INFO2 s2kparams for RC4 encryption type");
            default:
                return s2kParams;
        }
    }

    private byte[] validatePbkdf2Params(byte[] s2kParams, int minIterationCount)
            throws KrbException {
        if (s2kParams.length != 4) {
            throw new KrbException(KrbErrorCode.KDC_ERR_ETYPE_NOSUPP,
                    "Invalid ETYPE_INFO2 s2kparams length for PBKDF2 encryption type");
        }
        int iterCount = ByteBuffer.wrap(s2kParams).getInt();
        if (iterCount < minIterationCount || iterCount > MAX_S2K_ITERATION_COUNT) {
            throw new KrbException(KrbErrorCode.KDC_ERR_ETYPE_NOSUPP,
                    "Unsupported ETYPE_INFO2 s2kparams iteration count");
        }
        return s2kParams;
    }

    /**
     * Send message to kdc.
     *
     * @param kdcRequest The kdc request
     * @param requestMessage The request message to kdc
     * @throws IOException e
     */
    protected abstract void sendMessage(KdcRequest kdcRequest,
                                        ByteBuffer requestMessage) throws IOException;
}
