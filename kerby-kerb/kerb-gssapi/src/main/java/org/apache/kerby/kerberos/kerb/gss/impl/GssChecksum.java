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
package org.apache.kerby.kerberos.kerb.gss.impl;

import org.apache.kerby.kerberos.kerb.type.base.CheckSum;
import org.apache.kerby.kerberos.kerb.type.base.CheckSumType;
import org.ietf.jgss.ChannelBinding;
import org.ietf.jgss.GSSException;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * The checksum in the authenticator of a GSS-API initiator, as defined in
 * RFC 4121 section 4.1.1. It is not a real checksum, but carries a hash of the
 * channel bindings and the context flags:
 *
 * <pre>
 * 0..3    Length of the hash (16)
 * 4..19   MD5 hash of the channel bindings, or zeros if there are none
 * 20..23  Flags
 * </pre>
 *
 * The integers are in little-endian order. A delegated credential and
 * extensions may follow. They are not supported, and are ignored.
 */
final class GssChecksum {
    static final int FLAG_MUTUAL = 2;
    static final int FLAG_REPLAY = 4;
    static final int FLAG_SEQUENCE = 8;
    static final int FLAG_CONF = 16;
    static final int FLAG_INTEG = 32;

    private static final int HASH_SIZE = 16;
    private static final int CHECKSUM_SIZE = 24;

    // Address types from RFC 2744. It does not define one for IPv6, where this
    // is the value that the JDK uses.
    private static final int ADDRTYPE_UNSPEC = 0;
    private static final int ADDRTYPE_INET = 2;
    private static final int ADDRTYPE_INET6 = 24;
    private static final int ADDRTYPE_NULLADDR = 255;

    private GssChecksum() {
    }

    /**
     * Create the checksum that an initiator sends.
     *
     * @param binding the channel bindings, or null if there are none
     * @param flags the context flags
     * @return the checksum
     * @throws GSSException if the channel bindings can't be hashed
     */
    static CheckSum create(ChannelBinding binding, int flags) throws GSSException {
        ByteBuffer buffer = ByteBuffer.allocate(CHECKSUM_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(HASH_SIZE);
        buffer.put(binding == null ? new byte[HASH_SIZE] : hash(binding, ADDRTYPE_NULLADDR));
        buffer.putInt(flags);
        return new CheckSum(CheckSumType.GSSAPI, buffer.array());
    }

    /**
     * Check that the initiator used the same channel bindings as the acceptor.
     * If the acceptor has none, then those of the initiator are ignored.
     *
     * @param checkSum the checksum of the initiator, or null if it sent none
     * @param binding the channel bindings of the acceptor, or null if there are none
     * @throws GSSException if the channel bindings are missing or different
     */
    static void verifyChannelBinding(CheckSum checkSum, ChannelBinding binding) throws GSSException {
        if (binding == null) {
            return;
        }

        byte[] received = getHash(checkSum);
        if (received == null || Arrays.equals(received, new byte[HASH_SIZE])) {
            throw new GSSException(GSSException.BAD_BINDINGS, -1, "The initiator sent no channel bindings");
        }

        // Initiators differ in the address type they use for an absent address,
        // which has no influence on what the bindings protect.
        if (!MessageDigest.isEqual(received, hash(binding, ADDRTYPE_NULLADDR))
                && !MessageDigest.isEqual(received, hash(binding, ADDRTYPE_UNSPEC))) {
            throw new GSSException(GSSException.BAD_BINDINGS, -1, "The channel bindings do not match");
        }
    }

    private static byte[] getHash(CheckSum checkSum) {
        if (checkSum == null || checkSum.getCksumtype() != CheckSumType.GSSAPI) {
            return null;
        }
        byte[] value = checkSum.getChecksum();
        if (value == null || value.length < CHECKSUM_SIZE
                || ByteBuffer.wrap(value).order(ByteOrder.LITTLE_ENDIAN).getInt() != HASH_SIZE) {
            return null;
        }
        return Arrays.copyOfRange(value, 4, 4 + HASH_SIZE);
    }

    private static byte[] hash(ChannelBinding binding, int absentAddressType) throws GSSException {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("MD5");
        } catch (NoSuchAlgorithmException e) {
            throw new GSSException(GSSException.FAILURE, -1, "MD5 is not available");
        }
        updateAddress(digest, binding.getInitiatorAddress(), absentAddressType);
        updateAddress(digest, binding.getAcceptorAddress(), absentAddressType);
        updateBytes(digest, binding.getApplicationData());
        return digest.digest();
    }

    private static void updateAddress(MessageDigest digest, InetAddress address, int absentAddressType) {
        if (address == null) {
            updateInt(digest, absentAddressType);
            updateBytes(digest, null);
        } else {
            updateInt(digest, address instanceof Inet4Address ? ADDRTYPE_INET : ADDRTYPE_INET6);
            updateBytes(digest, address.getAddress());
        }
    }

    private static void updateBytes(MessageDigest digest, byte[] bytes) {
        updateInt(digest, bytes == null ? 0 : bytes.length);
        if (bytes != null) {
            digest.update(bytes);
        }
    }

    private static void updateInt(MessageDigest digest, int value) {
        digest.update(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value).array());
    }
}
