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
package org.apache.kerby.kerberos.kerb.request;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * An in-memory replay cache for AP-REQ authenticators, as required by
 * RFC 4120 section 3.2.3.
 *
 * Entries are keyed on a SHA-256 hash of the encrypted authenticator, so two
 * different authenticators never collide, while a replayed AP-REQ always
 * does. Each entry is kept until its authenticator falls outside the
 * accepted clock skew, after which the time checks reject it anyway.
 *
 * The cache only protects within a single JVM, like the JDK's default
 * in-memory replay cache.
 */
public final class ApReplayCache {
    private static final ApReplayCache DEFAULT = new ApReplayCache();
    private static final long PURGE_INTERVAL_MS = 60 * 1000L;

    private final Map<ByteBuffer, Long> entries = new ConcurrentHashMap<>();
    private volatile long nextPurge;

    /**
     * @return the JVM-wide cache used by
     * {@link ApRequest#validate(org.apache.kerby.kerberos.kerb.type.base.EncryptionKey,
     * org.apache.kerby.kerberos.kerb.type.ap.ApReq, java.net.InetAddress, long)}
     */
    public static ApReplayCache getDefault() {
        return DEFAULT;
    }

    /**
     * Record an authenticator, unless it has been seen before.
     *
     * @param encryptedAuthenticator the cipher text of the authenticator
     * @param expiryMillis the time after which the entry may be removed
     * @return true if the authenticator was recorded, false if it is a replay
     */
    public boolean checkAndRecord(byte[] encryptedAuthenticator, long expiryMillis) {
        long now = System.currentTimeMillis();
        purgeExpired(now);

        ByteBuffer key = ByteBuffer.wrap(hash(encryptedAuthenticator));
        Long previous = entries.putIfAbsent(key, expiryMillis);
        if (previous == null) {
            return true;
        }
        if (previous < now && entries.replace(key, previous, expiryMillis)) {
            // An expired entry that has not been purged yet
            return true;
        }
        return false;
    }

    /**
     * @return the number of entries currently held
     */
    public int size() {
        return entries.size();
    }

    private void purgeExpired(long now) {
        if (now < nextPurge) {
            return;
        }
        nextPurge = now + PURGE_INTERVAL_MS;
        Iterator<Long> it = entries.values().iterator();
        while (it.hasNext()) {
            if (it.next() < now) {
                it.remove();
            }
        }
    }

    private static byte[] hash(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }
}
