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

/**
 * Tracks the sequence numbers of per-message tokens received from the peer,
 * to detect duplicate, old, out-of-order and missing tokens (RFC 2743
 * section 1.2.3).
 *
 * Sequence numbers are compared as unsigned 32-bit values, so wrap-around
 * is handled. The last {@link #WINDOW_SIZE} sequence numbers before the
 * next expected one are remembered; anything older is reported as an old
 * token.
 */
class SequenceTracker {
    static final int WINDOW_SIZE = 64;

    /**
     * The result of checking a sequence number.
     */
    enum Status {
        /** The expected next token */
        IN_ORDER,
        /** A later token than expected: one or more tokens are missing */
        GAP,
        /** An earlier token not seen before, inside the window */
        UNSEQUENCED,
        /** A token that has already been seen */
        DUPLICATE,
        /** A token too old to tell whether it has been seen */
        OLD
    }

    private int expected;
    // Bit i is set if sequence number (expected - 1 - i) has been seen
    private long seen;

    SequenceTracker(int initialSequenceNumber) {
        this.expected = initialSequenceNumber;
    }

    synchronized Status check(int sequenceNumber) {
        int diff = sequenceNumber - expected;
        if (diff == 0) {
            seen = (seen << 1) | 1L;
            expected++;
            return Status.IN_ORDER;
        }

        if (diff > 0) {
            // diff tokens were skipped: shift past them and this one
            seen = diff >= WINDOW_SIZE - 1 ? 1L : (seen << (diff + 1)) | 1L;
            expected = sequenceNumber + 1;
            return Status.GAP;
        }

        // An earlier token. Compute its position as an unsigned distance, so
        // that a difference of Integer.MIN_VALUE is still treated as old.
        long index = -(long) diff - 1;
        if (index >= WINDOW_SIZE) {
            return Status.OLD;
        }
        long bit = 1L << index;
        if ((seen & bit) != 0) {
            return Status.DUPLICATE;
        }
        seen |= bit;
        return Status.UNSEQUENCED;
    }
}
