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

import org.apache.kerby.kerberos.kerb.gss.impl.SequenceTracker.Status;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link SequenceTracker}. It lives in this module because
 * kerb-gssapi has no test dependencies.
 */
public class SequenceTrackerTest {

    @Test
    public void testInOrder() {
        SequenceTracker tracker = new SequenceTracker(100);
        for (int i = 100; i < 300; i++) {
            assertThat(tracker.check(i)).isEqualTo(Status.IN_ORDER);
        }
    }

    @Test
    public void testDuplicateGapAndUnsequenced() {
        SequenceTracker tracker = new SequenceTracker(0);
        assertThat(tracker.check(0)).isEqualTo(Status.IN_ORDER);
        assertThat(tracker.check(0)).isEqualTo(Status.DUPLICATE);
        assertThat(tracker.check(3)).isEqualTo(Status.GAP);
        assertThat(tracker.check(1)).isEqualTo(Status.UNSEQUENCED);
        assertThat(tracker.check(1)).isEqualTo(Status.DUPLICATE);
        assertThat(tracker.check(2)).isEqualTo(Status.UNSEQUENCED);
        assertThat(tracker.check(3)).isEqualTo(Status.DUPLICATE);
        assertThat(tracker.check(4)).isEqualTo(Status.IN_ORDER);
    }

    @Test
    public void testOldTokens() {
        SequenceTracker tracker = new SequenceTracker(0);
        assertThat(tracker.check(0)).isEqualTo(Status.IN_ORDER);
        assertThat(tracker.check(1000)).isEqualTo(Status.GAP);
        // The window now covers the WINDOW_SIZE numbers ending at 1000.
        // The oldest of them has not been seen.
        assertThat(tracker.check(1001 - SequenceTracker.WINDOW_SIZE)).isEqualTo(Status.UNSEQUENCED);
        assertThat(tracker.check(1001 - SequenceTracker.WINDOW_SIZE)).isEqualTo(Status.DUPLICATE);
        // Outside the window
        assertThat(tracker.check(1000 - SequenceTracker.WINDOW_SIZE)).isEqualTo(Status.OLD);
        assertThat(tracker.check(0)).isEqualTo(Status.OLD);
        // Far in the past, including a distance of 2^31
        assertThat(tracker.check(1001 + Integer.MIN_VALUE)).isEqualTo(Status.OLD);
    }

    @Test
    public void testWrapAround() {
        SequenceTracker tracker = new SequenceTracker(Integer.MAX_VALUE - 1);
        assertThat(tracker.check(Integer.MAX_VALUE - 1)).isEqualTo(Status.IN_ORDER);
        assertThat(tracker.check(Integer.MAX_VALUE)).isEqualTo(Status.IN_ORDER);
        assertThat(tracker.check(Integer.MIN_VALUE)).isEqualTo(Status.IN_ORDER);
        assertThat(tracker.check(Integer.MAX_VALUE)).isEqualTo(Status.DUPLICATE);

        tracker = new SequenceTracker(-1);
        assertThat(tracker.check(-1)).isEqualTo(Status.IN_ORDER);
        assertThat(tracker.check(0)).isEqualTo(Status.IN_ORDER);
        assertThat(tracker.check(2)).isEqualTo(Status.GAP);
        assertThat(tracker.check(1)).isEqualTo(Status.UNSEQUENCED);
        assertThat(tracker.check(-1)).isEqualTo(Status.DUPLICATE);
    }

    @Test
    public void testLargeGap() {
        SequenceTracker tracker = new SequenceTracker(0);
        assertThat(tracker.check(Integer.MAX_VALUE)).isEqualTo(Status.GAP);
        assertThat(tracker.check(Integer.MAX_VALUE)).isEqualTo(Status.DUPLICATE);
        assertThat(tracker.check(Integer.MIN_VALUE)).isEqualTo(Status.IN_ORDER);
    }
}
