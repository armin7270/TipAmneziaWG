/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"errors"
	"net"
	"testing"
	"time"
)

// After the device goes down (a lazy endpoint unloading), peer timers and
// staged packets must not keep sending on the closed bind: every such send
// failed with "unsupported operation" and flooded the log.
func TestTimersDoNotSendAfterDown(t *testing.T) {
	pair := genTestPair(t, false)
	dev := pair[0].dev
	var peer *Peer
	for _, p := range dev.peers.keyMap {
		peer = p
	}
	if peer == nil {
		t.Fatal("no peer")
	}
	if err := dev.Down(); err != nil {
		t.Fatal(err)
	}

	if err := peer.SendHandshakeInitiation(false); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("handshake initiation after Down: got %v, want net.ErrClosed", err)
	}
	attempts := peer.timers.handshakeAttempts.Load()
	expiredRetransmitHandshake(peer, time.Second)
	expiredNewHandshake(peer, time.Second)
	expiredSendKeepalive(peer, time.Second)
	expiredPersistentKeepalive(peer, time.Second)
	if got := peer.timers.handshakeAttempts.Load(); got != attempts {
		t.Fatalf("expired timers after Down changed handshake attempts: %d -> %d", attempts, got)
	}
	// A timer armed after Down fires into the guard, not onto the bind.
	peer.timers.retransmitHandshake.Mod(10 * time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	if got := peer.timers.handshakeAttempts.Load(); got != attempts {
		t.Fatalf("retransmit timer after Down changed handshake attempts: %d -> %d", attempts, got)
	}
}
