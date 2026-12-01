package vpn

import (
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestIsNetworkSocketError(t *testing.T) {
	if isNetworkSocketError(nil) {
		t.Fatal("expected nil error to return false")
	}
	for _, errno := range []windows.Errno{
		windows.WSAENETDOWN,
		windows.WSAENETUNREACH,
		windows.WSAEHOSTUNREACH,
		windows.WSAEADDRNOTAVAIL,
		windows.WSAENETRESET,
	} {
		if !isNetworkSocketError(errno) {
			t.Fatalf("expected errno %d to be classified as network error", errno)
		}
	}
	if isNetworkSocketError(errors.New("connection refused")) {
		t.Fatal("expected connection refused not to be treated as local network down")
	}
}

func TestRelayBridgeUpdateAndClose(t *testing.T) {
	relay := NewLANDiscoveryRelay("10.8.0.2", "10.8.0.1", nil, nil)
	defer relay.Stop()

	// Pick an unused ephemeral TCP port
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate ephemeral port: %v", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	msg1, _ := json.Marshal(LANDiscoveryMessage{
		Game:   "minecraft_java",
		HostIP: "10.8.0.1",
		Port:   port,
		MOTD:   "Mundo Test",
	})
	relay.HandleInboundDiscovery(msg1)

	relay.mu.Lock()
	bridge, ok := relay.activeBridges[port]
	relay.mu.Unlock()
	if !ok || bridge == nil {
		t.Fatalf("expected active bridge on port %d", port)
	}

	// Update target IP on same port
	relay.ensureTCPBridge("10.8.0.5", port)
	bridge.targetMu.RLock()
	gotIP := bridge.targetIP
	bridge.targetMu.RUnlock()
	if gotIP != "10.8.0.5" {
		t.Fatalf("expected updated targetIP 10.8.0.5, got %s", gotIP)
	}

	// Closing bridge removes listener and entry
	relay.closeTCPBridge(port)
	relay.mu.Lock()
	_, stillExists := relay.activeBridges[port]
	relay.mu.Unlock()
	if stillExists {
		t.Fatalf("expected bridge on port %d to be removed after close", port)
	}
}

func TestNATSignalingStatusTransitions(t *testing.T) {
	coord := NewNATCoordinator("SalaTest", "1234", "CLIENT", "Tester", 51820, nil, nil, nil)
	coord.mu.Lock()
	coord.running = true
	coord.mu.Unlock()

	var events []bool
	coord.SetOnSignalingStatus(func(online bool, _ string) {
		events = append(events, online)
	})

	coord.notifySignalingStatus(false, "offline")
	coord.notifySignalingStatus(true, "")
	coord.notifySignalingStatus(true, "") // duplicate true should not re-fire
	coord.notifySignalingStatus(false, "dropped")

	if len(events) != 3 || events[0] != false || events[1] != true || events[2] != false {
		t.Fatalf("unexpected signaling transition events: %v", events)
	}
	_ = time.Millisecond
}

func TestRelayMultiWorldNicknameAndInstantClose(t *testing.T) {
	var foundEvents []LANGameEvent
	var expiredEvents []string

	relay := NewLANDiscoveryRelay("10.8.0.1", "10.8.0.2", nil, func(ev LANGameEvent) {
		foundEvents = append(foundEvents, ev)
	})
	relay.SetLocalNickname("Huam")
	relay.tcpPortVerifier = func(port int) bool { return true }
	relay.SetOnGameExpired(func(game, hostIP string, port int) {
		expiredEvents = append(expiredEvents, game+"|"+hostIP)
	})
	defer relay.Stop()

	p1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate port 1: %v", err)
	}
	port1 := p1.Addr().(*net.TCPAddr).Port
	_ = p1.Close()

	p2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate port 2: %v", err)
	}
	port2 := p2.Addr().(*net.TCPAddr).Port
	_ = p2.Close()

	// Self IP announcement should be ignored as remote world
	selfMsg, _ := json.Marshal(LANDiscoveryMessage{
		Action:       "announce",
		Game:         "minecraft_java",
		HostIP:       "10.8.0.1",
		HostNickname: "Huam",
		Port:         port1,
		MOTD:         "Mi Mundo",
	})
	relay.HandleInboundDiscovery(selfMsg)
	if len(foundEvents) != 0 {
		t.Fatalf("expected own IP inbound discovery to be ignored, got %d", len(foundEvents))
	}

	// Two independent friends host simultaneously
	willianMsg, _ := json.Marshal(LANDiscoveryMessage{
		Action:       "announce",
		Game:         "minecraft_java",
		HostIP:       "10.8.0.2",
		HostNickname: "Willian",
		Port:         port1,
		MOTD:         "Mundo Willian",
	})
	carlosMsg, _ := json.Marshal(LANDiscoveryMessage{
		Action:       "announce",
		Game:         "minecraft_java",
		HostIP:       "10.8.0.3",
		HostNickname: "Carlos",
		Port:         port2,
		MOTD:         "Mundo Carlos",
	})
	relay.HandleInboundDiscovery(willianMsg)
	relay.HandleInboundDiscovery(carlosMsg)

	if len(foundEvents) != 2 {
		t.Fatalf("expected 2 independent remote game events, got %d", len(foundEvents))
	}
	if foundEvents[0].HostNickname != "Willian" || foundEvents[1].HostNickname != "Carlos" {
		t.Fatalf("unexpected host nicknames: %+v", foundEvents)
	}

	// Close Willian's world explicitly
	closeWillian, _ := json.Marshal(LANDiscoveryMessage{
		Action:       "closed",
		Game:         "minecraft_java",
		HostIP:       "10.8.0.2",
		HostNickname: "Willian",
		Port:         port1,
	})
	relay.HandleInboundDiscovery(closeWillian)

	if len(expiredEvents) != 1 || expiredEvents[0] != "Minecraft Java|10.8.0.2" {
		t.Fatalf("expected Willian's world to expire immediately, got %v", expiredEvents)
	}

	relay.mu.Lock()
	_, willianBridgeExists := relay.activeBridges[port1]
	_, carlosBridgeExists := relay.activeBridges[port2]
	relay.mu.Unlock()
	if willianBridgeExists || !carlosBridgeExists {
		t.Fatalf("expected port1 bridge closed and port2 bridge still active (p1=%v, p2=%v)", willianBridgeExists, carlosBridgeExists)
	}
}

func TestRelayLocalGameExpirationBroadcastsClose(t *testing.T) {
	var sentMsgs []LANDiscoveryMessage
	var expiredLocal bool

	relay := NewLANDiscoveryRelay("10.8.0.1", "10.8.0.2", func(_ byte, payload []byte) error {
		var m LANDiscoveryMessage
		if err := json.Unmarshal(payload, &m); err == nil {
			sentMsgs = append(sentMsgs, m)
		}
		return nil
	}, nil)
	relay.SetLocalNickname("Huam")
	relay.tcpPortVerifier = func(port int) bool { return true }
	relay.SetOnGameExpired(func(game, hostIP string, port int) {
		if hostIP == "10.8.0.1" && port == 25566 {
			expiredLocal = true
		}
	})

	relay.handleLocalGameDetected("minecraft_java", "Minecraft Java", "Nuevo mundo", 25566, []byte("[MOTD]Nuevo mundo[/MOTD][AD]25566[/AD]"))
	if len(sentMsgs) != 1 || sentMsgs[0].HostNickname != "Huam" || sentMsgs[0].Action != "announce" {
		t.Fatalf("expected initial local announce with HostNickname=Huam, got %+v", sentMsgs)
	}

	relay.localGamesMu.Lock()
	sess := relay.localGames["local:minecraft_java:25566"]
	delete(relay.localGames, "local:minecraft_java:25566")
	relay.localGamesMu.Unlock()

	relay.expireLocalGame(sess)
	if !expiredLocal {
		t.Fatal("expected local game expiration callback to fire")
	}
	if len(sentMsgs) != 2 || sentMsgs[1].Action != "closed" || sentMsgs[1].Port != 25566 {
		t.Fatalf("expected closed discovery message over tunnel, got %+v", sentMsgs)
	}
}

