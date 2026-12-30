package ncmesh

import (
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

func TestStreamWindowProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := &Endpoint{changed: make(chan struct{})}
		p := &peer{current: &session{sid: []byte{1}}, streams: make(map[uint64]*Conn), closed: make(map[uint64]closedStream)}
		timeout := e.timers.streamStallTimeout()
		for i, mode := range []string{"blocked", "sent", "fin", "reopen", "idle"} {
			s := e.newConn(p, uint64(i+1), 1, true)
			s.open = true
			if mode == "sent" {
				s.queueSegment(dataFlag|ack, []byte{1})
			}
			s.peerWindow = 0
			if mode == "fin" {
				if err := s.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			if mode == "blocked" || mode == "reopen" {
				go func() { _, err := s.Write([]byte{1}); done <- err }()
				synctest.Wait()
			}
			tick := func() {
				e.mu.Lock()
				defer e.mu.Unlock()
				s.tick(time.Now())
			}
			advertise := func(next, size uint32, record uint64) {
				e.mu.Lock()
				defer e.mu.Unlock()
				s.acknowledge(&w.Stream{AckNext: next, Window: size}, p.current, record)
			}
			tick()
			<-time.After(timeout / 2) // virtual time inside synctest
			advertise(1, 0, 1)
			synctest.Wait()
			<-time.After(timeout/2 - time.Millisecond)
			tick()
			if mode == "sent" && s.probeDelay != 2*e.timers.windowProbeInterval() {
				t.Fatal("unchanged window reset the probe delay")
			}
			if s.err != nil {
				t.Fatalf("%s timed out early", mode)
			}
			if mode == "reopen" {
				advertise(1, window, 2)
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				advertise(2, window, 3)
			}
			<-time.After(time.Millisecond)
			tick()
			if mode == "idle" || mode == "reopen" {
				if s.err != nil || len(s.sent) != 0 {
					t.Fatalf("%s retired without stalled traffic", mode)
				}
				if mode == "idle" && !s.lastProbe.IsZero() {
					t.Fatal("probed idle stream")
				}
			} else if !errors.Is(s.err, os.ErrDeadlineExceeded) || p.streams[s.id] != nil {
				t.Fatalf("%s did not time out and release its stream", mode)
			}
			if mode == "blocked" && !errors.Is(<-done, os.ErrDeadlineExceeded) {
				t.Fatal("blocked write did not receive timeout")
			}
		}
	})
}

func TestStreamLargeWindowAndTrunkSegmentSize(t *testing.T) {
	if window != 512 || sendSegmentSize != 936 || segmentSize != 983 {
		t.Fatalf("unexpected stream limits: window=%d send=%d max=%d", window, sendSegmentSize, segmentSize)
	}
	e := &Endpoint{changed: make(chan struct{})}
	p := &peer{current: &session{sid: []byte{1}}, streams: make(map[uint64]*Conn), closed: make(map[uint64]closedStream)}
	s := e.newConn(p, 1, 1, true)
	s.open = true

	// Out-of-order segments past offset 64 stay buffered up to window (512),
	// and SACK generation safely covers the first 64 without shift overflow.
	const oooCount = 130
	for seq := uint32(2); seq <= oooCount; seq++ {
		e.receiveSegment(p, &w.Stream{
			StreamId: 1,
			Flags:    dataFlag | ack,
			Sequence: seq,
			AckNext:  1,
			Window:   window,
			Payload:  []byte{byte(seq)},
		}, p.current, uint64(seq))
	}
	if s.recvNext != 1 || len(s.reorder) != oooCount-1 {
		t.Fatalf("unexpected ooo state: recvNext=%d reorder=%d", s.recvNext, len(s.reorder))
	}
	if s.window() != window-(oooCount-1) {
		t.Fatalf("unexpected remaining window: got %d want %d", s.window(), window-(oooCount-1))
	}

	// Head segment drains all buffered out-of-order segments in one shot.
	e.receiveSegment(p, &w.Stream{
		StreamId: 1,
		Flags:    dataFlag | ack,
		Sequence: 1,
		AckNext:  1,
		Window:   window,
		Payload:  []byte{1},
	}, p.current, oooCount+1)
	if s.recvNext != oooCount+1 || len(s.reorder) != 0 || len(s.queue) != oooCount {
		t.Fatalf("failed to drain ooo burst: recvNext=%d reorder=%d queue=%d", s.recvNext, len(s.reorder), len(s.queue))
	}

	// Outbound write splits into trunk-fitting 936-byte segments.
	s.peerWindow = window
	s.cwnd = window
	payload := make([]byte, sendSegmentSize*3+17)
	n, err := s.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("write failed: n=%d err=%v", n, err)
	}
	if len(s.sent) != 4 {
		t.Fatalf("expected 4 segments, got %d", len(s.sent))
	}
	for seq := uint32(1); seq <= 3; seq++ {
		if len(s.sent[seq].data) != sendSegmentSize {
			t.Fatalf("segment %d len=%d want %d", seq, len(s.sent[seq].data), sendSegmentSize)
		}
	}
	if len(s.sent[4].data) != 17 {
		t.Fatalf("final segment len=%d want 17", len(s.sent[4].data))
	}
}
