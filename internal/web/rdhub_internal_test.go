package web

import "testing"

// A stream is handed its session only by the right device with the right
// token, and only once; a wrong caller does not use the session up.
func TestRDHubTake(t *testing.T) {
	var h rdHub
	h.add(&rdSession{id: "s1", token: "tok", deviceID: 7})
	for _, tc := range []struct {
		name   string
		device int64
		token  string
	}{
		{"other device", 8, "tok"},
		{"wrong token", 7, "nope"},
		{"no token", 7, ""},
	} {
		if h.take("s1", tc.device, tc.token) != nil {
			t.Fatalf("%s got the session", tc.name)
		}
	}
	if h.take("s2", 7, "tok") != nil {
		t.Fatal("unknown session")
	}
	if s := h.take("s1", 7, "tok"); s == nil || s.id != "s1" {
		t.Fatal("the right caller did not get the session after wrong ones")
	}
	if h.take("s1", 7, "tok") != nil {
		t.Fatal("a session was handed out twice")
	}
}

// A session taken by a stream whose websocket could not be opened goes
// back for a retry, but not after the browser side ended it, and never
// over a session that is there again.
func TestRDHubPutBack(t *testing.T) {
	var h rdHub
	s := &rdSession{id: "s1", token: "tok", deviceID: 7}
	h.add(s)
	if h.take("s1", 7, "tok") != s {
		t.Fatal("take")
	}
	h.putBack(s)
	if h.take("s1", 7, "tok") != s {
		t.Fatal("not put back after a failed accept")
	}
	h.putBack(s)
	h.putBack(s) // twice: still one
	if h.take("s1", 7, "tok") != s || h.take("s1", 7, "tok") != nil {
		t.Fatal("handed out twice")
	}
	h.end(s)
	h.putBack(s)
	if h.take("s1", 7, "tok") != nil {
		t.Fatal("put back after the browser side ended")
	}
	if len(h.sessions) != 0 {
		t.Fatalf("left over: %d", len(h.sessions))
	}
}
