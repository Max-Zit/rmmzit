//go:build windows

package agent

import (
	"net/netip"
	"testing"
	"unsafe"
)

// The structures must have the layout of the 64-bit C headers.
func TestWFPLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("32-bit build")
	}
	if !wfpLayoutOK() {
		t.Fatalf("sizes: filter %d, condition %d, sublayer %d, provider %d", unsafe.Sizeof(fwpmFilter0{}),
			unsafe.Sizeof(fwpmFilterCondition0{}), unsafe.Sizeof(fwpmSublayer0{}), unsafe.Sizeof(fwpmProvider0{}))
	}
	var f fwpmFilter0
	for name, got := range map[string]uintptr{
		"providerKey": unsafe.Offsetof(f.ProviderKey), "layerKey": unsafe.Offsetof(f.LayerKey), "weight": unsafe.Offsetof(f.Weight),
		"filterCondition": unsafe.Offsetof(f.FilterCondition), "action": unsafe.Offsetof(f.Action), "providerContextKey": unsafe.Offsetof(f.ProviderContextKey),
		"filterId": unsafe.Offsetof(f.FilterID), "effectiveWeight": unsafe.Offsetof(f.EffectiveWeight),
	} {
		want := map[string]uintptr{"providerKey": 40, "layerKey": 64, "weight": 96, "filterCondition": 120, "action": 128,
			"providerContextKey": 152, "filterId": 176, "effectiveWeight": 184}[name]
		if got != want {
			t.Errorf("FWPM_FILTER0.%s at %d, want %d", name, got, want)
		}
	}
	var c fwpmFilterCondition0
	if unsafe.Offsetof(c.Value) != 24 {
		t.Errorf("condition value at %d", unsafe.Offsetof(c.Value))
	}
	var s fwpmSublayer0
	if unsafe.Offsetof(s.ProviderKey) != 40 || unsafe.Offsetof(s.Weight) != 64 {
		t.Error("sublayer layout")
	}
}

func TestWFPConditions(t *testing.T) {
	var keep []any
	conds := wfpConditions([]wfpCond{
		{Field: wfpCondRemoteAddr, Kind: wfpValAddr, Addr: netip.MustParseAddr("192.0.2.10")},
		{Field: wfpCondRemoteAddr, Kind: wfpValAddr, Addr: netip.MustParseAddr("2001:db8::10")},
		{Field: wfpCondRemotePort, Kind: wfpValUint16, Num: 8443},
		{Field: wfpCondProtocol, Kind: wfpValUint8, Num: 6},
		{Field: wfpCondFlags, Kind: wfpValFlags, Num: 1},
		{Field: wfpCondAppID, Kind: wfpValAppID},
	}, 0x1234, &keep)
	if conds[0].Value.Type != fwpUint32 || conds[0].Value.Value != 0xC000020A {
		t.Errorf("v4 address: %+v", conds[0].Value)
	}
	if conds[1].Value.Type != fwpByteArray16Type || len(keep) != 1 || *keep[0].(*[16]byte) != netip.MustParseAddr("2001:db8::10").As16() {
		t.Errorf("v6 address: %+v", conds[1].Value)
	}
	if conds[2].Value != (fwpValue0{Type: fwpUint16, Value: 8443}) || conds[3].Value != (fwpValue0{Type: fwpUint8, Value: 6}) {
		t.Error("port or protocol")
	}
	if conds[4].MatchType != fwpMatchFlagsAllSet || conds[4].Value.Type != fwpUint32 {
		t.Error("loopback flags")
	}
	if conds[5].Value != (fwpValue0{Type: fwpByteBlobType, Value: 0x1234}) || conds[5].MatchType != fwpMatchEqual {
		t.Error("app id")
	}
}

// The layer and field keys are the ones of this Windows (read-only; needs
// no administrator, but some systems refuse the engine to normal users).
func TestWFPKnownKeys(t *testing.T) {
	e, err := wfpOpen()
	if err != nil {
		t.Skip("no access to the filtering engine:", err)
	}
	defer e.close()
	type field struct {
		Key      *wfpGUID
		Type     uint32
		DataType uint32
	}
	type layer struct {
		LayerKey    wfpGUID
		DisplayData fwpmDisplayData0
		Flags       uint32
		NumFields   uint32
		Field       *field
	}
	p := NetPolicy{Servers: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:8443"), netip.MustParseAddrPort("[2001:db8::10]:8443")},
		DNS: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}}
	need := map[wfpGUID]map[wfpGUID]bool{}
	for _, r := range wfpRules(p, true) {
		if need[r.Layer] == nil {
			need[r.Layer] = map[wfpGUID]bool{}
		}
		for _, c := range r.Conds {
			need[r.Layer][c.Field] = true
		}
	}
	if len(need) != 4 {
		t.Fatalf("%d layers", len(need))
	}
	for key, fields := range need {
		var out *layer
		if err := wfpCall("reading a layer", procFwpmLayerGetByKey0, uintptr(e.h), uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&out))); isWFPCode(err, 5) {
			t.Skip("no access to the filtering engine's layers")
		} else if err != nil {
			t.Errorf("layer %+v: %v", key, err)
			continue
		}
		have := map[wfpGUID]bool{}
		for _, f := range unsafe.Slice(out.Field, out.NumFields) {
			have[*f.Key] = true
		}
		for f := range fields {
			if !have[f] {
				t.Errorf("layer %+v has no field %+v", key, f)
			}
		}
		_, _, _ = procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&out)))
	}
}
