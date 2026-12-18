package packet

import (
	"encoding/hex"
	"testing"
)

func TestCombatDamageFormats(t *testing.T) {
	b, f, i, l := NewMessageElemByte, NewMessageElemFloat, NewMessageElemInt, NewMessageElemLong
	effect := Message{b(0), i(1), l(42), i(0), l(99), b(0)}
	for _, modern := range []bool{false, true} {
		m := Message{f(21), f(3), i(11), i(0)}
		if modern {
			m = append(Message{b(0)}, m...)
		} else {
			m = append(m, i(0))
		}
		m = append(m, f(0), f(0))
		if modern {
			m = append(m, f(1), f(2), i(3))
		}
		m = append(m, i(2), i(0), i(0), i(0))
		h := CombatActionPacketHitInfo{Options: CombatActionHitOptionsMultiHit}
		if err := h.readHit(append(m, effect...), modern); err != nil || h.Damage != 21 || h.Wound != 3 || h.ManaDamage != 11 || h.AttackerId != 42 {
			t.Fatalf("modern=%v: %+v %v", modern, h, err)
		}
	}
	for _, tc := range []struct {
		ciphertext    string
		damage, wound float32
		mana          uint32
	}{
		{"b4b8eaca306b22063ca03f0cb6a793adc70dc9daf66ad2c1f0a40e8c0e621697", 486.91565, 86, 0},
		{"446a8144a0b0e70767fe00d731e97f1a6f0629772ff1fb9b0e73f4dc940948f6", 0, 8, 2},
		{"5841cfd70e8cfe6eef1fb04047eb01584b3f48a0788a98492f5c00ebe92de64d", 0, 0, 0},
	} {
		data, err := hex.DecodeString(tc.ciphertext)
		if err != nil {
			t.Fatal(err)
		}
		m := append(Message{b(1), i(32), NewMessageElemBin(data), i(0), f(0), f(0)}, effect...)
		var h CombatActionPacketHitInfo
		if err := h.readHit(m, true); err != nil || h.Damage != tc.damage || h.Wound != tc.wound || h.ManaDamage != tc.mana || h.AttackerId != 42 {
			t.Fatalf("%+v %v", h, err)
		}
		for n := 0; n < len(m); n++ {
			if h.readHit(m[:n], true) == nil {
				t.Fatalf("accepted truncated hit at %d", n)
			}
		}
		for _, bad := range []Message{{b(2)}, {b(1), i(31), m[2]}, {b(1), i(32), NewMessageElemBin(data[:31])}, {b(1), i(32), NewMessageElemBin(make([]byte, 32))}} {
			if h.readHit(append(bad, m[3:]...), true) == nil {
				t.Fatal("accepted invalid damage")
			}
		}
	}
}
