package packet

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"math"
)

const CombatActionPackV2 = 0x7936

type CombatActionPackPacket struct {
	Id                 uint64 // packet target id
	CombatActionId     uint32
	PrevCombatActionId uint32
	Hit                bool
	Type               uint8
	Unk1               uint8
	Flag               uint8

	SubPackets []*CombatActionPacket
}

type CombatActionPacket struct {
	Id             uint64 // packet target id
	CombatActionId uint32
	EntityId       uint64
	Type           CombatActionType
	Stun           uint16
	SkillId        uint16
	SubSkillId     uint16 // ?
	Unk1           uint16 // ?
	Attacker       *CombatActionPacketAttackerInfo
	Hit            *CombatActionPacketHitInfo
}

type CombatActionPacketAttackerInfo struct {
	TargetId            uint64
	Options             CombatActionAttackerOptions
	UsedWeaponSet       uint8
	WeaponParameterType uint8
	Unk1                uint32
	PosX                uint32
	PosY                uint32
}

type CombatActionPacketHitInfo struct {
	Options    CombatActionHitOptions
	Damage     float32
	Wound      float32
	ManaDamage uint32
	AttackerId uint64
}

type CombatActionType uint8

const (
	CombatActionTypeNone     = 0x00
	CombatActionTypeTakeHit  = 0x01 // 뚜둘겨 맞음
	CombatActionTypeAttacker = 0x02 // 공격했음 or 디펜스 or 카운터어택
	// CombatActionTypeUnknown = 0x04
	CombatActionTypeSkillActive          = 0x10
	CombatActionTypeSkillSuccess         = 0x20
	CombatActionTypeSkillPlayerCharacter = 0x40
)

type CombatActionAttackerOptions uint32

const (
	CombatActionAttackerOptionsUseEffect = 0x400
)

type CombatActionHitOptions uint32

const (
	CombatActionHitOptionsCritical = 0x01
	CombatActionHitOptionsMultiHit = 0x200_0000
)

func ParseCombatActionPackPacket(p *GamePacket) (*CombatActionPackPacket, error) {
	msg := p.Msg

	if len(msg) < 6 {
		return nil, fmt.Errorf("ParseCombatActionPacket: packet too short: %d", len(msg))
	}

	if msg[0].Type() != MessageElemTypeInt {
		return nil, fmt.Errorf("ParseCombatActionPacket: id has unexpected type %v", msg[0].Type())
	}
	if msg[1].Type() != MessageElemTypeInt {
		return nil, fmt.Errorf("ParseCombatActionPacket: prevId has unexpected type %v", msg[1].Type())
	}
	if msg[2].Type() != MessageElemTypeByte {
		return nil, fmt.Errorf("ParseCombatActionPacket: hit has unexpected type %v", msg[2].Type())
	}
	if msg[3].Type() != MessageElemTypeByte {
		return nil, fmt.Errorf("ParseCombatActionPacket: ttype has unexpected type %v", msg[3].Type())
	}
	if msg[4].Type() != MessageElemTypeByte {
		return nil, fmt.Errorf("ParseCombatActionPacket: unk1 has unexpected type %v", msg[4].Type())
	}
	if msg[5].Type() != MessageElemTypeByte {
		return nil, fmt.Errorf("ParseCombatActionPacket: flag has unexpected type %v", msg[5].Type())
	}

	actionPackId := msg[0].Data().(uint32)
	actionPackPrevId := msg[1].Data().(uint32)
	hit := msg[2].Data().(uint8) != 0
	ttype := msg[3].Data().(uint8)
	unk1 := msg[4].Data().(uint8)
	flag := msg[5].Data().(uint8)

	msg = msg[6:]

	// 공격이 막혔을 때?
	if (flag & 0x1) != 0 {
		if len(msg) < 3 {
			return nil, fmt.Errorf("ParseCombatActionPacket: shield block data too short: %d", len(msg))
		}
		if msg[0].Type() != MessageElemTypeInt {
			return nil, fmt.Errorf("ParseCombatActionPacket: blockedByShieldPosX has unexpected type %v", msg[0].Type())
		}
		if msg[1].Type() != MessageElemTypeInt {
			return nil, fmt.Errorf("ParseCombatActionPacket: blockedByShieldPosY has unexpected type %v", msg[1].Type())
		}
		if msg[2].Type() != MessageElemTypeLong {
			return nil, fmt.Errorf("ParseCombatActionPacket: shieldCasterId has unexpected type %v", msg[2].Type())
		}

		msg = msg[3:]
	}

	if len(msg) < 1 {
		return nil, fmt.Errorf("ParseCombatActionPacket: missing subPacketCount")
	}
	if msg[0].Type() != MessageElemTypeInt {
		return nil, fmt.Errorf("ParseCombatActionPacket: subPacketCount has unexpected type %v", msg[0].Type())
	}

	subPacketCount := msg[0].Data().(uint32)
	msg = msg[1:]

	// logger.Printf("packet op %x id %x", p.Op, p.Id)
	// logger.Println("id", id, "prevId", prevId, "hit", hit, "ttype", ttype, "unk1", unk1, "flag", flag, "packetCount", subPacketCount)

	v := &CombatActionPackPacket{
		Id:                 p.Id,
		CombatActionId:     actionPackId,
		PrevCombatActionId: actionPackPrevId,
		Hit:                hit,
		Type:               ttype,
		Unk1:               unk1,
		Flag:               flag,
	}

	for i := 0; i < int(subPacketCount); i++ {
		if len(msg) < 2 {
			return nil, fmt.Errorf("ParseCombatActionPacket: subPacket %d/%d data too short: %d", i+1, subPacketCount, len(msg))
		}
		if msg[1].Type() != MessageElemTypeBin {
			err := fmt.Errorf("ParseCombatActionPacket: subPacket has unexpected type %v", msg[1].Type())
			return nil, err
		}

		subPacketBuf := msg[1].Data().([]byte)
		modern := p.Op == CombatActionPackV2
		if modern && (msg[0].Type() != MessageElemTypeInt || msg[0].Data().(uint32) != uint32(len(subPacketBuf))) {
			return nil, fmt.Errorf("combat action %d: invalid length", i)
		}
		msg = msg[2:]
		op, id, subMsg, err := GamePacketBodyReader(bytes.NewReader(subPacketBuf))
		if err == nil && modern && op != 0x7924 {
			err = fmt.Errorf("unexpected action opcode %#x", op)
		}
		var subPacket *CombatActionPacket
		if err == nil {
			subPacket, err = parseCombatActionPacket(id, subMsg, modern)
		}
		if err != nil {
			if modern {
				return nil, fmt.Errorf("combat action %d: %w", i, err)
			}
			logger.Println("parseCombatActionPacket failed:", err)
			continue
		}
		v.SubPackets = append(v.SubPackets, subPacket)
	}

	return v, nil
}

func parseCombatActionPacket(id uint64, msg Message, modern bool) (*CombatActionPacket, error) {

	if len(msg) < 7 {
		return nil, fmt.Errorf("parseCombatActionPacket: packet too short: %d", len(msg))
	}

	if msg[0].Type() != MessageElemTypeInt {
		return nil, fmt.Errorf("parseCombatActionPacket: combatActionId has unexpected type %v", msg[0].Type())
	}
	if msg[1].Type() != MessageElemTypeLong {
		return nil, fmt.Errorf("parseCombatActionPacket: entityId has unexpected type %v", msg[1].Type())
	}
	if msg[2].Type() != MessageElemTypeByte {
		return nil, fmt.Errorf("parseCombatActionPacket: type has unexpected type %v", msg[2].Type())
	}
	if msg[3].Type() != MessageElemTypeShort {
		return nil, fmt.Errorf("parseCombatActionPacket: stun has unexpected type %v", msg[3].Type())
	}
	if msg[4].Type() != MessageElemTypeShort {
		return nil, fmt.Errorf("parseCombatActionPacket: skillId has unexpected type %v", msg[4].Type())
	}
	if msg[5].Type() != MessageElemTypeShort {
		return nil, fmt.Errorf("parseCombatActionPacket: subSkillId has unexpected type %v", msg[5].Type())
	}
	if msg[6].Type() != MessageElemTypeShort {
		return nil, fmt.Errorf("parseCombatActionPacket: unk1 has unexpected type %v", msg[6].Type())
	}

	combatActionId := msg[0].Data().(uint32)
	entityId := msg[1].Data().(uint64)
	ttype := CombatActionType(msg[2].Data().(uint8))
	stun := msg[3].Data().(uint16)
	skillId := msg[4].Data().(uint16)
	subSkillId := msg[5].Data().(uint16)
	unk1 := msg[6].Data().(uint16)

	v := &CombatActionPacket{
		Id:             id,
		CombatActionId: combatActionId,
		EntityId:       entityId,
		Type:           ttype,
		Stun:           stun,
		SkillId:        skillId,
		SubSkillId:     subSkillId,
		Unk1:           unk1,
	}

	msg = msg[7:]

	if (ttype & CombatActionTypeAttacker) != 0 {
		if len(msg) < 7 {
			return nil, fmt.Errorf("parseCombatActionPacket: attacker has too few elements")
		}
		if msg[0].Type() != MessageElemTypeLong {
			return nil, fmt.Errorf("parseCombatActionPacket: attacker targetId has unexpected type %v", msg[0].Type())
		}
		if msg[1].Type() != MessageElemTypeInt {
			return nil, fmt.Errorf("parseCombatActionPacket: attacker options has unexpected type %v", msg[1].Type())
		}
		if msg[2].Type() != MessageElemTypeByte {
			return nil, fmt.Errorf("parseCombatActionPacket: attacker usedWeaponSet has unexpected type %v", msg[2].Type())
		}
		if msg[3].Type() != MessageElemTypeByte {
			return nil, fmt.Errorf("parseCombatActionPacket: attacker weaponParameterType has unexpected type %v", msg[3].Type())
		}
		if msg[4].Type() != MessageElemTypeInt {
			return nil, fmt.Errorf("parseCombatActionPacket: attacker unk1 has unexpected type %v", msg[4].Type())
		}
		if msg[5].Type() != MessageElemTypeInt {
			return nil, fmt.Errorf("parseCombatActionPacket: attacker posX has unexpected type %v", msg[5].Type())
		}
		if msg[6].Type() != MessageElemTypeInt {
			return nil, fmt.Errorf("parseCombatActionPacket: attacker posY has unexpected type %v", msg[6].Type())
		}

		targetId := msg[0].Data().(uint64)
		options := CombatActionAttackerOptions(msg[1].Data().(uint32))
		usedWeaponSet := msg[2].Data().(uint8)
		weaponParameterType := msg[3].Data().(uint8)
		unk1 := msg[4].Data().(uint32)
		posX := msg[5].Data().(uint32)
		posY := msg[6].Data().(uint32)

		v.Attacker = &CombatActionPacketAttackerInfo{
			TargetId:            targetId,
			Options:             options,
			UsedWeaponSet:       usedWeaponSet,
			WeaponParameterType: weaponParameterType,
			Unk1:                unk1,
			PosX:                posX,
			PosY:                posY,
		}

		msg = msg[7:]

		if (options&CombatActionAttackerOptionsUseEffect != 0 || modern && options&8 != 0) && len(msg) > 0 && msg[0].Type() == MessageElemTypeLong {
			msg = msg[1:]
		}
	}
	if ttype&CombatActionTypeTakeHit != 0 {
		if len(msg) == 0 || msg[0].Type() != MessageElemTypeInt {
			return nil, fmt.Errorf("missing hit options")
		}
		v.Hit = &CombatActionPacketHitInfo{Options: CombatActionHitOptions(msg[0].Data().(uint32))}
		if err := v.Hit.readHit(msg[1:], modern); err != nil {
			return nil, err
		}
	}
	return v, nil
}

func hasFields(m Message, types ...MessageElemType) bool {
	if len(m) < len(types) {
		return false
	}
	for i, t := range types {
		if m[i].Type() != t {
			return false
		}
	}
	return true
}

func (h *CombatActionPacketHitInfo) readHit(m Message, modern bool) error {
	const (
		b = MessageElemTypeByte
		f = MessageElemTypeFloat
		i = MessageElemTypeInt
		l = MessageElemTypeLong
	)
	var selector uint8
	if modern {
		if !hasFields(m, b) {
			return fmt.Errorf("missing damage selector")
		}
		selector = m[0].Data().(uint8)
		m = m[1:]
	}
	switch selector {
	case 0:
		if !hasFields(m, f, f, i) {
			return fmt.Errorf("invalid clear damage fields")
		}
		h.Damage = m[0].Data().(float32)
		h.Wound = m[1].Data().(float32)
		h.ManaDamage = m[2].Data().(uint32)
		m = m[3:]
	case 1:
		if !hasFields(m, i, MessageElemTypeBin) || m[0].Data().(uint32) != 32 {
			return fmt.Errorf("invalid encrypted damage header")
		}
		if err := h.decodeAmounts(m[1].Data().([]byte)); err != nil {
			return err
		}
		m = m[2:]
	default:
		return fmt.Errorf("unknown damage selector %d", selector)
	}
	if modern {
		if !hasFields(m, i, f, f) {
			return fmt.Errorf("missing knockback fields")
		}
		m = m[3:]
		if hasFields(m, f, f, i) {
			m = m[3:]
		}
	} else if len(m) >= 4 {
		m = m[4:]
	} else {
		return nil
	}
	if h.Options&CombatActionHitOptionsMultiHit != 0 {
		if modern && !hasFields(m, i, i, i, i) {
			return fmt.Errorf("invalid multi-hit fields")
		}
		if len(m) < 4 {
			return nil
		}
		m = m[4:]
	}
	if modern && !hasFields(m, b, i, l, i, l, b) {
		return fmt.Errorf("invalid hit effect fields")
	}
	if len(m) >= 5 {
		if m[2].Type() == l {
			h.AttackerId = m[2].Data().(uint64)
		} else if m[4].Type() == l {
			h.AttackerId = m[4].Data().(uint64)
		}
	}
	return nil
}

func (h *CombatActionPacketHitInfo) decodeAmounts(data []byte) error {
	if len(data) != 32 {
		return fmt.Errorf("invalid damage block length")
	}
	const key = "D4E2A7B93F1C6D0E8A5B2C4F7E9A1B3C"
	iv := [aes.BlockSize]byte{0xb8, 0x0c, 0xe7, 0x5f, 0x2c, 0xd2, 0x08, 0xa3, 0x4d, 0xc2, 0x38, 0x77, 0xc9, 0x21, 0x8e, 0x3c}
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		return err
	}
	// Each target starts a new CBC chain. The remaining 20 bytes are reserved.
	var plain [32]byte
	cipher.NewCBCDecrypter(block, iv[:]).CryptBlocks(plain[:], data)
	damage := math.Float32frombits(binary.LittleEndian.Uint32(plain[:]))
	wound := math.Float32frombits(binary.LittleEndian.Uint32(plain[4:]))
	if [20]byte(plain[12:]) != [20]byte{} || !(damage >= 0 && damage <= math.MaxFloat32 && wound >= 0 && wound <= math.MaxFloat32) {
		return fmt.Errorf("invalid damage payload")
	}
	h.Damage, h.Wound, h.ManaDamage = damage, wound, binary.LittleEndian.Uint32(plain[8:])
	return nil
}
