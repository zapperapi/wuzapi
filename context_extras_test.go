package main

import (
	"reflect"
	"testing"

	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/polymorfa/hypermeow/types"
	"google.golang.org/protobuf/proto"
)

func TestMentionAllJIDsSkipsOwnAccount(t *testing.T) {
	ownPN := types.NewJID("5511888888888", types.DefaultUserServer)
	ownPN.Device = 12
	ownLID := types.NewJID("111111111111111", types.HiddenUserServer)

	info := &types.GroupInfo{Participants: []types.GroupParticipant{
		{JID: types.NewJID("5511999999999", types.DefaultUserServer)},
		// A própria conta num grupo em modo LID: o JID é o LID, o PN vem à parte.
		{
			JID:         types.NewJID("111111111111111", types.HiddenUserServer),
			PhoneNumber: types.NewJID("5511888888888", types.DefaultUserServer),
		},
		{JID: types.NewJID("222222222222222", types.HiddenUserServer)},
	}}

	got := mentionAllJIDs(info, ownPN, ownLID)
	want := []string{"5511999999999@s.whatsapp.net", "222222222222222@lid"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mentionAllJIDs = %v, want %v", got, want)
	}
}

func TestMentionAllJIDsNilGroup(t *testing.T) {
	if got := mentionAllJIDs(nil); got != nil {
		t.Fatalf("mentionAllJIDs(nil) = %v, want nil", got)
	}
}

func TestApplyExpiration(t *testing.T) {
	var ci *waE2E.ContextInfo
	applyExpiration(&ci, nil)
	if ci != nil {
		t.Fatal("sem Expiration, o ContextInfo não deve ser criado")
	}

	applyExpiration(&ci, proto.Uint32(0))
	if ci != nil {
		t.Fatal("Expiration zero não deve criar ContextInfo")
	}

	applyExpiration(&ci, proto.Uint32(604800))
	if ci.GetExpiration() != 604800 {
		t.Fatalf("Expiration = %d, want 604800", ci.GetExpiration())
	}

	existing := &waE2E.ContextInfo{StanzaID: proto.String("ABC")}
	applyExpiration(&existing, proto.Uint32(86400))
	if existing.GetStanzaID() != "ABC" || existing.GetExpiration() != 86400 {
		t.Fatalf("a citação existente deve ser mantida: %v", existing)
	}
}

func TestApplyContextExtras(t *testing.T) {
	t.Run("sem extras não cria ContextInfo", func(t *testing.T) {
		var dst *waE2E.ContextInfo
		applyContextExtras(&dst, &waE2E.ContextInfo{StanzaID: proto.String("ABC")})
		if dst != nil {
			t.Fatalf("ContextInfo não deveria ser criado: %v", dst)
		}
		applyContextExtras(&dst, nil)
		if dst != nil {
			t.Fatal("origem nula não deve criar ContextInfo")
		}
	})

	t.Run("zero e falso não contam", func(t *testing.T) {
		var dst *waE2E.ContextInfo
		applyContextExtras(&dst, &waE2E.ContextInfo{NonJIDMentions: proto.Uint32(0), IsSpoiler: proto.Bool(false)})
		if dst != nil {
			t.Fatalf("zero e falso não devem criar ContextInfo: %v", dst)
		}
	})

	t.Run("copia NonJIDMentions e IsSpoiler", func(t *testing.T) {
		var dst *waE2E.ContextInfo
		applyContextExtras(&dst, &waE2E.ContextInfo{NonJIDMentions: proto.Uint32(1), IsSpoiler: proto.Bool(true)})
		if dst.GetNonJIDMentions() != 1 || !dst.GetIsSpoiler() {
			t.Fatalf("extras não copiados: %v", dst)
		}
	})

	t.Run("mantém citação e menções existentes", func(t *testing.T) {
		dst := &waE2E.ContextInfo{StanzaID: proto.String("ABC"), MentionedJID: []string{"5511999999999@s.whatsapp.net"}}
		applyContextExtras(&dst, &waE2E.ContextInfo{NonJIDMentions: proto.Uint32(1)})
		if dst.GetStanzaID() != "ABC" || len(dst.GetMentionedJID()) != 1 || dst.GetNonJIDMentions() != 1 {
			t.Fatalf("o ContextInfo existente deve ser mantido: %v", dst)
		}
		if dst.IsSpoiler != nil {
			t.Fatal("IsSpoiler não informado não deve ser definido")
		}
	})
}
