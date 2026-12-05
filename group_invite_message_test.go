package main

import (
	"testing"
	"time"

	"github.com/polymorfa/hypermeow/proto/waE2E"
	"google.golang.org/protobuf/proto"
)

func TestInviteCodeFromLink(t *testing.T) {
	cases := map[string]string{
		"https://chat.whatsapp.com/AbCdEf123456":          "AbCdEf123456",
		"https://chat.whatsapp.com/AbCdEf123456?mode=r_t": "AbCdEf123456",
		"AbCdEf123456": "AbCdEf123456",
	}
	for in, want := range cases {
		got, err := inviteCodeFromLink(in)
		if err != nil || got != want {
			t.Errorf("%q: veio %q (%v), esperava %q", in, got, err, want)
		}
	}
	if _, err := inviteCodeFromLink(""); err == nil {
		t.Errorf("link vazio deve falhar")
	}
}

func TestBuildGroupInvite(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	thumb := []byte{0xff, 0xd8, 0xff}
	ci := &waE2E.ContextInfo{StanzaID: proto.String("Q1")}

	msg := buildGroupInvite(groupInviteInput{
		GroupJID:  "120363000000000001@g.us",
		Code:      "ABC123",
		GroupName: "Equipe",
		Caption:   "Entra aí",
		Thumbnail: thumb,
	}, now, ci)

	gi := msg.GetGroupInviteMessage()
	if gi == nil {
		t.Fatalf("esperava groupInviteMessage")
	}
	if gi.GetGroupJID() != "120363000000000001@g.us" || gi.GetInviteCode() != "ABC123" {
		t.Errorf("grupo ou código errados: %+v", gi)
	}
	if gi.GetGroupName() != "Equipe" || gi.GetCaption() != "Entra aí" {
		t.Errorf("nome ou legenda errados")
	}
	if string(gi.GetJPEGThumbnail()) != string(thumb) {
		t.Errorf("a miniatura recebida vai como veio, sem gerar outra")
	}
	want := now.Add(groupInviteValidity).Unix()
	if gi.GetInviteExpiration() != want {
		t.Errorf("validade: veio %d, esperava %d", gi.GetInviteExpiration(), want)
	}
	if gi.GetContextInfo().GetStanzaID() != "Q1" {
		t.Errorf("citação ausente")
	}
}

func TestBuildGroupInvite_SemMiniaturaESemLegenda(t *testing.T) {
	msg := buildGroupInvite(groupInviteInput{
		GroupJID: "120363000000000001@g.us", Code: "ABC", GroupName: "Equipe",
	}, time.Unix(1, 0), nil)
	gi := msg.GetGroupInviteMessage()
	if len(gi.GetJPEGThumbnail()) != 0 {
		t.Errorf("sem foto, o convite sai sem miniatura")
	}
	if gi.Caption != nil {
		t.Errorf("legenda vazia não deve ser gravada")
	}
}

func TestBuildGroupInvite_ValidadeInformadaVence(t *testing.T) {
	msg := buildGroupInvite(groupInviteInput{
		GroupJID: "g@g.us", Code: "ABC", GroupName: "E", ExpirationUnix: 1_900_000_000,
	}, time.Unix(1_800_000_000, 0), nil)
	if msg.GetGroupInviteMessage().GetInviteExpiration() != 1_900_000_000 {
		t.Errorf("a validade informada deve ser usada")
	}
}

func TestValidateGroupInviteTarget(t *testing.T) {
	if err := validateGroupInviteInput(""); err == nil {
		t.Errorf("sem grupo deve falhar")
	}
	if err := validateGroupInviteInput("120363000000000001@g.us"); err != nil {
		t.Errorf("grupo válido: %v", err)
	}
	if err := validateGroupInviteInput("5511999990000@s.whatsapp.net"); err == nil {
		t.Errorf("o convite é de um grupo, não de uma conversa individual")
	}
}
