package main

import (
	"strings"
	"testing"

	"github.com/polymorfa/hypermeow/proto/waE2E"
	"google.golang.org/protobuf/proto"
)

func vcard(name string) string {
	return "BEGIN:VCARD\nVERSION:3.0\nFN:" + name + "\nTEL;type=CELL;waid=5511999990000:+55 11 99999-0000\nEND:VCARD"
}

func TestBuildContactsArray(t *testing.T) {
	ci := &waE2E.ContextInfo{StanzaID: proto.String("Q1")}
	msg, err := buildContactsArray([]contactInput{
		{DisplayName: "Ana", Vcard: vcard("Ana")},
		{DisplayName: "Bia", Vcard: vcard("Bia")},
	}, ci)
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	arr := msg.GetContactsArrayMessage()
	if arr == nil {
		t.Fatalf("esperava contactsArrayMessage")
	}
	if len(arr.GetContacts()) != 2 {
		t.Fatalf("esperava 2 contatos, veio %d", len(arr.GetContacts()))
	}
	if arr.GetContacts()[0].GetDisplayName() != "Ana" || arr.GetContacts()[1].GetDisplayName() != "Bia" {
		t.Errorf("a ordem pedida deve ser mantida")
	}
	if arr.GetContacts()[1].GetVcard() == "" {
		t.Errorf("o vCard deve ir no contato")
	}
	if arr.GetContextInfo().GetStanzaID() != "Q1" {
		t.Errorf("a citação vai no ContextInfo do array")
	}
	if arr.GetDisplayName() == "" {
		t.Errorf("o array leva um displayName")
	}
}

func TestBuildContactsArray_Limites(t *testing.T) {
	make257 := func(n int) []contactInput {
		out := make([]contactInput, n)
		for i := range out {
			out[i] = contactInput{DisplayName: "C", Vcard: "BEGIN:VCARD\nEND:VCARD"}
		}
		return out
	}
	if _, err := buildContactsArray(make257(257), nil); err != nil {
		t.Errorf("257 contatos é o limite e deve passar: %v", err)
	}
	if _, err := buildContactsArray(make257(258), nil); err == nil {
		t.Errorf("258 contatos deve falhar")
	}
	if _, err := buildContactsArray(nil, nil); err == nil {
		t.Errorf("lista vazia deve falhar")
	}
}

func TestBuildContactsArray_TotalDeVCardsAcimaDe64KB(t *testing.T) {
	big := strings.Repeat("x", 40*1024)
	_, err := buildContactsArray([]contactInput{
		{DisplayName: "A", Vcard: big},
		{DisplayName: "B", Vcard: big},
	}, nil)
	if err == nil {
		t.Errorf("mais de 64 KB de vCards deve falhar")
	}

	_, err = buildContactsArray([]contactInput{{DisplayName: "A", Vcard: big}}, nil)
	if err != nil {
		t.Errorf("40 KB está abaixo do limite: %v", err)
	}
}

func TestBuildContactsArray_ExigeNomeEVcard(t *testing.T) {
	if _, err := buildContactsArray([]contactInput{{DisplayName: "", Vcard: vcard("A")}}, nil); err == nil {
		t.Errorf("sem nome deve falhar")
	}
	if _, err := buildContactsArray([]contactInput{{DisplayName: "A", Vcard: ""}}, nil); err == nil {
		t.Errorf("sem vCard deve falhar")
	}
}

func TestComposeContextInfo(t *testing.T) {
	stanza, part := "Q1", "5511777770000@s.whatsapp.net"
	exp := uint32(86400)
	in := &waE2E.ContextInfo{
		StanzaID:     &stanza,
		Participant:  &part,
		MentionedJID: []string{"5511666660000@s.whatsapp.net"},
		Expiration:   &exp,
		IsForwarded:  proto.Bool(true),
	}
	quoted := &waE2E.Message{Conversation: proto.String("oi")}

	got := composeContextInfo(in, quoted)
	if got.GetStanzaID() != "Q1" || got.GetParticipant() != part || got.GetQuotedMessage() == nil {
		t.Errorf("citação incompleta: %+v", got)
	}
	if len(got.GetMentionedJID()) != 1 {
		t.Errorf("menções perdidas")
	}
	if got.GetExpiration() != 86400 {
		t.Errorf("expiração perdida")
	}
	if !got.GetIsForwarded() {
		t.Errorf("encaminhada perdida")
	}
}

func TestComposeContextInfo_SemNadaDevolveNil(t *testing.T) {
	if got := composeContextInfo(&waE2E.ContextInfo{}, nil); got != nil {
		t.Errorf("sem citação, menções nem extras não há ContextInfo: %+v", got)
	}
}

func TestComposeContextInfo_CitacaoSemQuotedMessageUsaMensagemVazia(t *testing.T) {
	stanza := "Q1"
	got := composeContextInfo(&waE2E.ContextInfo{StanzaID: &stanza}, nil)
	if got.GetQuotedMessage() == nil {
		t.Errorf("a citação sem corpo usa a mensagem vazia, como as rotas atuais")
	}
	if got.Participant != nil {
		t.Errorf("sem participante informado, o campo fica vazio (sem panic)")
	}
}
