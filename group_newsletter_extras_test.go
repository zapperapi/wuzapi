package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/polymorfa/hypermeow/types"
	"google.golang.org/protobuf/proto"
)

// Spec 033, US4: modo de adicionar membros, aceitar convite recebido e as
// leituras de canal (mensagens antigas, "visto" e contagens ao vivo).

func TestParseMemberAddMode(t *testing.T) {
	cases := []struct {
		in   string
		want types.GroupMemberAddMode
	}{
		{"admin_add", types.GroupMemberAddModeAdmin},
		{"all_member_add", types.GroupMemberAddModeAllMember},
	}
	for _, c := range cases {
		got, err := parseMemberAddMode(c.in)
		if err != nil {
			t.Errorf("%q: erro inesperado: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("%q = %q, esperado %q", c.in, got, c.want)
		}
	}
	for _, bad := range []string{"", "admins", "all", "ADMIN_ADD", " admin_add"} {
		if _, err := parseMemberAddMode(bad); err == nil {
			t.Errorf("%q foi aceito", bad)
		}
	}
}

func TestParseAcceptInvite_Valido(t *testing.T) {
	group, inviter, err := parseAcceptInvite(acceptInviteInput{
		GroupJID:   "120363025246125486@g.us",
		Code:       "AbCdEf123",
		Expiration: 1_900_000_000,
		Inviter:    "5512991982175@s.whatsapp.net",
	})
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if group.String() != "120363025246125486@g.us" {
		t.Errorf("grupo = %s", group)
	}
	if inviter.String() != "5512991982175@s.whatsapp.net" {
		t.Errorf("convidante = %s", inviter)
	}
}

func TestParseAcceptInvite_Recusas(t *testing.T) {
	base := acceptInviteInput{
		GroupJID:   "120363025246125486@g.us",
		Code:       "AbCdEf123",
		Expiration: 1_900_000_000,
		Inviter:    "5512991982175@s.whatsapp.net",
	}
	cases := map[string]func(in *acceptInviteInput){
		"sem GroupJID":             func(in *acceptInviteInput) { in.GroupJID = "" },
		"GroupJID que não é grupo": func(in *acceptInviteInput) { in.GroupJID = "5512991982175@s.whatsapp.net" },
		"sem Code":                 func(in *acceptInviteInput) { in.Code = "  " },
		"sem Expiration":           func(in *acceptInviteInput) { in.Expiration = 0 },
		"Expiration negativa":      func(in *acceptInviteInput) { in.Expiration = -1 },
		"sem Inviter":              func(in *acceptInviteInput) { in.Inviter = "" },
		"Inviter inválido":         func(in *acceptInviteInput) { in.Inviter = "abc@@" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			in := base
			mutate(&in)
			if _, _, err := parseAcceptInvite(in); err == nil {
				t.Error("esperava erro")
			}
		})
	}
}

func TestIsGroupMember(t *testing.T) {
	number := types.NewJID("5512991982175", types.DefaultUserServer)
	lid := types.NewJID("98765432101234", types.HiddenUserServer)
	other := types.NewJID("5511888880000", types.DefaultUserServer)
	info := &types.GroupInfo{Participants: []types.GroupParticipant{
		{JID: other},
		{JID: lid, LID: lid, PhoneNumber: number},
	}}

	if !isGroupMember(info, number, types.EmptyJID) {
		t.Error("o número aparece como PhoneNumber do participante")
	}
	if !isGroupMember(info, types.EmptyJID, lid) {
		t.Error("o LID aparece como participante")
	}
	if isGroupMember(&types.GroupInfo{Participants: []types.GroupParticipant{{JID: other}}}, number, lid) {
		t.Error("conta fora do grupo não é membro")
	}
	if isGroupMember(info, types.EmptyJID, types.EmptyJID) {
		t.Error("identidade vazia não casa com ninguém")
	}
	if isGroupMember(nil, number) {
		t.Error("sem dados do grupo não é membro")
	}
}

func TestNewsletterMessagesParams(t *testing.T) {
	params, err := newsletterMessagesParams("", "")
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if params.Count != newsletterMessagesDefaultCount || params.Before != 0 {
		t.Errorf("padrão = %+v", params)
	}

	params, err = newsletterMessagesParams("50", "1234")
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if params.Count != 50 || params.Before != 1234 {
		t.Errorf("params = %+v", params)
	}

	for _, count := range []string{"0", "-1", "101", "abc"} {
		if _, err := newsletterMessagesParams(count, ""); err == nil {
			t.Errorf("count %q foi aceito", count)
		}
	}
	for _, before := range []string{"0", "-5", "abc"} {
		if _, err := newsletterMessagesParams("", before); err == nil {
			t.Errorf("before %q foi aceito", before)
		}
	}
}

func TestNewsletterMessagesPayload(t *testing.T) {
	sent := time.Unix(1_800_000_000, 0)
	msgs := []*types.NewsletterMessage{
		{
			MessageServerID: 42,
			MessageID:       "3EB0AAAA",
			Timestamp:       sent,
			ViewsCount:      17,
			ReactionCounts:  map[string]int{"👍": 3, "❤️": 1},
			Message:         &waE2E.Message{Conversation: proto.String("olá")},
		},
		{MessageServerID: 41, MessageID: "3EB0BBBB", Timestamp: sent.Add(-time.Minute)},
	}
	items := newsletterMessagesPayload(msgs)
	if len(items) != 2 {
		t.Fatalf("itens = %d", len(items))
	}
	first := items[0]
	if first.ServerID != 42 || first.ID != "3EB0AAAA" || first.Views != 17 {
		t.Errorf("primeiro item = %+v", first)
	}
	if first.Timestamp != 1_800_000_000 {
		t.Errorf("timestamp = %d, esperado Unix em segundos", first.Timestamp)
	}
	if len(first.Reactions) != 2 || first.Reactions[0].Emoji > first.Reactions[1].Emoji {
		t.Errorf("reações fora de ordem estável: %+v", first.Reactions)
	}
	if first.Message.GetConversation() != "olá" {
		t.Errorf("mensagem perdida")
	}

	// Sem reações, a lista sai vazia e não nula, para o JSON ter `[]`.
	raw, err := json.Marshal(items[1])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"Reactions":[]`) {
		t.Errorf("reações sem reação devem ser [], veio %s", raw)
	}
}

func TestParseViewedIDs(t *testing.T) {
	ids, err := parseViewedIDs([]int{10, 11, 12})
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if len(ids) != 3 || ids[0] != 10 || ids[2] != 12 {
		t.Errorf("ids = %v", ids)
	}

	max := make([]int, 255)
	for i := range max {
		max[i] = i + 1
	}
	if _, err := parseViewedIDs(max); err != nil {
		t.Errorf("255 ids devem passar: %v", err)
	}
	if _, err := parseViewedIDs(append(max, 256)); err == nil {
		t.Error("256 ids devem ser recusados")
	}
	if _, err := parseViewedIDs(nil); err == nil {
		t.Error("lista vazia deve ser recusada")
	}
	if _, err := parseViewedIDs([]int{5, 0}); err == nil {
		t.Error("id zero deve ser recusado")
	}
	if _, err := parseViewedIDs([]int{-3}); err == nil {
		t.Error("id negativo deve ser recusado")
	}
}

func TestLiveUpdatesSeconds(t *testing.T) {
	if got := liveUpdatesSeconds(300 * time.Second); got != 300 {
		t.Errorf("300s = %d", got)
	}
	if got := liveUpdatesSeconds(1500 * time.Millisecond); got != 1 {
		t.Errorf("1,5s deve virar 1, veio %d", got)
	}
	if got := liveUpdatesSeconds(0); got != 0 {
		t.Errorf("zero = %d", got)
	}
}
