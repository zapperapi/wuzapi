package main

import (
	"errors"
	"fmt"
	"testing"

	whatsmeow "github.com/polymorfa/hypermeow"
	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/polymorfa/hypermeow/types"
	"google.golang.org/protobuf/proto"
)

func samplePoll() pollInput {
	return pollInput{Name: "Almoço?", Options: []string{"Sim", "Não"}}
}

// pollOf devolve a enquete e a versão em que ela saiu.
func pollOf(t *testing.T, msg *waE2E.Message) (*waE2E.PollCreationMessage, string) {
	t.Helper()
	switch {
	case msg.GetPollCreationMessageV6() != nil:
		return msg.GetPollCreationMessageV6(), "v6"
	case msg.GetPollCreationMessageV3() != nil:
		return msg.GetPollCreationMessageV3(), "v3"
	case msg.GetPollCreationMessage() != nil:
		return msg.GetPollCreationMessage(), "v1"
	}
	t.Fatal("mensagem sem enquete")
	return nil, ""
}

func TestBuildPollCreation_VersaoPorCampos(t *testing.T) {
	endTime := int64(1_900_000_000_000)
	cases := []struct {
		name       string
		in         pollInput
		version    string
		selectable uint32
	}{
		{"única sem extras é V3", samplePoll(), "v3", 1},
		{"múltipla sem extras é V1", pollInput{Name: "x", Options: []string{"a", "b"}, Multiple: true}, "v1", 0},
		{"com prazo é V6", pollInput{Name: "x", Options: []string{"a", "b"}, EndTimeMs: endTime}, "v6", 1},
		{"anônima é V6", pollInput{Name: "x", Options: []string{"a", "b"}, HideVoters: true}, "v6", 1},
		{"múltipla com prazo é V6", pollInput{Name: "x", Options: []string{"a", "b"}, Multiple: true, EndTimeMs: endTime}, "v6", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			msg, err := buildPollCreation(c.in, nil)
			if err != nil {
				t.Fatalf("erro inesperado: %v", err)
			}
			poll, version := pollOf(t, msg)
			if version != c.version {
				t.Errorf("versão = %s, esperado %s", version, c.version)
			}
			if poll.GetSelectableOptionsCount() != c.selectable {
				t.Errorf("selectableOptionsCount = %d, esperado %d", poll.GetSelectableOptionsCount(), c.selectable)
			}
			if got := len(poll.GetOptions()); got != len(c.in.Options) {
				t.Errorf("opções = %d, esperado %d", got, len(c.in.Options))
			}
			if poll.GetName() != c.in.Name {
				t.Errorf("nome = %q", poll.GetName())
			}
		})
	}
}

func TestBuildPollCreation_SegredoDe32Bytes(t *testing.T) {
	for _, in := range []pollInput{
		samplePoll(),
		{Name: "x", Options: []string{"a", "b"}, Multiple: true},
		{Name: "x", Options: []string{"a", "b"}, HideVoters: true},
		{Name: "x", Options: []string{"a", "b"}, EndTimeMs: 1_900_000_000_000},
	} {
		msg, err := buildPollCreation(in, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(msg.GetMessageContextInfo().GetMessageSecret()); got != 32 {
			t.Errorf("messageSecret com %d bytes, esperado 32 (%+v)", got, in)
		}
	}
}

func TestBuildPollCreation_PrazoEAnonimatoNoProto(t *testing.T) {
	msg, err := buildPollCreation(pollInput{
		Name: "x", Options: []string{"a", "b"}, EndTimeMs: 1_900_000_000_000, HideVoters: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	poll, _ := pollOf(t, msg)
	if poll.GetEndTime() != 1_900_000_000_000 {
		t.Errorf("endTime = %d", poll.GetEndTime())
	}
	if !poll.GetHideParticipantName() {
		t.Error("hideParticipantName deveria ser verdadeiro")
	}
}

func TestBuildPollCreation_ContextoVaiNaEnquete(t *testing.T) {
	ci := &waE2E.ContextInfo{StanzaID: proto.String("ABC"), Expiration: proto.Uint32(86400)}
	msg, err := buildPollCreation(samplePoll(), ci)
	if err != nil {
		t.Fatal(err)
	}
	poll, _ := pollOf(t, msg)
	if poll.GetContextInfo().GetStanzaID() != "ABC" || poll.GetContextInfo().GetExpiration() != 86400 {
		t.Errorf("contextInfo = %+v", poll.GetContextInfo())
	}
}

func TestBuildPollCreation_Recusas(t *testing.T) {
	cases := map[string]pollInput{
		"sem nome":        {Options: []string{"a", "b"}},
		"uma opção":       {Name: "x", Options: []string{"a"}},
		"prazo negativo":  {Name: "x", Options: []string{"a", "b"}, EndTimeMs: -1},
		"opção em branco": {Name: "x", Options: []string{"a", ""}},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := buildPollCreation(in, nil); err == nil {
				t.Error("esperava erro")
			}
		})
	}
}

func TestPollVoteInfo(t *testing.T) {
	own := types.NewJID("5511999990000", types.DefaultUserServer)
	group := types.NewJID("120363012345678901", types.GroupServer)
	contact := types.NewJID("5511888880000", types.DefaultUserServer)

	t.Run("enquete da própria conta", func(t *testing.T) {
		info, err := pollVoteInfo(group, "POLL1", "", true, own)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsFromMe || info.Sender != own || info.Chat != group || info.ID != "POLL1" || !info.IsGroup {
			t.Errorf("info = %+v", info)
		}
	})
	t.Run("enquete de outro membro em grupo leva o autor", func(t *testing.T) {
		info, err := pollVoteInfo(group, "POLL1", "5511777770000@s.whatsapp.net", false, own)
		if err != nil {
			t.Fatal(err)
		}
		if info.IsFromMe || info.Sender.User != "5511777770000" {
			t.Errorf("info = %+v", info)
		}
	})
	t.Run("em grupo, enquete alheia sem autor é erro", func(t *testing.T) {
		if _, err := pollVoteInfo(group, "POLL1", "", false, own); err == nil {
			t.Error("esperava erro")
		}
	})
	t.Run("conversa individual usa a própria conversa como autor", func(t *testing.T) {
		info, err := pollVoteInfo(contact, "POLL1", "", false, own)
		if err != nil {
			t.Fatal(err)
		}
		if info.Sender != contact {
			t.Errorf("sender = %v", info.Sender)
		}
	})
	t.Run("sem id", func(t *testing.T) {
		if _, err := pollVoteInfo(contact, "", "", false, own); err == nil {
			t.Error("esperava erro")
		}
	})
	t.Run("autor ilegível", func(t *testing.T) {
		if _, err := pollVoteInfo(group, "POLL1", "5511:abc@s.whatsapp.net", false, own); err == nil {
			t.Error("esperava erro")
		}
	})
}

func TestPollVoteStatus_SegredoAusenteTemStatusProprio(t *testing.T) {
	wrapped := fmt.Errorf("failed to encrypt poll vote: %w", whatsmeow.ErrOriginalMessageSecretNotFound)
	if got := pollVoteStatus(wrapped); got != 422 {
		t.Errorf("status = %d, esperado 422", got)
	}
	if got := pollVoteStatus(errors.New("boom")); got != 500 {
		t.Errorf("status = %d, esperado 500", got)
	}
}

func TestBuildPollResult(t *testing.T) {
	msg, err := buildPollResult("Almoço?", []pollResultOption{{Name: "Sim", Votes: 3}, {Name: "Não", Votes: 0}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	snap := msg.GetPollResultSnapshotMessage()
	if snap == nil {
		t.Fatal("sem pollResultSnapshotMessage")
	}
	if snap.GetName() != "Almoço?" || len(snap.GetPollVotes()) != 2 {
		t.Fatalf("snapshot = %+v", snap)
	}
	if v := snap.GetPollVotes()[0]; v.GetOptionName() != "Sim" || v.GetOptionVoteCount() != 3 {
		t.Errorf("voto 0 = %+v", v)
	}
	if v := snap.GetPollVotes()[1]; v.GetOptionVoteCount() != 0 {
		t.Errorf("voto 1 = %+v", v)
	}
}

func TestBuildPollResult_Recusas(t *testing.T) {
	two := []pollResultOption{{Name: "a"}, {Name: "b"}}
	if _, err := buildPollResult("", two, nil); err == nil {
		t.Error("sem nome")
	}
	if _, err := buildPollResult("x", two[:1], nil); err == nil {
		t.Error("uma opção")
	}
	if _, err := buildPollResult("x", []pollResultOption{{Name: "a", Votes: -1}, {Name: "b"}}, nil); err == nil {
		t.Error("votos negativos")
	}
	if _, err := buildPollResult("x", []pollResultOption{{Name: ""}, {Name: "b"}}, nil); err == nil {
		t.Error("opção sem nome")
	}
}
