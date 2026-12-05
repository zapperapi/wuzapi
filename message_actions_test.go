package main

import (
	"testing"
	"time"

	"github.com/polymorfa/hypermeow/appstate"
	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/polymorfa/hypermeow/types"
)

const (
	testGroup = "120363000000000001@g.us"
	testChat  = "5511999990000@s.whatsapp.net"
	testPart  = "5511888880000@s.whatsapp.net"
)

func mustJID(t *testing.T, s string) types.JID {
	t.Helper()
	j, err := types.ParseJID(s)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func TestActionMessageKey(t *testing.T) {
	group := mustJID(t, testGroup)
	chat := mustJID(t, testChat)

	t.Run("grupo com participante vai no key.participant", func(t *testing.T) {
		key, err := actionMessageKey(group, testPart, "ID1", false)
		if err != nil {
			t.Fatal(err)
		}
		if key.GetRemoteJID() != testGroup || key.GetID() != "ID1" || key.GetFromMe() {
			t.Fatalf("key inesperada: %v", key)
		}
		if key.GetParticipant() != testPart {
			t.Fatalf("participant = %q", key.GetParticipant())
		}
	})

	t.Run("conversa individual ignora o participante", func(t *testing.T) {
		key, err := actionMessageKey(chat, testPart, "ID2", true)
		if err != nil {
			t.Fatal(err)
		}
		if key.Participant != nil || !key.GetFromMe() {
			t.Fatalf("key inesperada: %v", key)
		}
	})

	t.Run("mensagem alheia em grupo sem participante é recusada", func(t *testing.T) {
		if _, err := actionMessageKey(group, "", "ID3", false); err == nil {
			t.Fatal("esperava erro")
		}
	})

	t.Run("mensagem própria em grupo não precisa de participante", func(t *testing.T) {
		if _, err := actionMessageKey(group, "", "ID4", true); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("id vazio é recusado", func(t *testing.T) {
		if _, err := actionMessageKey(chat, "", "", true); err == nil {
			t.Fatal("esperava erro")
		}
	})
}

func TestBuildPinMessage(t *testing.T) {
	chat := mustJID(t, testChat)
	key, _ := actionMessageKey(chat, "", "ID1", true)
	now := time.UnixMilli(1_700_000_000_000)

	for _, secs := range []uint32{86400, 604800, 2592000} {
		msg, err := buildPinMessage(key, true, secs, now)
		if err != nil {
			t.Fatalf("duração %d: %v", secs, err)
		}
		pin := msg.GetPinInChatMessage()
		if pin.GetType() != waE2E.PinInChatMessage_PIN_FOR_ALL {
			t.Fatalf("type = %v", pin.GetType())
		}
		if pin.GetKey() != key || pin.GetSenderTimestampMS() != now.UnixMilli() {
			t.Fatalf("pin inesperado: %v", pin)
		}
		if got := msg.GetMessageContextInfo().GetMessageAddOnDurationInSecs(); got != secs {
			t.Fatalf("duração = %d, esperava %d", got, secs)
		}
	}

	t.Run("duração fora das três opções é recusada", func(t *testing.T) {
		for _, secs := range []uint32{0, 1, 3600, 86401} {
			if _, err := buildPinMessage(key, true, secs, now); err == nil {
				t.Fatalf("duração %d deveria ser recusada", secs)
			}
		}
	})

	t.Run("desafixar leva duração 0", func(t *testing.T) {
		msg, err := buildPinMessage(key, false, 0, now)
		if err != nil {
			t.Fatal(err)
		}
		if msg.GetPinInChatMessage().GetType() != waE2E.PinInChatMessage_UNPIN_FOR_ALL {
			t.Fatal("esperava UNPIN_FOR_ALL")
		}
		if msg.GetMessageContextInfo().GetMessageAddOnDurationInSecs() != 0 {
			t.Fatal("o unpin não leva duração")
		}
	})
}

func TestBuildKeepMessage(t *testing.T) {
	chat := mustJID(t, testChat)
	key, _ := actionMessageKey(chat, "", "ID1", false)
	now := time.UnixMilli(1_700_000_000_000)

	keep := buildKeepMessage(key, true, now).GetKeepInChatMessage()
	if keep.GetKeepType() != waE2E.KeepType_KEEP_FOR_ALL || keep.GetKey() != key {
		t.Fatalf("keep inesperado: %v", keep)
	}
	if keep.GetTimestampMS() != now.UnixMilli() {
		t.Fatalf("timestamp = %d", keep.GetTimestampMS())
	}

	undo := buildKeepMessage(key, false, now).GetKeepInChatMessage()
	if undo.GetKeepType() != waE2E.KeepType_UNDO_KEEP_FOR_ALL {
		t.Fatalf("undo = %v", undo.GetKeepType())
	}
}

func TestBuildStarPatch(t *testing.T) {
	group := mustJID(t, testGroup)
	chat := mustJID(t, testChat)

	index := func(p appstate.PatchInfo) []string { return p.Mutations[0].Index }

	t.Run("grupo, mensagem alheia: o remetente é o participante", func(t *testing.T) {
		patch, err := buildStarPatch(group, testPart, "ID1", false, true)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{appstate.IndexStar, testGroup, "ID1", "0", testPart}
		assertIndex(t, index(patch), want)
	})

	t.Run("grupo, mensagem própria: o remetente é 0", func(t *testing.T) {
		patch, err := buildStarPatch(group, "", "ID2", true, true)
		if err != nil {
			t.Fatal(err)
		}
		assertIndex(t, index(patch), []string{appstate.IndexStar, testGroup, "ID2", "1", "0"})
	})

	t.Run("conversa individual: o remetente é 0", func(t *testing.T) {
		patch, err := buildStarPatch(chat, "", "ID3", false, false)
		if err != nil {
			t.Fatal(err)
		}
		assertIndex(t, index(patch), []string{appstate.IndexStar, testChat, "ID3", "0", "0"})
		if patch.Mutations[0].Value.GetStarAction().GetStarred() {
			t.Fatal("esperava Starred=false")
		}
	})

	t.Run("grupo, mensagem alheia sem participante é recusada", func(t *testing.T) {
		if _, err := buildStarPatch(group, "", "ID4", false, true); err == nil {
			t.Fatal("esperava erro")
		}
	})
}

func assertIndex(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("index = %v, esperava %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("index = %v, esperava %v", got, want)
		}
	}
}

func TestBuildReadPatch(t *testing.T) {
	chat := mustJID(t, testChat)
	for _, read := range []bool{true, false} {
		patch := buildReadPatch(chat, read)
		m := patch.Mutations[0]
		assertIndex(t, m.Index, []string{appstate.IndexMarkChatAsRead, testChat})
		if got := m.Value.GetMarkChatAsReadAction().GetRead(); got != read {
			t.Fatalf("read = %v, esperava %v", got, read)
		}
	}
}

func TestRevokeSender(t *testing.T) {
	if sender, err := revokeSender(""); err != nil || !sender.IsEmpty() {
		t.Fatalf("vazio deve virar EmptyJID: %v %v", sender, err)
	}
	sender, err := revokeSender(testPart)
	if err != nil || sender.String() != testPart {
		t.Fatalf("sender = %v, err = %v", sender, err)
	}
	if _, err := revokeSender("5511:abc@s.whatsapp.net"); err == nil {
		t.Fatal("esperava erro")
	}
}

func TestBuildCaptionEdit(t *testing.T) {
	t.Run("imagem", func(t *testing.T) {
		msg, err := buildCaptionEdit("image", "nova")
		if err != nil {
			t.Fatal(err)
		}
		if msg.GetImageMessage().GetCaption() != "nova" {
			t.Fatalf("msg = %v", msg)
		}
	})
	t.Run("vídeo", func(t *testing.T) {
		msg, err := buildCaptionEdit("video", "nova")
		if err != nil {
			t.Fatal(err)
		}
		if msg.GetVideoMessage().GetCaption() != "nova" {
			t.Fatalf("msg = %v", msg)
		}
	})
	t.Run("documento vai em documentWithCaptionMessage", func(t *testing.T) {
		msg, err := buildCaptionEdit("document", "nova")
		if err != nil {
			t.Fatal(err)
		}
		inner := msg.GetDocumentWithCaptionMessage().GetMessage()
		if inner.GetDocumentMessage().GetCaption() != "nova" {
			t.Fatalf("msg = %v", msg)
		}
	})
	t.Run("tipo desconhecido é recusado", func(t *testing.T) {
		if _, err := buildCaptionEdit("audio", "x"); err == nil {
			t.Fatal("esperava erro")
		}
	})
}
