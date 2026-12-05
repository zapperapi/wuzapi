package main

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/polymorfa/hypermeow/types"
	"google.golang.org/protobuf/proto"
)

// Álbum da spec 033 (R5): pai albumMessage e filhos associados por
// MEDIA_ALBUM, em ordem, com a legenda só no primeiro e a citação em todos.

func albumImage(caption string) *waE2E.Message {
	m := &waE2E.ImageMessage{URL: proto.String("https://mmg/i")}
	if caption != "" {
		m.Caption = proto.String(caption)
	}
	return &waE2E.Message{ImageMessage: m}
}

func albumVideo() *waE2E.Message {
	return &waE2E.Message{VideoMessage: &waE2E.VideoMessage{URL: proto.String("https://mmg/v")}}
}

func TestValidateAlbumItems(t *testing.T) {
	rep := func(kind string, n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = kind
		}
		return out
	}
	cases := []struct {
		name    string
		kinds   []string
		caption bool
		wantErr bool
	}{
		{"com legenda, 2 itens", rep("image", 2), true, false},
		{"com legenda, 1 item", rep("image", 1), true, true},
		{"sem legenda, 3 itens", rep("image", 3), false, true},
		{"sem legenda, 4 itens", rep("image", 4), false, false},
		{"30 itens", rep("image", 30), false, false},
		{"31 itens", rep("image", 31), false, true},
		{"mistura de imagem e vídeo", []string{"image", "video", "image", "video"}, false, false},
		{"tipo inválido", []string{"image", "document"}, true, true},
		{"gif não entra", []string{"image", "gif"}, true, true},
	}
	for _, c := range cases {
		err := validateAlbumItems(c.kinds, c.caption)
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err=%v, esperava erro=%v", c.name, err, c.wantErr)
		}
	}
}

func TestNewAlbumParent(t *testing.T) {
	ci := &waE2E.ContextInfo{StanzaID: proto.String("Q1")}
	parent := newAlbumParent([]string{"image", "video", "image"}, ci)

	a := parent.GetAlbumMessage()
	if a == nil {
		t.Fatalf("esperava albumMessage")
	}
	if a.GetExpectedImageCount() != 2 || a.GetExpectedVideoCount() != 1 {
		t.Errorf("contagens erradas: %d imagens, %d vídeos", a.GetExpectedImageCount(), a.GetExpectedVideoCount())
	}
	if a.GetContextInfo().GetStanzaID() != "Q1" {
		t.Errorf("a pai leva a citação")
	}
}

func TestMarkAlbumChild(t *testing.T) {
	child := albumImage("")
	markAlbumChild(child, parentMessageKey("5511888880000@s.whatsapp.net", "P1", ""))

	assoc := child.GetMessageContextInfo().GetMessageAssociation()
	if assoc.GetAssociationType() != waE2E.MessageAssociation_MEDIA_ALBUM {
		t.Errorf("esperava MEDIA_ALBUM, veio %v", assoc.GetAssociationType())
	}
	if assoc.GetParentMessageKey().GetID() != "P1" {
		t.Errorf("parentMessageKey deve apontar para a pai")
	}
	if child.AssociatedChildMessage != nil {
		t.Errorf("filho de álbum não vai embrulhado")
	}
}

func TestApplyAlbumQuote(t *testing.T) {
	ci := &waE2E.ContextInfo{
		StanzaID:      proto.String("Q1"),
		Participant:   proto.String("5511777770000@s.whatsapp.net"),
		QuotedMessage: &waE2E.Message{Conversation: proto.String("oi")},
	}
	for name, msg := range map[string]*waE2E.Message{"imagem": albumImage(""), "vídeo": albumVideo()} {
		applyAlbumContext(msg, ci)
		var got *waE2E.ContextInfo
		if msg.ImageMessage != nil {
			got = msg.ImageMessage.ContextInfo
		} else {
			got = msg.VideoMessage.ContextInfo
		}
		if got.GetStanzaID() != "Q1" || got.GetQuotedMessage() == nil {
			t.Errorf("%s: citação ausente: %+v", name, got)
		}
	}
	// A cópia não pode ser compartilhada: mexer num filho não mexe no outro.
	a, b := albumImage(""), albumImage("")
	applyAlbumContext(a, ci)
	applyAlbumContext(b, ci)
	if a.ImageMessage.ContextInfo == b.ImageMessage.ContextInfo {
		t.Errorf("cada filho recebe a sua cópia do ContextInfo")
	}
}

type sentMsg struct {
	id  string
	msg *waE2E.Message
}

func albumHarness(failIDs ...string) (func() string, func(context.Context, string, *waE2E.Message) error, *[]sentMsg) {
	n := 0
	sent := []sentMsg{}
	fail := map[string]bool{}
	for _, id := range failIDs {
		fail[id] = true
	}
	newID := func() string { n++; return fmt.Sprintf("ID%d", n) }
	send := func(_ context.Context, id string, msg *waE2E.Message) error {
		if fail[id] {
			return errors.New("recusado")
		}
		sent = append(sent, sentMsg{id, msg})
		return nil
	}
	return newID, send, &sent
}

func TestSendAlbum_OrdemEAssociacao(t *testing.T) {
	to := types.NewJID("5511888880000", types.DefaultUserServer)
	newID, send, sent := albumHarness()
	parent := newAlbumParent([]string{"image", "video"}, nil)
	children := []albumChild{{Msg: albumImage("legenda")}, {Msg: albumVideo()}}

	res, err := sendAlbum(context.Background(), to, "", parent, children, newID, send)
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if res.Id != "ID1" {
		t.Errorf("id da pai: %q", res.Id)
	}
	if len(*sent) != 3 {
		t.Fatalf("esperava 3 envios, houve %d", len(*sent))
	}
	if (*sent)[0].msg.AlbumMessage == nil {
		t.Errorf("a pai sai primeiro")
	}
	for i, want := range []string{"ID2", "ID3"} {
		got := (*sent)[i+1]
		if got.id != want {
			t.Errorf("filho %d: id %q, esperava %q (ordem pedida)", i, got.id, want)
		}
		assoc := got.msg.GetMessageContextInfo().GetMessageAssociation()
		if assoc.GetAssociationType() != waE2E.MessageAssociation_MEDIA_ALBUM || assoc.GetParentMessageKey().GetID() != "ID1" {
			t.Errorf("filho %d sem associação à pai: %+v", i, assoc)
		}
	}
	if len(res.Children) != 2 || res.Children[0].Id != "ID2" || res.Children[1].Id != "ID3" {
		t.Errorf("Children fora de ordem: %+v", res.Children)
	}
}

func TestSendAlbum_EmGrupoAChavePaiLevaOParticipante(t *testing.T) {
	to := types.NewJID("120363000000000001", types.GroupServer)
	newID, send, sent := albumHarness()
	parent := newAlbumParent([]string{"image", "image"}, nil)

	_, err := sendAlbum(context.Background(), to, "5511999990000@s.whatsapp.net", parent,
		[]albumChild{{Msg: albumImage("")}, {Msg: albumImage("")}}, newID, send)
	if err != nil {
		t.Fatal(err)
	}
	key := (*sent)[1].msg.GetMessageContextInfo().GetMessageAssociation().GetParentMessageKey()
	if key.GetParticipant() != "5511999990000@s.whatsapp.net" || key.GetRemoteJID() != to.String() {
		t.Errorf("chave da pai em grupo: %+v", key)
	}
}

func TestSendAlbum_FalhaDeUmFilhoNaoInterrompeOsDemais(t *testing.T) {
	to := types.NewJID("5511888880000", types.DefaultUserServer)
	newID, send, sent := albumHarness("ID3")
	parent := newAlbumParent([]string{"image", "image", "image", "image"}, nil)
	children := []albumChild{
		{Msg: albumImage("")}, {Msg: albumImage("")}, {Msg: albumImage("")}, {Msg: albumImage("")},
	}

	res, err := sendAlbum(context.Background(), to, "", parent, children, newID, send)
	if err != nil {
		t.Fatalf("falha de filho não é falha do álbum: %v", err)
	}
	if len(*sent) != 4 { // pai + 3 filhos que passaram
		t.Errorf("esperava 4 envios, houve %d", len(*sent))
	}
	if res.Children[1].Error == "" {
		t.Errorf("o segundo filho (ID3) devia ter falhado: %+v", res.Children)
	}
	for _, i := range []int{0, 2, 3} {
		if res.Children[i].Error != "" {
			t.Errorf("filho %d não devia ter erro: %+v", i, res.Children[i])
		}
	}
}

func TestSendAlbum_FilhoComFalhaDeUploadVoltaComErroENaoEEnviado(t *testing.T) {
	to := types.NewJID("5511888880000", types.DefaultUserServer)
	newID, send, sent := albumHarness()
	parent := newAlbumParent([]string{"image", "image"}, nil)
	children := []albumChild{{Err: errors.New("upload falhou")}, {Msg: albumImage("")}}

	res, err := sendAlbum(context.Background(), to, "", parent, children, newID, send)
	if err != nil {
		t.Fatal(err)
	}
	if len(*sent) != 2 {
		t.Errorf("pai e o filho válido: esperava 2 envios, houve %d", len(*sent))
	}
	if res.Children[0].Error != "upload falhou" || res.Children[1].Error != "" {
		t.Errorf("erros por filho: %+v", res.Children)
	}
}

func TestSendAlbum_FalhaDaPaiNaoEnviaFilhos(t *testing.T) {
	to := types.NewJID("5511888880000", types.DefaultUserServer)
	newID, send, sent := albumHarness("ID1")
	parent := newAlbumParent([]string{"image", "image"}, nil)

	_, err := sendAlbum(context.Background(), to, "", parent,
		[]albumChild{{Msg: albumImage("")}, {Msg: albumImage("")}}, newID, send)
	if err == nil {
		t.Fatalf("falha da pai deve falhar o álbum")
	}
	if len(*sent) != 0 {
		t.Errorf("sem a pai, nenhum filho sai; saíram %d", len(*sent))
	}
}

func TestSendAlbum_CancelamentoParaOsFilhos(t *testing.T) {
	to := types.NewJID("5511888880000", types.DefaultUserServer)
	newID, send, sent := albumHarness()
	ctx, cancel := context.WithCancel(context.Background())
	parent := newAlbumParent([]string{"image", "image"}, nil)
	cancelling := func(c context.Context, id string, m *waE2E.Message) error {
		err := send(c, id, m)
		cancel()
		return err
	}

	res, err := sendAlbum(ctx, to, "", parent, []albumChild{{Msg: albumImage("")}, {Msg: albumImage("")}}, newID, cancelling)
	if err != nil {
		t.Fatal(err)
	}
	if len(*sent) != 1 {
		t.Errorf("depois do cancelamento só a pai tinha saído, saíram %d", len(*sent))
	}
	if res.Children[0].Error == "" || res.Children[1].Error == "" {
		t.Errorf("filhos não enviados voltam com erro: %+v", res.Children)
	}
}
