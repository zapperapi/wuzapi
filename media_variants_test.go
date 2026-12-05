package main

import (
	"testing"

	"github.com/polymorfa/hypermeow/proto/waCommon"
	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/polymorfa/hypermeow/types"
	"google.golang.org/protobuf/proto"
)

// Variantes de mídia da spec 033: visualização única, PTV e o par HD.
// Os builders só montam a mensagem a partir de mídia já enviada e convertida:
// o wuzapi não redimensiona nem gera miniatura nova (Princípio I).

func imageMsg() *waE2E.Message {
	return &waE2E.Message{ImageMessage: &waE2E.ImageMessage{
		URL:           proto.String("https://mmg.whatsapp.net/img"),
		Caption:       proto.String("legenda"),
		JPEGThumbnail: []byte{1, 2, 3},
		Mimetype:      proto.String("image/jpeg"),
	}}
}

func videoMsg() *waE2E.Message {
	return &waE2E.Message{VideoMessage: &waE2E.VideoMessage{
		URL:           proto.String("https://mmg.whatsapp.net/vid"),
		Seconds:       proto.Uint32(12),
		JPEGThumbnail: []byte{9, 9},
	}}
}

func audioMsg() *waE2E.Message {
	return &waE2E.Message{AudioMessage: &waE2E.AudioMessage{
		URL:      proto.String("https://mmg.whatsapp.net/aud"),
		PTT:      proto.Bool(false),
		Mimetype: proto.String("audio/ogg; codecs=opus"),
	}}
}

func TestWrapViewOnce_Image(t *testing.T) {
	got, err := wrapViewOnce(imageMsg())
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if got.ViewOnceMessage == nil || got.ViewOnceMessage.Message == nil {
		t.Fatalf("esperava viewOnceMessage com a mídia dentro: %+v", got)
	}
	inner := got.ViewOnceMessage.Message.ImageMessage
	if inner == nil || !inner.GetViewOnce() {
		t.Fatalf("a imagem deve ter viewOnce=true: %+v", inner)
	}
	if len(inner.GetJPEGThumbnail()) != 0 {
		t.Errorf("visualização única não leva jpegThumbnail, veio %v", inner.GetJPEGThumbnail())
	}
	if inner.GetCaption() != "legenda" {
		t.Errorf("a legenda deve ser mantida, veio %q", inner.GetCaption())
	}
	if got.ViewOnceMessageV2 != nil || got.ViewOnceMessageV2Extension != nil {
		t.Errorf("imagem usa só viewOnceMessage")
	}
}

func TestWrapViewOnce_Video(t *testing.T) {
	got, err := wrapViewOnce(videoMsg())
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	inner := got.GetViewOnceMessage().GetMessage().GetVideoMessage()
	if inner == nil || !inner.GetViewOnce() {
		t.Fatalf("o vídeo deve ter viewOnce=true: %+v", inner)
	}
	if len(inner.GetJPEGThumbnail()) != 0 {
		t.Errorf("visualização única não leva jpegThumbnail")
	}
}

func TestWrapViewOnce_AudioForcaPTTEUsaExtensao(t *testing.T) {
	got, err := wrapViewOnce(audioMsg())
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if got.ViewOnceMessage != nil {
		t.Errorf("áudio não usa viewOnceMessage")
	}
	inner := got.GetViewOnceMessageV2Extension().GetMessage().GetAudioMessage()
	if inner == nil {
		t.Fatalf("esperava viewOnceMessageV2Extension com o áudio: %+v", got)
	}
	if !inner.GetPTT() {
		t.Errorf("visualização única de áudio força PTT")
	}
	if !inner.GetViewOnce() {
		t.Errorf("o áudio deve ter viewOnce=true")
	}
}

func TestWrapViewOnce_NaoMutaOOriginal(t *testing.T) {
	orig := imageMsg()
	if _, err := wrapViewOnce(orig); err != nil {
		t.Fatal(err)
	}
	// O handler reutiliza a mensagem original para o evento publicado: a mídia
	// do original não pode ter sido alterada.
	if orig.ImageMessage.GetViewOnce() {
		t.Errorf("o original não deve receber viewOnce")
	}
}

func TestWrapViewOnce_RecusaDocumentoETexto(t *testing.T) {
	for name, msg := range map[string]*waE2E.Message{
		"documento": {DocumentMessage: &waE2E.DocumentMessage{}},
		"texto":     {Conversation: proto.String("oi")},
		"figurinha": {StickerMessage: &waE2E.StickerMessage{}},
	} {
		if _, err := wrapViewOnce(msg); err == nil {
			t.Errorf("%s: esperava erro", name)
		}
	}
}

func TestToPTV(t *testing.T) {
	got, err := toPTV(videoMsg())
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if got.VideoMessage != nil {
		t.Errorf("o vídeo comum deve sair da mensagem")
	}
	if got.PtvMessage == nil || got.PtvMessage.GetSeconds() != 12 {
		t.Fatalf("esperava ptvMessage com o mesmo VideoMessage: %+v", got.PtvMessage)
	}
	if got.PtvMessage.GetURL() != "https://mmg.whatsapp.net/vid" {
		t.Errorf("o conteúdo do vídeo deve ser mantido")
	}
}

func TestToPTV_RecusaQuemNaoEVideo(t *testing.T) {
	if _, err := toPTV(imageMsg()); err == nil {
		t.Errorf("esperava erro para imagem")
	}
}

func TestToPTV_ComViewOnceRecusa(t *testing.T) {
	msg := videoMsg()
	msg.VideoMessage.ViewOnce = proto.Bool(true)
	if _, err := toPTV(msg); err == nil {
		t.Errorf("PTV e visualização única não se combinam")
	}
}

func TestHDPair_Parent(t *testing.T) {
	parent := imageMsg()
	markHDParent(parent)
	ci := parent.ImageMessage.GetContextInfo()
	if ci == nil || ci.GetPairedMediaType() != waE2E.ContextInfo_SD_IMAGE_PARENT {
		t.Fatalf("a pai deve ter pairedMediaType=SD_IMAGE_PARENT: %+v", ci)
	}
}

func TestHDPair_ParentPreservaContextInfoExistente(t *testing.T) {
	parent := imageMsg()
	parent.ImageMessage.ContextInfo = &waE2E.ContextInfo{StanzaID: proto.String("Q1")}
	markHDParent(parent)
	ci := parent.ImageMessage.GetContextInfo()
	if ci.GetStanzaID() != "Q1" {
		t.Errorf("a citação deve ser mantida")
	}
	if ci.GetPairedMediaType() != waE2E.ContextInfo_SD_IMAGE_PARENT {
		t.Errorf("pairedMediaType ausente")
	}
}

func TestHDPair_Child(t *testing.T) {
	child := imageMsg()
	key := &waCommon.MessageKey{
		RemoteJID: proto.String("5511999990000@s.whatsapp.net"),
		FromMe:    proto.Bool(true),
		ID:        proto.String("PARENT1"),
	}
	markHDChild(child, key)

	ci := child.ImageMessage.GetContextInfo()
	if ci == nil || ci.GetPairedMediaType() != waE2E.ContextInfo_HD_IMAGE_CHILD {
		t.Fatalf("a filha deve ter pairedMediaType=HD_IMAGE_CHILD: %+v", ci)
	}
	assoc := child.GetMessageContextInfo().GetMessageAssociation()
	if assoc == nil {
		t.Fatalf("a filha deve ter messageAssociation")
	}
	if assoc.GetAssociationType() != waE2E.MessageAssociation_HD_IMAGE_DUAL_UPLOAD {
		t.Errorf("associationType esperado HD_IMAGE_DUAL_UPLOAD, veio %v", assoc.GetAssociationType())
	}
	if assoc.GetParentMessageKey().GetID() != "PARENT1" {
		t.Errorf("parentMessageKey deve apontar para a pai, veio %v", assoc.GetParentMessageKey())
	}
	if child.AssociatedChildMessage != nil {
		t.Errorf("a filha não vai embrulhada em associatedChildMessage")
	}
}

func TestHDPair_ChildSemParentKeyNaoMarca(t *testing.T) {
	child := imageMsg()
	markHDChild(child, nil)
	if child.GetMessageContextInfo().GetMessageAssociation() != nil {
		t.Errorf("sem a chave da pai não há associação a gravar")
	}
}

func TestParentMessageKey(t *testing.T) {
	key := parentMessageKey("5511999990000@s.whatsapp.net", "PARENT1", "")
	if key.GetID() != "PARENT1" || !key.GetFromMe() {
		t.Errorf("chave da pai deve ser fromMe com o id: %+v", key)
	}
	if key.GetRemoteJID() != "5511999990000@s.whatsapp.net" {
		t.Errorf("remoteJid errado: %v", key.GetRemoteJID())
	}
	if key.Participant != nil {
		t.Errorf("sem grupo não há participant")
	}

	grp := parentMessageKey("120363000000000001@g.us", "P2", "5511888880000@s.whatsapp.net")
	if grp.GetParticipant() != "5511888880000@s.whatsapp.net" {
		t.Errorf("em grupo o participant é o autor: %v", grp.GetParticipant())
	}
}

func TestMediaVariantFlags(t *testing.T) {
	// ViewOnce e PTV não se combinam com HD nem entre si; a regra mora aqui e
	// o manager a repete para devolver 400 antes de gastar fila.
	cases := []struct {
		name              string
		viewOnce, ptv, hd bool
		wantErr           bool
	}{
		{"nenhum", false, false, false, false},
		{"só visualização única", true, false, false, false},
		{"só PTV", false, true, false, false},
		{"só HD", false, false, true, false},
		{"visualização única com HD", true, false, true, true},
		{"PTV com visualização única", true, true, false, true},
	}
	for _, c := range cases {
		err := validateMediaVariantFlags(c.viewOnce, c.ptv, c.hd)
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err=%v, esperava erro=%v", c.name, err, c.wantErr)
		}
	}
}

func TestValidateVariantTarget(t *testing.T) {
	own := types.NewJID("5511999990000", types.DefaultUserServer)
	other := types.NewJID("5511888880000", types.DefaultUserServer)
	group := types.NewJID("120363000000000001", types.GroupServer)
	channel := types.NewJID("120363000000000002", types.NewsletterServer)
	broadcast := types.NewJID("status", types.BroadcastServer)

	cases := []struct {
		name                  string
		to                    types.JID
		viewOnce, hd, gstatus bool
		wantErr               bool
	}{
		{"sem variante, qualquer destino", channel, false, false, false, false},
		{"visualização única para outro número", other, true, false, false, false},
		{"visualização única em grupo", group, true, false, false, false},
		{"visualização única para o próprio número", own, true, false, false, true},
		{"visualização única em canal", channel, true, false, false, true},
		{"visualização única em transmissão", broadcast, true, false, false, true},
		{"visualização única em status de grupo", group, true, false, true, true},
		{"HD para o próprio número é permitido", own, false, true, false, false},
		{"HD em canal", channel, false, true, false, true},
		{"HD em status de grupo", group, false, true, true, true},
	}
	for _, c := range cases {
		err := validateVariantTarget(c.to, own, c.viewOnce, c.hd, c.gstatus)
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err=%v, esperava erro=%v", c.name, err, c.wantErr)
		}
	}
}

func TestValidateVariantTarget_SemSessaoNaoBarraPeloProprioNumero(t *testing.T) {
	other := types.NewJID("5511888880000", types.DefaultUserServer)
	if err := validateVariantTarget(other, types.JID{}, true, false, false); err != nil {
		t.Errorf("sem JID próprio não há comparação a fazer: %v", err)
	}
}

func TestApplyMediaVariant(t *testing.T) {
	plain := imageMsg()
	got, err := applyMediaVariant(plain, false, false)
	if err != nil || got != plain {
		t.Errorf("sem variante devolve a própria mensagem: %v %v", got, err)
	}

	vo, err := applyMediaVariant(imageMsg(), true, false)
	if err != nil || vo.GetViewOnceMessage() == nil {
		t.Errorf("esperava viewOnceMessage: %v %v", vo, err)
	}

	ptv, err := applyMediaVariant(videoMsg(), false, true)
	if err != nil || ptv.GetPtvMessage() == nil {
		t.Errorf("esperava ptvMessage: %v %v", ptv, err)
	}

	if _, err := applyMediaVariant(videoMsg(), true, true); err == nil {
		t.Errorf("PTV com visualização única deve falhar")
	}
}
