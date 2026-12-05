package main

import (
	"strings"
	"testing"
	"time"

	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/polymorfa/hypermeow/types"
	"google.golang.org/protobuf/proto"
)

func TestComposeContextInfoCarriesNativeMentionAll(t *testing.T) {
	ci := composeContextInfo(&waE2E.ContextInfo{NonJIDMentions: proto.Uint32(1)}, nil)
	if ci == nil || ci.GetNonJIDMentions() != 1 {
		t.Fatalf("NonJIDMentions = %v, esperado 1", ci.GetNonJIDMentions())
	}
}

func TestComposeContextInfoKeepsQuoteWithMentionAll(t *testing.T) {
	in := &waE2E.ContextInfo{
		StanzaID:       proto.String("ABC"),
		Participant:    proto.String("5511999990000@s.whatsapp.net"),
		NonJIDMentions: proto.Uint32(1),
	}
	ci := composeContextInfo(in, nil)
	if ci.GetStanzaID() != "ABC" || ci.GetNonJIDMentions() != 1 {
		t.Fatalf("citação e @all devem conviver: %+v", ci)
	}
}

func TestWrapSpoilerWrapsTextAndMarksContext(t *testing.T) {
	msg := &waE2E.Message{ExtendedTextMessage: &waE2E.ExtendedTextMessage{
		Text: proto.String("o final é ||surpresa||"),
	}}
	got := wrapSpoiler(msg)
	inner := got.GetSpoilerMessage().GetMessage()
	if inner == nil || inner.GetExtendedTextMessage() == nil {
		t.Fatalf("o texto deve ficar dentro de spoilerMessage: %+v", got)
	}
	if !inner.GetExtendedTextMessage().GetContextInfo().GetIsSpoiler() {
		t.Fatal("isSpoiler deve ser true no ContextInfo do texto")
	}
	if got.GetExtendedTextMessage() != nil {
		t.Fatal("o envoltório não deve repetir o texto na raiz")
	}
}

func TestWrapSpoilerMarksCaptionOfImageVideoAndDocument(t *testing.T) {
	cases := map[string]*waE2E.Message{
		"image":    {ImageMessage: &waE2E.ImageMessage{Caption: proto.String("||x||")}},
		"video":    {VideoMessage: &waE2E.VideoMessage{Caption: proto.String("||x||")}},
		"document": {DocumentMessage: &waE2E.DocumentMessage{Caption: proto.String("||x||")}},
	}
	for name, msg := range cases {
		inner := wrapSpoiler(msg).GetSpoilerMessage().GetMessage()
		var spoiler bool
		switch name {
		case "image":
			spoiler = inner.GetImageMessage().GetContextInfo().GetIsSpoiler()
		case "video":
			spoiler = inner.GetVideoMessage().GetContextInfo().GetIsSpoiler()
		case "document":
			spoiler = inner.GetDocumentMessage().GetContextInfo().GetIsSpoiler()
		}
		if !spoiler {
			t.Errorf("%s: isSpoiler deve ser true", name)
		}
	}
}

func TestWrapSpoilerKeepsExistingContext(t *testing.T) {
	msg := &waE2E.Message{ExtendedTextMessage: &waE2E.ExtendedTextMessage{
		Text:        proto.String("||x||"),
		ContextInfo: &waE2E.ContextInfo{StanzaID: proto.String("Q1"), MentionedJID: []string{"a@s.whatsapp.net"}},
	}}
	ci := wrapSpoiler(msg).GetSpoilerMessage().GetMessage().GetExtendedTextMessage().GetContextInfo()
	if ci.GetStanzaID() != "Q1" || len(ci.GetMentionedJID()) != 1 {
		t.Fatalf("a citação e as menções devem ficar: %+v", ci)
	}
}

func TestWrapSpoilerLeavesOtherMessagesAlone(t *testing.T) {
	msg := &waE2E.Message{Conversation: proto.String("oi")}
	if got := wrapSpoiler(msg); got != msg {
		t.Fatal("mensagem sem texto longo nem legenda não vira spoiler")
	}
	if got := wrapSpoiler(nil); got != nil {
		t.Fatal("nil continua nil")
	}
}

func TestValidateMemberLabel(t *testing.T) {
	ok := []string{"ab", "Moderador", strings.Repeat("a", 30), "çãõ", strings.Repeat("ç", 30), ""}
	for _, label := range ok {
		if err := validateMemberLabel(label); err != nil {
			t.Errorf("validateMemberLabel(%q) = %v, esperado nil", label, err)
		}
	}
	bad := []string{"a", strings.Repeat("a", 31), strings.Repeat("ç", 31)}
	for _, label := range bad {
		if err := validateMemberLabel(label); err == nil {
			t.Errorf("validateMemberLabel(%q) = nil, esperado erro", label)
		}
	}
}

func TestBuildMemberLabelMessage(t *testing.T) {
	now := time.Unix(1764950400, 0)
	msg, err := buildMemberLabelMessage("Moderador", now)
	if err != nil {
		t.Fatal(err)
	}
	pm := msg.GetProtocolMessage()
	if pm.GetType() != waE2E.ProtocolMessage_GROUP_MEMBER_LABEL_CHANGE {
		t.Fatalf("Type = %v, esperado GROUP_MEMBER_LABEL_CHANGE", pm.GetType())
	}
	if pm.GetMemberLabel().GetLabel() != "Moderador" {
		t.Fatalf("Label = %q", pm.GetMemberLabel().GetLabel())
	}
	if pm.GetMemberLabel().GetLabelTimestamp() != 1764950400 {
		t.Fatalf("LabelTimestamp = %d", pm.GetMemberLabel().GetLabelTimestamp())
	}
}

func TestBuildMemberLabelMessageEmptyRemoves(t *testing.T) {
	msg, err := buildMemberLabelMessage("", time.Unix(1764950400, 0))
	if err != nil {
		t.Fatal(err)
	}
	pm := msg.GetProtocolMessage()
	if pm.GetMemberLabel() == nil || pm.GetMemberLabel().GetLabel() != "" {
		t.Fatalf("vazio deve sair com MemberLabel e Label vazio: %+v", pm.GetMemberLabel())
	}
}

func TestBuildMemberLabelMessageRejectsInvalid(t *testing.T) {
	if _, err := buildMemberLabelMessage("x", time.Now()); err == nil {
		t.Fatal("1 caractere deve ser recusado")
	}
}

func TestLIDRecipient(t *testing.T) {
	jid, err := lidRecipient("123456789012345@lid")
	if err != nil {
		t.Fatalf("LID válido: %v", err)
	}
	if jid.Server != types.HiddenUserServer || jid.User != "123456789012345" {
		t.Fatalf("jid = %v", jid)
	}
	// Sufixo de dispositivo é descartado: o pedido vai à conta, não ao aparelho.
	jid, err = lidRecipient("123456789012345:7@lid")
	if err != nil || jid.Device != 0 {
		t.Fatalf("dispositivo deve ser descartado: %v %v", jid, err)
	}
	for _, phone := range []string{"5512912345678", "5512912345678@s.whatsapp.net", "120363000000000001@g.us", "", "lixo"} {
		if _, err := lidRecipient(phone); err == nil {
			t.Errorf("lidRecipient(%q) = nil, esperado erro (só LID)", phone)
		}
	}
}

func TestBuildRequestPhoneMessage(t *testing.T) {
	ci := &waE2E.ContextInfo{StanzaID: proto.String("Q1")}
	msg := buildRequestPhoneMessage(ci)
	if msg.GetRequestPhoneNumberMessage() == nil {
		t.Fatal("deve ser requestPhoneNumberMessage")
	}
	if msg.GetRequestPhoneNumberMessage().GetContextInfo() != ci {
		t.Fatal("o ContextInfo deve ir junto")
	}
}

func TestBuildSharePhoneMessage(t *testing.T) {
	msg := buildSharePhoneMessage()
	if msg.GetProtocolMessage().GetType() != waE2E.ProtocolMessage_SHARE_PHONE_NUMBER {
		t.Fatalf("Type = %v, esperado SHARE_PHONE_NUMBER", msg.GetProtocolMessage().GetType())
	}
	if len(msg.GetMessageContextInfo().GetMessageSecret()) != 32 {
		t.Fatalf("messageSecret deve ter 32 bytes, tem %d", len(msg.GetMessageContextInfo().GetMessageSecret()))
	}
}

func sharePhoneProtocol() *waE2E.Message {
	t := waE2E.ProtocolMessage_SHARE_PHONE_NUMBER
	return &waE2E.Message{ProtocolMessage: &waE2E.ProtocolMessage{Type: &t}}
}

func TestSharedPhonePayloadFromSenderAlt(t *testing.T) {
	info := types.MessageInfo{MessageSource: types.MessageSource{
		Sender:    types.NewJID("123456789012345", types.HiddenUserServer),
		SenderAlt: types.NewJID("5512912345678", types.DefaultUserServer),
	}}
	got := sharedPhonePayload(info, sharePhoneProtocol(), nil)
	if got == nil {
		t.Fatal("esperado payload")
	}
	if got["lid"] != "123456789012345@lid" || got["pn"] != "5512912345678" {
		t.Fatalf("payload = %v", got)
	}
}

func TestSharedPhonePayloadFromLookup(t *testing.T) {
	info := types.MessageInfo{MessageSource: types.MessageSource{
		Sender: types.JID{User: "123456789012345", Device: 3, Server: types.HiddenUserServer},
	}}
	lookup := func(lid types.JID) (types.JID, bool) {
		if lid.User != "123456789012345" {
			return types.EmptyJID, false
		}
		return types.NewJID("5512912345678", types.DefaultUserServer), true
	}
	got := sharedPhonePayload(info, sharePhoneProtocol(), lookup)
	if got == nil || got["pn"] != "5512912345678" || got["lid"] != "123456789012345@lid" {
		t.Fatalf("payload = %v", got)
	}
}

func TestSharedPhonePayloadIgnoresOtherMessages(t *testing.T) {
	info := types.MessageInfo{MessageSource: types.MessageSource{
		Sender: types.NewJID("123456789012345", types.HiddenUserServer),
	}}
	if got := sharedPhonePayload(info, &waE2E.Message{Conversation: proto.String("oi")}, nil); got != nil {
		t.Fatalf("mensagem comum não gera payload: %v", got)
	}
	if got := sharedPhonePayload(info, nil, nil); got != nil {
		t.Fatalf("nil não gera payload: %v", got)
	}
}

func TestSharedPhonePayloadNeedsLIDAndNumber(t *testing.T) {
	// Remetente com telefone: nada a revelar.
	pnInfo := types.MessageInfo{MessageSource: types.MessageSource{
		Sender: types.NewJID("5512912345678", types.DefaultUserServer),
	}}
	if got := sharedPhonePayload(pnInfo, sharePhoneProtocol(), nil); got != nil {
		t.Fatalf("remetente com telefone não gera payload: %v", got)
	}
	// LID sem número conhecido: não inventa.
	lidInfo := types.MessageInfo{MessageSource: types.MessageSource{
		Sender: types.NewJID("123456789012345", types.HiddenUserServer),
	}}
	none := func(types.JID) (types.JID, bool) { return types.EmptyJID, false }
	if got := sharedPhonePayload(lidInfo, sharePhoneProtocol(), none); got != nil {
		t.Fatalf("sem número conhecido não gera payload: %v", got)
	}
}

func TestRedactSharedPhoneForLog(t *testing.T) {
	t.Run("troca o telefone e mantém o resto", func(t *testing.T) {
		in := []byte(`{"type":"Message","sharedPhone":{"lid":"123@lid","pn":"5511999990000"}}`)
		out := redactSharedPhoneForLog(in)
		if strings.Contains(out, "5511999990000") {
			t.Fatalf("telefone vazou no log: %s", out)
		}
		if !strings.Contains(out, "123@lid") || !strings.Contains(out, `"type":"Message"`) {
			t.Fatalf("o resto do evento deveria ficar: %s", out)
		}
	})
	t.Run("evento sem sharedPhone volta igual", func(t *testing.T) {
		in := `{"type":"Message","text":"oi"}`
		if out := redactSharedPhoneForLog([]byte(in)); out != in {
			t.Fatalf("esperava o mesmo texto, veio %s", out)
		}
	})
	t.Run("JSON inválido com a chave omite o evento", func(t *testing.T) {
		out := redactSharedPhoneForLog([]byte(`{"sharedPhone": {"pn":"5511999990000"`))
		if strings.Contains(out, "5511999990000") {
			t.Fatalf("telefone vazou no log: %s", out)
		}
	})
}
