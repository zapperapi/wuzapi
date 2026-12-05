package main

import (
	"github.com/polymorfa/hypermeow/proto/waE2E"
	"google.golang.org/protobuf/proto"
)

// composeContextInfo monta o ContextInfo de uma mensagem nova a partir do que o
// corpo da requisição trouxe: citação, menções, expiração, encaminhada e os
// extras (menções sem JID e spoiler). Devolve nil quando não há nada a levar.
//
// As rotas novas da spec 033 usam esta função em vez de repetir o bloco que as
// rotas antigas têm em cada handler.
func composeContextInfo(in *waE2E.ContextInfo, quoted *waE2E.Message) *waE2E.ContextInfo {
	if in == nil {
		return nil
	}
	var ci *waE2E.ContextInfo

	if in.StanzaID != nil {
		if quoted == nil {
			// Sem corpo da citada, as rotas atuais usam uma mensagem vazia.
			quoted = &waE2E.Message{Conversation: proto.String("")}
		}
		ci = &waE2E.ContextInfo{
			StanzaID:      proto.String(*in.StanzaID),
			QuotedMessage: quoted,
		}
		if in.Participant != nil {
			ci.Participant = proto.String(*in.Participant)
		}
	}
	if in.MentionedJID != nil {
		if ci == nil {
			ci = &waE2E.ContextInfo{}
		}
		ci.MentionedJID = in.MentionedJID
	}
	applyExpiration(&ci, in.Expiration)
	applyContextExtras(&ci, in)
	if in.IsForwarded != nil && *in.IsForwarded {
		if ci == nil {
			ci = &waE2E.ContextInfo{}
		}
		ci.IsForwarded = proto.Bool(true)
	}
	return ci
}
