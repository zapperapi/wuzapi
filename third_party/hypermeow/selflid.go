package whatsmeow

import (
	"context"

	waBinary "github.com/polymorfa/hypermeow/binary"
	"github.com/polymorfa/hypermeow/types"
)

// Conversão do próprio PN para o próprio LID, e do PN do contato para o LID dele,
// como o WhatsApp Web 2.3000.1060532718 faz em recibos, acks e consultas de perfil
// (módulos WAWebSelfLidReceiptUtils, WAWebReceiptAck, WAWebGetProfilePicJob e
// WAWebQueryBusinessProfileJob). Ver WUZAPI_PATCHES.md, seção 20.

// isPNUserJID equivale a `isPnUserWid`: usuário ou bot endereçado por número.
func isPNUserJID(jid types.JID) bool {
	return jid.Server == types.DefaultUserServer
}

func isLIDUserJID(jid types.JID) bool {
	return jid.Server == types.HiddenUserServer || jid.Server == types.HostedLIDServer
}

func isMixedPNAndLID(a, b types.JID) bool {
	return (isPNUserJID(a) && isLIDUserJID(b)) || (isLIDUserJID(a) && isPNUserJID(b))
}

func (cli *Client) isOwnPNUser(jid types.JID) bool {
	own := cli.getOwnID()
	return !own.IsEmpty() && jid.Server == types.DefaultUserServer && jid.User == own.User
}

func (cli *Client) isOwnAccount(jid types.JID) bool {
	if cli.isOwnPNUser(jid) {
		return true
	}
	ownLID := cli.getOwnLID()
	return !ownLID.IsEmpty() && jid.Server == types.HiddenUserServer && jid.User == ownLID.User
}

// selfLIDDeviceJID troca o próprio PN pelo próprio LID e mantém o aparelho
// (`resolveSelfLidDeviceWid`). Os outros JIDs voltam iguais.
func (cli *Client) selfLIDDeviceJID(jid types.JID) types.JID {
	if !cli.isOwnPNUser(jid) {
		return jid
	}
	ownLID := cli.getOwnLID()
	if ownLID.IsEmpty() {
		return jid
	}
	return types.JID{User: ownLID.User, Server: types.HiddenUserServer, Device: jid.Device}
}

// currentLIDOrSame devolve o LID conhecido de um PN, ou o próprio PN sem mapeamento.
func (cli *Client) currentLIDOrSame(ctx context.Context, pn types.JID) types.JID {
	if cli.Store == nil || cli.Store.LIDs == nil {
		return pn
	}
	lid, err := cli.Store.LIDs.GetLIDForPN(ctx, pn.ToNonAD())
	if err != nil || lid.IsEmpty() {
		return pn
	}
	return lid
}

// resolveSelfLIDReceiptJIDs equivale a `resolveSelfLidReceiptWids`. Um `recipient`
// vazio significa recibo sem o atributo. Se a conversão deixaria um lado em PN e o
// outro em LID, os dois voltam como vieram.
func (cli *Client) resolveSelfLIDReceiptJIDs(ctx context.Context, to, recipient types.JID) (types.JID, types.JID) {
	newTo := cli.selfLIDDeviceJID(to)
	if recipient.IsEmpty() {
		return newTo, recipient
	}
	newRecipient := recipient
	if cli.isOwnPNUser(recipient) {
		if ownLID := cli.getOwnLID(); !ownLID.IsEmpty() {
			newRecipient = ownLID.ToNonAD()
		}
	} else if cli.isOwnAccount(to) && recipient.Server == types.DefaultUserServer && !recipient.IsBot() {
		newRecipient = cli.currentLIDOrSame(ctx, recipient)
	}
	if isMixedPNAndLID(newTo, newRecipient) {
		return to, recipient
	}
	return newTo, newRecipient
}

// buildBaseReceipt monta os atributos de um recibo em resposta a `node`.
func (cli *Client) buildBaseReceipt(ctx context.Context, id string, node *waBinary.Node) waBinary.Attrs {
	attrs := buildBaseReceipt(id, node)
	to, ok := attrs["to"].(types.JID)
	if !ok {
		return attrs
	}
	recipient, _ := attrs["recipient"].(types.JID)
	newTo, newRecipient := cli.resolveSelfLIDReceiptJIDs(ctx, to, recipient)
	attrs["to"] = newTo
	if !recipient.IsEmpty() {
		attrs["recipient"] = newRecipient
	}
	return attrs
}

// receiptAckParticipant equivale ao `participant` de `buildReceiptAck`: com `from`
// fora de PN, o próprio PN vira o próprio LID.
func (cli *Client) receiptAckParticipant(from, participant types.JID) types.JID {
	if isPNUserJID(from) {
		return participant
	}
	return cli.selfLIDDeviceJID(participant)
}

// peerQueryJID devolve o JID usado no fio para consultar foto e perfil comercial de
// um usuário: o LID próprio para o próprio número e o LID conhecido para um contato
// em PN. Sem mapeamento, e para os outros tipos de JID, vale o JID pedido.
func (cli *Client) peerQueryJID(ctx context.Context, jid types.JID) types.JID {
	if jid.Server != types.DefaultUserServer || jid.IsBot() {
		return jid
	}
	if cli.isOwnPNUser(jid) {
		if ownLID := cli.getOwnLID(); !ownLID.IsEmpty() {
			return ownLID.ToNonAD()
		}
		return jid
	}
	return cli.currentLIDOrSame(ctx, jid)
}
