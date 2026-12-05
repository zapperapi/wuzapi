package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	whatsmeow "github.com/polymorfa/hypermeow"
	"github.com/polymorfa/hypermeow/proto/waCommon"
	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/polymorfa/hypermeow/types"
	"github.com/vincent-petithory/dataurl"
	"google.golang.org/protobuf/proto"
)

// Variantes de mídia da spec 033: visualização única, PTV e o par HD.
//
// Os builders só montam a mensagem a partir de mídia que já foi convertida
// pelo media-processor e enviada ao servidor de mídia. O wuzapi não
// redimensiona nem gera miniatura nova (Princípio I). O `type` e o `mediatype`
// da stanza saem do hypermeow (WUZAPI_PATCHES.md, item 18).

var (
	errViewOnceUnsupported = errors.New("view once supports only image, video and voice note")
	errPTVNeedsVideo       = errors.New("PTV needs a video message")
	errPTVWithViewOnce     = errors.New("PTV cannot be combined with view once")
	errViewOnceWithHD      = errors.New("view once cannot be combined with HD")
)

// validateMediaVariantFlags recusa combinações que o WhatsApp Web também não
// permite: visualização única com HD, e PTV com visualização única.
func validateMediaVariantFlags(viewOnce, ptv, hd bool) error {
	if viewOnce && ptv {
		return errPTVWithViewOnce
	}
	if viewOnce && hd {
		return errViewOnceWithHD
	}
	return nil
}

// wrapViewOnce embrulha imagem e vídeo em viewOnceMessage e a mensagem de voz
// em viewOnceMessageV2Extension, como o Web 1057415513 (R2). A mídia sai com
// viewOnce=true e sem jpegThumbnail. A mensagem recebida não é alterada.
func wrapViewOnce(msg *waE2E.Message) (*waE2E.Message, error) {
	if msg == nil {
		return nil, errViewOnceUnsupported
	}
	inner := proto.Clone(msg).(*waE2E.Message)

	switch {
	case inner.ImageMessage != nil:
		inner.ImageMessage.ViewOnce = proto.Bool(true)
		inner.ImageMessage.JPEGThumbnail = nil
		return &waE2E.Message{ViewOnceMessage: &waE2E.FutureProofMessage{Message: inner}}, nil
	case inner.VideoMessage != nil:
		inner.VideoMessage.ViewOnce = proto.Bool(true)
		inner.VideoMessage.JPEGThumbnail = nil
		return &waE2E.Message{ViewOnceMessage: &waE2E.FutureProofMessage{Message: inner}}, nil
	case inner.AudioMessage != nil:
		inner.AudioMessage.ViewOnce = proto.Bool(true)
		inner.AudioMessage.PTT = proto.Bool(true)
		return &waE2E.Message{ViewOnceMessageV2Extension: &waE2E.FutureProofMessage{Message: inner}}, nil
	}
	return nil, errViewOnceUnsupported
}

// toPTV move o VideoMessage para o campo ptvMessage, com o mesmo conteúdo (R3).
func toPTV(msg *waE2E.Message) (*waE2E.Message, error) {
	if msg == nil || msg.VideoMessage == nil {
		return nil, errPTVNeedsVideo
	}
	if msg.VideoMessage.GetViewOnce() {
		return nil, errPTVWithViewOnce
	}
	out := proto.Clone(msg).(*waE2E.Message)
	out.PtvMessage = out.VideoMessage
	out.VideoMessage = nil
	return out, nil
}

// markHDParent marca a imagem SD que abre o par HD (R4, passo 1).
func markHDParent(msg *waE2E.Message) {
	if msg == nil || msg.ImageMessage == nil {
		return
	}
	if msg.ImageMessage.ContextInfo == nil {
		msg.ImageMessage.ContextInfo = &waE2E.ContextInfo{}
	}
	msg.ImageMessage.ContextInfo.PairedMediaType = waE2E.ContextInfo_SD_IMAGE_PARENT.Enum()
}

// markHDChild marca a imagem original que fecha o par HD (R4, passo 2). Sem a
// chave da pai não há associação a gravar. A filha não vai embrulhada em
// associatedChildMessage, como no Web.
func markHDChild(msg *waE2E.Message, parentKey *waCommon.MessageKey) {
	if msg == nil || msg.ImageMessage == nil {
		return
	}
	if msg.ImageMessage.ContextInfo == nil {
		msg.ImageMessage.ContextInfo = &waE2E.ContextInfo{}
	}
	msg.ImageMessage.ContextInfo.PairedMediaType = waE2E.ContextInfo_HD_IMAGE_CHILD.Enum()

	if parentKey == nil {
		return
	}
	if msg.MessageContextInfo == nil {
		msg.MessageContextInfo = &waE2E.MessageContextInfo{}
	}
	msg.MessageContextInfo.MessageAssociation = &waE2E.MessageAssociation{
		AssociationType:  waE2E.MessageAssociation_HD_IMAGE_DUAL_UPLOAD.Enum(),
		ParentMessageKey: parentKey,
	}
}

// parentMessageKey monta a chave da mensagem pai, sempre enviada pela própria
// conta. Em grupo, `participant` é o autor da pai (a própria conta).
func parentMessageKey(remoteJID, id, participant string) *waCommon.MessageKey {
	key := &waCommon.MessageKey{
		RemoteJID: proto.String(remoteJID),
		FromMe:    proto.Bool(true),
		ID:        proto.String(id),
	}
	if participant != "" {
		key.Participant = proto.String(participant)
	}
	return key
}

var (
	errVariantOwnNumber = errors.New("view once cannot be sent to the connected number itself")
	errVariantChannel   = errors.New("this variant is not available for channels, broadcast lists or group status")
)

// validateVariantTarget recusa destinos em que o Web não oferece a variante:
// o próprio número da conta (visualização única), canal, lista de transmissão e
// status de grupo (visualização única e HD).
func validateVariantTarget(recipient, own types.JID, viewOnce, hd, groupStatus bool) error {
	if !viewOnce && !hd {
		return nil
	}
	if groupStatus || recipient.Server == types.NewsletterServer || recipient.Server == types.BroadcastServer {
		return errVariantChannel
	}
	if viewOnce && !own.IsEmpty() && recipient.User == own.User && recipient.Server == types.DefaultUserServer {
		return errVariantOwnNumber
	}
	return nil
}

// applyMediaVariant devolve a mensagem que vai à stanza: PTV ou visualização
// única sobre a mensagem montada. Sem variante, devolve a própria mensagem.
func applyMediaVariant(msg *waE2E.Message, viewOnce, ptv bool) (*waE2E.Message, error) {
	if err := validateMediaVariantFlags(viewOnce, ptv, false); err != nil {
		return nil, err
	}
	switch {
	case ptv:
		return toPTV(msg)
	case viewOnce:
		return wrapViewOnce(msg)
	}
	return msg, nil
}

// decodeImageSource lê a imagem de um data URL ou de uma URL http(s), com o
// mesmo teto de tamanho das demais rotas de imagem.
func decodeImageSource(ctx context.Context, src string) ([]byte, error) {
	switch {
	case strings.HasPrefix(src, "data:image"):
		parsed, err := dataurl.DecodeString(src)
		if err != nil {
			return nil, errors.New("could not decode base64 encoded data from payload")
		}
		return parsed.Data, nil
	case isHTTPURL(src):
		data, _, err := fetchURLBytes(ctx, src, fetchImageMaxBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch image from url: %w", err)
		}
		return data, nil
	}
	return nil, errors.New("image data should be a data:image URL or an http(s) URL")
}

// sendHDChild envia a filha do par HD depois do ack da pai (R4, passo 2). O
// arquivo é o original que o manager já converteu; o wuzapi só envia. A filha
// leva a mesma miniatura da pai e a mesma citação, sem menções.
func sendHDChild(ctx context.Context, client *whatsmeow.Client, recipient types.JID, parent *waE2E.Message, parentID, hdSource string) (string, error) {
	data, err := decodeImageSource(ctx, hdSource)
	if err != nil {
		return "", err
	}
	uploaded, err := client.Upload(ctx, data, whatsmeow.MediaImage)
	if err != nil {
		return "", fmt.Errorf("failed to upload HD image: %w", err)
	}

	pi := parent.GetImageMessage()
	child := &waE2E.Message{ImageMessage: &waE2E.ImageMessage{
		URL:           proto.String(uploaded.URL),
		DirectPath:    proto.String(uploaded.DirectPath),
		Mimetype:      proto.String(http.DetectContentType(data)),
		FileSHA256:    uploaded.FileSHA256,
		FileEncSHA256: uploaded.FileEncSHA256,
		MediaKey:      uploaded.MediaKey,
		FileLength:    proto.Uint64(uint64(len(data))),
		JPEGThumbnail: pi.GetJPEGThumbnail(),
	}}
	if ci := pi.GetContextInfo(); ci != nil {
		cloned := proto.Clone(ci).(*waE2E.ContextInfo)
		cloned.MentionedJID = nil
		cloned.PairedMediaType = nil
		child.ImageMessage.ContextInfo = cloned
	}

	participant := ""
	if recipient.Server == types.GroupServer && client.Store != nil && client.Store.ID != nil {
		participant = client.Store.ID.ToNonAD().String()
	}
	markHDChild(child, parentMessageKey(recipient.String(), parentID, participant))

	childID := client.GenerateMessageID()
	if _, err := client.SendMessage(ctx, recipient, child, whatsmeow.SendRequestExtra{ID: childID}); err != nil {
		return "", fmt.Errorf("error sending HD image: %w", err)
	}
	return childID, nil
}

// ownJID devolve o JID da conta conectada, ou vazio sem sessão pareada.
func ownJID(client *whatsmeow.Client) types.JID {
	if client == nil || client.Store == nil || client.Store.ID == nil {
		return types.JID{}
	}
	return client.Store.ID.ToNonAD()
}
