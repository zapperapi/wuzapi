package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"net/http"
	"strconv"
	"strings"

	whatsmeow "github.com/polymorfa/hypermeow"
	"github.com/polymorfa/hypermeow/proto/waCommon"
	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/polymorfa/hypermeow/types"
	"github.com/rs/zerolog/log"
	"github.com/vincent-petithory/dataurl"
	"google.golang.org/protobuf/proto"
)

// Álbum da spec 033 (R5). A pai `albumMessage` sai primeiro, com as contagens;
// os filhos saem em seguida, na ordem pedida, cada um associado à pai por
// MEDIA_ALBUM e sem envoltório. O wuzapi não converte nem redimensiona: as
// mídias chegam prontas do media-processor.

const (
	albumMinItemsWithCaption    = 2
	albumMinItemsWithoutCaption = 4
	albumMaxItems               = 30
)

var errAlbumKind = errors.New("album items must be image or video")

// validateAlbumItems confere os limites do Web: de 2 a 30 itens se o primeiro
// tem legenda, de 4 a 30 sem legenda, só imagem e vídeo.
func validateAlbumItems(kinds []string, firstHasCaption bool) error {
	for _, k := range kinds {
		if k != "image" && k != "video" {
			return errAlbumKind
		}
	}
	min := albumMinItemsWithoutCaption
	if firstHasCaption {
		min = albumMinItemsWithCaption
	}
	if len(kinds) < min || len(kinds) > albumMaxItems {
		return fmt.Errorf("album needs between %d and %d items", min, albumMaxItems)
	}
	return nil
}

// newAlbumParent monta a mensagem pai com as contagens de imagem e vídeo.
func newAlbumParent(kinds []string, ci *waE2E.ContextInfo) *waE2E.Message {
	var images, videos uint32
	for _, k := range kinds {
		if k == "video" {
			videos++
		} else {
			images++
		}
	}
	album := &waE2E.AlbumMessage{
		ExpectedImageCount: proto.Uint32(images),
		ExpectedVideoCount: proto.Uint32(videos),
	}
	if ci != nil {
		album.ContextInfo = proto.Clone(ci).(*waE2E.ContextInfo)
	}
	return &waE2E.Message{AlbumMessage: album}
}

// markAlbumChild associa o filho à pai. O filho não vai em associatedChildMessage.
func markAlbumChild(msg *waE2E.Message, parentKey *waCommon.MessageKey) {
	if msg.MessageContextInfo == nil {
		msg.MessageContextInfo = &waE2E.MessageContextInfo{}
	}
	msg.MessageContextInfo.MessageAssociation = &waE2E.MessageAssociation{
		AssociationType:  waE2E.MessageAssociation_MEDIA_ALBUM.Enum(),
		ParentMessageKey: parentKey,
	}
}

// applyAlbumContext dá ao filho a sua própria cópia do ContextInfo (citação,
// menções, expiração). A citação vale para todos os filhos.
func applyAlbumContext(msg *waE2E.Message, ci *waE2E.ContextInfo) {
	if ci == nil {
		return
	}
	clone := proto.Clone(ci).(*waE2E.ContextInfo)
	switch {
	case msg.ImageMessage != nil:
		msg.ImageMessage.ContextInfo = clone
	case msg.VideoMessage != nil:
		msg.VideoMessage.ContextInfo = clone
	}
}

// albumChild é um filho já preparado (upload feito). Err preenchido significa
// que o filho nem chegou a ser montado.
type albumChild struct {
	Msg *waE2E.Message
	Err error
}

type albumChildResult struct {
	Id    string `json:"Id"`
	Error string `json:"Error,omitempty"`
}

type albumResult struct {
	Id       string             `json:"Id"`
	Children []albumChildResult `json:"Children"`
}

// sendAlbum envia a pai e depois os filhos, em sequência. Se a pai falha, nada
// mais sai e o álbum falha. A falha de um filho volta em `Children[].Error` e
// não interrompe os demais; o cancelamento do contexto marca os restantes
// como não enviados.
func sendAlbum(
	ctx context.Context,
	recipient types.JID,
	ownParticipant string,
	parent *waE2E.Message,
	children []albumChild,
	newID func() string,
	send func(ctx context.Context, id string, msg *waE2E.Message) error,
) (albumResult, error) {
	parentID := newID()
	if err := send(ctx, parentID, parent); err != nil {
		return albumResult{}, fmt.Errorf("error sending album: %w", err)
	}

	participant := ""
	if recipient.Server == types.GroupServer {
		participant = ownParticipant
	}
	key := parentMessageKey(recipient.String(), parentID, participant)

	res := albumResult{Id: parentID, Children: make([]albumChildResult, len(children))}
	for i, child := range children {
		id := newID()
		res.Children[i].Id = id
		switch {
		case child.Err != nil:
			res.Children[i].Error = child.Err.Error()
		case ctx.Err() != nil:
			res.Children[i].Error = "not sent: " + ctx.Err().Error()
		default:
			markAlbumChild(child.Msg, key)
			if err := send(ctx, id, child.Msg); err != nil {
				res.Children[i].Error = err.Error()
			}
		}
	}
	return res, nil
}

// SendAlbum: POST /chat/send/album.
func (s *server) SendAlbum() http.HandlerFunc {
	type itemStruct struct {
		Type string
		Data string
	}
	type albumStruct struct {
		Phone         string
		Items         []itemStruct
		Caption       string
		Id            string
		ContextInfo   waE2E.ContextInfo
		QuotedMessage *waE2E.Message `json:"QuotedMessage,omitempty"`
	}

	return func(w http.ResponseWriter, r *http.Request) {
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		client := clientManager.GetWhatsmeowClient(txtid)
		if client == nil {
			s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
			return
		}

		var t albumStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		if t.Phone == "" {
			s.Respond(w, r, http.StatusBadRequest, errors.New("missing Phone in Payload"))
			return
		}
		kinds := make([]string, len(t.Items))
		for i, it := range t.Items {
			kinds[i] = strings.ToLower(it.Type)
			if it.Data == "" {
				s.Respond(w, r, http.StatusBadRequest, fmt.Errorf("missing Data in item %d", i))
				return
			}
		}
		if err := validateAlbumItems(kinds, t.Caption != ""); err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		recipient, err := validateMessageFields(t.Phone, t.ContextInfo.StanzaID, t.ContextInfo.Participant)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		if recipient.Server == types.NewsletterServer || recipient.Server == types.BroadcastServer {
			s.Respond(w, r, http.StatusBadRequest, errVariantChannel)
			return
		}

		// ContextInfo comum a pai e filhos.
		ci := composeContextInfo(&t.ContextInfo, t.QuotedMessage)

		// Uploads: um filho que não sobe volta com erro e não derruba os demais.
		children := make([]albumChild, len(t.Items))
		for i, it := range t.Items {
			msg, err := s.prepareAlbumChild(r.Context(), client, kinds[i], it.Data)
			if err != nil {
				children[i] = albumChild{Err: err}
				continue
			}
			if i == 0 && t.Caption != "" {
				switch {
				case msg.ImageMessage != nil:
					msg.ImageMessage.Caption = proto.String(t.Caption)
				case msg.VideoMessage != nil:
					msg.VideoMessage.Caption = proto.String(t.Caption)
				}
			}
			applyAlbumContext(msg, ci)
			children[i] = albumChild{Msg: msg}
		}

		parent := newAlbumParent(kinds, ci)
		newID := func() string { return client.GenerateMessageID() }
		firstID := ""
		if t.Id != "" {
			firstID = t.Id
		}
		idFn := newID
		if firstID != "" {
			used := false
			idFn = func() string {
				if !used {
					used = true
					return firstID
				}
				return newID()
			}
		}

		token := r.Context().Value("userinfo").(Values).Get("Token")
		historyLimit, _ := strconv.Atoi(r.Context().Value("userinfo").(Values).Get("History"))
		send := func(ctx context.Context, id string, msg *waE2E.Message) error {
			resp, err := client.SendMessage(ctx, recipient, msg, whatsmeow.SendRequestExtra{ID: id})
			if err != nil {
				return err
			}
			s.publishSentMessageEvent(token, txtid, txtid, recipient, id, msg, resp.Timestamp)
			if historyLimit > 0 && msg.AlbumMessage == nil {
				kind := "image"
				text := ""
				if msg.VideoMessage != nil {
					kind = "video"
					text = msg.VideoMessage.GetCaption()
				} else {
					text = msg.ImageMessage.GetCaption()
				}
				s.saveOutgoingMessageToHistory(txtid, recipient.String(), id, kind, text, "", historyLimit)
			}
			return nil
		}

		res, err := sendAlbum(r.Context(), recipient, ownJID(client).String(), parent, children, idFn, send)
		if err != nil {
			log.Error().Err(err).Msg("album not sent")
			s.Respond(w, r, http.StatusInternalServerError, err)
			return
		}

		body, err := json.Marshal(res)
		if err != nil {
			s.Respond(w, r, http.StatusInternalServerError, err)
			return
		}
		s.Respond(w, r, http.StatusOK, string(body))
	}
}

// prepareAlbumChild lê o arquivo, sobe para o servidor de mídia e monta a
// mensagem do filho (sem legenda nem ContextInfo, que o chamador acrescenta).
func (s *server) prepareAlbumChild(ctx context.Context, client *whatsmeow.Client, kind, src string) (*waE2E.Message, error) {
	prefix, limit, mediaType := "data:image", int64(fetchImageMaxBytes), whatsmeow.MediaImage
	if kind == "video" {
		prefix, limit, mediaType = "data:video", int64(fetchVideoMaxBytes), whatsmeow.MediaVideo
	}

	var data []byte
	switch {
	case strings.HasPrefix(src, prefix):
		parsed, err := dataurl.DecodeString(src)
		if err != nil {
			return nil, errors.New("could not decode base64 encoded data")
		}
		data = parsed.Data
	case isHTTPURL(src):
		fetched, _, err := fetchURLBytes(ctx, src, limit)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch %s from url: %w", kind, err)
		}
		data = fetched
	default:
		return nil, fmt.Errorf("%s data should be a %s URL or an http(s) URL", kind, prefix)
	}

	uploaded, err := client.Upload(ctx, data, mediaType)
	if err != nil {
		return nil, fmt.Errorf("failed to upload file: %w", err)
	}
	mime := http.DetectContentType(data)

	if kind == "video" {
		return &waE2E.Message{VideoMessage: &waE2E.VideoMessage{
			URL:           proto.String(uploaded.URL),
			DirectPath:    proto.String(uploaded.DirectPath),
			Mimetype:      proto.String(mime),
			FileSHA256:    uploaded.FileSHA256,
			FileEncSHA256: uploaded.FileEncSHA256,
			MediaKey:      uploaded.MediaKey,
			FileLength:    proto.Uint64(uint64(len(data))),
		}}, nil
	}

	thumb, terr := imageThumbnailBytes(data)
	if terr != nil {
		return nil, terr
	}
	return &waE2E.Message{ImageMessage: &waE2E.ImageMessage{
		URL:           proto.String(uploaded.URL),
		DirectPath:    proto.String(uploaded.DirectPath),
		Mimetype:      proto.String(mime),
		FileSHA256:    uploaded.FileSHA256,
		FileEncSHA256: uploaded.FileEncSHA256,
		MediaKey:      uploaded.MediaKey,
		FileLength:    proto.Uint64(uint64(len(data))),
		JPEGThumbnail: thumb,
	}}, nil
}

// imageThumbnailBytes gera a miniatura JPEG 72×72 que as rotas de imagem já
// geram (débito existente registrado no plano: o wuzapi ainda faz isso).
func imageThumbnailBytes(data []byte) ([]byte, error) {
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("could not decode image for thumbnail preparation: %w", err)
	}
	return jpegThumbnail(img, 72, 72)
}
