package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	whatsmeow "github.com/polymorfa/hypermeow"
	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/rs/zerolog/log"
	"google.golang.org/protobuf/proto"
)

// Pacote de figurinhas da spec 033 (R7), no formato de
// WAWebStickerPackCreatorArchive.js do WhatsApp Web 1057415513:
//
//	<id>/<id>.json
//	<id>/512_size/NN.webp
//	<id>/{288,144,96}_size/NN.png
//
// O manager converte cada figurinha no media-processor; o wuzapi só monta o
// ZIP com os arquivos recebidos, sobe e envia (Princípio I).

const (
	stickerPackMaxStickers  = 60
	stickerPackMaxFileBytes = 1 << 20  // 1 MiB por arquivo (WAWebMediaBoundedUnzip)
	stickerPackMaxTotal     = 61 << 20 // 61 MiB no total
	stickerPackMaxEmojis    = 3
	stickerPackDefaultEmoji = "🙂"
	stickerPackIDMaxLen     = 64
	stickerPackTrayName     = "tray.png"
)

// stickerPackPreviewSizes são os tamanhos das prévias PNG do ZIP.
var stickerPackPreviewSizes = []string{"288", "144", "96"}

type stickerInput struct {
	Webp512  []byte
	Previews map[string][]byte
	Emojis   []string
}

type stickerPackInput struct {
	Name        string
	Publisher   string
	Description string
	Stickers    []stickerInput
	// TrayIcon é o PNG do ícone da bandeja; vai em `<id>/tray.png`.
	TrayIcon []byte
}

var stickerPackIDInvalid = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

// stickerPackID deriva o id (e o nome da pasta) do nome do pacote, como o Web.
func stickerPackID(name string) string {
	id := stickerPackIDInvalid.ReplaceAllString(name, "_")
	id = strings.Trim(id, "_")
	if len(id) > stickerPackIDMaxLen {
		id = id[:stickerPackIDMaxLen]
	}
	if id == "" {
		return "pack"
	}
	return id
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return def
}

// stickerEmojis tira os vazios, limita a 3 e usa 🙂 quando não sobra nenhum.
func stickerEmojis(in []string) []string {
	out := make([]string, 0, stickerPackMaxEmojis)
	for _, e := range in {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		out = append(out, e)
		if len(out) == stickerPackMaxEmojis {
			break
		}
	}
	if len(out) == 0 {
		return []string{stickerPackDefaultEmoji}
	}
	return out
}

func validateStickerPack(in stickerPackInput) error {
	if len(in.Stickers) == 0 {
		return errors.New("missing Stickers in Payload")
	}
	if len(in.Stickers) > stickerPackMaxStickers {
		return fmt.Errorf("at most %d stickers per pack", stickerPackMaxStickers)
	}
	total := 0
	check := func(label string, data []byte) error {
		if len(data) == 0 {
			return fmt.Errorf("missing %s", label)
		}
		if len(data) > stickerPackMaxFileBytes {
			return fmt.Errorf("%s is larger than 1 MB", label)
		}
		total += len(data)
		return nil
	}
	for i, st := range in.Stickers {
		if err := check(fmt.Sprintf("Webp512 in sticker %d", i), st.Webp512); err != nil {
			return err
		}
		for _, size := range stickerPackPreviewSizes {
			if err := check(fmt.Sprintf("Previews[%s] in sticker %d", size, i), st.Previews[size]); err != nil {
				return err
			}
		}
	}
	if total > stickerPackMaxTotal {
		return errors.New("the sticker pack is larger than 61 MB")
	}
	return nil
}

func stickerStem(i int) string { return fmt.Sprintf("%02d", i+1) }

// buildStickerPackZip monta o ZIP do pacote com os arquivos como recebidos.
func buildStickerPackZip(in stickerPackInput) ([]byte, error) {
	if err := validateStickerPack(in); err != nil {
		return nil, err
	}
	id := stickerPackID(in.Name)

	type metaSticker struct {
		ImageFile string   `json:"image_file"`
		Emojis    []string `json:"emojis"`
	}
	stickers := make([]metaSticker, len(in.Stickers))
	for i, st := range in.Stickers {
		stickers[i] = metaSticker{ImageFile: stickerStem(i), Emojis: stickerEmojis(st.Emojis)}
	}
	meta := map[string]interface{}{
		"sticker-pack-id":                id,
		"name":                           map[string]string{"en": orDefault(in.Name, id)},
		"publisher":                      orDefault(in.Publisher, "unknown"),
		"description":                    map[string]string{"en": orDefault(in.Description, "Placeholder description.")},
		"creator-pack":                   true,
		"store-eligible":                 true,
		"searchable":                     true,
		"avoid_description_translations": true,
		"stickers":                       stickers,
	}
	metaJSON, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	write := func(name string, data []byte) error {
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}

	dirs := []string{id + "/", id + "/512_size/"}
	for _, size := range stickerPackPreviewSizes {
		dirs = append(dirs, id+"/"+size+"_size/")
	}
	for _, d := range dirs[:2] {
		if err := write(d, nil); err != nil {
			return nil, err
		}
	}
	if err := write(id+"/"+id+".json", append(metaJSON, '\n')); err != nil {
		return nil, err
	}
	if len(in.TrayIcon) > 0 {
		if len(in.TrayIcon) > stickerPackMaxFileBytes {
			return nil, errors.New("TrayIcon is larger than 1 MB")
		}
		if err := write(id+"/"+stickerPackTrayName, in.TrayIcon); err != nil {
			return nil, err
		}
	}
	for i, st := range in.Stickers {
		if err := write(id+"/512_size/"+stickerStem(i)+".webp", st.Webp512); err != nil {
			return nil, err
		}
	}
	for _, size := range stickerPackPreviewSizes {
		if err := write(id+"/"+size+"_size/", nil); err != nil {
			return nil, err
		}
		for i, st := range in.Stickers {
			if err := write(id+"/"+size+"_size/"+stickerStem(i)+".png", st.Previews[size]); err != nil {
				return nil, err
			}
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// stickerPackUpload e stickerPackThumb carregam o que o servidor de mídia
// devolveu para o ZIP e para a miniatura.
type stickerPackUpload struct {
	URL           string
	DirectPath    string
	MediaKey      []byte
	FileSHA256    []byte
	FileEncSHA256 []byte
	FileLength    uint64
}

type stickerPackThumb struct {
	DirectPath string
	SHA256     []byte
	EncSHA256  []byte
}

func buildStickerPackMessage(in stickerPackInput, up stickerPackUpload, thumb *stickerPackThumb, trayIconFileName string, mediaKeyTimestamp int64, ci *waE2E.ContextInfo) *waE2E.Message {
	stickers := make([]*waE2E.StickerPackMessage_Sticker, len(in.Stickers))
	for i, st := range in.Stickers {
		stickers[i] = &waE2E.StickerPackMessage_Sticker{
			FileName: proto.String(stickerStem(i) + ".webp"),
			Emojis:   stickerEmojis(st.Emojis),
			Mimetype: proto.String("image/webp"),
		}
	}
	sp := &waE2E.StickerPackMessage{
		StickerPackID:     proto.String(stickerPackID(in.Name)),
		Name:              proto.String(in.Name),
		Publisher:         proto.String(orDefault(in.Publisher, "unknown")),
		Stickers:          stickers,
		FileLength:        proto.Uint64(up.FileLength),
		FileSHA256:        up.FileSHA256,
		FileEncSHA256:     up.FileEncSHA256,
		MediaKey:          up.MediaKey,
		DirectPath:        proto.String(up.DirectPath),
		MediaKeyTimestamp: proto.Int64(mediaKeyTimestamp),
		StickerPackSize:   proto.Uint64(up.FileLength),
		StickerPackOrigin: waE2E.StickerPackMessage_USER_CREATED.Enum(),
		ContextInfo:       ci,
	}
	if in.Description != "" {
		sp.PackDescription = proto.String(in.Description)
	}
	if trayIconFileName != "" {
		sp.TrayIconFileName = proto.String(trayIconFileName)
	}
	if thumb != nil {
		sp.ThumbnailDirectPath = proto.String(thumb.DirectPath)
		sp.ThumbnailSHA256 = thumb.SHA256
		sp.ThumbnailEncSHA256 = thumb.EncSHA256
	}
	return &waE2E.Message{StickerPackMessage: sp}
}

// SendStickerPack: POST /chat/send/sticker-pack.
func (s *server) SendStickerPack() http.HandlerFunc {
	type packStruct struct {
		Phone         string
		Id            string
		Name          string
		Publisher     string
		Description   string
		Stickers      []stickerInput
		TrayIcon      []byte // PNG pronto; vai dentro do ZIP como `tray.png`
		Thumbnail     []byte // JPEG pronto do media-processor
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

		var t packStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		if t.Phone == "" {
			s.Respond(w, r, http.StatusBadRequest, errors.New("missing Phone in Payload"))
			return
		}
		if strings.TrimSpace(t.Name) == "" {
			s.Respond(w, r, http.StatusBadRequest, errors.New("missing Name in Payload"))
			return
		}
		recipient, err := validateMessageFields(t.Phone, t.ContextInfo.StanzaID, t.ContextInfo.Participant)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}

		in := stickerPackInput{Name: t.Name, Publisher: t.Publisher, Description: t.Description, Stickers: t.Stickers, TrayIcon: t.TrayIcon}
		zipData, err := buildStickerPackZip(in)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}

		uploaded, err := client.Upload(r.Context(), zipData, whatsmeow.MediaStickerPack)
		if err != nil {
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to upload sticker pack: %w", err))
			return
		}
		up := stickerPackUpload{
			URL: uploaded.URL, DirectPath: uploaded.DirectPath, MediaKey: uploaded.MediaKey,
			FileSHA256: uploaded.FileSHA256, FileEncSHA256: uploaded.FileEncSHA256, FileLength: uploaded.FileLength,
		}

		// A miniatura sobe à parte. Se falhar, o pacote segue sem ela: o aparelho
		// monta a grade a partir das figurinhas (WAWebStickerPackThumbnailDownload).
		var thumb *stickerPackThumb
		if len(t.Thumbnail) > 0 {
			if tu, terr := client.Upload(r.Context(), t.Thumbnail, whatsmeow.MediaImage); terr == nil {
				thumb = &stickerPackThumb{DirectPath: tu.DirectPath, SHA256: tu.FileSHA256, EncSHA256: tu.FileEncSHA256}
			} else {
				log.Warn().Err(terr).Msg("sticker pack thumbnail not uploaded")
			}
		}

		trayName := ""
		if len(t.TrayIcon) > 0 {
			trayName = stickerPackTrayName
		}
		msg := buildStickerPackMessage(in, up, thumb, trayName, time.Now().Unix(), composeContextInfo(&t.ContextInfo, t.QuotedMessage))

		msgid := t.Id
		if msgid == "" {
			msgid = client.GenerateMessageID()
		}
		resp, err := client.SendMessage(context.Background(), recipient, msg, whatsmeow.SendRequestExtra{ID: msgid})
		if err != nil {
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("error sending message: %w", err))
			return
		}

		historyLimit, _ := strconv.Atoi(r.Context().Value("userinfo").(Values).Get("History"))
		if historyLimit > 0 {
			s.saveOutgoingMessageToHistory(txtid, recipient.String(), msgid, "sticker_pack", t.Name, "", historyLimit)
		}
		token := r.Context().Value("userinfo").(Values).Get("Token")
		s.publishSentMessageEvent(token, txtid, txtid, recipient, msgid, msg, resp.Timestamp)

		log.Info().Str("id", msgid).Msg("Sticker pack sent")
		body, _ := json.Marshal(map[string]interface{}{"Details": "Sent", "Timestamp": resp.Timestamp.Unix(), "Id": msgid})
		s.Respond(w, r, http.StatusOK, string(body))
	}
}
