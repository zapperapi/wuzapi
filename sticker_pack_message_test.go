package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/polymorfa/hypermeow/proto/waE2E"
	"google.golang.org/protobuf/proto"
)

// Pacote de figurinhas da spec 033 (R7). O wuzapi só monta o ZIP com os
// arquivos recebidos prontos; não converte nem redimensiona nada.

func okSticker(emojis ...string) stickerInput {
	return stickerInput{
		Webp512: []byte("RIFFxxxxWEBPVP8 "),
		Previews: map[string][]byte{
			"288": []byte("png288"),
			"144": []byte("png144"),
			"96":  []byte("png96"),
		},
		Emojis: emojis,
	}
}

func readZip(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("zip inválido: %v", err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		out[f.Name] = b
	}
	return out
}

func TestStickerPackID(t *testing.T) {
	cases := map[string]string{
		"Meu Pacote":             "Meu_Pacote",
		"  ***  ":                "pack",
		"":                       "pack",
		"a/b\\c":                 "a_b_c",
		strings.Repeat("x", 100): strings.Repeat("x", 64),
		"__já__":                 "j",
	}
	for in, want := range cases {
		if got := stickerPackID(in); got != want {
			t.Errorf("%q: veio %q, esperava %q", in, got, want)
		}
	}
}

func TestBuildStickerPackZip_Estrutura(t *testing.T) {
	data, err := buildStickerPackZip(stickerPackInput{
		Name:        "Meu Pacote",
		Publisher:   "Eu",
		Description: "Descrição",
		Stickers:    []stickerInput{okSticker("😀", "😁"), okSticker()},
	})
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	files := readZip(t, data)

	for _, name := range []string{
		"Meu_Pacote/",
		"Meu_Pacote/Meu_Pacote.json",
		"Meu_Pacote/512_size/",
		"Meu_Pacote/512_size/01.webp",
		"Meu_Pacote/512_size/02.webp",
		"Meu_Pacote/288_size/01.png",
		"Meu_Pacote/144_size/02.png",
		"Meu_Pacote/96_size/01.png",
	} {
		if _, ok := files[name]; !ok {
			t.Errorf("faltou %q no ZIP", name)
		}
	}
	if string(files["Meu_Pacote/512_size/01.webp"]) != "RIFFxxxxWEBPVP8 " {
		t.Errorf("o WebP deve ir como recebido, sem conversão")
	}
	if string(files["Meu_Pacote/288_size/01.png"]) != "png288" {
		t.Errorf("a prévia deve ir como recebida")
	}
}

func TestBuildStickerPackZip_Json(t *testing.T) {
	data, err := buildStickerPackZip(stickerPackInput{
		Name:      "Meu Pacote",
		Publisher: "",
		Stickers:  []stickerInput{okSticker("😀", "😁", "😂", "🤣"), okSticker(" ", "")},
	})
	if err != nil {
		t.Fatal(err)
	}
	var meta struct {
		ID          string            `json:"sticker-pack-id"`
		Name        map[string]string `json:"name"`
		Publisher   string            `json:"publisher"`
		Description map[string]string `json:"description"`
		Creator     bool              `json:"creator-pack"`
		Store       bool              `json:"store-eligible"`
		Searchable  bool              `json:"searchable"`
		NoTranslate bool              `json:"avoid_description_translations"`
		Stickers    []struct {
			ImageFile string   `json:"image_file"`
			Emojis    []string `json:"emojis"`
		} `json:"stickers"`
	}
	if err := json.Unmarshal(readZip(t, data)["Meu_Pacote/Meu_Pacote.json"], &meta); err != nil {
		t.Fatalf("json inválido: %v", err)
	}
	if meta.ID != "Meu_Pacote" || meta.Name["en"] != "Meu Pacote" {
		t.Errorf("id/nome errados: %+v", meta)
	}
	if meta.Publisher != "unknown" {
		t.Errorf("sem publisher, o Web usa \"unknown\": %q", meta.Publisher)
	}
	if meta.Description["en"] != "Placeholder description." {
		t.Errorf("sem descrição, o Web usa o texto padrão: %q", meta.Description["en"])
	}
	if !meta.Creator || !meta.Store || !meta.Searchable || !meta.NoTranslate {
		t.Errorf("flags do Web ausentes: %+v", meta)
	}
	if len(meta.Stickers) != 2 || meta.Stickers[0].ImageFile != "01" || meta.Stickers[1].ImageFile != "02" {
		t.Fatalf("stickers/image_file: %+v", meta.Stickers)
	}
	if len(meta.Stickers[0].Emojis) != 3 {
		t.Errorf("no máximo 3 emojis por figurinha: %v", meta.Stickers[0].Emojis)
	}
	if len(meta.Stickers[1].Emojis) != 1 || meta.Stickers[1].Emojis[0] != "🙂" {
		t.Errorf("sem emoji, o padrão é 🙂: %v", meta.Stickers[1].Emojis)
	}
}

func TestBuildStickerPackZip_Limites(t *testing.T) {
	many := func(n int) []stickerInput {
		out := make([]stickerInput, n)
		for i := range out {
			out[i] = okSticker()
		}
		return out
	}
	if _, err := buildStickerPackZip(stickerPackInput{Name: "p", Stickers: many(60)}); err != nil {
		t.Errorf("60 figurinhas é o limite: %v", err)
	}
	if _, err := buildStickerPackZip(stickerPackInput{Name: "p", Stickers: many(61)}); err == nil {
		t.Errorf("61 figurinhas deve falhar")
	}
	if _, err := buildStickerPackZip(stickerPackInput{Name: "p"}); err == nil {
		t.Errorf("pacote vazio deve falhar")
	}

	big := okSticker()
	big.Webp512 = bytes.Repeat([]byte{1}, stickerPackMaxFileBytes+1)
	if _, err := buildStickerPackZip(stickerPackInput{Name: "p", Stickers: []stickerInput{big}}); err == nil {
		t.Errorf("arquivo acima de 1 MB deve falhar")
	}

	edge := okSticker()
	edge.Webp512 = bytes.Repeat([]byte{1}, stickerPackMaxFileBytes)
	if _, err := buildStickerPackZip(stickerPackInput{Name: "p", Stickers: []stickerInput{edge}}); err != nil {
		t.Errorf("arquivo de exatamente 1 MB passa: %v", err)
	}
}

func TestBuildStickerPackZip_TotalAcimaDe61MB(t *testing.T) {
	// 60 figurinhas de ~1 MB passam do total de 61 MiB quando somadas às prévias.
	s := okSticker()
	s.Webp512 = bytes.Repeat([]byte{1}, stickerPackMaxFileBytes)
	s.Previews = map[string][]byte{
		"288": bytes.Repeat([]byte{2}, stickerPackMaxFileBytes),
		"144": bytes.Repeat([]byte{2}, stickerPackMaxFileBytes),
		"96":  bytes.Repeat([]byte{2}, stickerPackMaxFileBytes),
	}
	stickers := make([]stickerInput, 16) // 16 × 4 MiB = 64 MiB
	for i := range stickers {
		stickers[i] = s
	}
	if _, err := buildStickerPackZip(stickerPackInput{Name: "p", Stickers: stickers}); err == nil {
		t.Errorf("total acima de 61 MiB deve falhar")
	}
}

func TestBuildStickerPackZip_ExigeWebpEPrevias(t *testing.T) {
	noWebp := okSticker()
	noWebp.Webp512 = nil
	if _, err := buildStickerPackZip(stickerPackInput{Name: "p", Stickers: []stickerInput{noWebp}}); err == nil {
		t.Errorf("sem WebP deve falhar")
	}
	noPrev := okSticker()
	delete(noPrev.Previews, "144")
	if _, err := buildStickerPackZip(stickerPackInput{Name: "p", Stickers: []stickerInput{noPrev}}); err == nil {
		t.Errorf("faltando uma prévia deve falhar")
	}
}

func TestBuildStickerPackMessage(t *testing.T) {
	in := stickerPackInput{
		Name:        "Meu Pacote",
		Publisher:   "Eu",
		Description: "Desc",
		Stickers:    []stickerInput{okSticker("😀"), okSticker()},
	}
	up := stickerPackUpload{
		URL: "https://mmg/zip", DirectPath: "/v/zip", MediaKey: []byte{1}, FileSHA256: []byte{2},
		FileEncSHA256: []byte{3}, FileLength: 1234,
	}
	thumb := &stickerPackThumb{DirectPath: "/v/thumb", SHA256: []byte{4}, EncSHA256: []byte{5}}
	ci := &waE2E.ContextInfo{StanzaID: proto.String("Q1")}

	msg := buildStickerPackMessage(in, up, thumb, "tray.png", 1_800_000_000, ci)
	sp := msg.GetStickerPackMessage()
	if sp == nil {
		t.Fatalf("esperava stickerPackMessage")
	}
	if sp.GetStickerPackID() != "Meu_Pacote" || sp.GetName() != "Meu Pacote" || sp.GetPublisher() != "Eu" {
		t.Errorf("identificação errada: %+v", sp)
	}
	if len(sp.GetStickers()) != 2 || sp.GetStickers()[0].GetFileName() != "01.webp" {
		t.Errorf("stickers: %+v", sp.GetStickers())
	}
	if sp.GetStickers()[0].GetEmojis()[0] != "😀" || sp.GetStickers()[1].GetEmojis()[0] != "🙂" {
		t.Errorf("emojis devem seguir o mesmo padrão do ZIP")
	}
	if sp.GetFileLength() != 1234 || sp.GetDirectPath() != "/v/zip" || len(sp.GetMediaKey()) == 0 {
		t.Errorf("dados do upload não copiados")
	}
	if sp.GetTrayIconFileName() != "tray.png" {
		t.Errorf("ícone da bandeja ausente")
	}
	if sp.GetThumbnailDirectPath() != "/v/thumb" || len(sp.GetThumbnailSHA256()) == 0 {
		t.Errorf("dados da miniatura não copiados")
	}
	if sp.GetMediaKeyTimestamp() != 1_800_000_000 {
		t.Errorf("mediaKeyTimestamp")
	}
	if sp.GetContextInfo().GetStanzaID() != "Q1" {
		t.Errorf("citação ausente")
	}
	if sp.GetStickerPackSize() != 1234 {
		t.Errorf("stickerPackSize deve ser o tamanho do ZIP")
	}
}

func TestBuildStickerPackMessage_SemMiniatura(t *testing.T) {
	msg := buildStickerPackMessage(stickerPackInput{Name: "p", Stickers: []stickerInput{okSticker()}},
		stickerPackUpload{DirectPath: "/v/zip"}, nil, "", 1, nil)
	sp := msg.GetStickerPackMessage()
	if sp.ThumbnailDirectPath != nil {
		t.Errorf("sem miniatura, os campos dela ficam vazios")
	}
	if sp.TrayIconFileName != nil {
		t.Errorf("sem ícone, o campo fica vazio")
	}
}

func TestBuildStickerPackZip_IconeDaBandeja(t *testing.T) {
	data, err := buildStickerPackZip(stickerPackInput{
		Name: "Meu Pacote", Stickers: []stickerInput{okSticker()}, TrayIcon: []byte("tray"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(readZip(t, data)["Meu_Pacote/tray.png"]); got != "tray" {
		t.Errorf("o ícone da bandeja vai como recebido em <id>/tray.png, veio %q", got)
	}

	big := bytes.Repeat([]byte{1}, stickerPackMaxFileBytes+1)
	if _, err := buildStickerPackZip(stickerPackInput{Name: "p", Stickers: []stickerInput{okSticker()}, TrayIcon: big}); err == nil {
		t.Errorf("ícone acima de 1 MB deve falhar")
	}
}
