package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	whatsmeow "github.com/polymorfa/hypermeow"
	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/polymorfa/hypermeow/types"
	"github.com/rs/zerolog/log"
	"google.golang.org/protobuf/proto"
)

// Spec 033, US7: mensagem de produto e de lista de produtos. O manager manda o
// id do produto; o wuzapi lê o produto no catálogo da conta, envia a imagem e
// monta a mensagem.

// parseAmount1000 lê um valor em milésimos, como o catálogo guarda. Vazio é 0.
func parseAmount1000(raw string) (int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid price amount %q", raw)
	}
	return n, nil
}

// productMessageParams monta os parâmetros da mensagem a partir do produto do
// catálogo. `image` é a imagem do produto já enviada ao WhatsApp, ou nil.
func productMessageParams(own types.JID, p types.BusinessProduct, body, footer string, imageCount uint32, image *waE2E.ImageMessage) (whatsmeow.BusinessProductMessageParams, error) {
	price, err := parseAmount1000(p.Price)
	if err != nil {
		return whatsmeow.BusinessProductMessageParams{}, err
	}
	params := whatsmeow.BusinessProductMessageParams{
		BusinessOwnerJID:  own,
		ProductID:         p.ID,
		Title:             p.Name,
		Description:       p.Description,
		CurrencyCode:      p.Currency,
		PriceAmount1000:   price,
		RetailerID:        p.RetailerID,
		URL:               p.URL,
		ProductImageCount: imageCount,
		ProductImage:      image,
		Body:              body,
		Footer:            footer,
	}
	if p.SalePrice != nil && p.SalePrice.Price != "" {
		sale, err := parseAmount1000(p.SalePrice.Price)
		if err != nil {
			return whatsmeow.BusinessProductMessageParams{}, err
		}
		params.SalePriceAmount1000 = sale
		params.SalePricePresent = true
	}
	return params, nil
}

type productSectionInput struct {
	Title      string
	ProductIDs []string
}

type productListInput struct {
	Title           string
	Body            string
	Footer          string
	ButtonText      string
	HeaderProductID string
	Sections        []productSectionInput
}

// buildProductListMessage monta a lista de produtos (até 10 seções e 30
// produtos). O produto do cabeçalho tem de estar numa das seções.
func buildProductListMessage(own types.JID, in productListInput) (*waE2E.Message, error) {
	header := strings.TrimSpace(in.HeaderProductID)
	if header == "" {
		return nil, errors.New("missing HeaderProductID in Payload")
	}
	sections := make([]whatsmeow.BusinessProductSection, len(in.Sections))
	found := false
	for i, s := range in.Sections {
		sections[i] = whatsmeow.BusinessProductSection{Title: s.Title, ProductIDs: s.ProductIDs}
		for _, id := range s.ProductIDs {
			if id == header {
				found = true
			}
		}
	}
	if !found {
		return nil, errors.New("HeaderProductID must be one of the listed products")
	}
	msg, err := whatsmeow.BuildBusinessProductListMessage(whatsmeow.BusinessProductListMessageParams{
		BusinessOwnerJID: own,
		Title:            in.Title,
		Description:      in.Body,
		ButtonText:       in.ButtonText,
		Footer:           in.Footer,
		Sections:         sections,
	})
	if err != nil {
		return nil, err
	}
	msg.ListMessage.ProductListInfo.HeaderImage = &waE2E.ListMessage_ProductListHeaderImage{
		ProductID: proto.String(header),
	}
	return msg, nil
}

// uploadProductImage baixa a primeira imagem do produto e a envia ao WhatsApp.
func uploadProductImage(ctx context.Context, client *whatsmeow.Client, p types.BusinessProduct) (*waE2E.ImageMessage, uint32, error) {
	if len(p.Media.Images) == 0 {
		return nil, 0, nil
	}
	imageURL := p.Media.Images[0].OriginalURL
	if imageURL == "" {
		imageURL = p.Media.Images[0].RequestURL
	}
	if !isHTTPURL(imageURL) {
		return nil, 0, nil
	}
	data, contentType, err := fetchURLBytes(ctx, imageURL, fetchImageMaxBytes)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to fetch product image: %w", err)
	}
	if !strings.HasPrefix(strings.ToLower(contentType), "image/") {
		contentType = "image/jpeg"
	}
	uploaded, err := client.Upload(ctx, data, whatsmeow.MediaImage)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to upload product image: %w", err)
	}
	return &waE2E.ImageMessage{
		URL:           proto.String(uploaded.URL),
		DirectPath:    proto.String(uploaded.DirectPath),
		MediaKey:      uploaded.MediaKey,
		Mimetype:      proto.String(contentType),
		FileEncSHA256: uploaded.FileEncSHA256,
		FileSHA256:    uploaded.FileSHA256,
		FileLength:    proto.Uint64(uploaded.FileLength),
	}, uint32(len(p.Media.Images)), nil
}

// SendProductMessage envia o cartão de um produto do catálogo da conta.
func (s *server) SendProductMessage() http.HandlerFunc {
	type productStruct struct {
		Phone         string
		Id            string
		ProductID     string
		Body          string
		Footer        string
		ContextInfo   waE2E.ContextInfo
		QuotedMessage *waE2E.Message `json:"QuotedMessage,omitempty"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		client, own := s.businessClient(w, r)
		if client == nil {
			return
		}
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		var t productStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		if strings.TrimSpace(t.ProductID) == "" {
			s.Respond(w, r, http.StatusBadRequest, errors.New("missing ProductID in Payload"))
			return
		}
		recipient, err := validateMessageFields(t.Phone, t.ContextInfo.StanzaID, t.ContextInfo.Participant)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		products, err := client.GetCatalogProducts(r.Context(), own, []string{t.ProductID})
		if err != nil {
			s.respondCatalogError(w, r, "get product", err)
			return
		}
		if len(products) == 0 {
			s.Respond(w, r, http.StatusNotFound, errors.New("product not found"))
			return
		}
		image, count, err := uploadProductImage(r.Context(), client, products[0])
		if err != nil {
			s.Respond(w, r, http.StatusInternalServerError, err)
			return
		}
		params, err := productMessageParams(own, products[0], t.Body, t.Footer, count, image)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		params.ContextInfo = composeContextInfo(&t.ContextInfo, t.QuotedMessage)
		msg, err := whatsmeow.BuildBusinessProductMessage(params)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		s.sendBusinessMessage(w, r, txtid, recipient, t.Id, msg, "product")
	}
}

// SendProductListMessage envia uma lista de produtos do catálogo da conta.
func (s *server) SendProductListMessage() http.HandlerFunc {
	type listStruct struct {
		Phone           string
		Id              string
		Title           string
		Body            string
		Footer          string
		ButtonText      string
		HeaderProductID string
		Sections        []productSectionInput
		ContextInfo     waE2E.ContextInfo
		QuotedMessage   *waE2E.Message `json:"QuotedMessage,omitempty"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		client, own := s.businessClient(w, r)
		if client == nil {
			return
		}
		txtid := r.Context().Value("userinfo").(Values).Get("Id")
		var t listStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		recipient, err := validateMessageFields(t.Phone, t.ContextInfo.StanzaID, t.ContextInfo.Participant)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		msg, err := buildProductListMessage(own, productListInput{
			Title: t.Title, Body: t.Body, Footer: t.Footer, ButtonText: t.ButtonText,
			HeaderProductID: t.HeaderProductID, Sections: t.Sections,
		})
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		msg.ListMessage.ContextInfo = composeContextInfo(&t.ContextInfo, t.QuotedMessage)
		s.sendBusinessMessage(w, r, txtid, recipient, t.Id, msg, "product_list")
	}
}

func (s *server) sendBusinessMessage(w http.ResponseWriter, r *http.Request, txtid string, recipient types.JID, id string, msg *waE2E.Message, kind string) {
	client := clientManager.GetWhatsmeowClient(txtid)
	msgid := id
	if msgid == "" {
		msgid = client.GenerateMessageID()
	}
	resp, err := client.SendMessage(r.Context(), recipient, msg, whatsmeow.SendRequestExtra{ID: msgid})
	if err != nil {
		log.Error().Err(err).Str("kind", kind).Msg("failed to send business message")
		s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to send %s: %w", kind, err))
		return
	}
	token := r.Context().Value("userinfo").(Values).Get("Token")
	s.publishSentMessageEvent(token, txtid, txtid, recipient, msgid, msg, resp.Timestamp, kind)
	s.respondJSON(w, r, map[string]interface{}{"Details": "Message sent successfully", "Id": msgid})
}
