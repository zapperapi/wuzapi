package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/polymorfa/hypermeow/types"
	"github.com/rs/zerolog/log"
	"github.com/vincent-petithory/dataurl"

	whatsmeow "github.com/polymorfa/hypermeow"
)

// Spec 033, US7: perfil comercial, foto de capa, catálogo, coleções e pedido.
// O manager valida o contrato público e repete as leituras; aqui se confere o
// formato e se fala com o protocolo.

const (
	catalogDefaultLimit = 20
	catalogMaxLimit     = 100
	// catalogCollectionItemLimit é quantos produtos de cada coleção se leem para
	// contar `ProductCount`. Coleções maiores aparecem com esse valor.
	catalogCollectionItemLimit = 100
	coverPhotoMaxBytes         = 5 * 1024 * 1024
)

type businessHoursDayInput struct {
	Day   string
	Mode  string
	Open  int
	Close int
}

type businessHoursInput struct {
	TimeZone string
	Days     []businessHoursDayInput
}

type businessProfileInput struct {
	Address     *string
	Email       *string
	Description *string
	Websites    *[]string
	Categories  *[]string
	Hours       *businessHoursInput
}

// buildBusinessProfileUpdate converte o corpo da rota no formato do cliente. Os
// limites finais (tamanhos, fuso, e-mail) ficam com o cliente do protocolo.
func buildBusinessProfileUpdate(in businessProfileInput) (types.BusinessProfileUpdate, error) {
	if in.Address == nil && in.Email == nil && in.Description == nil && in.Websites == nil &&
		in.Categories == nil && in.Hours == nil {
		return types.BusinessProfileUpdate{}, errors.New("no profile field in Payload")
	}
	if in.Websites != nil && len(*in.Websites) > 2 {
		return types.BusinessProfileUpdate{}, errors.New("Websites accepts at most 2 entries")
	}
	if in.Categories != nil && (len(*in.Categories) < 1 || len(*in.Categories) > 3) {
		return types.BusinessProfileUpdate{}, errors.New("Categories must have from 1 to 3 ids")
	}
	update := types.BusinessProfileUpdate{
		Address:     in.Address,
		Email:       in.Email,
		Description: in.Description,
		Websites:    in.Websites,
		Categories:  in.Categories,
	}
	if in.Hours != nil {
		if strings.TrimSpace(in.Hours.TimeZone) == "" {
			return types.BusinessProfileUpdate{}, errors.New("missing TimeZone in Hours")
		}
		days := make([]types.BusinessHoursDay, 0, len(in.Hours.Days))
		for _, d := range in.Hours.Days {
			switch d.Day {
			case "sun", "mon", "tue", "wed", "thu", "fri", "sat":
			default:
				return types.BusinessProfileUpdate{}, fmt.Errorf("invalid Day %q in Hours", d.Day)
			}
			switch d.Mode {
			case "specific_hours", "open_24h", "appointment_only":
			default:
				return types.BusinessProfileUpdate{}, fmt.Errorf("invalid Mode %q in Hours", d.Mode)
			}
			days = append(days, types.BusinessHoursDay{
				DayOfWeek: d.Day, Mode: d.Mode, OpenTime: d.Open, CloseTime: d.Close,
			})
		}
		update.Hours = &types.BusinessHoursUpdate{TimeZone: strings.TrimSpace(in.Hours.TimeZone), Days: days}
	}
	return update, nil
}

func atoiOrNil(s string) interface{} {
	if s == "" {
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return nil
	}
	return n
}

func businessProfilePayload(p *types.BusinessProfile) map[string]interface{} {
	websites := p.Websites
	if websites == nil {
		websites = []string{}
	}
	categories := make([]map[string]interface{}, 0, len(p.Categories))
	for _, c := range p.Categories {
		categories = append(categories, map[string]interface{}{"ID": c.ID, "Name": c.Name})
	}
	days := make([]map[string]interface{}, 0, len(p.BusinessHours))
	for _, h := range p.BusinessHours {
		days = append(days, map[string]interface{}{
			"Day":   h.DayOfWeek,
			"Mode":  h.Mode,
			"Open":  atoiOrNil(h.OpenTime),
			"Close": atoiOrNil(h.CloseTime),
		})
	}
	return map[string]interface{}{
		"Address":      p.Address,
		"Email":        p.Email,
		"Description":  p.Description,
		"Websites":     websites,
		"Categories":   categories,
		"CoverPhotoID": p.CoverPhotoID,
		"BusinessHours": map[string]interface{}{
			"TimeZone": p.BusinessHoursTimeZone,
			"Days":     days,
		},
	}
}

// catalogPageParams lê `limit` (1 a 100, padrão 20) e `after`.
func catalogPageParams(limitRaw, afterRaw string) (int, string, error) {
	limit := catalogDefaultLimit
	if limitRaw = strings.TrimSpace(limitRaw); limitRaw != "" {
		n, err := strconv.Atoi(limitRaw)
		if err != nil || n < 1 || n > catalogMaxLimit {
			return 0, "", fmt.Errorf("limit must be between 1 and %d", catalogMaxLimit)
		}
		limit = n
	}
	return limit, strings.TrimSpace(afterRaw), nil
}

func catalogProductPayload(p types.BusinessProduct) map[string]interface{} {
	salePrice := ""
	if p.SalePrice != nil {
		salePrice = p.SalePrice.Price
	}
	imageURL := ""
	if len(p.Media.Images) > 0 {
		imageURL = p.Media.Images[0].RequestURL
		if imageURL == "" {
			imageURL = p.Media.Images[0].OriginalURL
		}
	}
	return map[string]interface{}{
		"ID":           p.ID,
		"RetailerID":   p.RetailerID,
		"Name":         p.Name,
		"Description":  p.Description,
		"Price":        p.Price,
		"SalePrice":    salePrice,
		"Currency":     p.Currency,
		"ImageURL":     imageURL,
		"Availability": p.Availability,
		"Hidden":       p.Hidden,
	}
}

func collectionPayload(c types.BusinessCollection) map[string]interface{} {
	return map[string]interface{}{"ID": c.ID, "Name": c.Name, "ProductCount": len(c.Products)}
}

func orderPayload(o *types.OrderDetails) map[string]interface{} {
	items := make([]map[string]interface{}, 0, len(o.Products))
	for _, p := range o.Products {
		items = append(items, map[string]interface{}{
			"ProductID": p.ID,
			"Name":      p.Name,
			"Price":     p.Price,
			"Quantity":  p.Quantity,
			"ImageURL":  p.ImageURL,
		})
	}
	return map[string]interface{}{
		"ID":        o.ID,
		"CreatedAt": o.CreatedAt.Unix(),
		"Currency":  o.Price.Currency,
		"Subtotal":  o.Price.Subtotal,
		"Total":     o.Price.Total,
		"Items":     items,
	}
}

func parseOrderQuery(id, token string) error {
	id, token = strings.TrimSpace(id), strings.TrimSpace(token)
	if id == "" || len(id) > 256 {
		return errors.New("id must have from 1 to 256 characters")
	}
	if token == "" {
		return errors.New("missing token in query")
	}
	return nil
}

// businessClient devolve o cliente e o JID da própria conta, ou responde e
// devolve nil. Conta pessoal recebe 422, como nas etiquetas.
func (s *server) businessClient(w http.ResponseWriter, r *http.Request) (*whatsmeow.Client, types.JID) {
	txtid := r.Context().Value("userinfo").(Values).Get("Id")
	client := clientManager.GetWhatsmeowClient(txtid)
	if client == nil || client.Store == nil || client.Store.ID == nil {
		s.Respond(w, r, http.StatusInternalServerError, errors.New("no session"))
		return nil, types.EmptyJID
	}
	if !isBusinessDevice(client.Store.Platform, client.Store.BusinessName) {
		s.Respond(w, r, http.StatusUnprocessableEntity, errors.New("business account required"))
		return nil, types.EmptyJID
	}
	return client, client.Store.ID.ToNonAD()
}

// GetBusinessProfile lê o perfil comercial da própria conta.
func (s *server) GetBusinessProfile() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		client, own := s.businessClient(w, r)
		if client == nil {
			return
		}
		profile, err := client.GetBusinessProfile(r.Context(), own)
		if err != nil {
			log.Error().Err(err).Msg("failed to get business profile")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to get business profile: %w", err))
			return
		}
		s.respondJSON(w, r, businessProfilePayload(profile))
	}
}

// UpdateBusinessProfile altera os campos enviados do perfil comercial.
func (s *server) UpdateBusinessProfile() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		client, _ := s.businessClient(w, r)
		if client == nil {
			return
		}
		var in businessProfileInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		update, err := buildBusinessProfileUpdate(in)
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		if err := client.UpdateBusinessProfile(r.Context(), update); err != nil {
			log.Error().Err(err).Msg("failed to update business profile")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to update business profile: %w", err))
			return
		}
		s.respondJSON(w, r, map[string]interface{}{"Details": "Business profile updated"})
	}
}

// SetBusinessCoverPhoto envia a foto de capa: data URL ou URL http(s).
func (s *server) SetBusinessCoverPhoto() http.HandlerFunc {
	type coverStruct struct {
		Image string
	}
	return func(w http.ResponseWriter, r *http.Request) {
		client, _ := s.businessClient(w, r)
		if client == nil {
			return
		}
		var t coverStruct
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode Payload"))
			return
		}
		var data []byte
		switch {
		case strings.HasPrefix(t.Image, "data:image"):
			decoded, err := dataurl.DecodeString(t.Image)
			if err != nil {
				s.Respond(w, r, http.StatusBadRequest, errors.New("could not decode base64 encoded data from payload"))
				return
			}
			data = decoded.Data
		case isHTTPURL(t.Image):
			fetched, _, err := fetchURLBytes(r.Context(), t.Image, coverPhotoMaxBytes)
			if err != nil {
				s.Respond(w, r, http.StatusBadRequest, fmt.Errorf("failed to fetch image from url: %v", err))
				return
			}
			data = fetched
		default:
			s.Respond(w, r, http.StatusBadRequest, errors.New("Image must be a data:image/... or an http(s) URL"))
			return
		}
		coverID, err := client.SetBusinessCoverPhoto(r.Context(), data)
		if err != nil {
			log.Error().Err(err).Msg("failed to set business cover photo")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to set business cover photo: %w", err))
			return
		}
		s.respondJSON(w, r, map[string]interface{}{"CoverPhotoID": coverID})
	}
}

// DeleteBusinessCoverPhoto apaga a foto de capa atual.
func (s *server) DeleteBusinessCoverPhoto() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		client, own := s.businessClient(w, r)
		if client == nil {
			return
		}
		profile, err := client.GetBusinessProfile(r.Context(), own)
		if err != nil {
			log.Error().Err(err).Msg("failed to get business profile")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to get business profile: %w", err))
			return
		}
		if profile.CoverPhotoID == "" {
			s.Respond(w, r, http.StatusNotFound, errors.New("no cover photo"))
			return
		}
		if err := client.DeleteBusinessCoverPhoto(r.Context(), profile.CoverPhotoID); err != nil {
			log.Error().Err(err).Msg("failed to delete business cover photo")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to delete business cover photo: %w", err))
			return
		}
		s.respondJSON(w, r, map[string]interface{}{"Details": "Business cover photo deleted"})
	}
}

// GetCatalogProducts lê uma página de produtos do catálogo, ou de uma coleção.
func (s *server) GetCatalogProducts() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		client, own := s.businessClient(w, r)
		if client == nil {
			return
		}
		query := r.URL.Query()
		limit, after, err := catalogPageParams(query.Get("limit"), query.Get("after"))
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		params := whatsmeow.GetCatalogParams{After: after, Limit: limit}
		var products []types.BusinessProduct
		next := ""
		if collection := strings.TrimSpace(query.Get("collection")); collection != "" {
			result, err := client.GetProductCollection(r.Context(), own, collection, params)
			if err != nil {
				s.respondCatalogError(w, r, "get collection products", err)
				return
			}
			products, next = result.Products, result.Next
		} else {
			page, err := client.GetCatalog(r.Context(), own, params)
			if err != nil {
				s.respondCatalogError(w, r, "get catalog products", err)
				return
			}
			products, next = page.Products, page.Next
		}
		items := make([]map[string]interface{}, 0, len(products))
		for _, p := range products {
			items = append(items, catalogProductPayload(p))
		}
		s.respondJSON(w, r, map[string]interface{}{"Products": items, "Next": next})
	}
}

// GetCatalogCollections lê uma página de coleções do catálogo.
func (s *server) GetCatalogCollections() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		client, own := s.businessClient(w, r)
		if client == nil {
			return
		}
		query := r.URL.Query()
		limit, after, err := catalogPageParams(query.Get("limit"), query.Get("after"))
		if err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		page, err := client.GetProductCollections(r.Context(), own, whatsmeow.GetCollectionsParams{
			After: after, CollectionLimit: limit, ItemLimit: catalogCollectionItemLimit,
		})
		if err != nil {
			s.respondCatalogError(w, r, "get catalog collections", err)
			return
		}
		items := make([]map[string]interface{}, 0, len(page.Collections))
		for _, c := range page.Collections {
			items = append(items, collectionPayload(c))
		}
		s.respondJSON(w, r, map[string]interface{}{"Collections": items, "Next": page.Next})
	}
}

func (s *server) respondCatalogError(w http.ResponseWriter, r *http.Request, action string, err error) {
	log.Error().Err(err).Msgf("failed to %s", action)
	s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to %s: %w", action, err))
}

// GetBusinessOrder consulta um pedido recebido, com o `id` e o `token` do
// `orderMessage`.
func (s *server) GetBusinessOrder() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		client, _ := s.businessClient(w, r)
		if client == nil {
			return
		}
		query := r.URL.Query()
		id, token := strings.TrimSpace(query.Get("id")), strings.TrimSpace(query.Get("token"))
		if err := parseOrderQuery(id, token); err != nil {
			s.Respond(w, r, http.StatusBadRequest, err)
			return
		}
		order, err := client.GetOrderDetails(r.Context(), id, token)
		if err != nil {
			log.Error().Err(err).Msg("failed to get order details")
			s.Respond(w, r, http.StatusInternalServerError, fmt.Errorf("failed to get order details: %w", err))
			return
		}
		s.respondJSON(w, r, orderPayload(order))
	}
}
