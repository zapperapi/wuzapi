package main

import (
	"strings"
	"testing"
	"time"

	"github.com/polymorfa/hypermeow/types"
)

// Spec 033, US7: perfil comercial, capa, catálogo, coleções e pedido.

func strp(s string) *string       { return &s }
func strsp(s ...string) *[]string { return &s }

func TestBuildBusinessProfileUpdate(t *testing.T) {
	update, err := buildBusinessProfileUpdate(businessProfileInput{
		Address:     strp("Rua A, 1"),
		Email:       strp("loja@exemplo.com"),
		Description: strp("Loja de roupas"),
		Websites:    strsp("https://a.com", "https://b.com"),
		Categories:  strsp("1223524774332414"),
		Hours: &businessHoursInput{
			TimeZone: "America/Sao_Paulo",
			Days: []businessHoursDayInput{
				{Day: "mon", Mode: "specific_hours", Open: 540, Close: 1080},
				{Day: "sun", Mode: "open_24h"},
			},
		},
	})
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if *update.Address != "Rua A, 1" || *update.Email != "loja@exemplo.com" || *update.Description != "Loja de roupas" {
		t.Errorf("campos de texto = %+v", update)
	}
	if len(*update.Websites) != 2 || len(*update.Categories) != 1 {
		t.Errorf("listas = %+v", update)
	}
	if update.Hours.TimeZone != "America/Sao_Paulo" || len(update.Hours.Days) != 2 {
		t.Fatalf("horários = %+v", update.Hours)
	}
	if d := update.Hours.Days[0]; d.DayOfWeek != "mon" || d.Mode != "specific_hours" || d.OpenTime != 540 || d.CloseTime != 1080 {
		t.Errorf("dia 0 = %+v", d)
	}
}

func TestBuildBusinessProfileUpdate_Recusas(t *testing.T) {
	cases := map[string]businessProfileInput{
		"vazio":             {},
		"três sites":        {Websites: strsp("https://a.com", "https://b.com", "https://c.com")},
		"quatro categorias": {Categories: strsp("1", "2", "3", "4")},
		"categoria vazia":   {Categories: strsp()},
		"horário sem fuso":  {Hours: &businessHoursInput{Days: []businessHoursDayInput{{Day: "mon", Mode: "open_24h"}}}},
		"dia inválido":      {Hours: &businessHoursInput{TimeZone: "America/Sao_Paulo", Days: []businessHoursDayInput{{Day: "segunda", Mode: "open_24h"}}}},
		"modo inválido":     {Hours: &businessHoursInput{TimeZone: "America/Sao_Paulo", Days: []businessHoursDayInput{{Day: "mon", Mode: "sempre"}}}},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := buildBusinessProfileUpdate(in); err == nil {
				t.Error("esperava erro")
			}
		})
	}
}

func TestBusinessProfilePayload(t *testing.T) {
	p := &types.BusinessProfile{
		Address:               "Rua A, 1",
		Email:                 "loja@exemplo.com",
		Description:           "Loja",
		Websites:              []string{"https://a.com"},
		CoverPhotoID:          "123",
		Categories:            []types.Category{{ID: "1", Name: "Roupas"}},
		BusinessHoursTimeZone: "America/Sao_Paulo",
		BusinessHours: []types.BusinessHoursConfig{
			{DayOfWeek: "mon", Mode: "specific_hours", OpenTime: "540", CloseTime: "1080"},
			{DayOfWeek: "sun", Mode: "open_24h"},
		},
	}
	got := businessProfilePayload(p)
	if got["Address"] != "Rua A, 1" || got["CoverPhotoID"] != "123" {
		t.Errorf("payload = %v", got)
	}
	cats := got["Categories"].([]map[string]interface{})
	if len(cats) != 1 || cats[0]["ID"] != "1" || cats[0]["Name"] != "Roupas" {
		t.Errorf("categorias = %v", cats)
	}
	hours := got["BusinessHours"].(map[string]interface{})
	if hours["TimeZone"] != "America/Sao_Paulo" {
		t.Errorf("fuso = %v", hours["TimeZone"])
	}
	days := hours["Days"].([]map[string]interface{})
	if len(days) != 2 || days[0]["Open"] != 540 || days[0]["Close"] != 1080 {
		t.Errorf("dias = %v", days)
	}
	if days[1]["Open"] != nil || days[1]["Close"] != nil {
		t.Errorf("dia sem horário deve ter Open e Close nulos: %v", days[1])
	}

	empty := businessProfilePayload(&types.BusinessProfile{})
	if len(empty["Websites"].([]string)) != 0 || len(empty["Categories"].([]map[string]interface{})) != 0 {
		t.Errorf("listas vazias devem ser [], não nulas: %v", empty)
	}
}

func TestCatalogPageParams(t *testing.T) {
	limit, after, err := catalogPageParams("", "")
	if err != nil || limit != 20 || after != "" {
		t.Errorf("padrão = (%d, %q, %v)", limit, after, err)
	}
	limit, after, err = catalogPageParams("100", " abc ")
	if err != nil || limit != 100 || after != "abc" {
		t.Errorf("= (%d, %q, %v)", limit, after, err)
	}
	for _, bad := range []string{"0", "-1", "101", "x"} {
		if _, _, err := catalogPageParams(bad, ""); err == nil {
			t.Errorf("limit %q foi aceito", bad)
		}
	}
}

func TestCatalogProductPayload(t *testing.T) {
	p := types.BusinessProduct{
		ID: "99", RetailerID: "SKU-1", Name: "Camiseta", Description: "Algodão",
		Price: "59900", Currency: "BRL", Availability: "in stock", Hidden: true,
		SalePrice: &types.BusinessSalePrice{Price: "49900"},
		Media: types.BusinessProductMedia{Images: []types.BusinessProductImage{
			{ID: "i1", RequestURL: "https://img/req", OriginalURL: "https://img/orig"},
		}},
	}
	got := catalogProductPayload(p)
	want := map[string]interface{}{
		"ID": "99", "RetailerID": "SKU-1", "Name": "Camiseta", "Description": "Algodão",
		"Price": "59900", "SalePrice": "49900", "Currency": "BRL",
		"ImageURL": "https://img/req", "Availability": "in stock", "Hidden": true,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, esperado %v", k, got[k], v)
		}
	}

	bare := catalogProductPayload(types.BusinessProduct{ID: "1", Name: "X"})
	if bare["SalePrice"] != "" || bare["ImageURL"] != "" {
		t.Errorf("sem preço promocional nem imagem = %v", bare)
	}
	orig := catalogProductPayload(types.BusinessProduct{ID: "1", Name: "X", Media: types.BusinessProductMedia{
		Images: []types.BusinessProductImage{{OriginalURL: "https://img/orig"}},
	}})
	if orig["ImageURL"] != "https://img/orig" {
		t.Errorf("sem request URL usa a original: %v", orig["ImageURL"])
	}
}

func TestCollectionPayload(t *testing.T) {
	got := collectionPayload(types.BusinessCollection{
		ID: "c1", Name: "Verão", Products: []types.BusinessProduct{{ID: "1"}, {ID: "2"}},
	})
	if got["ID"] != "c1" || got["Name"] != "Verão" || got["ProductCount"] != 2 {
		t.Errorf("coleção = %v", got)
	}
}

func TestOrderPayload(t *testing.T) {
	order := &types.OrderDetails{
		ID:    "ord1",
		Price: types.OrderPrice{Subtotal: 100000, Total: 110000, Currency: "BRL"},
		Products: []types.OrderProduct{
			{ID: "p1", Name: "Camiseta", Price: 50000, Quantity: 2, ImageURL: "https://img"},
		},
	}
	order.CreatedAt = time.Unix(1_800_000_000, 0)
	got := orderPayload(order)
	if got["ID"] != "ord1" || got["CreatedAt"] != int64(1_800_000_000) || got["Currency"] != "BRL" ||
		got["Subtotal"] != int64(100000) || got["Total"] != int64(110000) {
		t.Errorf("pedido = %v", got)
	}
	items := got["Items"].([]map[string]interface{})
	if len(items) != 1 || items[0]["ProductID"] != "p1" || items[0]["Quantity"] != 2 || items[0]["Price"] != int64(50000) {
		t.Errorf("itens = %v", items)
	}
}

func TestParseOrderQuery(t *testing.T) {
	if err := parseOrderQuery("123456789", "dG9rZW4="); err != nil {
		t.Errorf("erro inesperado: %v", err)
	}
	for _, c := range [][2]string{{"", "dG9rZW4="}, {"123", ""}, {strings.Repeat("1", 300), "dG9rZW4="}} {
		if err := parseOrderQuery(c[0], c[1]); err == nil {
			t.Errorf("%q/%q foi aceito", c[0], c[1])
		}
	}
}
