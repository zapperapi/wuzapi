package main

import (
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/justinas/alice"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/hlog"
)

type Middleware = alice.Constructor

func (s *server) routes() {

	ex, err := os.Executable()
	if err != nil {
		panic(err)
	}
	exPath := filepath.Dir(ex)

	var routerLog zerolog.Logger
	logOutput := os.Stdout
	if s.mode == Stdio {
		logOutput = os.Stderr
	}
	if *logType == "json" {
		routerLog = zerolog.New(logOutput).
			Level(zerolog.ErrorLevel).
			With().
			Timestamp().
			Str("role", filepath.Base(os.Args[0])).
			Str("host", *address).
			Logger()
	} else {
		output := zerolog.ConsoleWriter{
			Out:        logOutput,
			TimeFormat: time.RFC3339,
			NoColor:    !*colorOutput,
		}
		routerLog = zerolog.New(output).
			Level(zerolog.ErrorLevel).
			With().
			Timestamp().
			Str("role", filepath.Base(os.Args[0])).
			Str("host", *address).
			Logger()
	}

	s.router.Handle("/health", s.GetHealth()).Methods("GET")

	adminRoutes := s.router.PathPrefix("/admin").Subrouter()
	adminRoutes.Use(s.authadmin)
	adminRoutes.Handle("/users", s.ListUsers()).Methods("GET")
	adminRoutes.Handle("/users/{id}", s.ListUsers()).Methods("GET")
	adminRoutes.Handle("/users", s.AddUser()).Methods("POST")
	adminRoutes.Handle("/users/{id}", s.EditUser()).Methods("PUT")
	adminRoutes.Handle("/users/{id}", s.DeleteUser()).Methods("DELETE")
	adminRoutes.Handle("/users/{id}/full", s.DeleteUserComplete()).Methods("DELETE")
	// Storage próprio do integrador (feature 028, US2): segundo slot de S3 por usuário.
	adminRoutes.Handle("/users/{id}/custom-s3", s.SetCustomS3()).Methods("PUT")
	adminRoutes.Handle("/users/{id}/custom-s3", s.DeleteCustomS3()).Methods("DELETE")
	// Ligação da Cloud API pelo softphone (feature 028, US6): o manager fala com a Meta, e
	// este servidor cria e mantém a perna de mídia.
	adminRoutes.Handle("/cloud-calls/incoming", s.CloudCallIncoming()).Methods("POST")
	adminRoutes.Handle("/cloud-calls/offer", s.CloudCallOffer()).Methods("POST")
	adminRoutes.Handle("/cloud-calls/{callId}/cleared", s.CloudCallCleared()).Methods("POST")
	adminRoutes.Handle("/cloud-calls/{legId}/remote-answer", s.CloudCallRemoteAnswer()).Methods("POST")
	adminRoutes.Handle("/cloud-calls/{callId}/accept", s.CloudCallAccept()).Methods("POST")
	adminRoutes.Handle("/cloud-calls/{callId}/established", s.CloudCallEstablished()).Methods("POST")
	adminRoutes.Handle("/cloud-calls/{callId}/end", s.CloudCallEnd()).Methods("POST")

	c := alice.New()
	c = c.Append(s.authalice)
	c = c.Append(hlog.NewHandler(routerLog))

	c = c.Append(hlog.AccessHandler(func(r *http.Request, status, size int, duration time.Duration) {
		hlog.FromRequest(r).Info().
			Str("method", r.Method).
			Stringer("url", r.URL).
			Int("status", status).
			Int("size", size).
			Dur("duration", duration).
			Str("userid", r.Context().Value("userinfo").(Values).Get("Id")).
			Msg("Got API Request")
	}))

	c = c.Append(hlog.RemoteAddrHandler("ip"))
	c = c.Append(hlog.UserAgentHandler("user_agent"))
	c = c.Append(hlog.RefererHandler("referer"))
	c = c.Append(hlog.RequestIDHandler("req_id", "Request-Id"))

	s.router.Handle("/session/connect", c.Then(s.Connect())).Methods("POST")
	s.router.Handle("/session/disconnect", c.Then(s.Disconnect())).Methods("POST")
	s.router.Handle("/session/logout", c.Then(s.Logout())).Methods("POST")
	s.router.Handle("/session/status", c.Then(s.GetStatus())).Methods("GET")
	s.router.Handle("/session/qr", c.Then(s.GetQR())).Methods("GET")
	s.router.Handle("/session/pairphone", c.Then(s.PairPhone())).Methods("POST")
	s.router.Handle("/session/import", c.Then(s.ImportSession())).Methods("POST")
	s.router.Handle("/session/history", c.Then(s.RequestHistorySync())).Methods("GET")

	s.router.Handle("/webhook", c.Then(s.SetWebhook())).Methods("POST")
	s.router.Handle("/webhook", c.Then(s.GetWebhook())).Methods("GET")
	s.router.Handle("/webhook", c.Then(s.DeleteWebhook())).Methods("DELETE")
	s.router.Handle("/webhook", c.Then(s.UpdateWebhook())).Methods("PUT")

	s.router.Handle("/session/proxy", c.Then(s.SetProxy())).Methods("POST")
	s.router.Handle("/session/history", c.Then(s.SetHistory())).Methods("POST")

	s.router.Handle("/session/s3/config", c.Then(s.ConfigureS3())).Methods("POST")
	s.router.Handle("/session/s3/config", c.Then(s.GetS3Config())).Methods("GET")
	s.router.Handle("/session/s3/config", c.Then(s.DeleteS3Config())).Methods("DELETE")
	s.router.Handle("/session/s3/test", c.Then(s.TestS3Connection())).Methods("POST")

	s.router.Handle("/session/hmac/config", c.Then(s.ConfigureHmac())).Methods("POST")
	s.router.Handle("/session/hmac/config", c.Then(s.GetHmacConfig())).Methods("GET")
	s.router.Handle("/session/hmac/config", c.Then(s.DeleteHmacConfig())).Methods("DELETE")

	s.router.Handle("/chat/send/text", c.Then(s.SendMessage())).Methods("POST")
	s.router.Handle("/chat/delete", c.Then(s.DeleteMessage())).Methods("POST")
	s.router.Handle("/chat/send/image", c.Then(s.SendImage())).Methods("POST")
	s.router.Handle("/chat/send/album", c.Then(s.SendAlbum())).Methods("POST")
	s.router.Handle("/chat/send/contacts", c.Then(s.SendContacts())).Methods("POST")
	s.router.Handle("/chat/send/group-invite", c.Then(s.SendGroupInvite())).Methods("POST")
	s.router.Handle("/chat/send/request-phone", c.Then(s.SendRequestPhone())).Methods("POST")
	s.router.Handle("/chat/send/share-phone", c.Then(s.SendSharePhone())).Methods("POST")
	s.router.Handle("/chat/send/sticker-pack", c.Then(s.SendStickerPack())).Methods("POST")
	s.router.Handle("/chat/send/live-location", c.Then(s.SendLiveLocation())).Methods("POST")
	s.router.Handle("/chat/send/live-location/stop", c.Then(s.StopLiveLocation())).Methods("POST")
	s.router.Handle("/chat/send/audio", c.Then(s.SendAudio())).Methods("POST")
	s.router.Handle("/chat/send/document", c.Then(s.SendDocument())).Methods("POST")
	//	s.router.Handle("/chat/send/template", c.Then(s.SendTemplate())).Methods("POST")
	s.router.Handle("/chat/send/video", c.Then(s.SendVideo())).Methods("POST")
	s.router.Handle("/chat/send/sticker", c.Then(s.SendSticker())).Methods("POST")
	s.router.Handle("/chat/send/location", c.Then(s.SendLocation())).Methods("POST")
	s.router.Handle("/chat/send/contact", c.Then(s.SendContact())).Methods("POST")
	s.router.Handle("/chat/react", c.Then(s.React())).Methods("POST")
	s.router.Handle("/chat/send/buttons", c.Then(s.SendButtons())).Methods("POST")
	s.router.Handle("/chat/send/list", c.Then(s.SendList())).Methods("POST")
	s.router.Handle("/chat/send/pix", c.Then(s.SendPix())).Methods("POST")
	s.router.Handle("/chat/send/poll", c.Then(s.SendPoll())).Methods("POST")
	s.router.Handle("/chat/send/poll/vote", c.Then(s.SendPollVote())).Methods("POST")
	s.router.Handle("/chat/send/poll/result", c.Then(s.SendPollResult())).Methods("POST")
	s.router.Handle("/chat/send/event", c.Then(s.SendEvent())).Methods("POST")
	s.router.Handle("/chat/send/edit", c.Then(s.SendEditMessage())).Methods("POST")
	s.router.Handle("/chat/history", c.Then(s.GetHistory())).Methods("GET")
	s.router.Handle("/chat/request-unavailable-message", c.Then(s.RequestUnavailableMessage())).Methods("POST")
	s.router.Handle("/chat/message/pin", c.Then(s.PinMessage())).Methods("POST")
	s.router.Handle("/chat/message/keep", c.Then(s.KeepMessage())).Methods("POST")
	s.router.Handle("/chat/message/star", c.Then(s.StarMessage())).Methods("POST")
	s.router.Handle("/chat/read", c.Then(s.MarkChatAsRead())).Methods("POST")
	s.router.Handle("/chat/archive", c.Then(s.ArchiveChat())).Methods("POST")
	s.router.Handle("/chat/mute", c.Then(s.MuteChat())).Methods("POST")
	s.router.Handle("/chat/pin", c.Then(s.PinChat())).Methods("POST")
	s.router.Handle("/chat/delete-all", c.Then(s.DeleteChat())).Methods("POST")

	s.router.Handle("/status/set/text", c.Then(s.SetStatusMessage())).Methods("POST")

	s.router.Handle("/call/reject", c.Then(s.RejectCall())).Methods("POST")
	s.router.Handle("/call/start", c.Then(s.StartCall())).Methods("POST")
	s.router.Handle("/call/answer", c.Then(s.AnswerCall())).Methods("POST")
	s.router.Handle("/call/hangup", c.Then(s.HangupCall())).Methods("POST")
	s.router.Handle("/call/audio", c.Then(s.PlayCallAudio())).Methods("POST")
	// Fora da cadeia de autenticação por token: quem busca é o media-processor,
	// com um GET simples. O caminho é a credencial (ver recordingStore).
	s.router.Handle("/call/recording/{token}", s.ServeRecordingTrack()).Methods("GET")

	// Sessão de tempo real do softphone (feature 021).
	//
	// Também fora da cadeia `authalice`, e por uma razão de segurança, não de conveniência:
	// o socket é autenticado pela credencial de curta duração do atendente, que **não** pode
	// alcançar mensagens, contatos ou qualquer outro recurso da instância (FR-061). Passá-lo
	// pelo `authalice` exigiria o token da instância — a chave que a feature inteira existe
	// para manter fora do navegador.
	//
	// Precisa vir antes do servidor de arquivos estáticos lá embaixo: o mux casa na ordem de
	// registro, e o `PathPrefix("/")` engoliria qualquer rota declarada depois dele.
	s.router.Handle("/softphone", s.SoftphoneWS()).Methods("GET")

	s.router.Handle("/user/presence", c.Then(s.SendPresence())).Methods("POST")
	s.router.Handle("/user/resolve-username", c.Then(s.ResolveUsername())).Methods("POST")
	s.router.Handle("/user/pushname", c.Then(s.SetPushName())).Methods("POST")
	s.router.Handle("/user/contact-qr", c.Then(s.GetContactQR())).Methods("GET")
	s.router.Handle("/user/status-privacy", c.Then(s.GetStatusPrivacy())).Methods("GET")
	s.router.Handle("/user/default-disappearing", c.Then(s.GetDefaultDisappearing())).Methods("GET")
	s.router.Handle("/user/default-disappearing", c.Then(s.SetDefaultDisappearing())).Methods("POST")
	s.router.Handle("/user/presence/subscribe", c.Then(s.SubscribePresence())).Methods("POST")
	s.router.Handle("/user/info", c.Then(s.GetUser())).Methods("POST")
	s.router.Handle("/user/check", c.Then(s.CheckUser())).Methods("POST")
	s.router.Handle("/user/avatar", c.Then(s.GetAvatar())).Methods("POST")
	s.router.Handle("/user/contacts", c.Then(s.GetContacts())).Methods("GET")
	s.router.Handle("/user/parse-lid", c.Then(s.ParseLID())).Methods("POST")
	s.router.Handle("/user/block", c.Then(s.BlockUser())).Methods("POST")
	s.router.Handle("/user/unblock", c.Then(s.UnblockUser())).Methods("POST")
	s.router.Handle("/user/blocklist", c.Then(s.GetBlocklist())).Methods("GET")
	s.router.Handle("/user/lid/{jid}", c.Then(s.GetUserLID())).Methods("GET")
	s.router.Handle("/user/privacy", c.Then(s.GetPrivacySettings())).Methods("GET")
	s.router.Handle("/user/privacy", c.Then(s.SetPrivacySetting())).Methods("POST")

	s.router.Handle("/chat/presence", c.Then(s.ChatPresence())).Methods("POST")
	s.router.Handle("/chat/markread", c.Then(s.MarkRead())).Methods("POST")
	s.router.Handle("/chat/downloadimage", c.Then(s.DownloadImage())).Methods("POST")
	s.router.Handle("/chat/downloadvideo", c.Then(s.DownloadVideo())).Methods("POST")
	s.router.Handle("/chat/downloadaudio", c.Then(s.DownloadAudio())).Methods("POST")
	s.router.Handle("/chat/downloaddocument", c.Then(s.DownloadDocument())).Methods("POST")
	s.router.Handle("/chat/downloadsticker", c.Then(s.DownloadSticker())).Methods("POST")

	s.router.Handle("/files/image", c.Then(s.UploadImageFile())).Methods("POST")
	s.router.Handle("/files/video", c.Then(s.UploadVideoFile())).Methods("POST")

	s.router.Handle("/group/create", c.Then(s.CreateGroup())).Methods("POST")
	s.router.Handle("/group/list", c.Then(s.ListGroups())).Methods("GET")
	s.router.Handle("/group/info", c.Then(s.GetGroupInfo())).Methods("GET")
	s.router.Handle("/group/invitelink", c.Then(s.GetGroupInviteLink())).Methods("GET")
	s.router.Handle("/group/photo", c.Then(s.SetGroupPhoto())).Methods("POST")
	s.router.Handle("/group/photo/remove", c.Then(s.RemoveGroupPhoto())).Methods("POST")
	s.router.Handle("/group/leave", c.Then(s.GroupLeave())).Methods("POST")
	s.router.Handle("/group/name", c.Then(s.SetGroupName())).Methods("POST")
	s.router.Handle("/group/topic", c.Then(s.SetGroupTopic())).Methods("POST")
	s.router.Handle("/group/announce", c.Then(s.SetGroupAnnounce())).Methods("POST")
	s.router.Handle("/group/locked", c.Then(s.SetGroupLocked())).Methods("POST")
	s.router.Handle("/group/ephemeral", c.Then(s.SetDisappearingTimer())).Methods("POST")
	s.router.Handle("/group/join", c.Then(s.GroupJoin())).Methods("POST")
	s.router.Handle("/group/inviteinfo", c.Then(s.GetGroupInviteInfo())).Methods("POST")
	s.router.Handle("/group/updateparticipants", c.Then(s.UpdateGroupParticipants())).Methods("POST")
	s.router.Handle("/group/requestparticipants", c.Then(s.GetGroupRequestParticipants())).Methods("GET")
	s.router.Handle("/group/updaterequestparticipants", c.Then(s.UpdateGroupRequestParticipants())).Methods("POST")
	s.router.Handle("/group/joinapprovalmode", c.Then(s.SetGroupJoinApprovalMode())).Methods("POST")
	s.router.Handle("/group/memberaddmode", c.Then(s.SetGroupMemberAddMode())).Methods("POST")
	s.router.Handle("/group/accept-invite", c.Then(s.GroupAcceptInvite())).Methods("POST")
	s.router.Handle("/group/member-label", c.Then(s.SetGroupMemberLabel())).Methods("POST")

	s.router.Handle("/community/create", c.Then(s.CreateCommunity())).Methods("POST")
	s.router.Handle("/community/group/create", c.Then(s.CreateCommunityGroup())).Methods("POST")
	s.router.Handle("/community/link", c.Then(s.LinkCommunityGroup())).Methods("POST")
	s.router.Handle("/community/unlink", c.Then(s.UnlinkCommunityGroup())).Methods("POST")
	s.router.Handle("/community/groups", c.Then(s.GetCommunityGroups())).Methods("GET")
	s.router.Handle("/community/participants", c.Then(s.GetCommunityParticipants())).Methods("GET")

	s.router.Handle("/newsletter/list", c.Then(s.ListNewsletter())).Methods("GET")
	s.router.Handle("/newsletter/create", c.Then(s.CreateNewsletter())).Methods("POST")
	s.router.Handle("/newsletter/info", c.Then(s.GetNewsletterInfo())).Methods("GET")
	s.router.Handle("/newsletter/update", c.Then(s.UpdateNewsletter())).Methods("POST")
	s.router.Handle("/newsletter/follow", c.Then(s.FollowNewsletter())).Methods("POST")
	s.router.Handle("/newsletter/unfollow", c.Then(s.UnfollowNewsletter())).Methods("POST")
	s.router.Handle("/newsletter/mute", c.Then(s.MuteNewsletter())).Methods("POST")
	s.router.Handle("/newsletter/delete", c.Then(s.DeleteNewsletter())).Methods("POST")
	s.router.Handle("/newsletter/followers", c.Then(s.GetNewsletterFollowers())).Methods("GET")
	s.router.Handle("/newsletter/admins", c.Then(s.GetNewsletterAdmins())).Methods("GET")
	s.router.Handle("/newsletter/admin/invite", c.Then(s.InviteNewsletterAdmin())).Methods("POST")
	s.router.Handle("/newsletter/admin/revoke", c.Then(s.RevokeNewsletterAdminInvite())).Methods("POST")
	s.router.Handle("/newsletter/admin/accept", c.Then(s.AcceptNewsletterAdminInvite())).Methods("POST")
	s.router.Handle("/newsletter/admin/demote", c.Then(s.DemoteNewsletterAdmin())).Methods("POST")
	s.router.Handle("/newsletter/owner", c.Then(s.ChangeNewsletterOwner())).Methods("POST")
	s.router.Handle("/newsletter/pin", c.Then(s.PinNewsletterMessages())).Methods("POST")
	s.router.Handle("/newsletter/insights", c.Then(s.GetNewsletterInsights())).Methods("POST")
	s.router.Handle("/newsletter/poll", c.Then(s.SendNewsletterPoll())).Methods("POST")
	s.router.Handle("/newsletter/question", c.Then(s.SendNewsletterQuestion())).Methods("POST")
	s.router.Handle("/label/edit", c.Then(s.EditLabel())).Methods("POST")
	s.router.Handle("/business/profile", c.Then(s.GetBusinessProfile())).Methods("GET")
	s.router.Handle("/business/profile", c.Then(s.UpdateBusinessProfile())).Methods("POST")
	s.router.Handle("/business/cover-photo", c.Then(s.SetBusinessCoverPhoto())).Methods("POST")
	s.router.Handle("/business/cover-photo", c.Then(s.DeleteBusinessCoverPhoto())).Methods("DELETE")
	s.router.Handle("/business/catalog/products", c.Then(s.GetCatalogProducts())).Methods("GET")
	s.router.Handle("/business/catalog/collections", c.Then(s.GetCatalogCollections())).Methods("GET")
	s.router.Handle("/business/order", c.Then(s.GetBusinessOrder())).Methods("GET")
	s.router.Handle("/chat/send/product", c.Then(s.SendProductMessage())).Methods("POST")
	s.router.Handle("/chat/send/product-list", c.Then(s.SendProductListMessage())).Methods("POST")
	s.router.Handle("/label/chat", c.Then(s.LabelChat())).Methods("POST")
	s.router.Handle("/quick-reply", c.Then(s.EditQuickReply())).Methods("POST")
	s.router.Handle("/newsletter/messages", c.Then(s.GetNewsletterMessages())).Methods("GET")
	s.router.Handle("/newsletter/viewed", c.Then(s.NewsletterViewed())).Methods("POST")
	s.router.Handle("/newsletter/live-updates", c.Then(s.NewsletterLiveUpdates())).Methods("POST")

	s.router.PathPrefix("/").Handler(http.FileServer(http.Dir(exPath + "/static/")))
}
