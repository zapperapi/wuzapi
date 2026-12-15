package main

// List of supported event types
var supportedEventTypes = []string{
	// Messages and Communication
	"Message",
	"UndecryptableMessage",
	"Receipt",
	"MediaRetry",
	"ReadReceipt",

	// Groups and Contacts
	"GroupInfo",
	"JoinedGroup",
	"Picture",
	"BlocklistChange",
	"Blocklist",

	// Connection and Session
	"Connected",
	"Disconnected",
	"ConnectFailure",
	"ConnectFailureRetrying",
	"KeepAliveRestored",
	"KeepAliveTimeout",
	"QRTimeout",
	"LoggedOut",
	"ClientOutdated",
	"TemporaryBan",
	"StreamError",
	"StreamReplaced",
	"PairSuccess",
	"PairError",
	"QR",
	"QRScannedWithoutMultidevice",

	// Privacy and Settings
	"PrivacySettings",
	"PushNameSetting",
	"UserAbout",

	// Synchronization and State
	"AppState",
	"AppStateSyncComplete",
	"HistorySync",
	"OfflineSyncCompleted",
	"OfflineSyncPreview",

	// Calls
	"CallOffer",
	"CallAccept",
	"CallTerminate",
	"CallOfferNotice",
	"CallRelayLatency",

	// Calls conducted by this server (feature 020). Distinct from the stanza types
	// above, which stay exactly as they were: those describe calls we merely observe,
	// these describe calls we place, answer and end ourselves.
	"CallStateChanged",
	"CallRecordingReady",
	"CallRecordingFailed",
	"CallSessionsReset",

	// Presence and Activity
	"Presence",
	"ChatPresence",

	// Identity
	"IdentityChange",

	// Erros
	"CATRefreshError",

	// App-state actions made in another device (the official client's own labels,
	// quick replies, pins, stars and read marks) and the push name
	"QuickReply",
	"Star",
	"Pin",
	"MarkChatAsRead",
	"LabelEdit",
	"LabelAssociationChat",
	"PushName",

	// Newsletter (WhatsApp Channels)
	"NewsletterJoin",
	"NewsletterLeave",
	"NewsletterMuteChange",
	"NewsletterLiveUpdate",

	// Facebook/Meta Bridge
	"FBMessage",

	// Special - receives all events
	"All",
}

// Map for quick validation
var eventTypeMap map[string]bool

func init() {
	eventTypeMap = make(map[string]bool)
	for _, eventType := range supportedEventTypes {
		eventTypeMap[eventType] = true
	}
}

// Auxiliary function to validate event type
func isValidEventType(eventType string) bool {
	return eventTypeMap[eventType]
}

// nativeFlowMessageVersion é o messageVersion do NativeFlowMessage. O WhatsApp só exibe a
// mensagem interativa se o campo existir e for no máximo 1 (isSupportedInteractiveMessageVersion,
// no WhatsApp Web); sem ele, o cliente mostra o aviso de recurso só do celular.
const nativeFlowMessageVersion = 1
