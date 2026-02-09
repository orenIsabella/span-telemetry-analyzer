package models

import "time"

type RawSpan struct {
	Id         string            `json:"id"`
	Kind       string            `json:"kind"`
	Name       string            `json:"name"`
	StartAt    time.Time         `json:"start_at"`
	EndAt      time.Time         `json:"end_at"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

type RawSpansFile struct {
	Spans []RawSpan `json:"spans"`
}

//
// ---------- APP CATALOG MODELS ----------
//

type AppItemType string

const (
	AppItemService  AppItemType = "SERVICE"
	AppItemDatabase AppItemType = "DATABASE"
	AppItemQueue    AppItemType = "QUEUE"
	AppItemInternet AppItemType = "INTERNET"
)

type ComponentType string

const (
	ComponentEndpoint ComponentType = "ENDPOINT"
	ComponentQueue    ComponentType = "QUEUE"
	ComponentQuery    ComponentType = "QUERY"
)

//
// ---------- PII MODELS ----------
//

type PIIType string

const (
	PIIEmail      PIIType = "EMAIL"
	PIIPhone      PIIType = "PHONE"
	PIICreditCard PIIType = "CREDIT_CARD"
	PIIPassword   PIIType = "PASSWORD"
	PIIAuthToken  PIIType = "AUTH_TOKEN"
)

//
// ---------- COMPONENTS ----------
//

type Component struct {
	ComponentType ComponentType `json:"component_type"`
	Path          string        `json:"path,omitempty"`
	Topic         string        `json:"topic,omitempty"`
	Query         string        `json:"query,omitempty"`
	PIIs          []PIIType     `json:"piis,omitempty"`
}

//
// ---------- APP ITEM ----------
//

type AppItem struct {
	Name       string      `json:"name"`
	Type       AppItemType `json:"type"`
	Components []Component `json:"components"`
}

//
// ---------- CATALOG RESPONSE ----------
//

type CatalogResponse struct {
	AppItems map[string]AppItem `json:"app_items"`
}

//
// ---------- CONNECTIONS ----------
//

type Connection struct {
	Source      string      `json:"source"`
	Destination string      `json:"destination"`
	Components  []Component `json:"components"`
}

type ConnectionsResponse struct {
	Connections []Connection `json:"connections"`
}

//
// ---------- BUSINESS IMPACT ----------
//

type BusinessImpactBreakdown struct {
	PIIScore      int     `json:"pii_score"`
	TrafficScore  float64 `json:"traffic_score"`
	ExposureScore int     `json:"exposure_score"`
}

type BusinessImpactItem struct {
	Name      string                  `json:"name"`
	Score     float64                 `json:"score"`
	Breakdown BusinessImpactBreakdown `json:"breakdown"`
	RiskLevel string                  `json:"risk_level"`
}

type BusinessImpactResponse struct {
	BusinessImpact map[string]BusinessImpactItem `json:"business_impact"`
}
