package processor

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/orenisabella/span-telemetry-analyzer/backend/storage"
	"github.com/orenisabella/span-telemetry-analyzer/db"
	"github.com/orenisabella/span-telemetry-analyzer/models"
)

type SpanProcessor struct{}

func New() *SpanProcessor { return &SpanProcessor{} }

func (p *SpanProcessor) Process(ctx context.Context, rawSpans []models.RawSpan) error {
	database := storage.DB()

	// total span counter init (idempotent)
	_ = database.Upsert(ctx, "system_metrics", db.Record{"key": "total_spans", "value": 0})

	for _, s := range rawSpans {
		attrs := s.Attributes
		spanType := attrs["ebpf.span.type"]
		source := attrs["ebpf.source"]
		dest := attrs["ebpf.destination"]

		if spanType == "" || source == "" || dest == "" {
			continue
		}

		// 1) Upsert app items (this is why "internet" should appear)
		if err := upsertAppItem(ctx, database, source, inferAppItemType(source, spanType, false)); err != nil {
			return err
		}
		if err := upsertAppItem(ctx, database, dest, inferAppItemType(dest, spanType, true)); err != nil {
			return err
		}

		// 2) Minimal component + connection info for catalog and impact analysis
		comp, compID := buildComponent(spanType, attrs)

		if compID != "" {
			piis := detectPIIs(spanType, attrs)

			// Merge with existing component PIIs (if any)
			existingRec, err := database.Get(ctx, "components", compID)
			if err == nil {
				existingPIIs := anyToPIIs(existingRec["piis"])
				piis = mergePIIs(existingPIIs, piis)
			}

			if err := database.Upsert(ctx, "components", db.Record{
				"id":             compID,
				"app_item":       dest,
				"component_type": string(comp.ComponentType),
				"path":           comp.Path,
				"topic":          comp.Topic,
				"query":          comp.Query,
				"piis":           piiTypesToStrings(piis),
			}); err != nil {
				return fmt.Errorf("upsert component: %w", err)
			}
		}

		// Connection
		connID := stableID("conn", source, dest)
		if err := database.Upsert(ctx, "connections", db.Record{"id": connID, "source": source, "destination": dest}); err != nil {
			return fmt.Errorf("upsert connection: %w", err)
		}
		if compID != "" {
			linkID := stableID("link", connID, compID)
			_ = database.Upsert(ctx, "connection_components", db.Record{"id": linkID, "connection_id": connID, "component_id": compID})
		}

		// Metrics for business impact
		if err := incrementTotalSpans(ctx, database); err != nil {
			return err
		}
		if err := incrementDestStats(ctx, database, dest, source == "internet"); err != nil {
			return err
		}
	}

	return nil
}

func inferAppItemType(name, spanType string, isDest bool) models.AppItemType {
	if name == "internet" {
		return models.AppItemInternet
	}
	if isDest {
		if spanType == "QUERY" {
			return models.AppItemDatabase
		}
		if spanType == "MESSAGE" {
			return models.AppItemQueue
		}
	}
	return models.AppItemService
}

func upsertAppItem(ctx context.Context, database db.Database, name string, t models.AppItemType) error {
	if name == "" {
		return nil
	}
	return database.Upsert(ctx, "app_items", db.Record{"name": name, "type": string(t)})
}

func buildComponent(spanType string, attrs map[string]string) (models.Component, string) {
	dest := attrs["ebpf.destination"]
	switch spanType {
	case "NETWORK":
		path := attrs["ebpf.http.path"]
		if path == "" {
			return models.Component{}, ""
		}
		return models.Component{ComponentType: models.ComponentEndpoint, Path: path}, stableID("endpoint", dest, path)
	case "MESSAGE":
		topic := attrs["ebpf.queue.topic"]
		if topic == "" {
			return models.Component{}, ""
		}
		return models.Component{ComponentType: models.ComponentQueue, Topic: topic}, stableID("queue", dest, topic)
	case "QUERY":
		q := attrs["ebpf.db.query"]
		if q == "" {
			return models.Component{}, ""
		}
		return models.Component{ComponentType: models.ComponentQuery, Query: q}, stableID("query", dest, q)
	default:
		return models.Component{}, ""
	}
}

func stableID(parts ...string) string {
	h := sha1.Sum([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(h[:])
}

func incrementTotalSpans(ctx context.Context, database db.Database) error {
	rec, err := database.Get(ctx, "system_metrics", "total_spans")
	cur := 0
	if err == nil {
		if v, ok := rec["value"].(int); ok {
			cur = v
		}
	}
	cur++
	return database.Upsert(ctx, "system_metrics", db.Record{"key": "total_spans", "value": cur})
}

func incrementDestStats(ctx context.Context, database db.Database, dest string, fromInternet bool) error {
	rec, err := database.Get(ctx, "span_stats", dest)
	incoming := 0
	exposed := false
	if err == nil {
		if v, ok := rec["incoming_spans"].(int); ok {
			incoming = v
		}
		if v, ok := rec["internet_exposed"].(bool); ok {
			exposed = v
		}
	}
	incoming++
	exposed = exposed || fromInternet
	return database.Upsert(ctx, "span_stats", db.Record{
		"app_item":         dest,
		"incoming_spans":   incoming,
		"internet_exposed": exposed,
	})
}

var (
	emailRe       = regexp.MustCompile(`(?i)[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}`)
	phoneRe       = regexp.MustCompile(`\+?\d[\d\-\s]{7,}\d`)
	ccRe          = regexp.MustCompile(`(?:\d[\s\-]?){13,19}`)
	passwordKeyRe = regexp.MustCompile(`(?i)"password"\s*:`)
	tokenKeyRe    = regexp.MustCompile(`(?i)"(token|access_token|refresh_token|auth_token|authorization|jwt)"\s*:`)
)

func detectPIIs(spanType string, attrs map[string]string) []models.PIIType {
	var blobs []string
	switch spanType {
	case "NETWORK":
		blobs = append(blobs, attrs["ebpf.http.req_body"], attrs["ebpf.http.resp_body"])
	case "MESSAGE":
		blobs = append(blobs, attrs["ebpf.queue.payload"])
	case "QUERY":
		blobs = append(blobs, attrs["ebpf.db.query.values"], attrs["ebpf.db.query"])
	}

	all := strings.Join(blobs, "\n")
	set := map[models.PIIType]struct{}{}

	if emailRe.FindStringIndex(all) != nil {
		set[models.PIIEmail] = struct{}{}
	}
	if phoneRe.FindStringIndex(all) != nil {
		set[models.PIIPhone] = struct{}{}
	}
	if looksLikeCreditCard(all) {
		set[models.PIICreditCard] = struct{}{}
	}

	// Secrets / sensitive fields (key-based to avoid false positives)
	if passwordKeyRe.FindStringIndex(all) != nil {
		set[models.PIIPassword] = struct{}{}
	}
	if tokenKeyRe.FindStringIndex(all) != nil {
		set[models.PIIAuthToken] = struct{}{}
	}

	// stable order for tests
	order := []models.PIIType{
		models.PIICreditCard,
		models.PIIEmail,
		models.PIIPhone,
		models.PIIPassword,
		models.PIIAuthToken,
	}

	out := make([]models.PIIType, 0, len(set))
	for _, t := range order {
		if _, ok := set[t]; ok {
			out = append(out, t)
		}
	}
	return out
}

func looksLikeCreditCard(s string) bool {
	// Find candidates like 4532 0151 1283 0366 and verify with Luhn.
	matches := ccRe.FindAllString(s, -1)
	for _, m := range matches {
		m = strings.ReplaceAll(m, " ", "")
		m = strings.ReplaceAll(m, "-", "")
		if len(m) >= 13 && len(m) <= 19 && luhnValid(m) {
			return true
		}
	}
	return false
}

func luhnValid(number string) bool {
	sum := 0
	alt := false
	for i := len(number) - 1; i >= 0; i-- {
		d := int(number[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func mergePIIs(existing, incoming []models.PIIType) []models.PIIType {
	set := map[models.PIIType]struct{}{}
	for _, p := range existing {
		set[p] = struct{}{}
	}
	for _, p := range incoming {
		set[p] = struct{}{}
	}

	order := []models.PIIType{
		models.PIICreditCard,
		models.PIIEmail,
		models.PIIPhone,
		models.PIIPassword,
		models.PIIAuthToken,
	}

	out := make([]models.PIIType, 0, len(set))
	for _, t := range order {
		if _, ok := set[t]; ok {
			out = append(out, t)
		}
	}
	return out
}

func piiTypesToStrings(p []models.PIIType) []string {
	out := make([]string, 0, len(p))
	for _, x := range p {
		out = append(out, string(x))
	}
	return out
}

func anyToPIIs(v any) []models.PIIType {
	if v == nil {
		return nil
	}
	switch t := v.(type) {
	case []string:
		out := make([]models.PIIType, 0, len(t))
		for _, s := range t {
			out = append(out, models.PIIType(s))
		}
		return out
	case []any:
		out := make([]models.PIIType, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, models.PIIType(s))
			}
		}
		return out
	case string:
		var arr []string
		if json.Unmarshal([]byte(t), &arr) == nil {
			out := make([]models.PIIType, 0, len(arr))
			for _, s := range arr {
				out = append(out, models.PIIType(s))
			}
			return out
		}
	}
	return nil
}
