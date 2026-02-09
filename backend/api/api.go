package api

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/orenisabella/span-telemetry-analyzer/backend/storage"
	"github.com/orenisabella/span-telemetry-analyzer/models"
)

type APIBackend struct{}

func New() *APIBackend {
	return &APIBackend{}
}

func (a *APIBackend) GetCatalog(ctx context.Context) (models.CatalogResponse, error) {
	database := storage.DB()

	appRows, err := database.All(ctx, "app_items")
	if err != nil {
		return models.CatalogResponse{}, fmt.Errorf("all app_items: %w", err)
	}
	compRows, err := database.All(ctx, "components")
	if err != nil {
		return models.CatalogResponse{}, fmt.Errorf("all components: %w", err)
	}

	componentsByApp := map[string][]models.Component{}
	for _, r := range compRows {
		appName, _ := r["app_item"].(string)
		ct, _ := r["component_type"].(string)

		c := models.Component{ComponentType: models.ComponentType(ct)}
		if v, ok := r["path"].(string); ok && v != "" {
			c.Path = v
		}
		if v, ok := r["topic"].(string); ok && v != "" {
			c.Topic = v
		}
		if v, ok := r["query"].(string); ok && v != "" {
			c.Query = v
		}
		c.PIIs = anyToPIIs(r["piis"])

		componentsByApp[appName] = append(componentsByApp[appName], c)
	}

	out := models.CatalogResponse{AppItems: map[string]models.AppItem{}}
	for _, r := range appRows {
		name, _ := r["name"].(string)
		typ, _ := r["type"].(string)

		item := models.AppItem{
			Name:       name,
			Type:       models.AppItemType(typ),
			Components: componentsByApp[name],
		}
		sortComponents(item.Components)
		out.AppItems[name] = item
	}

	return out, nil
}

func (a *APIBackend) GetConnections(ctx context.Context) ([]models.Connection, error) {
	database := storage.DB()

	connRows, err := database.All(ctx, "connections")
	if err != nil {
		return nil, fmt.Errorf("all connections: %w", err)
	}
	linkRows, err := database.All(ctx, "connection_components")
	if err != nil {
		return nil, fmt.Errorf("all connection_components: %w", err)
	}
	compRows, err := database.All(ctx, "components")
	if err != nil {
		return nil, fmt.Errorf("all components: %w", err)
	}

	// component_id -> Component
	compByID := map[string]models.Component{}
	for _, r := range compRows {
		id, _ := r["id"].(string)
		ct, _ := r["component_type"].(string)

		c := models.Component{ComponentType: models.ComponentType(ct)}
		if v, ok := r["path"].(string); ok && v != "" {
			c.Path = v
		}
		if v, ok := r["topic"].(string); ok && v != "" {
			c.Topic = v
		}
		if v, ok := r["query"].(string); ok && v != "" {
			c.Query = v
		}
		c.PIIs = anyToPIIs(r["piis"])

		compByID[id] = c
	}

	// connection_id -> []component_id
	compIDsByConn := map[string][]string{}
	for _, r := range linkRows {
		connID, _ := r["connection_id"].(string)
		compID, _ := r["component_id"].(string)
		if connID == "" || compID == "" {
			continue
		}
		compIDsByConn[connID] = append(compIDsByConn[connID], compID)
	}

	var out []models.Connection
	for _, r := range connRows {
		connID, _ := r["id"].(string)
		src, _ := r["source"].(string)
		dst, _ := r["destination"].(string)

		seen := map[string]struct{}{}
		var comps []models.Component
		for _, cid := range compIDsByConn[connID] {
			if _, ok := seen[cid]; ok {
				continue
			}
			seen[cid] = struct{}{}
			if c, ok := compByID[cid]; ok {
				// For connections output, PIIs aren’t required by the spec,
				// but including them is harmless. Keep them.
				comps = append(comps, c)
			}
		}

		sortComponents(comps)

		out = append(out, models.Connection{
			Source:      src,
			Destination: dst,
			Components:  comps,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].Destination < out[j].Destination
	})

	return out, nil
}

func (a *APIBackend) GetBusinessImpact(ctx context.Context) (models.BusinessImpactResponse, error) {
	database := storage.DB()

	total := 0
	totalRec, err := database.Get(ctx, "system_metrics", "total_spans")
	if err == nil {
		if v, ok := totalRec["value"].(int); ok {
			total = v
		}
	}

	appRows, err := database.All(ctx, "app_items")
	if err != nil {
		return models.BusinessImpactResponse{}, fmt.Errorf("all app_items: %w", err)
	}
	compRows, err := database.All(ctx, "components")
	if err != nil {
		return models.BusinessImpactResponse{}, fmt.Errorf("all components: %w", err)
	}
	statRows, err := database.All(ctx, "span_stats")
	if err != nil {
		return models.BusinessImpactResponse{}, fmt.Errorf("all span_stats: %w", err)
	}

	// app_item -> components
	compsByApp := map[string][]models.Component{}
	for _, r := range compRows {
		appName, _ := r["app_item"].(string)
		ct, _ := r["component_type"].(string)

		c := models.Component{ComponentType: models.ComponentType(ct)}
		c.PIIs = anyToPIIs(r["piis"])
		compsByApp[appName] = append(compsByApp[appName], c)
	}

	// app_item -> stats
	type stats struct {
		incoming int
		exposed  bool
	}
	statsByApp := map[string]stats{}
	for _, r := range statRows {
		appName, _ := r["app_item"].(string)
		incoming, _ := r["incoming_spans"].(int)
		exposed, _ := r["internet_exposed"].(bool)
		statsByApp[appName] = stats{incoming: incoming, exposed: exposed}
	}

	out := models.BusinessImpactResponse{BusinessImpact: map[string]models.BusinessImpactItem{}}

	for _, r := range appRows {
		name, _ := r["name"].(string)

		// Unique PIIs across components
		piiSet := map[models.PIIType]struct{}{}
		for _, c := range compsByApp[name] {
			for _, p := range c.PIIs {
				piiSet[p] = struct{}{}
			}
		}
		piiScore := len(piiSet) * 15
		if piiScore > 100 {
			piiScore = 100
		}

		st := statsByApp[name]
		var trafficScore float64
		if total > 0 {
			trafficScore = (float64(st.incoming) / float64(total)) * 100.0
		}

		exposureScore := 0
		if st.exposed {
			exposureScore = 100
		}

		score := (float64(piiScore) * 0.4) + (trafficScore * 0.3) + (float64(exposureScore) * 0.3)
		risk := riskLevel(score)

		out.BusinessImpact[name] = models.BusinessImpactItem{
			Name:  name,
			Score: round1(score),
			Breakdown: models.BusinessImpactBreakdown{
				PIIScore:      piiScore,
				TrafficScore:  round1(trafficScore),
				ExposureScore: exposureScore,
			},
			RiskLevel: risk,
		}
	}

	return out, nil
}

func anyToPIIs(v any) []models.PIIType {
	if v == nil {
		return []models.PIIType{}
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
		s := strings.TrimSpace(t)
		if len(s) > 0 && s[0] == '[' {
			// try JSON array of strings
			var arr []string
			if json.Unmarshal([]byte(s), &arr) == nil {
				out := make([]models.PIIType, 0, len(arr))
				for _, x := range arr {
					out = append(out, models.PIIType(x))
				}
				return out
			}
		}
		return []models.PIIType{}

	default:
		return []models.PIIType{}
	}
}

func sortComponents(cs []models.Component) {
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].ComponentType != cs[j].ComponentType {
			return cs[i].ComponentType < cs[j].ComponentType
		}
		if cs[i].Path != cs[j].Path {
			return cs[i].Path < cs[j].Path
		}
		if cs[i].Topic != cs[j].Topic {
			return cs[i].Topic < cs[j].Topic
		}
		return cs[i].Query < cs[j].Query
	})
}

func riskLevel(score float64) string {
	switch {
	case score >= 70:
		return "CRITICAL"
	case score >= 50:
		return "HIGH"
	case score >= 25:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10
}
