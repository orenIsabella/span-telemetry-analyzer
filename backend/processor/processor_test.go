package processor_test

import (
	"context"
	"testing"

	"github.com/orenisabella/span-telemetry-analyzer/backend/api"
	"github.com/orenisabella/span-telemetry-analyzer/backend/processor"
	"github.com/orenisabella/span-telemetry-analyzer/backend/storage"
	"github.com/orenisabella/span-telemetry-analyzer/models"
)

func TestCatalogConnectionsAndImpact_FromExampleSpans(t *testing.T) {
	ctx := context.Background()

	// Reset DB for test isolation
	if err := storage.CreateSchema(ctx); err != nil {
		t.Fatalf("CreateSchema: %v", err)
	}

	spans := []models.RawSpan{
		{
			Id: "span-001",
			Attributes: map[string]string{
				"ebpf.span.type":     "NETWORK",
				"ebpf.source":        "internet",
				"ebpf.destination":   "mysupermarket-service",
				"ebpf.http.path":     "/checkout",
				"ebpf.http.req_body": `{"credit_card":{"number":"4532015112830366","expiry":"12/25","cvv":"123"}}`,
			},
		},
		{
			Id: "span-005",
			Attributes: map[string]string{
				"ebpf.span.type":      "NETWORK",
				"ebpf.source":         "mysupermarket-service",
				"ebpf.destination":    "users-service",
				"ebpf.http.path":      "/users/user-789",
				"ebpf.http.resp_body": `{"email":"john.doe@email.com","phone":"+1-555-123-4567"}`,
			},
		},
		{
			Id: "span-015",
			Attributes: map[string]string{
				"ebpf.span.type":     "MESSAGE",
				"ebpf.source":        "mysupermarket-service",
				"ebpf.destination":   "kafka",
				"ebpf.queue.topic":   "orders-topic",
				"ebpf.action":        "queue.produce",
				"ebpf.queue.payload": `{"order_id":"order-101","user_id":"user-789"}`,
			},
		},
		{
			Id: "span-003",
			Attributes: map[string]string{
				"ebpf.span.type":       "QUERY",
				"ebpf.source":          "users-service",
				"ebpf.destination":     "postgres-db",
				"ebpf.db.system":       "postgres",
				"ebpf.db.query":        "INSERT INTO users (username, email, phone) VALUES ($1, $2, $3)",
				"ebpf.db.query.values": `["johndoe","john.doe@email.com","+1-555-123-4567"]`,
			},
		},
	}

	p := processor.New()
	if err := p.Process(ctx, spans); err != nil {
		t.Fatalf("Process: %v", err)
	}

	a := api.New()

	// Catalog checks
	cat, err := a.GetCatalog(ctx)
	if err != nil {
		t.Fatalf("GetCatalog: %v", err)
	}

	if _, ok := cat.AppItems["internet"]; !ok {
		t.Fatalf("expected internet app item")
	}
	if _, ok := cat.AppItems["mysupermarket-service"]; !ok {
		t.Fatalf("expected mysupermarket-service app item")
	}

	// PII checks (credit card on /checkout)
	foundCC := false
	for _, c := range cat.AppItems["mysupermarket-service"].Components {
		if c.ComponentType == models.ComponentEndpoint && c.Path == "/checkout" {
			for _, p := range c.PIIs {
				if p == models.PIICreditCard {
					foundCC = true
				}
			}
		}
	}
	if !foundCC {
		t.Fatalf("expected CREDIT_CARD pii on mysupermarket-service /checkout")
	}

	// Connections checks
	conns, err := a.GetConnections(ctx)
	if err != nil {
		t.Fatalf("GetConnections: %v", err)
	}
	if len(conns) == 0 {
		t.Fatalf("expected non-empty connections")
	}

	// Business impact checks
	impact, err := a.GetBusinessImpact(ctx)
	if err != nil {
		t.Fatalf("GetBusinessImpact: %v", err)
	}
	if _, ok := impact.BusinessImpact["mysupermarket-service"]; !ok {
		t.Fatalf("expected business impact for mysupermarket-service")
	}
	if impact.BusinessImpact["mysupermarket-service"].Score <= 0 {
		t.Fatalf("expected positive business impact score for mysupermarket-service")
	}
}
