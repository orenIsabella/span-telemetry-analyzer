package storage

import (
	"context"

	"github.com/orenisabella/span-telemetry-analyzer/db"
)

func CreateSchema(ctx context.Context) error {
	database := DB()

	_ = database.DropTable(ctx, "app_items")
	_ = database.DropTable(ctx, "components")
	_ = database.DropTable(ctx, "connections")
	_ = database.DropTable(ctx, "connection_components")
	_ = database.DropTable(ctx, "span_stats")
	_ = database.DropTable(ctx, "system_metrics")

	if err := database.CreateTable(ctx, db.TableSchema{
		Name:       "app_items",
		PrimaryKey: "name",
		Fields: []db.Field{
			{Name: "name", Type: db.FieldTypeString},
			{Name: "type", Type: db.FieldTypeString},
		},
		Indexes: []string{"type"},
	}); err != nil {
		return err
	}

	if err := database.CreateTable(ctx, db.TableSchema{
		Name:       "components",
		PrimaryKey: "id",
		Fields: []db.Field{
			{Name: "id", Type: db.FieldTypeString},
			{Name: "app_item", Type: db.FieldTypeString},
			{Name: "component_type", Type: db.FieldTypeString},
			{Name: "path", Type: db.FieldTypeString, Nullable: true},
			{Name: "topic", Type: db.FieldTypeString, Nullable: true},
			{Name: "query", Type: db.FieldTypeString, Nullable: true},
			{Name: "piis", Type: db.FieldTypeJSON},
		},
		Indexes: []string{"app_item", "component_type"},
	}); err != nil {
		return err
	}

	if err := database.CreateTable(ctx, db.TableSchema{
		Name:       "connections",
		PrimaryKey: "id",
		Fields: []db.Field{
			{Name: "id", Type: db.FieldTypeString},
			{Name: "source", Type: db.FieldTypeString},
			{Name: "destination", Type: db.FieldTypeString},
		},
		Indexes: []string{"source", "destination"},
	}); err != nil {
		return err
	}

	if err := database.CreateTable(ctx, db.TableSchema{
		Name:       "connection_components",
		PrimaryKey: "id",
		Fields: []db.Field{
			{Name: "id", Type: db.FieldTypeString},
			{Name: "connection_id", Type: db.FieldTypeString},
			{Name: "component_id", Type: db.FieldTypeString},
		},
		Indexes: []string{"connection_id", "component_id"},
	}); err != nil {
		return err
	}

	if err := database.CreateTable(ctx, db.TableSchema{
		Name:       "span_stats",
		PrimaryKey: "app_item",
		Fields: []db.Field{
			{Name: "app_item", Type: db.FieldTypeString},
			{Name: "incoming_spans", Type: db.FieldTypeInt},
			{Name: "internet_exposed", Type: db.FieldTypeBool},
		},
		Indexes: []string{"internet_exposed"},
	}); err != nil {
		return err
	}

	if err := database.CreateTable(ctx, db.TableSchema{
		Name:       "system_metrics",
		PrimaryKey: "key",
		Fields: []db.Field{
			{Name: "key", Type: db.FieldTypeString},
			{Name: "value", Type: db.FieldTypeInt},
		},
	}); err != nil {
		return err
	}

	return nil
}
