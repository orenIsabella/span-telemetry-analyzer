package storage

import (
	"sync"

	"github.com/orenisabella/span-telemetry-analyzer/db"
)

var (
	once sync.Once
	inst db.Database
)

func DB() db.Database {
	once.Do(func() {
		inst = db.New()
	})
	return inst
}
